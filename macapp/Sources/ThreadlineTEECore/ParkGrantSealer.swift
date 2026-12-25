// ParkGrantSealer.swift — Mac-side Grant v2 signing/sealing and broker receipt verification.
//
//   - Persistent Ed25519 tenant key in `TEEKeyStore`; `tenant_id = SHA256(tenant_pub)` (hex).
//   - Signs the canonical unsigned Grant v2 under `"threadline/park-grant-v2\0"`.
//   - HPKE-seals to the ATTESTED broker HPKE key with the exact v2 `info`/`aad`.
//   - Verifies the park receipt under the attested `sign_pub`, persists
//     `(grant_id, boot_id, sign_pub, identity_hash, policy_sha256)`.
//   - A changed `boot_id` marks the grant LOST; it is NEVER silently re-sealed.
//   - Release receipt: `sign_pub` signature, Merkle proof, `worker_jwt_sha256 == SHA256(worker_jwt)`,
//     independent recomputation of worker `eat_nonce[0..1]`, then full worker OIDC re-verification.
import CryptoKit
import Foundation

public enum ParkGrantSealerError: Error, Equatable, Sendable {
    case invalidInput(String)
    case policyMismatch
    case ttlOutOfBounds
    case parkReceiptInvalid(String)
    case brokerRebooted(grantID: String)
    case grantLost(grantID: String)
    case grantNotFound(grantID: String)
    case duplicateGrant(grantID: String)
    case releaseReceiptInvalid(String)
    case workerJWTHashMismatch
    case workerAttestationFailed(String)
    case persistenceFailure
    case grantOpenFailed(String)
}

public struct ParkGrantInput: Sendable, Equatable {
    public let grantID: String
    public let jobID: String
    public let seq: UInt64
    public let prevManifestHash: String?
    public let inputManifestSHA256: String
    public let bundleKeys: [String: Data]
    public let priorStateKey: Data?
    public let clientExportPubKey: Data
    public let allowedWorkerImageDigests: [String]
    public let allowedWorkerWeightsHashes: [String]
    /// One-time broker attestation `challenge_id` consumed atomically on `park_grant` (replay binding).
    public let challengeID: String
    public let ttlSeconds: Int
    /// `none` (default) | `shared_tee_v1` (requires an attested `opt_in_shared_tee_v1` broker).
    public let cobatchMode: String
    public let cobatchMaxTenants: Int

    public init(
        grantID: String, jobID: String, seq: UInt64, prevManifestHash: String?,
        inputManifestSHA256: String, bundleKeys: [String: Data], priorStateKey: Data?,
        clientExportPubKey: Data, allowedWorkerImageDigests: [String],
        allowedWorkerWeightsHashes: [String], challengeID: String, ttlSeconds: Int = 3600, cobatchMode: String = "none", cobatchMaxTenants: Int = 1
    ) {
        self.grantID = grantID; self.jobID = jobID; self.seq = seq
        self.prevManifestHash = prevManifestHash; self.inputManifestSHA256 = inputManifestSHA256
        self.bundleKeys = bundleKeys; self.priorStateKey = priorStateKey
        self.clientExportPubKey = clientExportPubKey
        self.allowedWorkerImageDigests = allowedWorkerImageDigests
        self.allowedWorkerWeightsHashes = allowedWorkerWeightsHashes
        self.challengeID = challengeID
        self.ttlSeconds = ttlSeconds; self.cobatchMode = cobatchMode; self.cobatchMaxTenants = cobatchMaxTenants
    }
}

public struct SealedParkGrant: Codable, Sendable, Equatable {
    public let grantID: String
    public let jobID: String
    public let tenantID: String
    public let aad: Data
    /// `enc (32B) || HPKE ciphertext`
    public let sealedPayload: Data
    /// SHA-256 hex of the exact canonical signed plaintext (matches the broker's `grant_digest`).
    public let grantDigestHex: String
    public let brokerBootID: String
    public let brokerIdentitySHA256Hex: String
    public let challengeID: String
    public let approvedWorkerPolicySHA256Hex: String
    public let cobatchMode: String
    public let cobatchMaxTenants: Int
}

public enum ParkedGrantState: String, Codable, Sendable { case parked, lost, released }

public struct ParkedGrantRecord: Codable, Sendable, Equatable {
    public let grantID: String
    public let jobID: String
    public let bootID: String
    public let signPubB64: String
    public let identityHash: String
    public let policySHA256: String
    public let grantDigest: String
    public let cobatchMode: String
    public let cobatchMaxTenants: Int
    public var state: ParkedGrantState
}

public struct VerifiedReleaseReceipt: Sendable, Equatable {
    public let grantID: String
    public let jobID: String
    public let workerImageDigest: String
    public let workerWeightsHash: String
    public let workerJWTSHA256Hex: String
    public let workerX25519Pub: Data
    public let workerEd25519Pub: Data
    public let nJobs: Int
    public let nTenants: Int
    public let releasedEnvelopeSHA256: String
    public let runtimeManifestHash: Data
    public let verifiedAtUnix: UInt64
    public let batchID: String
    public let seq: UInt64
    public let prevManifestHash: String?
    public let inputManifestSHA256: String
    /// Worker evidence verified as of the broker-signed release time.
    public let workerJWTSHA256: Data
    public let workerSummary: VerifiedTEEEnclaveSummary
    public let isolationProfile: String
    public let cobatchMode: String
    /// Who else was on the worker, as far as it is proved. `nTenants` counts only the people released in the same step.
    public let workerSharing: WorkerSharing

    public var isVerifiedSingleTenant: Bool {
        nTenants == 1
            && isolationProfile == BrokerProtocol.isolationProfileSingleTenant
            && cobatchMode == "none"
    }

    /// Opaque per-job capability used to open the sealed output artifact (manifest signed by the
    /// attested worker Ed25519 key, wrap info bound to `job_id`).
    func makeJobAttestation() -> VerifiedTEEJobAttestation {
        VerifiedTEEJobAttestation(
            jobID: jobID, manifestHash: runtimeManifestHash, ephX25519PubKey: workerX25519Pub,
            ephEd25519PubKey: workerEd25519Pub, tlsSPKISHA256: nil, oidcJWTSha256: workerJWTSHA256,
            imageDigest: workerImageDigest, verifiedAt: Date(timeIntervalSince1970: TimeInterval(verifiedAtUnix)),
            expiresAt: workerSummary.expiresAt, summary: workerSummary
        )
    }
}

/// Broker-side parsed grant (used for cross-language parity tests and the Python<->Swift round trip).
public struct OpenedParkGrant: Sendable, Equatable {
    public let doc: [String: StrictJSONValue]
    public let plaintext: Data
    public let tenantPub: Data
    public var grantDigestHex: String { TEEProtocolConstants.sha256Hex(plaintext) }
}

public final class ParkGrantSealer: @unchecked Sendable {
    public static let tenantKeyAccount = "threadline.tee.broker-tenant-ed25519-v1"
    public static let grantAccountPrefix = "threadline.tee.park-grant."

    private let keyStore: TEEKeyStore
    private let lock = NSLock()

    public init(keyStore: TEEKeyStore) {
        self.keyStore = keyStore
    }

    // MARK: Tenant key

    private func tenantPrivateKey() throws -> Curve25519.Signing.PrivateKey {
        if let existing = try keyStore.load(account: Self.tenantKeyAccount), existing.count == 32 {
            return try Curve25519.Signing.PrivateKey(rawRepresentation: existing)
        }
        let fresh = Curve25519.Signing.PrivateKey()
        let winner = try keyStore.create(account: Self.tenantKeyAccount, data: fresh.rawRepresentation)
        guard winner.count == 32 else { throw ParkGrantSealerError.persistenceFailure }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: winner)
    }

    public func tenantPublicKey() throws -> Data {
        try tenantPrivateKey().publicKey.rawRepresentation
    }

    public func tenantID() throws -> String {
        TEEProtocolConstants.sha256Hex(try tenantPublicKey())
    }

    /// Returns the existing persisted tenant ID WITHOUT creating or writing a keypair.
    /// Safe for read-only UI status refreshes.
    public func existingTenantID() throws -> String? {
        guard let existing = try keyStore.load(account: Self.tenantKeyAccount), existing.count == 32 else {
            return nil
        }
        let priv = try Curve25519.Signing.PrivateKey(rawRepresentation: existing)
        return TEEProtocolConstants.sha256Hex(priv.publicKey.rawRepresentation)
    }

    // MARK: Seal

    /// Builds, signs and HPKE-seals a Grant v2 to the attested broker.
    public func sealGrant(
        _ input: ParkGrantInput,
        broker: VerifiedBrokerIdentity,
        workerPolicy: VerifiedReleasePolicy,
        brokerRelease: VerifiedBrokerRelease? = nil,
        now: Date = Date()
    ) throws -> SealedParkGrant {
        guard broker.attestationExpiresAt > now else { throw ParkGrantSealerError.invalidInput("broker attestation expired") }
        guard TEEProtocolConstants.constantTimeEqual(
            Data(broker.activePolicySHA256.utf8), Data(workerPolicy.policySHA256Hex.utf8)
        ) else { throw ParkGrantSealerError.policyMismatch }
        guard input.ttlSeconds >= BrokerProtocol.minGrantTTLSeconds,
              input.ttlSeconds <= min(BrokerProtocol.maxGrantTTLSeconds, broker.maxGrantTTLSeconds) else {
            throw ParkGrantSealerError.ttlOutOfBounds
        }
        guard BrokerProtocol.isValidID(input.grantID), BrokerProtocol.isValidID(input.jobID),
              BrokerProtocol.isValidID(input.challengeID),
              input.seq >= 1, input.seq <= 9_007_199_254_740_991,
              BrokerProtocol.isHex64(input.inputManifestSHA256),
              !input.bundleKeys.isEmpty,
              input.bundleKeys.allSatisfy({ BrokerProtocol.isValidID($0.key) && $0.value.count == 32 }),
              input.priorStateKey == nil || input.priorStateKey?.count == 32,
              input.clientExportPubKey.count == 32,
              !input.allowedWorkerImageDigests.isEmpty,
              input.allowedWorkerImageDigests.allSatisfy(TEEProtocolConstants.isValidImageDigest),
              !input.allowedWorkerWeightsHashes.isEmpty,
              input.allowedWorkerWeightsHashes.allSatisfy(TEEProtocolConstants.isValidWeightsHash) else {
            throw ParkGrantSealerError.invalidInput("grant fields")
        }
        // Co-batching consent: only an attested opt-in broker may receive `shared_tee_v1` grants.
        switch input.cobatchMode {
        case "none":
            guard input.cobatchMaxTenants == 1 else { throw ParkGrantSealerError.invalidInput("cobatch max_tenants") }
        case "shared_tee_v1":
            guard broker.cobatchMode == BrokerProtocol.cobatchOptInShared else {
                throw ParkGrantSealerError.invalidInput("broker not opted in to shared_tee_v1")
            }
            if let brokerRelease {
                guard brokerRelease.cobatchMode == BrokerProtocol.cobatchOptInShared else {
                    throw ParkGrantSealerError.invalidInput("broker not opted in to shared_tee_v1")
                }
                guard !brokerRelease.multiTenantWorkerDigests.isEmpty else {
                    throw ParkGrantSealerError.invalidInput("broker release has empty multi_tenant_worker_digests")
                }
                guard Set(input.allowedWorkerImageDigests).isSubset(of: Set(brokerRelease.multiTenantWorkerDigests)) else {
                    throw ParkGrantSealerError.invalidInput("grant includes worker image not approved for multi-tenant batches")
                }
            }
            guard (1...BrokerProtocol.maxCobatchTenants).contains(input.cobatchMaxTenants) else {
                throw ParkGrantSealerError.invalidInput("cobatch max_tenants")
            }
        default:
            throw ParkGrantSealerError.invalidInput("cobatch mode")
        }
        // The grant may only narrow the Mac-verified worker policy, never widen it.
        guard Set(input.allowedWorkerImageDigests).isSubset(of: workerPolicy.approvedImageDigests),
              Set(input.allowedWorkerWeightsHashes).isSubset(of: workerPolicy.approvedWeightsHashes) else {
            throw ParkGrantSealerError.invalidInput("grant widens worker policy")
        }
        switch (input.seq, input.prevManifestHash) {
        case (1, .some): throw ParkGrantSealerError.invalidInput("seq 1 requires null prev")
        case (2..., .none): throw ParkGrantSealerError.invalidInput("seq > 1 requires prev")
        case (_, .some(let p)) where !BrokerProtocol.isHex64(p): throw ParkGrantSealerError.invalidInput("prev hash")
        default: break
        }

        lock.lock(); defer { lock.unlock() }
        let accountKey = Self.grantAccountPrefix + input.grantID
        guard try keyStore.load(account: accountKey) == nil else {
            throw ParkGrantSealerError.duplicateGrant(grantID: input.grantID)
        }

        let priv = try tenantPrivateKey()
        let tenantPub = priv.publicKey.rawRepresentation
        let tenantID = TEEProtocolConstants.sha256Hex(tenantPub)

        var bundles: [String: StrictJSONValue] = [:]
        for (id, k) in input.bundleKeys { bundles[id] = .string(k.base64EncodedString()) }
        var unsigned: [String: StrictJSONValue] = [
            "schema": .string(BrokerProtocol.parkGrantSchema),
            "allowed_worker_image_digests": .array(input.allowedWorkerImageDigests.map { .string($0) }),
            "allowed_worker_weights_hashes": .array(input.allowedWorkerWeightsHashes.map { .string($0) }),
            "approved_worker_policy_sha256": .string(workerPolicy.policySHA256Hex),
            "broker_boot_id": .string(broker.bootID),
            "broker_identity_sha256": .string(broker.identitySHA256Hex),
            "bundle_keys": .object(bundles),
            "challenge_id": .string(input.challengeID),
            "client_export_pubkey": .string(input.clientExportPubKey.base64EncodedString()),
            "cobatch": BrokerProtocol.cobatchValue(mode: input.cobatchMode, maxTenants: input.cobatchMaxTenants),
            "grant_id": .string(input.grantID),
            "input_manifest_sha256": .string(input.inputManifestSHA256),
            "job_id": .string(input.jobID),
            "max_attempts": .int(1),
            "prev_manifest_hash": input.prevManifestHash.map { .string($0) } ?? .null,
            "prior_state_key": input.priorStateKey.map { .string($0.base64EncodedString()) } ?? .null,
            "seq": .int(Int64(input.seq)),
            "tenant_id": .string(tenantID),
            "tenant_pub_b64": .string(tenantPub.base64EncodedString()),
            "ttl_seconds": .int(Int64(input.ttlSeconds)),
        ]
        let unsignedBytes = CanonicalJSON.encode(.object(unsigned))
        let sig = try priv.signature(for: BrokerProtocol.sigDomainParkGrantV2 + unsignedBytes)
        unsigned["tenant_sig_b64"] = .string(sig.base64EncodedString())
        let plaintext = CanonicalJSON.encode(.object(unsigned))

        let aad = try BrokerProtocol.parkGrantAAD(
            grantID: input.grantID, brokerBootID: broker.bootID,
            brokerIdentitySHA256Hex: broker.identitySHA256Hex, challengeID: input.challengeID,
            tenantID: tenantID, jobID: input.jobID,
            approvedWorkerPolicySHA256Hex: workerPolicy.policySHA256Hex, cobatchMode: input.cobatchMode,
            cobatchMaxTenants: input.cobatchMaxTenants
        )
        let info = try BrokerProtocol.parkGrantInfo(
            brokerIdentitySHA256Hex: broker.identitySHA256Hex,
            approvedWorkerPolicySHA256Hex: workerPolicy.policySHA256Hex
        )
        let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: broker.hpkePub)
        var sender = try HPKE.Sender(
            recipientKey: recipient, ciphersuite: TEEProtocolConstants.hpkeCiphersuite, info: info
        )
        let ct = try sender.seal(plaintext, authenticating: aad)

        return SealedParkGrant(
            grantID: input.grantID, jobID: input.jobID, tenantID: tenantID, aad: aad,
            sealedPayload: sender.encapsulatedKey + ct,
            grantDigestHex: TEEProtocolConstants.sha256Hex(plaintext),
            brokerBootID: broker.bootID, brokerIdentitySHA256Hex: broker.identitySHA256Hex,
            challengeID: input.challengeID,
            approvedWorkerPolicySHA256Hex: workerPolicy.policySHA256Hex,
            cobatchMode: input.cobatchMode, cobatchMaxTenants: input.cobatchMaxTenants
        )
    }

    // MARK: Park receipt

    /// Verifies `{ack, signature_b64}` under the ATTESTED broker `sign_pub`, then persists the record.
    @discardableResult
    public func verifyParkReceipt(
        _ receipt: [String: StrictJSONValue],
        for sealed: SealedParkGrant,
        broker: VerifiedBrokerIdentity
    ) throws -> ParkedGrantRecord {
        guard let ack = receipt["ack"]?.objectValue, let sigB64 = receipt["signature_b64"]?.stringValue,
              BrokerProtocol.verifyBrokerMessage(
                domain: BrokerProtocol.sigDomainParkAck, body: .object(ack),
                signatureB64: sigB64, brokerSignPub: broker.signPub
              ) else {
            throw ParkGrantSealerError.parkReceiptInvalid("signature")
        }
        guard ack["grant_id"]?.stringValue == sealed.grantID,
              ack["job_id"]?.stringValue == sealed.jobID,
              ack["tenant_id"]?.stringValue == sealed.tenantID,
              ack["grant_digest"]?.stringValue == sealed.grantDigestHex,
              ack["broker_boot_id"]?.stringValue == broker.bootID,
              ack["broker_identity_sha256"]?.stringValue == broker.identitySHA256Hex,
              ack["approved_worker_policy_sha256"]?.stringValue == sealed.approvedWorkerPolicySHA256Hex,
              ack["broker_ed25519_pub_b64"]?.stringValue == broker.signPub.base64EncodedString(),
              ack["max_attempts"]?.int64Value == 1,
              ack["cobatch"] == BrokerProtocol.cobatchValue(mode: sealed.cobatchMode, maxTenants: sealed.cobatchMaxTenants) else {
            throw ParkGrantSealerError.parkReceiptInvalid("fields")
        }
        let record = ParkedGrantRecord(
            grantID: sealed.grantID, jobID: sealed.jobID, bootID: broker.bootID,
            signPubB64: broker.signPub.base64EncodedString(),
            identityHash: broker.identitySHA256Hex,
            policySHA256: sealed.approvedWorkerPolicySHA256Hex,
            grantDigest: sealed.grantDigestHex, cobatchMode: sealed.cobatchMode,
            cobatchMaxTenants: sealed.cobatchMaxTenants, state: .parked
        )
        try save(record)
        return record
    }

    /// Persists the park-time attested broker record when a retry of `POST /broker-park`
    /// observes `grant_already_consumed` (ack lost after the broker already parked/released
    /// this exact grant). Preserves `max_attempts == 1` by avoiding any re-seal while still
    /// cryptographically binding release-receipt verification to the attested `broker.signPub`.
    @discardableResult
    public func prepareGrantRecord(
        for sealed: SealedParkGrant,
        broker: VerifiedBrokerIdentity
    ) throws -> ParkedGrantRecord {
        let record = ParkedGrantRecord(
            grantID: sealed.grantID, jobID: sealed.jobID, bootID: broker.bootID,
            signPubB64: broker.signPub.base64EncodedString(),
            identityHash: broker.identitySHA256Hex,
            policySHA256: sealed.approvedWorkerPolicySHA256Hex,
            grantDigest: sealed.grantDigestHex, cobatchMode: sealed.cobatchMode,
            cobatchMaxTenants: sealed.cobatchMaxTenants, state: .parked
        )
        try save(record)
        return record
    }

    public func recordAlreadyConsumedGrant(for sealed: SealedParkGrant, broker: VerifiedBrokerIdentity) throws -> ParkedGrantRecord {
        if let existing = try record(grantID: sealed.grantID) { return existing }
        return try prepareGrantRecord(for: sealed, broker: broker)
    }

    /// Verify a replayed acknowledgement using the identity saved before submission.
    public func verifyReplayedParkReceipt(_ receipt: [String: StrictJSONValue], for sealed: SealedParkGrant) throws {
        guard let rec = try record(grantID: sealed.grantID),
              let pub = Data(base64Encoded: rec.signPubB64),
              let ack = receipt["ack"]?.objectValue, let sig = receipt["signature_b64"]?.stringValue,
              BrokerProtocol.verifyBrokerMessage(domain: BrokerProtocol.sigDomainParkAck, body: .object(ack), signatureB64: sig, brokerSignPub: pub),
              rec.jobID == sealed.jobID, rec.grantDigest == sealed.grantDigestHex,
              ack["grant_id"]?.stringValue == sealed.grantID, ack["job_id"]?.stringValue == sealed.jobID,
              ack["tenant_id"]?.stringValue == sealed.tenantID, ack["grant_digest"]?.stringValue == rec.grantDigest,
              ack["broker_boot_id"]?.stringValue == rec.bootID, ack["broker_identity_sha256"]?.stringValue == rec.identityHash,
              ack["approved_worker_policy_sha256"]?.stringValue == rec.policySHA256,
              ack["broker_ed25519_pub_b64"]?.stringValue == rec.signPubB64, ack["max_attempts"]?.int64Value == 1,
              ack["cobatch"] == BrokerProtocol.cobatchValue(mode: sealed.cobatchMode, maxTenants: sealed.cobatchMaxTenants)
        else { throw ParkGrantSealerError.parkReceiptInvalid("replayed acknowledgement") }
    }

    // MARK: Records / reboot detection

    public func record(grantID: String) throws -> ParkedGrantRecord? {
        guard BrokerProtocol.isValidID(grantID) else {
            throw ParkGrantSealerError.invalidInput("grant_id")
        }
        guard let data = try keyStore.load(account: Self.grantAccountPrefix + grantID) else { return nil }
        guard let r = try? JSONDecoder().decode(ParkedGrantRecord.self, from: data),
              BrokerProtocol.isValidID(r.grantID),
              BrokerProtocol.isValidID(r.jobID) else {
            throw ParkGrantSealerError.persistenceFailure
        }
        return r
    }

    private func save(_ r: ParkedGrantRecord) throws {
        lock.lock(); defer { lock.unlock() }
        guard let data = try? JSONEncoder().encode(r) else { throw ParkGrantSealerError.persistenceFailure }
        try keyStore.save(account: Self.grantAccountPrefix + r.grantID, data: data)
    }

    /// Re-attested broker must be the same boot / signer / identity. A changed `boot_id` marks the grant
    /// LOST and throws; the caller must create a NEW grant (new grant_id) after a fresh attestation.
    public func requireSameBoot(grantID: String, current broker: VerifiedBrokerIdentity) throws {
        guard var r = try record(grantID: grantID) else { throw ParkGrantSealerError.grantNotFound(grantID: grantID) }
        if r.state == .lost { throw ParkGrantSealerError.grantLost(grantID: grantID) }
        guard r.bootID == broker.bootID,
              r.signPubB64 == broker.signPub.base64EncodedString() else {
            r.state = .lost
            try save(r)
            throw ParkGrantSealerError.brokerRebooted(grantID: grantID)
        }
    }

    /// True when `broker` is the one this grant was sealed to: the same boot, signing key and identity document
    /// (which names the active policy). Changes nothing.
    func isSealed(grantID: String, to broker: AttestedBrokerIdentity) throws -> Bool {
        guard let r = try record(grantID: grantID) else { throw ParkGrantSealerError.grantNotFound(grantID: grantID) }
        return r.bootID == broker.bootID && r.signPubB64 == broker.signPub.base64EncodedString() && r.identityHash == broker.identitySHA256Hex
    }

    /// Takes back a LOST that was never saved on the build itself, so that the server is asked again about the SAME grant.
    /// Nothing is sealed here: the grant on disk is unchanged.
    func reopenUnconfirmedLoss(grantID: String) throws {
        guard var r = try record(grantID: grantID) else { throw ParkGrantSealerError.grantNotFound(grantID: grantID) }
        guard r.state == .lost else { return }
        r.state = .parked
        try save(r)
    }

    /// Marks a grant LOST (e.g. `409 broker_epoch_mismatch`). Never re-seals; a new grant requires a fresh attestation.
    public func markLost(grantID: String) throws {
        guard var r = try record(grantID: grantID) else { throw ParkGrantSealerError.grantNotFound(grantID: grantID) }
        guard r.state != .lost else { return }
        r.state = .lost
        try save(r)
    }

    /// Removes the persisted grant record once collection & local persistence are fully complete or explicitly discarded.
    public func deleteGrantRecord(grantID: String) {
        guard BrokerProtocol.isValidID(grantID) else { return }
        lock.lock(); defer { lock.unlock() }
        try? keyStore.delete(account: Self.grantAccountPrefix + grantID)
    }

    /// Verifies a broker-signed `tl.broker-challenge-expired/v1` proof over raw `payload_b64` bytes
    /// without re-canonicalization.
    public func verifyChallengeExpiredProof(
        _ proofObj: [String: StrictJSONValue],
        grantID: String,
        jobID: String,
        challengeID: String,
        brokerSignPub: Data,
        expectedBootID: String
    ) -> Bool {
        guard let payloadB64 = proofObj["payload_b64"]?.stringValue,
              let payloadBytes = Data(base64Encoded: payloadB64),
              let sigB64 = proofObj["signature_b64"]?.stringValue else {
            return false
        }
        // Verify Ed25519 over exact raw `payloadBytes` BEFORE parsing JSON.
        guard BrokerProtocol.verifyRawBrokerMessage(
            domain: BrokerProtocol.sigDomainChallengeExpired,
            rawPayload: payloadBytes,
            signatureB64: sigB64,
            brokerSignPub: brokerSignPub
        ) else {
            return false
        }
        guard let doc = try? StrictJSONParser.parseObject(payloadBytes),
              doc["schema"]?.stringValue == BrokerProtocol.challengeExpiredSchema,
              doc["broker_boot_id"]?.stringValue == expectedBootID,
              doc["challenge_id"]?.stringValue == challengeID,
              doc["grant_id"]?.stringValue == grantID,
              doc["job_id"]?.stringValue == jobID else {
            return false
        }
        return true
    }

    // MARK: Release receipt

    public func verifyReleaseReceipt(
        _ signedReceipt: [String: StrictJSONValue],
        workerJWT: String,
        broker: VerifiedBrokerIdentity? = nil,
        workerPolicy: VerifiedReleasePolicy,
        brokerRelease: VerifiedBrokerRelease,
        releasedEnvelope: Data? = nil,
        poolAddendum: StrictJSONValue? = nil,
        historicalWindow: (createdAtUnix: UInt64, expiresAtUnix: UInt64)? = nil,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) async throws -> VerifiedReleaseReceipt {
        func bad(_ why: String) -> ParkGrantSealerError { .releaseReceiptInvalid(why) }
        guard let receipt = signedReceipt["receipt"]?.objectValue,
              let sigB64 = signedReceipt["signature_b64"]?.stringValue,
              let grantID = receipt["grant_id"]?.stringValue else { throw bad("shape") }

        // 1. Load persisted park-time attested record (and verify live boot continuity if a live broker is supplied).
        guard var rec = try record(grantID: grantID) else { throw ParkGrantSealerError.grantNotFound(grantID: grantID) }
        if rec.state == .lost { throw ParkGrantSealerError.grantLost(grantID: grantID) }
        if let broker {
            try requireSameBoot(grantID: grantID, current: broker)
            guard let refreshed = try record(grantID: grantID) else {
                throw ParkGrantSealerError.grantNotFound(grantID: grantID)
            }
            rec = refreshed
        }

        // 2. Signature under park-time attested sign_pub (persisted when verifyParkReceipt succeeded).
        guard let recSignPub = Data(base64Encoded: rec.signPubB64), recSignPub.count == 32 else {
            throw bad("persisted sign_pub")
        }
        guard BrokerProtocol.verifyBrokerMessage(
            domain: BrokerProtocol.sigDomainBatchReleaseV2, body: .object(receipt),
            signatureB64: sigB64, brokerSignPub: recSignPub
        ) else { throw bad("signature") }
        guard receipt["schema"]?.stringValue == BrokerProtocol.releaseReceiptSchemaV2,
              receipt["broker_boot_id"]?.stringValue == rec.bootID,
              receipt["broker_ed25519_pub_b64"]?.stringValue == rec.signPubB64,
              receipt["job_id"]?.stringValue == rec.jobID,
              receipt["grant_digest"]?.stringValue == rec.grantDigest,
              receipt["tenant_id"]?.stringValue == (try tenantID()),
              receipt["policy_sha256_hex"]?.stringValue == rec.policySHA256,
              rec.policySHA256 == workerPolicy.policySHA256Hex,
              let profile = receipt["isolation_profile"]?.stringValue,
              BrokerProtocol.isolationProfiles.contains(profile),
              let nJobs = receipt["n_jobs"]?.safeUnsignedInt, nJobs >= 1,
              let nTenants = receipt["n_tenants"]?.safeUnsignedInt, nTenants >= 1, nTenants <= nJobs,
              let envHash = receipt["released_envelope_sha256"]?.stringValue,
              let rootHex = receipt["batch_merkle_root"]?.stringValue,
              let proof = receipt["batch_merkle_proof"]?.arrayValue else { throw bad("fields") }
        // 2b. Co-batching consent: a shared worker only with attested opt-in broker + this grant's consent. The profile
        //     decides, not `n_tenants`: on a shared worker that can be 1 while others are on it.
        let sharedWorker = profile == BrokerProtocol.isolationProfileSharedTEE
        guard Int(nTenants) <= rec.cobatchMaxTenants else { throw bad("n_tenants exceeds grant max_tenants") }
        if rec.cobatchMode == "none" {
            guard nTenants == 1, profile == BrokerProtocol.isolationProfileSingleTenant else {
                throw bad("single-tenant grant requires single_tenant_3phase_v1 profile")
            }
        }
        if nTenants > 1 || sharedWorker {
            guard rec.cobatchMode == "shared_tee_v1",
                  (broker == nil || broker?.cobatchMode == BrokerProtocol.cobatchOptInShared),
                  brokerRelease.cobatchMode == BrokerProtocol.cobatchOptInShared,
                  sharedWorker else { throw bad("multi-tenant batch not allowed by grant") }
        }
        if let releasedEnvelope {
            guard TEEProtocolConstants.sha256Hex(releasedEnvelope) == envHash else { throw bad("envelope hash") }
        }

        // 3. Merkle inclusion.
        let leaf: StrictJSONValue = .object([
            "grant_digest": .string(rec.grantDigest),
            "grant_id": .string(grantID),
            "job_id": .string(rec.jobID),
            "released_envelope_sha256": .string(envHash),
            "tenant_id": .string(try tenantID()),
        ])
        do { try BrokerProtocol.verifyBatchMerkleProof(leafDoc: leaf, proof: proof, rootHex: rootHex) }
        catch { throw bad("merkle proof") }

        // 4. Worker JWT hash binding.
        guard let jwtHash = receipt["worker_jwt_sha256"]?.stringValue,
              jwtHash == TEEProtocolConstants.sha256Hex(Data(workerJWT.utf8)) else {
            throw ParkGrantSealerError.workerJWTHashMismatch
        }

        // 5. Independently recompute worker eat_nonce[0..1] from signed receipt fields.
        guard let nonceB64 = receipt["broker_nonce_b64"]?.stringValue, let brokerNonce = Data(base64Encoded: nonceB64),
              let xB64 = receipt["worker_x25519_pub_b64"]?.stringValue, let workerX = Data(base64Encoded: xB64),
              let eB64 = receipt["worker_ed25519_pub_b64"]?.stringValue, let workerEd = Data(base64Encoded: eB64),
              let batchID = receipt["batch_id"]?.stringValue,
              let attemptID = receipt["attempt_id"]?.stringValue,
              let commitment = receipt["batch_commitment"]?.stringValue,
              let runtimeHash = receipt["runtime_manifest_hash"]?.stringValue,
              let declared = receipt["worker_eat_nonces"]?.stringArrayValue,
              let imageDigest = receipt["worker_image_digest"]?.stringValue,
              let weightsHash = receipt["worker_weights_hash"]?.stringValue else { throw bad("worker binding fields") }
        let nonces: [String]
        do {
            nonces = try BrokerProtocol.batchWorkerEatNonces(
                brokerNonce: brokerNonce, brokerBootID: rec.bootID, workerX25519Pub: workerX,
                workerEd25519Pub: workerEd, batchID: batchID, attemptID: attemptID,
                batchCommitmentHex: commitment, runtimeManifestHashHex: runtimeHash
            )
        } catch { throw bad("worker nonce inputs") }
        guard nonces == declared else { throw bad("worker eat_nonces") }
        guard workerPolicy.isImageApproved(imageDigest), workerPolicy.isWeightsHashApproved(weightsHash) else {
            throw bad("worker image/weights not approved")
        }
        if sharedWorker, !brokerRelease.multiTenantWorkerDigests.contains(imageDigest) {
            throw bad("worker image not approved for multi-tenant batches")
        }

        // 5b. Worker evidence is verified as of the broker-signed release time (a client fetching later must
        //     still validate the same evidence the broker released on); release time may not be in the future.
        guard let verifiedAt = receipt["verified_at_unix"]?.safeUnsignedInt,
              TimeInterval(verifiedAt) <= now().timeIntervalSince1970 + TEEProtocolConstants.maxClockSkewSeconds,
              let seq = receipt["seq"]?.safeUnsignedInt,
              let inputSHA = receipt["input_manifest_sha256"]?.stringValue else { throw bad("verified_at/seq") }
        let prevHash = receipt["prev_manifest_hash"]?.stringValue
        let releaseClock = Date(timeIntervalSince1970: TimeInterval(verifiedAt))
        // Enforce historical release window & policy/broker expiration at release time.
        guard releaseClock < min(workerPolicy.expiresAt, brokerRelease.expiresAt) else {
            throw bad("verified_at exceeds policy or broker release expiry")
        }
        if let window = historicalWindow {
            let skew = UInt64(TEEProtocolConstants.maxClockSkewSeconds)
            let minAllowed = window.createdAtUnix > skew ? (window.createdAtUnix - skew) : 0
            let maxAllowed = window.expiresAtUnix + 1_800
            guard verifiedAt >= minAllowed && verifiedAt <= maxAllowed else {
                throw bad("verified_at outside parked grant window")
            }
        }

        // 6. Full worker OIDC re-verification (RS256 + TDX + H100 CC + ordered eat_nonce + pins).
        let verifier = TEEGCPAttestationVerifier(policy: workerPolicy, jwksProvider: jwksProvider, now: { releaseClock })
        let result = await verifier.verify(
            TEEGCPAttestationInput(oidcJWT: workerJWT, ephX25519PubKey: workerX),
            clientNonce: brokerNonce,
            role: .brokeredWorker(expectedEatNonces: nonces)
        )
        guard result.ok, let summary = result.summary else {
            throw ParkGrantSealerError.workerAttestationFailed(result.failureReason ?? "unknown")
        }
        guard summary.imageDigest == imageDigest else { throw bad("worker image digest") }

        rec.state = .released
        try save(rec)
        return VerifiedReleaseReceipt(
            grantID: grantID, jobID: rec.jobID, workerImageDigest: imageDigest,
            workerWeightsHash: weightsHash, workerJWTSHA256Hex: jwtHash,
            workerX25519Pub: workerX, workerEd25519Pub: workerEd,
            nJobs: Int(nJobs), nTenants: Int(nTenants), releasedEnvelopeSHA256: envHash,
            runtimeManifestHash: TEEProtocolConstants.hexDecode(runtimeHash) ?? Data(),
            verifiedAtUnix: verifiedAt, batchID: batchID, seq: seq, prevManifestHash: prevHash,
            inputManifestSHA256: inputSHA, workerJWTSHA256: result.reportHash, workerSummary: summary,
            isolationProfile: profile, cobatchMode: rec.cobatchMode,
            workerSharing: WorkerSharing.proven(
                profile: profile, nTenants: Int(nTenants), grantLimit: rec.cobatchMaxTenants, poolAddendum: poolAddendum,
                receipt: receipt, brokerSignPub: recSignPub, workerInstanceID: summary.instanceID
            )
        )
    }

    // MARK: Broker-side open (parity + round-trip tests)

    /// Mirrors Python `open_park_grant` + `parse_park_grant_plaintext` (strict, canonical, tenant sig).
    public static func openSealedGrant(
        sealed: Data,
        aad: Data,
        brokerHPKEPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        brokerIdentitySHA256Hex: String
    ) throws -> OpenedParkGrant {
        func fail(_ s: String) -> ParkGrantSealerError { .grantOpenFailed(s) }
        guard sealed.count > 32 + 16 else { throw fail("too short") }
        guard let aadObj = try? StrictJSONParser.parseObject(aad),
              CanonicalJSON.encode(.object(aadObj)) == aad,
              aadObj["aad_version"]?.stringValue == BrokerProtocol.parkAADVersion,
              aadObj["broker_identity_sha256"]?.stringValue == brokerIdentitySHA256Hex,
              let aadChallengeID = aadObj["challenge_id"]?.stringValue,
              BrokerProtocol.isValidID(aadChallengeID),
              let policy = aadObj["approved_worker_policy_sha256"]?.stringValue else { throw fail("aad") }
        let info = try BrokerProtocol.parkGrantInfo(
            brokerIdentitySHA256Hex: brokerIdentitySHA256Hex, approvedWorkerPolicySHA256Hex: policy
        )
        var recipient = try HPKE.Recipient(
            privateKey: brokerHPKEPrivateKey, ciphersuite: TEEProtocolConstants.hpkeCiphersuite,
            info: info, encapsulatedKey: sealed.prefix(32)
        )
        let pt: Data
        do { pt = try recipient.open(sealed.dropFirst(32), authenticating: aad) } catch { throw fail("hpke") }
        guard let doc = try? StrictJSONParser.parseObject(pt), CanonicalJSON.encode(.object(doc)) == pt,
              doc["schema"]?.stringValue == BrokerProtocol.parkGrantSchema,
              let challengeID = doc["challenge_id"]?.stringValue, BrokerProtocol.isValidID(challengeID),
              let pubB64 = doc["tenant_pub_b64"]?.stringValue, let tenantPub = Data(base64Encoded: pubB64),
              tenantPub.count == 32,
              let sigB64 = doc["tenant_sig_b64"]?.stringValue, let sig = Data(base64Encoded: sigB64), sig.count == 64,
              doc["tenant_id"]?.stringValue == TEEProtocolConstants.sha256Hex(tenantPub),
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: tenantPub) else { throw fail("grant shape") }
        var unsigned = doc
        unsigned.removeValue(forKey: "tenant_sig_b64")
        guard pub.isValidSignature(sig, for: BrokerProtocol.sigDomainParkGrantV2 + CanonicalJSON.encode(.object(unsigned))) else {
            throw fail("tenant signature")
        }
        // AAD must equal the canonical rebuild from the signed grant.
        let cobatchObj = doc["cobatch"]?.objectValue
        let cobatchMode = cobatchObj?["mode"]?.stringValue ?? "none"
        let cobatchMax = Int(cobatchObj?["max_tenants"]?.int64Value ?? 1)
        let expected = try BrokerProtocol.parkGrantAAD(
            grantID: doc["grant_id"]?.stringValue ?? "", brokerBootID: doc["broker_boot_id"]?.stringValue ?? "",
            brokerIdentitySHA256Hex: doc["broker_identity_sha256"]?.stringValue ?? "",
            challengeID: challengeID,
            tenantID: doc["tenant_id"]?.stringValue ?? "", jobID: doc["job_id"]?.stringValue ?? "",
            approvedWorkerPolicySHA256Hex: doc["approved_worker_policy_sha256"]?.stringValue ?? "",
            cobatchMode: cobatchMode, cobatchMaxTenants: cobatchMax
        )
        guard expected == aad else { throw fail("aad mismatch") }
        return OpenedParkGrant(doc: doc, plaintext: pt, tenantPub: tenantPub)
    }
}
