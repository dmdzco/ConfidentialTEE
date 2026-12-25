// BrokerProtocol.swift — Frozen Key Broker v2 wire constants and canonical byte builders.
//
// Mirrors `tee/key_broker/protocol.py` (Grant v2, Identity v2, Release Receipt v2) byte-for-byte.
import CryptoKit
import Foundation

public enum BrokerProtocolError: Error, Equatable, Sendable {
    case invalidField(String)
    case merkleProofMalformed
    case merkleRootMismatch
}

public enum BrokerProtocol {
    // MARK: Signature domains / schemas / prefixes

    public static let releaseDomain = Data("threadline/broker-release/v1\0".utf8)
    public static let sigDomainParkGrantV2 = Data("threadline/park-grant-v2\0".utf8)
    public static let sigDomainParkAck = Data("threadline-broker-park-ack-v1\0".utf8)
    public static let sigDomainBatchReleaseV2 = Data("threadline/broker-release-receipt/v2\0".utf8)
    public static let sigDomainChallengeExpired = Data("threadline/broker-challenge-expired/v1\0".utf8)
    static let sigDomainPoolAddendum = Data("threadline/broker-pool-addendum/v1\0".utf8)
    public static let parkInfoPrefixV2 = Data("threadline-broker-park-v2\0".utf8)
    public static let batchEatX25519Domain = Data("threadline-gcp-batch-x25519-v1\0".utf8)
    public static let batchEatBindDomain = Data("threadline-gcp-batch-bind-v1\0".utf8)
    public static let batchLeafPrefix = Data("tl-batch-leaf-v1\0".utf8)
    public static let batchNodePrefix = Data("tl-batch-node-v1\0".utf8)

    public static let brokerReleaseSchema = "tl.broker-release/v1"
    public static let parkGrantSchema = "tl.park-grant/v2"
    public static let parkAADVersion = "tl.park-aad/v2"
    public static let brokerIdentitySchema = "tl.broker-identity/v2"
    public static let releaseReceiptSchemaV2 = "tl.broker-release-receipt/v2"
    public static let challengeExpiredSchema = "tl.broker-challenge-expired/v1"
    static let poolAddendumSchema = "tl.broker-pool-addendum/v1"
    static let vmModeSharedPool = "shared_pool"
    static let vmModes: Set<String> = ["disposable", vmModeSharedPool]
    public static let maxBundlesPerJob = 64
    public static let isolationProfileSingleTenant = "single_tenant_3phase_v1"
    public static let isolationProfileSharedTEE = "shared_tee_3phase_subproc_v1"
    public static let cobatchSingleTenant = "single_tenant"
    public static let cobatchOptInShared = "opt_in_shared_tee_v1"
    public static let cobatchOptInIsolated = "opt_in_isolated_v1"
    /// Signed `broker-release-v1` / attested identity `cobatch_mode` values.
    public static let brokerCobatchModes: Set<String> = [cobatchSingleTenant, cobatchOptInShared, cobatchOptInIsolated]
    /// Grant v2 `cobatch.mode` values.
    public static let grantCobatchModes: Set<String> = ["none", "shared_tee_v1"]
    public static let maxCobatchTenants = 16
    public static let isolationProfiles: Set<String> = [isolationProfileSingleTenant, isolationProfileSharedTEE]

    public static let minGrantTTLSeconds = 60
    public static let maxGrantTTLSeconds = 86_400

    // MARK: Validators

    public static func isHex64(_ s: String) -> Bool {
        s.utf8.count == 64 && s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }

    /// `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$` — rejects `.` and `..` path traversal and trailing newlines.
    public static func isValidID(_ s: String) -> Bool {
        let bytes = Array(s.utf8)
        guard !bytes.isEmpty, bytes.count <= 128 else { return false }
        let first = bytes[0]
        let firstAlnum = (first >= 48 && first <= 57) || (first >= 65 && first <= 90) || (first >= 97 && first <= 122)
        guard firstAlnum else { return false }
        return bytes.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122)
                || $0 == 46 || $0 == 95 || $0 == 58 || $0 == 45
        }
    }

    // MARK: Identity v2

    public static let identityFields: Set<String> = [
        "schema", "boot_id", "hpke_pub_b64", "sign_pub_b64", "active_policy_sha256",
        "active_policy_version", "cobatch_mode", "max_grant_ttl_seconds",
    ]

    public struct ParsedIdentity: Sendable, Equatable {
        public let bootID: String
        public let hpkePub: Data
        public let signPub: Data
        public let activePolicySHA256: String
        public let activePolicyVersion: UInt64
        public let cobatchMode: String
        public let maxGrantTTLSeconds: UInt64
        public let canonical: Data
    }

    /// Strictly validates a `tl.broker-identity/v2` document (exact field set, types, cobatch allowlist).
    public static func parseIdentityDoc(_ doc: [String: StrictJSONValue]) throws -> ParsedIdentity {
        guard Set(doc.keys) == identityFields,
              doc["schema"]?.stringValue == brokerIdentitySchema,
              let bootID = doc["boot_id"]?.stringValue, isHex64(bootID),
              let hpkeB64 = doc["hpke_pub_b64"]?.stringValue,
              let hpkePub = Data(base64Encoded: hpkeB64), hpkePub.count == 32,
              let signB64 = doc["sign_pub_b64"]?.stringValue,
              let signPub = Data(base64Encoded: signB64), signPub.count == 32,
              let policySHA = doc["active_policy_sha256"]?.stringValue, isHex64(policySHA),
              let policyVersion = doc["active_policy_version"]?.safeUnsignedInt, policyVersion >= 1,
              let cobatch = doc["cobatch_mode"]?.stringValue, brokerCobatchModes.contains(cobatch),
              let maxTTL = doc["max_grant_ttl_seconds"]?.safeUnsignedInt, maxTTL >= 1 else {
            throw BrokerProtocolError.invalidField("identity doc")
        }
        return ParsedIdentity(
            bootID: bootID, hpkePub: hpkePub, signPub: signPub, activePolicySHA256: policySHA,
            activePolicyVersion: policyVersion, cobatchMode: cobatch, maxGrantTTLSeconds: maxTTL,
            canonical: CanonicalJSON.encode(.object(doc))
        )
    }

    /// Canonical `SHA256(canonical_json(identity_doc))` hex.
    public static func identitySHA256Hex(_ identityCanonical: Data) -> String {
        TEEProtocolConstants.sha256Hex(identityCanonical)
    }

    // MARK: Grant v2 info / AAD

    public static func parkGrantInfo(brokerIdentitySHA256Hex: String, approvedWorkerPolicySHA256Hex: String) throws -> Data {
        guard isHex64(brokerIdentitySHA256Hex), isHex64(approvedWorkerPolicySHA256Hex),
              let a = TEEProtocolConstants.hexDecode(brokerIdentitySHA256Hex),
              let b = TEEProtocolConstants.hexDecode(approvedWorkerPolicySHA256Hex) else {
            throw BrokerProtocolError.invalidField("park info hashes")
        }
        return parkInfoPrefixV2 + a + b
    }

    public static func cobatchValue(mode: String, maxTenants: Int = 1) -> StrictJSONValue {
        .object(["max_tenants": .int(Int64(maxTenants)), "mode": .string(mode)])
    }

    public static func parkGrantAAD(
        grantID: String,
        brokerBootID: String,
        brokerIdentitySHA256Hex: String,
        challengeID: String,
        tenantID: String,
        jobID: String,
        approvedWorkerPolicySHA256Hex: String,
        cobatchMode: String,
        cobatchMaxTenants: Int = 1
    ) throws -> Data {
        guard isValidID(grantID), isHex64(brokerBootID), isHex64(brokerIdentitySHA256Hex),
              isValidID(challengeID), isHex64(tenantID), isValidID(jobID),
              isHex64(approvedWorkerPolicySHA256Hex),
              grantCobatchModes.contains(cobatchMode),
              cobatchMaxTenants >= 1, cobatchMaxTenants <= maxCobatchTenants,
              cobatchMode != "none" || cobatchMaxTenants == 1 else {
            throw BrokerProtocolError.invalidField("park aad")
        }
        return CanonicalJSON.encode(.object([
            "aad_version": .string(parkAADVersion),
            "approved_worker_policy_sha256": .string(approvedWorkerPolicySHA256Hex),
            "broker_boot_id": .string(brokerBootID),
            "broker_identity_sha256": .string(brokerIdentitySHA256Hex),
            "challenge_id": .string(challengeID),
            "cobatch": cobatchValue(mode: cobatchMode, maxTenants: cobatchMaxTenants),
            "grant_id": .string(grantID),
            "job_id": .string(jobID),
            "tenant_id": .string(tenantID),
        ]))
    }

    // MARK: Worker eat_nonce (batch) recomputation

    public static func batchWorkerEatNonces(
        brokerNonce: Data,
        brokerBootID: String,
        workerX25519Pub: Data,
        workerEd25519Pub: Data,
        batchID: String,
        attemptID: String,
        batchCommitmentHex: String,
        runtimeManifestHashHex: String
    ) throws -> [String] {
        guard brokerNonce.count == 32, workerX25519Pub.count == 32, workerEd25519Pub.count == 32,
              isValidID(brokerBootID), isValidID(batchID), isValidID(attemptID),
              isHex64(batchCommitmentHex), isHex64(runtimeManifestHashHex) else {
            throw BrokerProtocolError.invalidField("batch eat nonce inputs")
        }
        let n1 = TEEProtocolConstants.sha256Hex(batchEatX25519Domain + brokerNonce + workerX25519Pub)
        let bind = CanonicalJSON.encode(.object([
            "attempt_id": .string(attemptID),
            "batch_commitment": .string(batchCommitmentHex),
            "batch_id": .string(batchID),
            "broker_boot_id": .string(brokerBootID),
            "runtime_manifest_hash": .string(runtimeManifestHashHex),
            "worker_ed25519_pub": .string(workerEd25519Pub.base64EncodedString()),
        ]))
        let n2 = TEEProtocolConstants.sha256Hex(batchEatBindDomain + brokerNonce + bind)
        return [n1, n2]
    }

    // MARK: Merkle (receipt v2)

    public static func batchLeafHash(leafDoc: StrictJSONValue) -> Data {
        TEEProtocolConstants.sha256Data(batchLeafPrefix + CanonicalJSON.encode(leafDoc))
    }

    public static func batchNodeHash(left: Data, right: Data) -> Data {
        TEEProtocolConstants.sha256Data(batchNodePrefix + left + right)
    }

    public static func verifyBatchMerkleProof(
        leafDoc: StrictJSONValue,
        proof: [StrictJSONValue],
        rootHex: String
    ) throws {
        guard isHex64(rootHex), proof.count <= 16 else { throw BrokerProtocolError.merkleProofMalformed }
        var acc = batchLeafHash(leafDoc: leafDoc)
        for step in proof {
            guard let o = step.objectValue, Set(o.keys) == ["side", "hash_hex"],
                  let side = o["side"]?.stringValue,
                  let hx = o["hash_hex"]?.stringValue, isHex64(hx),
                  let sib = TEEProtocolConstants.hexDecode(hx) else {
                throw BrokerProtocolError.merkleProofMalformed
            }
            switch side {
            case "left": acc = batchNodeHash(left: sib, right: acc)
            case "right": acc = batchNodeHash(left: acc, right: sib)
            default: throw BrokerProtocolError.merkleProofMalformed
            }
        }
        guard TEEProtocolConstants.hexEncode(acc) == rootHex else {
            throw BrokerProtocolError.merkleRootMismatch
        }
    }

    // MARK: Signed broker messages

    /// `Ed25519.verify(sig, domain || canonical_json(body))`.
    public static func verifyBrokerMessage(
        domain: Data,
        body: StrictJSONValue,
        signatureB64: String,
        brokerSignPub: Data
    ) -> Bool {
        verifyRawBrokerMessage(
            domain: domain,
            rawPayload: CanonicalJSON.encode(body),
            signatureB64: signatureB64,
            brokerSignPub: brokerSignPub
        )
    }

    /// `Ed25519.verify(sig, domain || rawPayload)` without re-canonicalizing `rawPayload`.
    public static func verifyRawBrokerMessage(
        domain: Data,
        rawPayload: Data,
        signatureB64: String,
        brokerSignPub: Data
    ) -> Bool {
        guard brokerSignPub.count == 32,
              let sig = Data(base64Encoded: signatureB64), sig.count == 64,
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: brokerSignPub) else {
            return false
        }
        return pub.isValidSignature(sig, for: domain + rawPayload)
    }
}
