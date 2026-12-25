// BrokerReleasePolicy.swift — Verifies `broker-release-v1.json` (the signed pin set for the
// Key Broker TEE: image digests, project, service account, audience, co-batch mode).
//
// Order of operations (fail closed):
//   1. Threshold Ed25519 over `"threadline/broker-release/v1\0" || canonicalPayload`
//      (domain-separated so worker-policy signatures can never replay as broker-release).
//   2. Strict Rekor inclusion: `hashedrekord` whose `spec.data.hash.value == SHA256(canonicalPayload)`.
//   3. Strict payload parse; schema/hwmodel/audience/cobatch checks; not expired.
//   4. `release_version >= max(compiledFloor, persistedHighWaterMark)`; floor persisted ONLY on success.
import CryptoKit
import Foundation

public enum BrokerReleaseError: Error, Equatable, Sendable {
    case thresholdNotMet(valid: Int, required: Int)
    case rekor(RekorVerificationError)
    case invalidPayload(String)
    case missingField(String)
    case expired
    case releaseVersionRollback(found: UInt64, minimumRequired: UInt64)
    case workerPolicyBelowBrokerFloor(found: UInt64, minimumRequired: UInt64)
}

public struct SignedBrokerReleaseEnvelope: Codable, Sendable, Equatable {
    public let canonicalPayload: Data
    public let signatures: [SignedReleasePolicyEnvelope.SignatureEntry]

    public init(canonicalPayload: Data, signatures: [SignedReleasePolicyEnvelope.SignatureEntry]) {
        self.canonicalPayload = canonicalPayload
        self.signatures = signatures
    }

    /// Parses `{canonical_payload_b64, release_sha256_hex?, signatures:[{key_id, signature_b64}]}`.
    public static func parse(jsonData: Data) throws -> SignedBrokerReleaseEnvelope {
        let obj: [String: StrictJSONValue]
        do { obj = try StrictJSONParser.parseObject(jsonData) } catch {
            throw BrokerReleaseError.invalidPayload("envelope JSON")
        }
        guard let b64 = obj["canonical_payload_b64"]?.stringValue,
              let payload = Data(base64Encoded: b64),
              let rawSigs = obj["signatures"]?.arrayValue else {
            throw BrokerReleaseError.invalidPayload("envelope fields")
        }
        let sigs: [SignedReleasePolicyEnvelope.SignatureEntry] = try rawSigs.map { item in
            guard let o = item.objectValue, let kid = o["key_id"]?.stringValue,
                  let sb = o["signature_b64"]?.stringValue, let sd = Data(base64Encoded: sb) else {
                throw BrokerReleaseError.invalidPayload("signature entry")
            }
            return .init(keyID: kid, signature: sd)
        }
        let env = SignedBrokerReleaseEnvelope(canonicalPayload: payload, signatures: sigs)
        if let declared = obj["release_sha256_hex"]?.stringValue,
           declared != TEEProtocolConstants.sha256Hex(payload) {
            throw BrokerReleaseError.invalidPayload("release_sha256_hex mismatch")
        }
        return env
    }

    /// Best-effort non-trust inspection of `expires_at` for UI preflight warnings (never used for verification).
    public var unverifiedExpiresAt: Date? {
        guard let obj = try? StrictJSONParser.parseObject(canonicalPayload),
              let expiresSec = obj["expires_at"]?.safeUnsignedInt else {
            return nil
        }
        return Date(timeIntervalSince1970: TimeInterval(expiresSec))
    }
}

public struct VerifiedBrokerRelease: Sendable, Equatable {
    public let releaseVersion: UInt64
    public let issuedAt: Date
    public let expiresAt: Date
    public let allowedImageDigests: Set<String>
    public let allowedZonePrefixes: [String]
    public let hwmodel: String
    public let minSwVersion: Int
    public let requireSupportAttribute: String
    public let projectID: String
    public let serviceAccount: String
    public let audience: String
    public let cobatchMode: String
    public let multiTenantWorkerDigests: [String]
    public let minWorkerPolicyVersion: UInt64
    public let maxGrantTTLSeconds: Int
    /// `SHA256(canonicalPayload)` — also the Rekor subject.
    public let releaseSHA256Hex: String

    /// Fails closed unless the Mac-verified worker policy meets `min_worker_policy_version`.
    public func requireWorkerPolicy(_ worker: VerifiedReleasePolicy) throws {
        guard worker.policyVersion >= minWorkerPolicyVersion else {
            throw BrokerReleaseError.workerPolicyBelowBrokerFloor(
                found: worker.policyVersion, minimumRequired: minWorkerPolicyVersion
            )
        }
    }
}

public final class BrokerReleasePolicyVerifier: @unchecked Sendable {
    public static let releaseVersionStoreAccount = "threadline.tee.min-broker-release-version"

    public let trustAnchor: CompiledRootTrustAnchor
    private let keyStore: TEEKeyStore?
    private let compiledFloor: UInt64
    private let now: @Sendable () -> Date

    public init(
        trustAnchor: CompiledRootTrustAnchor,
        keyStore: TEEKeyStore?,
        compiledMinReleaseVersion: UInt64? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.trustAnchor = trustAnchor
        self.keyStore = keyStore
        self.compiledFloor = max(1, compiledMinReleaseVersion ?? trustAnchor.minBrokerReleaseVersion)
        self.now = now
    }

    public func currentMinimumReleaseVersion() throws -> UInt64 {
        var floor = compiledFloor
        if let keyStore,
           let stored = try keyStore.load(account: Self.releaseVersionStoreAccount),
           let text = String(data: stored, encoding: .utf8),
           let persisted = UInt64(text) {
            floor = max(floor, persisted)
        }
        return floor
    }

    public func verify(
        _ envelope: SignedBrokerReleaseEnvelope,
        rekorBundle: RekorInclusionBundle
    ) throws -> VerifiedBrokerRelease {
        let minRequired = try currentMinimumReleaseVersion()
        return try verifyCore(envelope, rekorBundle: rekorBundle, at: now(), minVersionFloor: minRequired)
    }

    /// Historical verification for collecting a job that completed under an archived broker release
    /// (e.g. after a release rotation or app update). Verifies threshold root signatures + Rekor
    /// inclusion and requires `verifiedAt < expiresAt`, WITHOUT mutating the global persisted floor.
    public func verifyHistorical(
        _ envelope: SignedBrokerReleaseEnvelope,
        rekorBundle: RekorInclusionBundle,
        at verifiedAt: Date,
        minVersionFloor: UInt64 = 1
    ) throws -> VerifiedBrokerRelease {
        try verifyCore(envelope, rekorBundle: rekorBundle, at: verifiedAt, minVersionFloor: max(1, minVersionFloor))
    }

    private func verifyCore(
        _ envelope: SignedBrokerReleaseEnvelope,
        rekorBundle: RekorInclusionBundle,
        at clock: Date,
        minVersionFloor: UInt64
    ) throws -> VerifiedBrokerRelease {
        // 1. Threshold signatures over domain || payload BEFORE parsing the payload.
        let signedBytes = BrokerProtocol.releaseDomain + envelope.canonicalPayload
        let keyByID = Dictionary(uniqueKeysWithValues: trustAnchor.rootKeys.map { ($0.keyID, $0) })
        var verified: Set<String> = []
        for sig in envelope.signatures {
            guard !verified.contains(sig.keyID), let root = keyByID[sig.keyID] else { continue }
            if root.isValidSignature(sig.signature, for: signedBytes) { verified.insert(sig.keyID) }
        }
        guard verified.count >= trustAnchor.signatureThreshold else {
            throw BrokerReleaseError.thresholdNotMet(valid: verified.count, required: trustAnchor.signatureThreshold)
        }

        // 2. Strict Rekor inclusion of the payload hash.
        let releaseSHA = TEEProtocolConstants.sha256Hex(envelope.canonicalPayload)
        do {
            _ = try RekorInclusionVerifier(trustAnchor: trustAnchor).verify(rekorBundle, expectedSHA256Hex: releaseSHA)
        } catch let e as RekorVerificationError {
            throw BrokerReleaseError.rekor(e)
        }

        // 3. Strict payload parse.
        let obj: [String: StrictJSONValue]
        do { obj = try StrictJSONParser.parseObject(envelope.canonicalPayload) } catch {
            throw BrokerReleaseError.invalidPayload("payload JSON")
        }
        guard obj["schema"]?.stringValue == BrokerProtocol.brokerReleaseSchema else {
            throw BrokerReleaseError.invalidPayload("schema")
        }
        guard let version = obj["release_version"]?.safeUnsignedInt, version >= 1 else {
            throw BrokerReleaseError.missingField("release_version")
        }
        guard let issuedSec = obj["issued_at"]?.safeUnsignedInt,
              let expiresSec = obj["expires_at"]?.safeUnsignedInt, expiresSec > issuedSec else {
            throw BrokerReleaseError.missingField("issued_at/expires_at")
        }
        let expiresAt = Date(timeIntervalSince1970: TimeInterval(expiresSec))
        guard expiresAt > clock else { throw BrokerReleaseError.expired }
        guard let images = obj["allowed_image_digests"]?.stringArrayValue, !images.isEmpty,
              images.allSatisfy(TEEProtocolConstants.isValidImageDigest) else {
            throw BrokerReleaseError.missingField("allowed_image_digests")
        }
        let allowedZonePrefixes: [String]
        if let rawZones = obj["allowed_zone_prefixes"] {
            guard let zones = rawZones.stringArrayValue,
                  !zones.isEmpty,
                  !zones.contains(where: \.isEmpty) else {
                throw BrokerReleaseError.invalidPayload("allowed_zone_prefixes")
            }
            allowedZonePrefixes = zones
        } else {
            allowedZonePrefixes = TEEProtocolConstants.defaultAllowedZonePrefixes
        }
        guard let hwmodel = obj["hwmodel"]?.stringValue, hwmodel == TEEProtocolConstants.expectedHwModel else {
            throw BrokerReleaseError.invalidPayload("hwmodel")
        }
        guard let minSw = obj["min_swversion"]?.safeUnsignedInt, minSw >= 1 else {
            throw BrokerReleaseError.missingField("min_swversion")
        }
        guard let attr = obj["require_support_attribute"]?.stringValue, attr == "STABLE" else {
            throw BrokerReleaseError.invalidPayload("require_support_attribute")
        }
        guard let project = obj["project_id"]?.stringValue, !project.isEmpty else {
            throw BrokerReleaseError.missingField("project_id")
        }
        guard let sa = obj["service_account"]?.stringValue, !sa.isEmpty else {
            throw BrokerReleaseError.missingField("service_account")
        }
        guard let audience = obj["audience"]?.stringValue,
              audience == TEEProtocolConstants.keyBrokerV2Audience else {
            throw BrokerReleaseError.invalidPayload("audience")
        }
        guard let cobatch = obj["cobatch_mode"]?.stringValue,
              BrokerProtocol.brokerCobatchModes.contains(cobatch) else {
            throw BrokerReleaseError.invalidPayload("cobatch_mode")
        }
        guard let multi = obj["multi_tenant_worker_digests"]?.stringArrayValue,
              multi.allSatisfy(TEEProtocolConstants.isValidImageDigest) else {
            throw BrokerReleaseError.invalidPayload("multi_tenant_worker_digests")
        }
        guard let minWorker = obj["min_worker_policy_version"]?.safeUnsignedInt, minWorker >= 1 else {
            throw BrokerReleaseError.missingField("min_worker_policy_version")
        }
        guard cobatch != BrokerProtocol.cobatchSingleTenant || multi.isEmpty else {
            throw BrokerReleaseError.invalidPayload("multi_tenant_worker_digests")
        }
        let ttl: Int
        if let raw = obj["max_grant_ttl_seconds"] {
            guard let v = raw.safeUnsignedInt, v >= UInt64(BrokerProtocol.minGrantTTLSeconds),
                  v <= UInt64(BrokerProtocol.maxGrantTTLSeconds) else {
                throw BrokerReleaseError.invalidPayload("max_grant_ttl_seconds")
            }
            ttl = Int(v)
        } else {
            ttl = BrokerProtocol.maxGrantTTLSeconds
        }

        // 4. Anti-rollback vs supplied floor (without persisting yet).
        guard version >= minVersionFloor else {
            throw BrokerReleaseError.releaseVersionRollback(found: version, minimumRequired: minVersionFloor)
        }

        return VerifiedBrokerRelease(
            releaseVersion: version,
            issuedAt: Date(timeIntervalSince1970: TimeInterval(issuedSec)),
            expiresAt: expiresAt,
            allowedImageDigests: Set(images),
            allowedZonePrefixes: allowedZonePrefixes,
            hwmodel: hwmodel,
            minSwVersion: Int(minSw),
            requireSupportAttribute: attr,
            projectID: project,
            serviceAccount: sa,
            audience: audience,
            cobatchMode: cobatch,
            multiTenantWorkerDigests: multi,
            minWorkerPolicyVersion: minWorker,
            maxGrantTTLSeconds: ttl,
            releaseSHA256Hex: releaseSHA
        )
    }

    public func commitVersionFloor(_ release: VerifiedBrokerRelease) throws {
        guard let keyStore else { return }
        let minRequired = try currentMinimumReleaseVersion()
        if release.releaseVersion > minRequired {
            try keyStore.save(account: Self.releaseVersionStoreAccount, data: Data(String(release.releaseVersion).utf8))
        }
    }

    public func verifyAndAccept(
        _ envelope: SignedBrokerReleaseEnvelope,
        rekorBundle: RekorInclusionBundle
    ) throws -> VerifiedBrokerRelease {
        let verified = try verify(envelope, rekorBundle: rekorBundle)
        try commitVersionFloor(verified)
        return verified
    }
}
