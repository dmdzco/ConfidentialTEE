// ReleaseTrustPolicy.swift — Compiled-in root trust anchors (`roots-v1.json` structure)
// and signed release policy verifier with minimum policy version anti-rollback.
//
// Security invariant:
//   - ZERO mutable preference-store trust anchors exist in `ThreadlineTEECore`.
//   - Root public keys and minimum policy version are compiled into the signed binary.
//   - Any release policy update must be signed by a threshold of compiled-in root keys,
//     must not be expired, and must satisfy `policy_version >= max(compiledMinPolicyVersion, storedHighestVersion)`.
import CryptoKit
import Foundation

public enum ReleasePolicyError: Error, Equatable, Sendable {
    case invalidRootBundle(String)
    case invalidPolicyJSON(String)
    case missingRequiredField(String)
    case invalidSignature
    case thresholdNotMet(valid: Int, required: Int)
    case policyExpired
    case policyVersionRollback(found: UInt64, minimumRequired: UInt64)
    case imageDigestNotApproved(String)
    case weightsHashNotApproved(String)
}

/// Compiled-in root trust anchor matching the `roots-v1.json` schema.
public struct CompiledRootTrustAnchor: Sendable, Equatable {
    public enum RootKeyAlgorithm: String, Sendable, Equatable {
        case ed25519 = "ed25519"
        /// 65-byte uncompressed SEC1 public key (`0x04||x||y`); 64-byte raw `r||s` signatures (as hardware tokens produce them).
        case ecdsaP256SHA256 = "ecdsa-p256-sha256"
    }

    public struct RootKey: Sendable, Equatable {
        public let keyID: String
        public let algorithm: RootKeyAlgorithm
        /// Ed25519: raw 32 bytes. ECDSA P-256: 65-byte X9.63 (`0x04||x||y`).
        public let publicKeyBytes: Data

        /// Raw 32-byte Ed25519 public key (legacy accessor; meaningful only for `.ed25519`).
        public var ed25519PublicKey: Data { publicKeyBytes }

        public init(keyID: String, ed25519PublicKey: Data) {
            self.keyID = keyID
            self.algorithm = .ed25519
            self.publicKeyBytes = ed25519PublicKey
        }

        public init(keyID: String, algorithm: RootKeyAlgorithm, publicKeyBytes: Data) {
            self.keyID = keyID
            self.algorithm = algorithm
            self.publicKeyBytes = publicKeyBytes
        }

        /// Verifies `signature` over `message`. Ed25519 signs the raw message; P-256 signs SHA-256(message)
        /// (CryptoKit hashes internally) and accepts ONLY 64-byte raw `r||s` (DER is rejected).
        public func isValidSignature(_ signature: Data, for message: Data) -> Bool {
            switch algorithm {
            case .ed25519:
                guard signature.count == 64,
                      let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes) else { return false }
                return pub.isValidSignature(signature, for: message)
            case .ecdsaP256SHA256:
                guard signature.count == 64, publicKeyBytes.count == 65, publicKeyBytes.first == 0x04,
                      let pub = try? P256.Signing.PublicKey(x963Representation: publicKeyBytes),
                      let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
                return pub.isValidSignature(sig, for: message)
            }
        }
    }

    public struct RekorLogKey: Sendable, Equatable {
        public let logIDHex: String
        public let origin: String
        /// Raw 32-byte Ed25519 or 65-byte uncompressed P-256 public key (0x04 || X || Y).
        public let publicKeyBytes: Data
        public let algorithm: RekorKeyAlgorithm

        public init(logIDHex: String, origin: String, publicKeyBytes: Data, algorithm: RekorKeyAlgorithm) {
            self.logIDHex = logIDHex
            self.origin = origin
            self.publicKeyBytes = publicKeyBytes
            self.algorithm = algorithm
        }
    }

    public enum RekorKeyAlgorithm: String, Sendable, Equatable {
        case ed25519 = "ed25519"
        case ecdsaP256SHA256 = "ecdsa-p256-sha256"
    }

    public let schemaVersion: Int
    public let minPolicyVersion: UInt64
    /// Compiled floor for `broker-release-v1` (`min_broker_release_version`, default 1).
    public let minBrokerReleaseVersion: UInt64
    public let signatureThreshold: Int
    public let rootKeys: [RootKey]
    public let rekorLogs: [RekorLogKey]

    public init(
        schemaVersion: Int = 1,
        minPolicyVersion: UInt64,
        minBrokerReleaseVersion: UInt64 = 1,
        signatureThreshold: Int = 1,
        rootKeys: [RootKey],
        rekorLogs: [RekorLogKey] = []
    ) {
        self.schemaVersion = schemaVersion
        self.minPolicyVersion = minPolicyVersion
        self.minBrokerReleaseVersion = minBrokerReleaseVersion
        self.signatureThreshold = signatureThreshold
        self.rootKeys = rootKeys
        self.rekorLogs = rekorLogs
    }

    /// Parses a `roots-v1.json` document using `StrictJSONParser` (rejects duplicate keys).
    public static func parse(jsonData: Data) throws -> CompiledRootTrustAnchor {
        let obj: [String: StrictJSONValue]
        do {
            obj = try StrictJSONParser.parseObject(jsonData)
        } catch {
            throw ReleasePolicyError.invalidRootBundle("malformed JSON: \(error)")
        }
        guard let schemaVersion = obj["schema_version"]?.int64Value, schemaVersion == 1 else {
            throw ReleasePolicyError.invalidRootBundle("unsupported schema_version")
        }
        guard let minVer = obj["min_policy_version"]?.safeUnsignedInt, minVer >= 1 else {
            throw ReleasePolicyError.invalidRootBundle("invalid min_policy_version")
        }
        guard let threshold = obj["signature_threshold"]?.int64Value, threshold >= 1 else {
            throw ReleasePolicyError.invalidRootBundle("invalid signature_threshold")
        }
        guard let rawKeys = obj["root_keys"]?.arrayValue, !rawKeys.isEmpty else {
            throw ReleasePolicyError.invalidRootBundle("missing root_keys")
        }
        var parsedKeys: [RootKey] = []
        var seenIDs: Set<String> = []
        for item in rawKeys {
            guard let kObj = item.objectValue,
                  let keyID = kObj["key_id"]?.stringValue, !keyID.isEmpty,
                  seenIDs.insert(keyID).inserted else {
                throw ReleasePolicyError.invalidRootBundle("invalid or duplicate root_key entry")
            }
            let algName = kObj["algorithm"]?.stringValue ?? "ed25519"
            guard let alg = RootKeyAlgorithm(rawValue: algName) else {
                throw ReleasePolicyError.invalidRootBundle("unknown root key algorithm")
            }
            switch alg {
            case .ed25519:
                guard let pubB64 = kObj["ed25519_pubkey_b64"]?.stringValue,
                      let pubData = Data(base64Encoded: pubB64), pubData.count == 32 else {
                    throw ReleasePolicyError.invalidRootBundle("invalid root_key entry")
                }
                parsedKeys.append(RootKey(keyID: keyID, ed25519PublicKey: pubData))
            case .ecdsaP256SHA256:
                guard let pubB64 = kObj["pubkey_b64"]?.stringValue,
                      let pubData = Data(base64Encoded: pubB64), pubData.count == 65, pubData.first == 0x04,
                      (try? P256.Signing.PublicKey(x963Representation: pubData)) != nil else {
                    throw ReleasePolicyError.invalidRootBundle("invalid P-256 root_key entry")
                }
                parsedKeys.append(RootKey(keyID: keyID, algorithm: .ecdsaP256SHA256, publicKeyBytes: pubData))
            }
        }
        guard parsedKeys.count >= Int(threshold) else {
            throw ReleasePolicyError.invalidRootBundle("fewer root keys than threshold")
        }

        var parsedRekor: [RekorLogKey] = []
        var seenLogIDs: Set<String> = []
        if let rawLogs = obj["rekor_logs"]?.arrayValue {
            for item in rawLogs {
                guard let lObj = item.objectValue,
                      let logID = lObj["log_id_hex"]?.stringValue,
                      TEEProtocolConstants.isValidLowercaseHex64(logID),
                      seenLogIDs.insert(logID).inserted,
                      let origin = lObj["origin"]?.stringValue, !origin.isEmpty,
                      let algStr = lObj["algorithm"]?.stringValue,
                      let alg = RekorKeyAlgorithm(rawValue: algStr),
                      let pubB64 = lObj["pubkey_b64"]?.stringValue,
                      let pubBytes = Data(base64Encoded: pubB64) else {
                    throw ReleasePolicyError.invalidRootBundle("invalid rekor_log entry")
                }
                parsedRekor.append(RekorLogKey(logIDHex: logID, origin: origin, publicKeyBytes: pubBytes, algorithm: alg))
            }
        }
        return CompiledRootTrustAnchor(
            schemaVersion: Int(schemaVersion),
            minPolicyVersion: minVer,
            minBrokerReleaseVersion: obj["min_broker_release_version"]?.safeUnsignedInt ?? 1,
            signatureThreshold: Int(threshold),
            rootKeys: parsedKeys,
            rekorLogs: parsedRekor
        )
    }
}

/// Verified release policy payload produced by `ReleaseTrustPolicyVerifier`.
public struct VerifiedReleasePolicy: Sendable, Equatable {
    public let policyVersion: UInt64
    public let minSwVersion: Int
    public let allowedZonePrefixes: [String]
    public let projectID: String
    public let serviceAccount: String
    public let approvedImageDigests: Set<String>
    public let approvedWeightsHashes: Set<String>
    public let issuedAt: Date
    public let expiresAt: Date
    public let policySHA256Hex: String

    public func isImageApproved(_ digest: String) -> Bool {
        approvedImageDigests.contains(digest)
    }

    public func isWeightsHashApproved(_ hash: String) -> Bool {
        approvedWeightsHashes.contains(hash)
    }
}

/// Envelope carrying a canonical JSON release policy and one or more root Ed25519 signatures.
public struct SignedReleasePolicyEnvelope: Codable, Sendable, Equatable {
    public struct SignatureEntry: Codable, Sendable, Equatable {
        public let keyID: String
        public let signature: Data // 64-byte Ed25519 signature

        public init(keyID: String, signature: Data) {
            self.keyID = keyID
            self.signature = signature
        }
    }

    /// Exact canonical JSON bytes covered by every signature in `signatures`.
    public let canonicalPayload: Data
    public let signatures: [SignatureEntry]

    public init(canonicalPayload: Data, signatures: [SignatureEntry]) {
        self.canonicalPayload = canonicalPayload
        self.signatures = signatures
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

/// Verifies signed release policies against compiled-in root anchors with monotonic anti-rollback.
public final class ReleaseTrustPolicyVerifier: @unchecked Sendable {
    public static let policyVersionStoreAccount = "threadline.tee.min-policy-version"

    public let trustAnchor: CompiledRootTrustAnchor
    private let keyStore: TEEKeyStore?
    private let now: @Sendable () -> Date

    public init(
        trustAnchor: CompiledRootTrustAnchor,
        keyStore: TEEKeyStore? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.trustAnchor = trustAnchor
        self.keyStore = keyStore
        self.now = now
    }

    /// Highest policy version observed so far (at least `trustAnchor.minPolicyVersion`).
    public func currentMinimumPolicyVersion() throws -> UInt64 {
        var floor = trustAnchor.minPolicyVersion
        if let keyStore,
           let stored = try keyStore.load(account: Self.policyVersionStoreAccount),
           let text = String(data: stored, encoding: .utf8),
           let persisted = UInt64(text) {
            floor = max(floor, persisted)
        }
        return floor
    }

    /// Verifies threshold root signatures BEFORE parsing the policy payload and enforces
    /// non-expiration and monotonic `policy_version`, WITHOUT advancing the persisted floor.
    /// Call `commitVersionFloor(_:)` only after all secondary trust checks (Rekor inclusion,
    /// broker release compatibility, etc.) succeed.
    public func verify(_ envelope: SignedReleasePolicyEnvelope) throws -> VerifiedReleasePolicy {
        let minRequired = try currentMinimumPolicyVersion()
        return try verifyCore(envelope, at: now(), minVersionFloor: minRequired)
    }

    /// Historical verification for collecting a job that completed under an older archived policy
    /// (e.g. after a policy rotation or app update). Verifies threshold root signatures against
    /// compiled-in root anchors and requires `verifiedAt < expiresAt`, WITHOUT consulting or
    /// mutating the global persisted anti-rollback floor.
    public func verifyHistorical(
        _ envelope: SignedReleasePolicyEnvelope,
        at verifiedAt: Date,
        minVersionFloor: UInt64 = 1
    ) throws -> VerifiedReleasePolicy {
        try verifyCore(envelope, at: verifiedAt, minVersionFloor: max(1, minVersionFloor))
    }

    private func verifyCore(
        _ envelope: SignedReleasePolicyEnvelope,
        at clock: Date,
        minVersionFloor: UInt64
    ) throws -> VerifiedReleasePolicy {
        // Step 1: Verify threshold of distinct compiled-in root keys BEFORE parsing payload JSON.
        let keyByID = Dictionary(uniqueKeysWithValues: trustAnchor.rootKeys.map { ($0.keyID, $0) })
        var verifiedKeyIDs: Set<String> = []
        for sig in envelope.signatures {
            guard !verifiedKeyIDs.contains(sig.keyID), let rootKey = keyByID[sig.keyID] else { continue }
            if rootKey.isValidSignature(sig.signature, for: envelope.canonicalPayload) {
                verifiedKeyIDs.insert(sig.keyID)
            }
        }
        guard verifiedKeyIDs.count >= trustAnchor.signatureThreshold else {
            throw ReleasePolicyError.thresholdNotMet(
                valid: verifiedKeyIDs.count,
                required: trustAnchor.signatureThreshold
            )
        }

        // Step 2: Parse signed payload strictly (reject duplicate keys, non-integer timestamps).
        let obj: [String: StrictJSONValue]
        do {
            obj = try StrictJSONParser.parseObject(envelope.canonicalPayload)
        } catch {
            throw ReleasePolicyError.invalidPolicyJSON("\(error)")
        }

        guard let version = obj["policy_version"]?.safeUnsignedInt, version >= 1 else {
            throw ReleasePolicyError.missingRequiredField("policy_version")
        }
        guard version >= minVersionFloor else {
            throw ReleasePolicyError.policyVersionRollback(found: version, minimumRequired: minVersionFloor)
        }

        guard let issuedSec = obj["issued_at"]?.safeUnsignedInt,
              let expiresSec = obj["expires_at"]?.safeUnsignedInt,
              expiresSec > issuedSec else {
            throw ReleasePolicyError.missingRequiredField("issued_at/expires_at")
        }
        let expiresAt = Date(timeIntervalSince1970: TimeInterval(expiresSec))
        let issuedAt = Date(timeIntervalSince1970: TimeInterval(issuedSec))
        guard expiresAt > clock else {
            throw ReleasePolicyError.policyExpired
        }

        guard let minSw = obj["min_swversion"]?.safeUnsignedInt, minSw >= 1 else {
            throw ReleasePolicyError.missingRequiredField("min_swversion")
        }
        guard let zones = obj["allowed_zone_prefixes"]?.stringArrayValue,
              !zones.isEmpty, !zones.contains(where: \.isEmpty) else {
            throw ReleasePolicyError.missingRequiredField("allowed_zone_prefixes")
        }
        guard let projectID = obj["project_id"]?.stringValue, !projectID.isEmpty else {
            throw ReleasePolicyError.missingRequiredField("project_id")
        }
        guard let serviceAccount = obj["service_account"]?.stringValue, !serviceAccount.isEmpty else {
            throw ReleasePolicyError.missingRequiredField("service_account")
        }
        guard let images = obj["allowed_image_digests"]?.stringArrayValue,
              !images.isEmpty,
              images.allSatisfy(TEEProtocolConstants.isValidImageDigest) else {
            throw ReleasePolicyError.missingRequiredField("allowed_image_digests")
        }
        guard let weights = obj["allowed_weights_hashes"]?.stringArrayValue,
              !weights.isEmpty,
              weights.allSatisfy(TEEProtocolConstants.isValidWeightsHash) else {
            throw ReleasePolicyError.missingRequiredField("allowed_weights_hashes")
        }

        return VerifiedReleasePolicy(
            policyVersion: version,
            minSwVersion: Int(minSw),
            allowedZonePrefixes: zones,
            projectID: projectID,
            serviceAccount: serviceAccount,
            approvedImageDigests: Set(images),
            approvedWeightsHashes: Set(weights),
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            policySHA256Hex: TEEProtocolConstants.sha256Hex(envelope.canonicalPayload)
        )
    }

    /// Persists the monotonic anti-rollback `policy_version` floor if `policy.policyVersion`
    /// advances past the current floor. Call only after ALL trust checks (including Rekor
    /// inclusion and broker release compatibility) have succeeded.
    public func commitVersionFloor(_ policy: VerifiedReleasePolicy) throws {
        guard let keyStore else { return }
        let minRequired = try currentMinimumPolicyVersion()
        if policy.policyVersion > minRequired {
            try keyStore.save(account: Self.policyVersionStoreAccount, data: Data(String(policy.policyVersion).utf8))
        }
    }

    /// Verifies threshold root signatures BEFORE parsing the policy payload, enforces
    /// non-expiration and monotonic `policy_version`, and advances the stored floor.
    public func verifyAndAccept(_ envelope: SignedReleasePolicyEnvelope) throws -> VerifiedReleasePolicy {
        let verified = try verify(envelope)
        try commitVersionFloor(verified)
        return verified
    }
}
