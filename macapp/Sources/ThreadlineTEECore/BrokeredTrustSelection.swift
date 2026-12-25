// BrokeredTrustSelection.swift — Trust candidates, their offline verification, and the on-disk cache.
//
// A worker rollout changes the signed policy and the signed broker release the broker runs. Instead of shipping a
// new Mac app for each, the update manifest may carry the new signed pair. The app then holds up to three
// CANDIDATE pairs (bundled, cached, from the latest manifest fetch), verifies each one offline with the existing
// verifiers WITHOUT moving any anti-rollback floor, and BrokeredJobClient picks the one that equals what the broker
// attests (policy sha256 and version, image digest listed by the release). Floors move only for the picked pair.
//
// Nothing here widens trust: the same pinned roots, the same threshold signatures, the same Rekor inclusion proofs,
// expiry and version floors apply to every candidate, and a candidate can only be used when the broker's Google-signed
// attestation matches it.
import Foundation

/// Where a trust pair came from.
public enum BrokeredTrustOrigin: String, Codable, Sendable, Equatable {
    /// The files in the app bundle (Resources/TEE).
    case bundled
    /// The pair the app saved in Application Support after a broker matched it.
    case cached
    /// The pair carried by the most recent update-manifest fetch (held in memory).
    case manifest
}

/// The exact JSON text of the signed trust files, as the update manifest carries them.
public struct BrokeredTrustDocuments: Codable, Sendable, Equatable {
    /// A pair larger than this is never read (the manifest is capped at 64 KiB in all).
    public static let maxTotalBytes = 48 * 1024

    public let signedPolicy: String
    public let policyRekorBundle: String
    public let signedBrokerRelease: String
    public let brokerReleaseRekorBundle: String
    /// Hex SHA-256 of the roots file the documents were signed under.
    public let rootsSHA256: String

    public init(signedPolicy: String, policyRekorBundle: String, signedBrokerRelease: String,
                brokerReleaseRekorBundle: String, rootsSHA256: String) {
        self.signedPolicy = signedPolicy
        self.policyRekorBundle = policyRekorBundle
        self.signedBrokerRelease = signedBrokerRelease
        self.brokerReleaseRekorBundle = brokerReleaseRekorBundle
        self.rootsSHA256 = rootsSHA256
    }

    public var totalBytes: Int {
        signedPolicy.utf8.count + policyRekorBundle.utf8.count + signedBrokerRelease.utf8.count
            + brokerReleaseRekorBundle.utf8.count + rootsSHA256.utf8.count
    }

    /// Parses the four documents into a candidate. Throws on any malformed document.
    public func candidate(origin: BrokeredTrustOrigin) throws -> BrokeredTrustCandidate {
        guard totalBytes <= Self.maxTotalBytes else { throw BrokeredTrustFiles.Error.tooLarge }
        return BrokeredTrustCandidate(
            signedPolicy: try BrokeredTrustFiles.parseSignedPolicyEnvelope(from: Data(signedPolicy.utf8)),
            policyRekorBundle: try BrokeredTrustFiles.parseRekorInclusionBundle(from: Data(policyRekorBundle.utf8)),
            brokerRelease: try SignedBrokerReleaseEnvelope.parse(jsonData: Data(signedBrokerRelease.utf8)),
            brokerReleaseRekorBundle: try BrokeredTrustFiles.parseRekorInclusionBundle(from: Data(brokerReleaseRekorBundle.utf8)),
            origin: origin,
            documents: self
        )
    }
}

/// Parsers for the signed trust files (shared by the bundled loader, the cache and the manifest).
public enum BrokeredTrustFiles {
    public enum Error: Swift.Error, Equatable, Sendable { case tooLarge }

    public static func parseSignedPolicyEnvelope(from data: Data) throws -> SignedReleasePolicyEnvelope {
        let root = try StrictJSONParser.parseObject(data)
        let envObj = root["signed_policy_envelope"]?.objectValue
            ?? root["mac_tee_core"]?.objectValue?["signed_policy_envelope"]?.objectValue
            ?? root
        guard let payloadB64 = envObj["canonical_payload_b64"]?.stringValue,
              let canonicalPayload = Data(base64Encoded: payloadB64),
              let rawSigs = envObj["signatures"]?.arrayValue, !rawSigs.isEmpty else {
            throw ReleasePolicyError.invalidPolicyJSON("expected canonical_payload_b64 and signatures")
        }
        var entries: [SignedReleasePolicyEnvelope.SignatureEntry] = []
        for item in rawSigs {
            guard let sObj = item.objectValue,
                  let keyID = sObj["key_id"]?.stringValue,
                  let sigB64 = sObj["signature_b64"]?.stringValue,
                  let sigData = Data(base64Encoded: sigB64) else {
                throw ReleasePolicyError.invalidPolicyJSON("malformed signature entry")
            }
            entries.append(SignedReleasePolicyEnvelope.SignatureEntry(keyID: keyID, signature: sigData))
        }
        return SignedReleasePolicyEnvelope(canonicalPayload: canonicalPayload, signatures: entries)
    }

    public static func parseRekorInclusionBundle(from data: Data) throws -> RekorInclusionBundle {
        let root = try StrictJSONParser.parseObject(data)
        let rObj = root["rekor_bundle"]?.objectValue ?? root
        guard let logIDHex = rObj["log_id_hex"]?.stringValue,
              let logIndex = rObj["log_index"]?.safeUnsignedInt,
              let treeSize = rObj["tree_size"]?.safeUnsignedInt,
              let entryB64 = rObj["entry_bytes_b64"]?.stringValue,
              let entryBytes = Data(base64Encoded: entryB64),
              let checkpointBody = rObj["checkpoint_body"]?.stringValue,
              let sigB64 = rObj["checkpoint_signature_b64"]?.stringValue,
              let checkpointSig = Data(base64Encoded: sigB64) else {
            throw RekorVerificationError.invalidCheckpointFormat
        }
        let proofHashes: [Data]
        if let b64s = rObj["inclusion_proof_hashes_b64"]?.stringArrayValue {
            proofHashes = try b64s.map { item in
                guard let decoded = Data(base64Encoded: item) else {
                    throw RekorVerificationError.invalidHashLength
                }
                return decoded
            }
        } else if let hexs = rObj["inclusion_proof_hashes_hex"]?.stringArrayValue {
            proofHashes = try hexs.map { hex in
                guard let decoded = TEEProtocolConstants.hexDecode(hex) else {
                    throw RekorVerificationError.invalidHashLength
                }
                return decoded
            }
        } else {
            proofHashes = []
        }
        return RekorInclusionBundle(
            logIDHex: logIDHex,
            logIndex: logIndex,
            treeSize: treeSize,
            entryBytes: entryBytes,
            inclusionProofHashes: proofHashes,
            checkpointBody: checkpointBody,
            checkpointSignature: checkpointSig
        )
    }
}

/// One signed worker policy + signed broker release pair, and where it came from.
public struct BrokeredTrustCandidate: Sendable, Equatable {
    public let signedPolicy: SignedReleasePolicyEnvelope
    public let policyRekorBundle: RekorInclusionBundle?
    public let brokerRelease: SignedBrokerReleaseEnvelope
    public let brokerReleaseRekorBundle: RekorInclusionBundle
    public let origin: BrokeredTrustOrigin
    /// The JSON text the pair was parsed from (nil when a caller built the pair directly); used to write the cache.
    public let documents: BrokeredTrustDocuments?

    public init(signedPolicy: SignedReleasePolicyEnvelope, policyRekorBundle: RekorInclusionBundle?,
                brokerRelease: SignedBrokerReleaseEnvelope, brokerReleaseRekorBundle: RekorInclusionBundle,
                origin: BrokeredTrustOrigin, documents: BrokeredTrustDocuments? = nil) {
        self.signedPolicy = signedPolicy
        self.policyRekorBundle = policyRekorBundle
        self.brokerRelease = brokerRelease
        self.brokerReleaseRekorBundle = brokerReleaseRekorBundle
        self.origin = origin
        self.documents = documents
    }
}

/// A candidate that passed every offline check (signatures, Rekor, expiry, floors, worker-policy compatibility).
public struct BrokeredVerifiedTrust: Sendable, Equatable {
    public let policy: VerifiedReleasePolicy
    public let policyRekor: VerifiedRekorInclusion?
    public let release: VerifiedBrokerRelease

    /// The later of the two expiries: the pair stops working when either document expires.
    public var expiresAt: Date { min(policy.expiresAt, release.expiresAt) }
    /// When the newer of the two documents was signed.
    public var issuedAt: Date { max(policy.issuedAt, release.issuedAt) }
}

/// Offline verification of trust candidates with the existing verifiers. Never moves a floor by itself.
public struct BrokeredTrustEvaluator: Sendable {
    public let trustAnchor: CompiledRootTrustAnchor
    public let keyStore: TEEKeyStore?
    public let requireRekorInclusion: Bool
    /// `ProductionTrustFloor` in production; 1 (no extra floor) where a caller does not set one.
    public let minimumPolicyVersion: UInt64
    public let minimumReleaseVersion: UInt64
    private let now: @Sendable () -> Date

    public init(trustAnchor: CompiledRootTrustAnchor, keyStore: TEEKeyStore?, requireRekorInclusion: Bool = true,
                minimumPolicyVersion: UInt64 = 1, minimumReleaseVersion: UInt64 = 1,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.trustAnchor = trustAnchor
        self.keyStore = keyStore
        self.requireRekorInclusion = requireRekorInclusion
        self.minimumPolicyVersion = max(1, minimumPolicyVersion)
        self.minimumReleaseVersion = max(1, minimumReleaseVersion)
        self.now = now
    }

    public func verify(_ candidate: BrokeredTrustCandidate) throws -> BrokeredVerifiedTrust {
        try verify(signedPolicy: candidate.signedPolicy, policyRekor: candidate.policyRekorBundle,
                   brokerRelease: candidate.brokerRelease, brokerReleaseRekor: candidate.brokerReleaseRekorBundle)
    }

    /// Same order as before the candidates existed: policy, its Rekor proof, release (with its Rekor proof), compatibility.
    /// A candidate below the Keychain floor or below `ProductionTrustFloor` is refused as a version rollback.
    public func verify(
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekor: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekor: RekorInclusionBundle
    ) throws -> BrokeredVerifiedTrust {
        let policyVerifier = ReleaseTrustPolicyVerifier(trustAnchor: trustAnchor, keyStore: keyStore, now: now)
        let policy = try policyVerifier.verify(signedPolicy)
        guard policy.policyVersion >= minimumPolicyVersion else {
            throw ReleasePolicyError.policyVersionRollback(found: policy.policyVersion, minimumRequired: minimumPolicyVersion)
        }
        let verifiedRekor: VerifiedRekorInclusion?
        if let policyRekor {
            verifiedRekor = try RekorInclusionVerifier(trustAnchor: trustAnchor)
                .verify(policyRekor, expectedSHA256Hex: policy.policySHA256Hex)
        } else if requireRekorInclusion {
            throw BrokeredJobClientError.rekorInclusionRequired
        } else {
            verifiedRekor = nil
        }
        let releaseVerifier = BrokerReleasePolicyVerifier(trustAnchor: trustAnchor, keyStore: keyStore, now: now)
        let release = try releaseVerifier.verify(brokerRelease, rekorBundle: brokerReleaseRekor)
        guard release.releaseVersion >= minimumReleaseVersion else {
            throw BrokerReleaseError.releaseVersionRollback(found: release.releaseVersion, minimumRequired: minimumReleaseVersion)
        }
        try release.requireWorkerPolicy(policy)
        return BrokeredVerifiedTrust(policy: policy, policyRekor: verifiedRekor, release: release)
    }

    /// Persists the anti-rollback floors for `trust`. Call ONLY for the pair a broker attestation matched.
    /// A floor is raised, never lowered.
    public func commitFloors(_ trust: BrokeredVerifiedTrust) throws {
        try ReleaseTrustPolicyVerifier(trustAnchor: trustAnchor, keyStore: keyStore, now: now).commitVersionFloor(trust.policy)
        try BrokerReleasePolicyVerifier(trustAnchor: trustAnchor, keyStore: keyStore, now: now).commitVersionFloor(trust.release)
    }

    /// The candidates that verify, best first (highest release version, then policy version, then given order),
    /// and how many were dropped. Used for what the app shows; the broker match decides what a build uses.
    public func rank(_ candidates: [BrokeredTrustCandidate]) -> (verified: [(candidate: BrokeredTrustCandidate, trust: BrokeredVerifiedTrust)], dropped: Int) {
        var good: [(offset: Int, candidate: BrokeredTrustCandidate, trust: BrokeredVerifiedTrust)] = []
        var dropped = 0
        for (offset, candidate) in candidates.enumerated() {
            if let trust = try? verify(candidate) { good.append((offset, candidate, trust)) } else { dropped += 1 }
        }
        good.sort {
            if $0.trust.release.releaseVersion != $1.trust.release.releaseVersion { return $0.trust.release.releaseVersion > $1.trust.release.releaseVersion }
            if $0.trust.policy.policyVersion != $1.trust.policy.policyVersion { return $0.trust.policy.policyVersion > $1.trust.policy.policyVersion }
            return $0.offset < $1.offset
        }
        return (good.map { ($0.candidate, $0.trust) }, dropped)
    }
}

/// The candidate a broker attestation matched, and what was verified about it.
public struct BrokeredTrustSelection: Sendable, Equatable {
    public let candidate: BrokeredTrustCandidate
    public let trust: BrokeredVerifiedTrust
    public let broker: VerifiedBrokerIdentity
    /// How many candidates failed offline verification (never their content).
    public let droppedCandidateCount: Int

    public var origin: BrokeredTrustOrigin { candidate.origin }
}

/// Builds the candidate list: bundled, cached, manifest. A pair signed under another roots file, a malformed pair,
/// and an identical repeat are dropped (malformed and other-roots ones are counted).
public enum BrokeredTrustCandidateLoader {
    public struct Result: Sendable, Equatable {
        public let candidates: [BrokeredTrustCandidate]
        public let dropped: Int
    }

    public static func load(
        bundled: BrokeredTrustDocuments?,
        cached: BrokeredTrustDocuments?,
        manifest: BrokeredTrustDocuments?,
        pinnedRootsSHA256: String
    ) -> Result {
        var candidates: [BrokeredTrustCandidate] = []
        var seen: [BrokeredTrustDocuments] = []
        var dropped = 0
        let pinned = pinnedRootsSHA256.lowercased()
        for (docs, origin) in [(bundled, BrokeredTrustOrigin.bundled), (cached, .cached), (manifest, .manifest)] {
            guard let docs else { continue }
            if seen.contains(docs) { continue }
            seen.append(docs)
            guard docs.rootsSHA256.lowercased() == pinned, let candidate = try? docs.candidate(origin: origin) else {
                dropped += 1
                continue
            }
            candidates.append(candidate)
        }
        return Result(candidates: candidates, dropped: dropped)
    }
}

/// `Application Support/.../trust/current/`: the pair a broker last matched when it was not the bundled one.
/// The folder is 0700 and the files 0600; a new pair is staged in a sibling folder and swapped in whole.
public struct BrokeredTrustCache: Sendable {
    public static let fileNames = (
        policy: "signed-policy.json", policyRekor: "rekor-bundle.json",
        release: "signed-broker-release.json", releaseRekor: "broker-release-rekor-bundle.json",
        roots: "roots-sha256.txt"
    )

    public let directory: URL

    public init(directory: URL) { self.directory = directory }

    public var currentDirectory: URL { directory.appendingPathComponent("current", isDirectory: true) }

    /// The saved pair, or nil when there is none or anything about it is not a plain, small, owner-only file.
    public func load() -> BrokeredTrustDocuments? {
        let names = Self.fileNames
        func read(_ name: String) -> String? {
            let url = currentDirectory.appendingPathComponent(name)
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  attrs[.type] as? FileAttributeType == .typeRegular,
                  let size = attrs[.size] as? NSNumber, size.intValue <= BrokeredTrustDocuments.maxTotalBytes,
                  let data = try? Data(contentsOf: url), let text = String(data: data, encoding: .utf8) else { return nil }
            return text
        }
        guard let policy = read(names.policy), let policyRekor = read(names.policyRekor),
              let release = read(names.release), let releaseRekor = read(names.releaseRekor),
              let roots = read(names.roots) else { return nil }
        let docs = BrokeredTrustDocuments(
            signedPolicy: policy, policyRekorBundle: policyRekor, signedBrokerRelease: release,
            brokerReleaseRekorBundle: releaseRekor, rootsSHA256: roots.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        return docs.totalBytes <= BrokeredTrustDocuments.maxTotalBytes ? docs : nil
    }

    public func save(_ docs: BrokeredTrustDocuments) throws {
        guard docs.totalBytes <= BrokeredTrustDocuments.maxTotalBytes else { throw BrokeredTrustFiles.Error.tooLarge }
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        let staging = directory.appendingPathComponent("staging-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do {
            let names = Self.fileNames
            for (name, text) in [(names.policy, docs.signedPolicy), (names.policyRekor, docs.policyRekorBundle),
                                 (names.release, docs.signedBrokerRelease), (names.releaseRekor, docs.brokerReleaseRekorBundle),
                                 (names.roots, docs.rootsSHA256)] {
                let url = staging.appendingPathComponent(name)
                try Data(text.utf8).write(to: url, options: .atomic)
                try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            }
            if fm.fileExists(atPath: currentDirectory.path) {
                _ = try fm.replaceItemAt(currentDirectory, withItemAt: staging)
            } else {
                try fm.moveItem(at: staging, to: currentDirectory)
            }
        } catch {
            try? fm.removeItem(at: staging)
            throw error
        }
    }
}
