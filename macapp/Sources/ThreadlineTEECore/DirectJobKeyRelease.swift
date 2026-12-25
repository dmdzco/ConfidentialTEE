// DirectJobKeyRelease.swift — Per-job attested HPKE key release and
// output artifact verification + decryption for `gcp-tee-gen`.
//
// Security invariants:
//   - Consumes ONLY an opaque `VerifiedTEEJobAttestation` capability (refuses expired).
//   - Releases ONLY per-job `{bundle_keys, prior_state_key (S_N), client_export_pubkey, seq, prev_manifest_hash}`.
//   - NEVER exports `CLIENT_EXPORT_KEY` private key or any reusable root key.
//   - Output opening verifies attested Ed25519 signature over `manifest.json` FIRST,
//     enforces monotonic `seq` + `prev_manifest_hash` anti-rollback, unwraps `{K_graph, S_next}`
//     via HPKE (`info = "threadline-teegen-artifact-wrap-v1|" || job_id`), and opens every
//     ChaCha20Poly1305 member with canonical sorted compact JSON AAD.
import CryptoKit
import Foundation

public enum DirectJobKeyReleaseError: Error, Equatable, Sendable {
    case expiredAttestation
    case invalidKeyLength(String)
    case emptyBundleKeys
    case invalidInputManifestHash
    case invalidPrevManifestHash
    case invalidManifestSignature
    case invalidManifestJSON(String)
    case manifestFieldMismatch(String)
    case unapprovedWeightsHash(String)
    case invalidWrappedArtifactKeys
    case memberDecryptionFailed(String)
    case memberHashMismatch(String)
    case missingEncryptedMember(String)
    case envelopeTooShort
}

/// Sealed per-job key-release envelope ready to send to the attested enclave.
public struct SealedJobKeyRelease: Sendable, Equatable {
    public let jobID: String
    public let tenantID: String
    public let seq: UInt64
    public let aad: Data
    /// `encapsulatedKey (32B) || hpkeCiphertext`
    public let sealedPayload: Data
}

/// Decrypted key-release payload (enclave-side / test round-trip representation).
public struct DecryptedJobKeyRelease: Sendable, Equatable {
    public let bundleKeys: [String: Data]
    public let priorStateKey: Data?
    public let clientExportPubKey: Data
    public let seq: UInt64
    public let prevManifestHash: String?
}

/// Encrypted output artifact bundle produced by the enclave's `sealer`.
public struct EncryptedOutputArtifact: Sendable, Equatable {
    /// Exact raw bytes of `manifest.json` signed by the attested ephemeral Ed25519 key.
    public let manifestBytes: Data
    /// 64-byte Ed25519 signature over `manifestBytes`.
    public let manifestSignature: Data
    /// HPKE-wrapped `{K_graph, S_next}` sealed to `client_export_pubkey` with
    /// `info = "threadline-teegen-artifact-wrap-v1|" || job_id`.
    public let wrappedArtifactKeys: Data
    /// Encrypted member blobs keyed by member name (e.g. `"graph.db"`, `"graph-state.json"`).
    /// Each value is ChaCha20Poly1305 combined format (`nonce 12B || ciphertext || tag 16B`).
    public let encryptedMembers: [String: Data]

    public init(
        manifestBytes: Data,
        manifestSignature: Data,
        wrappedArtifactKeys: Data,
        encryptedMembers: [String: Data]
    ) {
        self.manifestBytes = manifestBytes
        self.manifestSignature = manifestSignature
        self.wrappedArtifactKeys = wrappedArtifactKeys
        self.encryptedMembers = encryptedMembers
    }
}

/// Verified and decrypted output artifact returned to the Mac app.
public struct OpenedOutputArtifact: Sendable, Equatable {
    public let jobID: String
    public let tenantID: String
    public let seq: UInt64
    public let prevManifestHash: String?
    public let manifestHash: String
    public let imageDigest: String
    public let weightsHash: String
    /// Per-generation next state key `S_next` (32 bytes) to persist on Mac for `seq + 1`.
    public let nextStateKey: Data
    /// Per-generation graph key `K_graph` (32 bytes).
    public let graphKey: Data
    /// Decrypted member plaintexts keyed by member name (e.g. `"graph.db"`, `"graph-state.json"`).
    public let members: [String: Data]
}

public enum DirectJobKeyRelease {
    // MARK: - Canonical AAD Builders

    /// Canonical sorted compact JSON AAD for key release:
    /// `{"input_manifest_sha256": hex64, "job_id": str, "prev_manifest_hash": hex64_or_null, "seq": int, "tenant_id": str}`
    public static func keyReleaseAAD(
        inputManifestSHA256: String,
        jobID: String,
        prevManifestHash: String?,
        seq: UInt64,
        tenantID: String
    ) -> Data {
        let prevValue: StrictJSONValue = prevManifestHash.map { .string($0) } ?? .null
        return CanonicalJSON.encode(.object([
            "input_manifest_sha256": .string(inputManifestSHA256),
            "job_id": .string(jobID),
            "prev_manifest_hash": prevValue,
            "seq": .int(Int64(seq)),
            "tenant_id": .string(tenantID),
        ]))
    }

    /// Canonical sorted compact JSON AAD for ChaCha20Poly1305 output members:
    /// `{"image_digest", "job_id", "member", "prev_manifest_hash", "seq", "tenant_id", "weights_hash"}`
    public static func memberAAD(
        imageDigest: String,
        jobID: String,
        member: String,
        prevManifestHash: String?,
        seq: UInt64,
        tenantID: String,
        weightsHash: String
    ) -> Data {
        let prevValue: StrictJSONValue = prevManifestHash.map { .string($0) } ?? .null
        return CanonicalJSON.encode(.object([
            "image_digest": .string(imageDigest),
            "job_id": .string(jobID),
            "member": .string(member),
            "prev_manifest_hash": prevValue,
            "seq": .int(Int64(seq)),
            "tenant_id": .string(tenantID),
            "weights_hash": .string(weightsHash),
        ]))
    }

    // MARK: - Key Release (Mac -> Attested Enclave)

    /// Seals ONLY per-job `{bundle_keys, prior_state_key, client_export_pubkey, seq, prev_manifest_hash}`
    /// to an attested enclave's ephemeral X25519 key.
    ///
    /// Enforces:
    ///   - Attestation is unexpired.
    ///   - `seq` and `prevManifestHash` match `seqStore.expectedNext(for: tenantID)` when provided.
    ///   - Every bundle key and `priorStateKey` (if present) is strictly 32 bytes.
    ///   - Only `clientExportKey.publicKeyData` (32 bytes, PUBLIC) is placed in the payload.
    public static func sealJobKeyRelease(
        attestation: VerifiedTEEJobAttestation,
        tenantID: String,
        bundleKeys: [String: Data],
        priorStateKey: Data?,
        clientExportKey: TEEClientExportKey,
        seq: UInt64,
        prevManifestHash: String?,
        inputManifestSHA256: String? = nil,
        seqStore: MonotonicSeqStore? = nil,
        now: Date = Date()
    ) throws -> SealedJobKeyRelease {
        guard !attestation.isExpired(at: now) else {
            throw DirectJobKeyReleaseError.expiredAttestation
        }
        guard !bundleKeys.isEmpty else {
            throw DirectJobKeyReleaseError.emptyBundleKeys
        }
        for (bundleID, key) in bundleKeys {
            guard !bundleID.isEmpty, key.count == 32 else {
                throw DirectJobKeyReleaseError.invalidKeyLength("bundle_key:\(bundleID)")
            }
        }
        if let priorStateKey {
            guard priorStateKey.count == 32 else {
                throw DirectJobKeyReleaseError.invalidKeyLength("prior_state_key")
            }
        }
        if let prevManifestHash {
            guard TEEProtocolConstants.isValidLowercaseHex64(prevManifestHash) else {
                throw DirectJobKeyReleaseError.invalidPrevManifestHash
            }
        }
        if let seqStore {
            try seqStore.validateNext(tenantID: tenantID, seq: seq, prevManifestHash: prevManifestHash)
        }

        let inputManifestHex = inputManifestSHA256 ?? TEEProtocolConstants.hexEncode(attestation.manifestHash)
        guard TEEProtocolConstants.isValidLowercaseHex64(inputManifestHex) else {
            throw DirectJobKeyReleaseError.invalidInputManifestHash
        }

        let aad = keyReleaseAAD(
            inputManifestSHA256: inputManifestHex,
            jobID: attestation.jobID,
            prevManifestHash: prevManifestHash,
            seq: seq,
            tenantID: tenantID
        )

        var bundleKeyObjects: [String: StrictJSONValue] = [:]
        for (id, key) in bundleKeys {
            bundleKeyObjects[id] = .string(key.base64EncodedString())
        }
        let plaintext = CanonicalJSON.encode(.object([
            "bundle_keys": .object(bundleKeyObjects),
            "client_export_pubkey": .string(clientExportKey.publicKeyBase64),
            "prev_manifest_hash": prevManifestHash.map { .string($0) } ?? .null,
            "prior_state_key": priorStateKey.map { .string($0.base64EncodedString()) } ?? .null,
            "seq": .int(Int64(seq)),
        ]))

        let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: attestation.ephX25519PubKey)
        let info = TEEProtocolConstants.keyReleaseHPKEInfo(oidcJWTSha256: attestation.oidcJWTSha256)
        var sender = try HPKE.Sender(
            recipientKey: recipient,
            ciphersuite: TEEProtocolConstants.hpkeCiphersuite,
            info: info
        )
        let ct = try sender.seal(plaintext, authenticating: aad)
        return SealedJobKeyRelease(
            jobID: attestation.jobID,
            tenantID: tenantID,
            seq: seq,
            aad: aad,
            sealedPayload: sender.encapsulatedKey + ct
        )
    }

    /// Enclave-side / round-trip helper to open a `SealedJobKeyRelease` using the enclave's X25519 private key.
    public static func openJobKeyRelease(
        _ sealed: SealedJobKeyRelease,
        enclavePrivateKey: Curve25519.KeyAgreement.PrivateKey,
        oidcJWTSha256: Data
    ) throws -> DecryptedJobKeyRelease {
        guard sealed.sealedPayload.count > 32 else {
            throw DirectJobKeyReleaseError.envelopeTooShort
        }
        let enc = sealed.sealedPayload.prefix(32)
        let ct = sealed.sealedPayload.dropFirst(32)
        let info = TEEProtocolConstants.keyReleaseHPKEInfo(oidcJWTSha256: oidcJWTSha256)
        var recipient = try HPKE.Recipient(
            privateKey: enclavePrivateKey,
            ciphersuite: TEEProtocolConstants.hpkeCiphersuite,
            info: info,
            encapsulatedKey: enc
        )
        let plaintext = try recipient.open(ct, authenticating: sealed.aad)
        let obj = try StrictJSONParser.parseObject(plaintext)

        guard let rawBundles = obj["bundle_keys"]?.objectValue, !rawBundles.isEmpty else {
            throw DirectJobKeyReleaseError.emptyBundleKeys
        }
        var keys: [String: Data] = [:]
        for (id, v) in rawBundles {
            guard let b64 = v.stringValue, let d = Data(base64Encoded: b64), d.count == 32 else {
                throw DirectJobKeyReleaseError.invalidKeyLength("bundle_key:\(id)")
            }
            keys[id] = d
        }
        let priorKey: Data?
        switch obj["prior_state_key"] {
        case .some(.null), .none:
            priorKey = nil
        case .some(.string(let b64)):
            guard let d = Data(base64Encoded: b64), d.count == 32 else {
                throw DirectJobKeyReleaseError.invalidKeyLength("prior_state_key")
            }
            priorKey = d
        default:
            throw DirectJobKeyReleaseError.invalidKeyLength("prior_state_key")
        }
        guard let pubB64 = obj["client_export_pubkey"]?.stringValue,
              let pub = Data(base64Encoded: pubB64), pub.count == 32 else {
            throw DirectJobKeyReleaseError.invalidKeyLength("client_export_pubkey")
        }
        guard let seq = obj["seq"]?.safeUnsignedInt else {
            throw DirectJobKeyReleaseError.manifestFieldMismatch("seq")
        }
        let prevHash: String?
        switch obj["prev_manifest_hash"] {
        case .some(.null), .none: prevHash = nil
        case .some(.string(let s)): prevHash = s
        default: throw DirectJobKeyReleaseError.invalidPrevManifestHash
        }
        return DecryptedJobKeyRelease(
            bundleKeys: keys,
            priorStateKey: priorKey,
            clientExportPubKey: pub,
            seq: seq,
            prevManifestHash: prevHash
        )
    }

    // MARK: - Output Artifact Opening (Enclave -> Mac)

    /// Verifies and opens an encrypted output artifact bundle produced by the attested enclave:
    ///   1. Verify attested Ed25519 signature over `manifestBytes` BEFORE parsing `manifest.json`.
    ///   2. Strictly parse `manifestBytes` and check `job_id`, `tenant_id`, `image_digest`,
    ///      approved `weights_hash`, and monotonic `seq` + `prev_manifest_hash`.
    ///   3. HPKE-unwrap `{K_graph, S_next}` using `clientExportKey` with
    ///      `info = "threadline-teegen-artifact-wrap-v1|" || job_id`.
    ///   4. Open every ChaCha20Poly1305 member with canonical AAD and verify its SHA-256 against manifest.
    ///   5. When `commitSequence` is `true`, commit `(seq, SHA256(manifestBytes))` to `seqStore`
    ///      ONLY after all checks succeed. When `false`, the caller MUST invoke
    ///      `commitOpenedArtifact(_:seqStore:allowIdempotentReplay:)` after durable local persistence.
    ///   - `expectedIdempotentReplay`: non-nil ONLY on crash-recovery resume paths where a local
    ///     commit journal proved `(seq, manifestHash)` belongs to the pending job being resumed.
    public static func openOutputArtifact(
        _ artifact: EncryptedOutputArtifact,
        attestation: VerifiedTEEJobAttestation,
        tenantID: String,
        clientExportKey: TEEClientExportKey,
        approvedWeightsHashes: Set<String>,
        seqStore: MonotonicSeqStore,
        commitSequence: Bool,
        expectedIdempotentReplay: (seq: UInt64, manifestHash: String)? = nil
    ) throws -> OpenedOutputArtifact {
        // 1. Verify attested Ed25519 signature over raw manifest bytes BEFORE parsing JSON.
        guard artifact.manifestSignature.count == 64 else {
            throw DirectJobKeyReleaseError.invalidManifestSignature
        }
        let edPub = try Curve25519.Signing.PublicKey(rawRepresentation: attestation.ephEd25519PubKey)
        guard edPub.isValidSignature(artifact.manifestSignature, for: artifact.manifestBytes) else {
            throw DirectJobKeyReleaseError.invalidManifestSignature
        }
        let manifestHash = TEEProtocolConstants.sha256Hex(artifact.manifestBytes)

        // 2. Strictly parse manifest.json (rejects duplicate keys).
        let manifest: [String: StrictJSONValue]
        do {
            manifest = try StrictJSONParser.parseObject(artifact.manifestBytes)
        } catch {
            throw DirectJobKeyReleaseError.invalidManifestJSON("\(error)")
        }

        guard manifest["job_id"]?.stringValue == attestation.jobID else {
            throw DirectJobKeyReleaseError.manifestFieldMismatch("job_id")
        }
        guard manifest["tenant_id"]?.stringValue == tenantID else {
            throw DirectJobKeyReleaseError.manifestFieldMismatch("tenant_id")
        }
        guard let imageDigest = manifest["image_digest"]?.stringValue,
              imageDigest == attestation.imageDigest else {
            throw DirectJobKeyReleaseError.manifestFieldMismatch("image_digest")
        }
        guard let weightsHash = manifest["weights_hash"]?.stringValue,
              TEEProtocolConstants.isValidWeightsHash(weightsHash),
              approvedWeightsHashes.contains(weightsHash) else {
            throw DirectJobKeyReleaseError.unapprovedWeightsHash(manifest["weights_hash"]?.stringValue ?? "")
        }
        guard let seq = manifest["seq"]?.safeUnsignedInt else {
            throw DirectJobKeyReleaseError.manifestFieldMismatch("seq")
        }
        let prevManifestHash: String?
        switch manifest["prev_manifest_hash"] {
        case .some(.null), .none:
            prevManifestHash = nil
        case .some(.string(let s)):
            prevManifestHash = s
        default:
            throw DirectJobKeyReleaseError.invalidPrevManifestHash
        }

        // Anti-rollback & chain continuity check BEFORE decrypting any member.
        let canIdempotentReplay = expectedIdempotentReplay.map { $0.seq == seq && $0.manifestHash == manifestHash } ?? false
        if canIdempotentReplay {
            try seqStore.validateNextOrAlreadyCommitted(
                tenantID: tenantID,
                seq: seq,
                prevManifestHash: prevManifestHash,
                manifestHash: manifestHash
            )
        } else {
            try seqStore.validateNext(tenantID: tenantID, seq: seq, prevManifestHash: prevManifestHash)
        }

        guard let manifestMembers = manifest["members"]?.objectValue, !manifestMembers.isEmpty else {
            throw DirectJobKeyReleaseError.manifestFieldMismatch("members")
        }

        // 3. HPKE-unwrap `{K_graph, S_next}` using `info = "threadline-teegen-artifact-wrap-v1|" || job_id`.
        let wrapInfo = TEEProtocolConstants.artifactWrapHPKEInfo(jobID: attestation.jobID)
        let unwrappedKeyBytes: Data
        do {
            unwrappedKeyBytes = try clientExportKey.openHPKE(artifact.wrappedArtifactKeys, info: wrapInfo)
        } catch {
            throw DirectJobKeyReleaseError.invalidWrappedArtifactKeys
        }
        guard let keyObj = try? StrictJSONParser.parseObject(unwrappedKeyBytes),
              let kGraphB64 = keyObj["K_graph"]?.stringValue,
              let sNextB64 = keyObj["S_next"]?.stringValue,
              let kGraphData = Data(base64Encoded: kGraphB64), kGraphData.count == 32,
              let sNextData = Data(base64Encoded: sNextB64), sNextData.count == 32 else {
            throw DirectJobKeyReleaseError.invalidWrappedArtifactKeys
        }

        let kGraph = SymmetricKey(data: kGraphData)
        let sNext = SymmetricKey(data: sNextData)

        // 4. Decrypt and verify SHA-256 of every member listed in manifest.
        var openedMembers: [String: Data] = [:]
        for (memberName, metaVal) in manifestMembers {
            guard let meta = metaVal.objectValue,
                  let expectedPlaintextSHA = meta["sha256"]?.stringValue,
                  TEEProtocolConstants.isValidLowercaseHex64(expectedPlaintextSHA) else {
                throw DirectJobKeyReleaseError.manifestFieldMismatch("members.\(memberName).sha256")
            }
            guard let encryptedBlob = artifact.encryptedMembers[memberName] else {
                throw DirectJobKeyReleaseError.missingEncryptedMember(memberName)
            }

            let aad = memberAAD(
                imageDigest: imageDigest,
                jobID: attestation.jobID,
                member: memberName,
                prevManifestHash: prevManifestHash,
                seq: seq,
                tenantID: tenantID,
                weightsHash: weightsHash
            )

            // `graph-state.json` (or explicit key_role == "state") is sealed under S_next;
            // `graph.db` and other graph output members are sealed under K_graph.
            let keyRole = meta["key_role"]?.stringValue
            let memberKey = (keyRole == "state" || memberName == "graph-state.json") ? sNext : kGraph

            let plaintext: Data
            do {
                let box = try ChaChaPoly.SealedBox(combined: encryptedBlob)
                plaintext = try ChaChaPoly.open(box, using: memberKey, authenticating: aad)
            } catch {
                throw DirectJobKeyReleaseError.memberDecryptionFailed(memberName)
            }

            let actualSHA = TEEProtocolConstants.sha256Hex(plaintext)
            guard actualSHA == expectedPlaintextSHA else {
                throw DirectJobKeyReleaseError.memberHashMismatch(memberName)
            }
            openedMembers[memberName] = plaintext
        }

        let opened = OpenedOutputArtifact(
            jobID: attestation.jobID,
            tenantID: tenantID,
            seq: seq,
            prevManifestHash: prevManifestHash,
            manifestHash: manifestHash,
            imageDigest: imageDigest,
            weightsHash: weightsHash,
            nextStateKey: sNextData,
            graphKey: kGraphData,
            members: openedMembers
        )

        // 5. Commit monotonic sequence state ONLY when requested (after full verification + decryption).
        if commitSequence {
            try commitOpenedArtifact(opened, seqStore: seqStore, allowIdempotentReplay: canIdempotentReplay)
        }

        return opened
    }

    /// Commits a previously opened artifact's `(seq, manifestHash)` after durable local persistence.
    public static func commitOpenedArtifact(
        _ opened: OpenedOutputArtifact,
        seqStore: MonotonicSeqStore,
        allowIdempotentReplay: Bool = false
    ) throws {
        if allowIdempotentReplay {
            try seqStore.commitIdempotent(
                tenantID: opened.tenantID,
                seq: opened.seq,
                prevManifestHash: opened.prevManifestHash,
                manifestHash: opened.manifestHash
            )
        } else {
            try seqStore.commit(
                tenantID: opened.tenantID,
                seq: opened.seq,
                prevManifestHash: opened.prevManifestHash,
                manifestHash: opened.manifestHash
            )
        }
    }

    /// Test / sealer-side helper: wraps `{K_graph, S_next}` to `clientExportPubKey`
    /// using `info = "threadline-teegen-artifact-wrap-v1|" || job_id`.
    public static func wrapArtifactKeys(
        kGraph: Data,
        sNext: Data,
        clientExportPubKey: Data,
        jobID: String
    ) throws -> Data {
        guard kGraph.count == 32, sNext.count == 32, clientExportPubKey.count == 32 else {
            throw DirectJobKeyReleaseError.invalidKeyLength("artifact_wrap_keys")
        }
        let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientExportPubKey)
        let info = TEEProtocolConstants.artifactWrapHPKEInfo(jobID: jobID)
        var sender = try HPKE.Sender(
            recipientKey: recipient,
            ciphersuite: TEEProtocolConstants.hpkeCiphersuite,
            info: info
        )
        let payload = CanonicalJSON.encode(.object([
            "K_graph": .string(kGraph.base64EncodedString()),
            "S_next": .string(sNext.base64EncodedString()),
        ]))
        let ct = try sender.seal(payload)
        return sender.encapsulatedKey + ct
    }
}
