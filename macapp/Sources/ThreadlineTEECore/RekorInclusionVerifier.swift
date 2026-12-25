// RekorInclusionVerifier.swift — Offline Sigstore Rekor transparency-log
// inclusion proof & signed checkpoint verifier (RFC 6962 Merkle tree).
//
// Zero network calls required at verification time: verifies against compiled-in
// `CompiledRootTrustAnchor.RekorLogKey` entries.
import CryptoKit
import Foundation

public enum RekorVerificationError: Error, Equatable, Sendable {
    case unknownLogID(String)
    case invalidCheckpointFormat
    case invalidCheckpointSignature
    case invalidInclusionProofBounds
    case invalidHashLength
    case merkleRootMismatch
    case entryDigestMismatch
    case entryNotHashedRekord
}

/// Offline Rekor inclusion proof bundle for a signed release entry.
public struct RekorInclusionBundle: Codable, Sendable, Equatable {
    public let logIDHex: String
    public let logIndex: UInt64
    public let treeSize: UInt64
    /// Canonical Rekor entry bytes (hashed as `SHA256(0x00 || entryBytes)`).
    public let entryBytes: Data
    /// 32-byte sibling hashes along the RFC 6962 audit path from leaf to root.
    public let inclusionProofHashes: [Data]
    /// Signed checkpoint note body: `"<origin>\n<treeSize>\n<base64(rootHash)>\n"`.
    public let checkpointBody: String
    /// Raw signature bytes over `checkpointBody.utf8` (64B for Ed25519, or DER/raw for ECDSA P-256).
    public let checkpointSignature: Data

    public init(
        logIDHex: String,
        logIndex: UInt64,
        treeSize: UInt64,
        entryBytes: Data,
        inclusionProofHashes: [Data],
        checkpointBody: String,
        checkpointSignature: Data
    ) {
        self.logIDHex = logIDHex
        self.logIndex = logIndex
        self.treeSize = treeSize
        self.entryBytes = entryBytes
        self.inclusionProofHashes = inclusionProofHashes
        self.checkpointBody = checkpointBody
        self.checkpointSignature = checkpointSignature
    }
}

public struct VerifiedRekorInclusion: Sendable, Equatable {
    public let logIDHex: String
    public let logIndex: UInt64
    public let treeSize: UInt64
    public let checkpointRootHex: String
    public let leafHashHex: String
}

public struct RekorInclusionVerifier: Sendable {
    private let logsByID: [String: CompiledRootTrustAnchor.RekorLogKey]

    public init(trustAnchor: CompiledRootTrustAnchor) {
        self.logsByID = Dictionary(uniqueKeysWithValues: trustAnchor.rekorLogs.map { ($0.logIDHex, $0) })
    }

    public init(rekorLogs: [CompiledRootTrustAnchor.RekorLogKey]) {
        self.logsByID = Dictionary(uniqueKeysWithValues: rekorLogs.map { ($0.logIDHex, $0) })
    }

    /// Verifies:
    /// 1. Log ID matches a compiled-in Rekor log key.
    /// 2. Signed checkpoint signature is valid over `checkpointBody` BEFORE trusting its tree size / root.
    /// 3. Checkpoint origin and treeSize match the log key and proof bundle.
    /// 4. RFC 6962 Merkle audit path from `SHA256(0x00 || entryBytes)` equals the signed checkpoint root hash.
    /// 5. If `expectedSHA256Hex` is provided, the entry must be a strict `hashedrekord` whose
    ///    `spec.data.hash` is `{algorithm: "sha256", value: expectedSHA256Hex}` (no substring matching).
    public func verify(
        _ bundle: RekorInclusionBundle,
        expectedSHA256Hex: String? = nil
    ) throws -> VerifiedRekorInclusion {
        guard let logKey = logsByID[bundle.logIDHex] else {
            throw RekorVerificationError.unknownLogID(bundle.logIDHex)
        }

        // Step 1: Verify checkpoint signature BEFORE trusting checkpoint contents.
        let bodyData = Data(bundle.checkpointBody.utf8)
        guard Self.verifySignature(bundle.checkpointSignature, for: bodyData, key: logKey) else {
            throw RekorVerificationError.invalidCheckpointSignature
        }

        // Step 2: Parse canonical signed note body: "<origin>\n<treeSize>\n<base64(rootHash)>\n"
        let lines = bundle.checkpointBody.split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count >= 3,
              String(lines[0]) == logKey.origin,
              let parsedSize = UInt64(lines[1]),
              parsedSize == bundle.treeSize,
              let signedRootHash = Data(base64Encoded: String(lines[2])),
              signedRootHash.count == 32 else {
            throw RekorVerificationError.invalidCheckpointFormat
        }

        // Step 3: Validate Merkle bounds and compute root from leaf + audit path.
        guard bundle.treeSize > 0, bundle.logIndex < bundle.treeSize else {
            throw RekorVerificationError.invalidInclusionProofBounds
        }
        for h in bundle.inclusionProofHashes {
            guard h.count == 32 else { throw RekorVerificationError.invalidHashLength }
        }

        let leafHash = Self.rfc6962LeafHash(bundle.entryBytes)
        let computedRoot = try Self.computeRootFromAuditPath(
            leafHash: leafHash,
            leafIndex: bundle.logIndex,
            treeSize: bundle.treeSize,
            proof: bundle.inclusionProofHashes
        )

        guard TEEProtocolConstants.constantTimeEqual(computedRoot, signedRootHash) else {
            throw RekorVerificationError.merkleRootMismatch
        }

        // Step 4: Optional strict subject binding (hashedrekord spec.data.hash.value).
        if let expectedSHA256Hex {
            try Self.requireHashedRekordSubject(bundle.entryBytes, expectedSHA256Hex: expectedSHA256Hex)
        }

        return VerifiedRekorInclusion(
            logIDHex: bundle.logIDHex,
            logIndex: bundle.logIndex,
            treeSize: bundle.treeSize,
            checkpointRootHex: TEEProtocolConstants.hexEncode(signedRootHash),
            leafHashHex: TEEProtocolConstants.hexEncode(leafHash)
        )
    }

    /// Strict hashedrekord subject check. Accepts the entry either as raw JSON or as the
    /// base64-encoded Rekor `body`. Never uses substring matching.
    public static func requireHashedRekordSubject(_ entryBytes: Data, expectedSHA256Hex: String) throws {
        var obj: [String: StrictJSONValue]?
        obj = try? StrictJSONParser.parseObject(entryBytes, maxBytes: 1 << 20, maxDepth: 16)
        if obj == nil,
           let text = String(data: entryBytes, encoding: .utf8),
           let decoded = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)) {
            obj = try? StrictJSONParser.parseObject(decoded, maxBytes: 1 << 20, maxDepth: 16)
        }
        guard let obj,
              obj["kind"]?.stringValue == "hashedrekord",
              let hash = obj["spec"]?.objectValue?["data"]?.objectValue?["hash"]?.objectValue else {
            throw RekorVerificationError.entryNotHashedRekord
        }
        guard hash["algorithm"]?.stringValue == "sha256",
              let value = hash["value"]?.stringValue,
              value.lowercased() == expectedSHA256Hex.lowercased() else {
            throw RekorVerificationError.entryDigestMismatch
        }
    }

    // MARK: - RFC 6962 Helpers

    public static func rfc6962LeafHash(_ entryBytes: Data) -> Data {
        var buf = Data([0x00])
        buf.append(entryBytes)
        return TEEProtocolConstants.sha256Data(buf)
    }

    public static func rfc6962NodeHash(left: Data, right: Data) -> Data {
        var buf = Data([0x01])
        buf.append(left)
        buf.append(right)
        return TEEProtocolConstants.sha256Data(buf)
    }

    /// Standard RFC 6962 / Trillian inclusion proof root recomputation.
    public static func computeRootFromAuditPath(
        leafHash: Data,
        leafIndex: UInt64,
        treeSize: UInt64,
        proof: [Data]
    ) throws -> Data {
        guard leafHash.count == 32, treeSize > 0, leafIndex < treeSize else {
            throw RekorVerificationError.invalidInclusionProofBounds
        }
        var fn = leafIndex
        var sn = treeSize - 1
        var r = leafHash
        var proofIdx = 0

        while sn != 0 {
            guard proofIdx < proof.count else {
                throw RekorVerificationError.invalidInclusionProofBounds
            }
            let p = proof[proofIdx]
            proofIdx += 1
            if (fn & 1) == 1 || fn == sn {
                r = rfc6962NodeHash(left: p, right: r)
                while (fn & 1) == 0 && fn != 0 {
                    fn >>= 1
                    sn >>= 1
                }
            } else {
                r = rfc6962NodeHash(left: r, right: p)
            }
            fn >>= 1
            sn >>= 1
        }
        guard proofIdx == proof.count else {
            throw RekorVerificationError.invalidInclusionProofBounds
        }
        return r
    }

    private static func verifySignature(
        _ signature: Data,
        for message: Data,
        key: CompiledRootTrustAnchor.RekorLogKey
    ) -> Bool {
        switch key.algorithm {
        case .ed25519:
            guard signature.count == 64,
                  let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: key.publicKeyBytes) else {
                return false
            }
            return pub.isValidSignature(signature, for: message)
        case .ecdsaP256SHA256:
            // Support both X9.63 (65B: 0x04 || X || Y) and raw (64B: X || Y) public key encodings,
            // and both DER and raw (64B) ECDSA signatures.
            let pubKey: P256.Signing.PublicKey
            if key.publicKeyBytes.count == 65,
               let k = try? P256.Signing.PublicKey(x963Representation: key.publicKeyBytes) {
                pubKey = k
            } else if key.publicKeyBytes.count == 64,
                      let k = try? P256.Signing.PublicKey(rawRepresentation: key.publicKeyBytes) {
                pubKey = k
            } else {
                return false
            }
            if let derSig = try? P256.Signing.ECDSASignature(derRepresentation: signature) {
                return pubKey.isValidSignature(derSig, for: message)
            }
            if let rawSig = try? P256.Signing.ECDSASignature(rawRepresentation: signature) {
                return pubKey.isValidSignature(rawSig, for: message)
            }
            return false
        }
    }
}
