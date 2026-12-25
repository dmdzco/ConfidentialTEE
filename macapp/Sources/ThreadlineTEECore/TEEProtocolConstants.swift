// TEEProtocolConstants.swift — Frozen cross-system protocol constants and
// canonical byte-level helpers for Threadline Private Generation (gcp-tee-gen).
//
// Every domain separator, audience string, HPKE info prefix, and AAD key layout
// in this file is frozen to match the server side and `CRYPTO_AND_ATTESTATION_SPEC.md`
// byte-for-byte.
import CryptoKit
import Foundation

public enum TEEProtocolConstants {
    // MARK: - Confidential Space OIDC Attestation

    public static let gcpIssuer = "https://confidentialcomputing.googleapis.com"
    public static let teeGenAudience = "https://byblio.ai/threadline/attestation/tee-gen/v1"
    public static let keyBrokerV2Audience = "https://byblio.ai/threadline/attestation/key-broker/v2"
    public static let batchWorkerAudience = "https://byblio.ai/threadline/attestation/tee-gen-batch/v1"
    public static let legacySyncAudience = "https://byblio.ai/threadline/attestation/sync/v1"
    public static let gcpJWKSURL = URL(
        string: "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"
    )!

    public static let expectedSwName = "CONFIDENTIAL_SPACE"
    public static let expectedHwModel = "GCP_INTEL_TDX"
    public static let expectedDbgStat = "disabled-since-boot"
    public static let expectedGPUCCMode = "ON"
    public static let expectedGPUCCFeature = "SPT"
    public static let expectedGPUHwModel = "GCP_NVIDIA_H100"
    public static let defaultMinSwVersion = 260400
    public static let defaultAllowedZonePrefixes = ["us-"]
    public static let maxTokenBytes = 65_536
    public static let maxHeaderBytes = 4_096
    public static let maxJWKSBytes = 262_144
    public static let maxClockSkewSeconds: TimeInterval = 60
    public static let maxAttestationAgeSeconds: TimeInterval = 900

    // MARK: - Ordered eat_nonce Domain Separators

    public static let x25519NonceDomain = Data("threadline-gcp-teegen-x25519-v1\0".utf8)
    public static let jobNonceDomain = Data("threadline-gcp-teegen-job-v1\0".utf8)
    public static let tlsNonceDomain = Data("threadline-gcp-teegen-tls-v1\0".utf8)
    public static let legacySyncNonceDomain = Data("threadline-gcp-attestation-v1\0".utf8)

    public static let brokerChallengeDomainV2 = Data("threadline-gcp-broker-challenge-v2\0".utf8)
    public static let brokerIdentityDomainV2 = Data("threadline-gcp-broker-identity-v2\0".utf8)

    /// `[SHA256(challenge_domain || client_nonce_32B), SHA256(identity_domain || canonical_identity_json)]`
    public static func keyBrokerV2EatNonces(clientNonce: Data, identityDocCanonical: Data) -> [String] {
        [
            sha256Hex(brokerChallengeDomainV2 + clientNonce),
            sha256Hex(brokerIdentityDomainV2 + identityDocCanonical),
        ]
    }

    // MARK: - RFC 9180 HPKE Suite & Info Prefixes

    public static let hpkeCiphersuite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
    public static let keyReleaseInfoPrefix = Data("threadline-teegen-key-release-v1|".utf8)
    public static let artifactWrapInfoPrefix = Data("threadline-teegen-artifact-wrap-v1|".utf8)

    // MARK: - Nonce Builders

    /// `SHA256("threadline-gcp-teegen-x25519-v1\0" || client_nonce_32B || eph_x25519_pub_32B)`
    public static func teeGenX25519Nonce(clientNonce: Data, ephX25519PubKey: Data) -> String {
        var buf = x25519NonceDomain
        buf.append(clientNonce)
        buf.append(ephX25519PubKey)
        return sha256Hex(buf)
    }

    /// `SHA256("threadline-gcp-teegen-job-v1\0" || client_nonce_32B || eph_ed25519_pub_32B || job_id_utf8 || manifest_hash_32B)`
    public static func teeGenJobNonce(
        clientNonce: Data,
        ephEd25519PubKey: Data,
        jobID: String,
        manifestHash: Data
    ) -> String {
        var buf = jobNonceDomain
        buf.append(clientNonce)
        buf.append(ephEd25519PubKey)
        buf.append(Data(jobID.utf8))
        buf.append(manifestHash)
        return sha256Hex(buf)
    }

    /// `SHA256("threadline-gcp-teegen-tls-v1\0" || client_nonce_32B || tls_spki_sha256_32B)`
    public static func teeGenTLSNonce(clientNonce: Data, tlsSPKISHA256: Data) -> String {
        var buf = tlsNonceDomain
        buf.append(clientNonce)
        buf.append(tlsSPKISHA256)
        return sha256Hex(buf)
    }

    /// Legacy `sync/v1` binding nonce: `SHA256("threadline-gcp-attestation-v1\0" || nonce || publicKey)`.
    public static func legacySyncBindingNonce(nonce: Data, publicKey: Data) -> String {
        var buf = legacySyncNonceDomain
        buf.append(nonce)
        buf.append(publicKey)
        return sha256Hex(buf)
    }

    // MARK: - HPKE Info Builders

    /// `"threadline-teegen-key-release-v1|" || SHA256(oidc_jwt_utf8)`
    public static func keyReleaseHPKEInfo(oidcJWTSha256: Data) -> Data {
        var info = keyReleaseInfoPrefix
        info.append(oidcJWTSha256)
        return info
    }

    /// `"threadline-teegen-artifact-wrap-v1|" || job_id`
    public static func artifactWrapHPKEInfo(jobID: String) -> Data {
        var info = artifactWrapInfoPrefix
        info.append(Data(jobID.utf8))
        return info
    }

    // MARK: - Canonical Encoding & Validation Helpers

    public static func sha256Data(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public static func hexEncode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func hexDecode(_ hex: String) -> Data? {
        let utf8 = Array(hex.utf8)
        guard utf8.count % 2 == 0 else { return nil }
        var out = Data()
        out.reserveCapacity(utf8.count / 2)
        func nibble(_ b: UInt8) -> UInt8? {
            switch b {
            case 48...57: return b - 48
            case 97...102: return b - 97 + 10
            case 65...70: return b - 65 + 10
            default: return nil
            }
        }
        var i = 0
        while i < utf8.count {
            guard let hi = nibble(utf8[i]), let lo = nibble(utf8[i + 1]) else { return nil }
            out.append((hi << 4) | lo)
            i += 2
        }
        return out
    }

    /// Strict 64-char lowercase hex SHA-256 validator.
    public static func isValidLowercaseHex64(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 64 else { return false }
        return bytes.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }

    /// Strict `sha256:<64 lowercase hex>` digest validator.
    public static func isValidImageDigest(_ value: String) -> Bool {
        guard value.hasPrefix("sha256:") else { return false }
        return isValidLowercaseHex64(String(value.dropFirst(7)))
    }

    /// Strict weights hash validator: accepts `sha256:<64 lowercase hex>` or bare `<64 lowercase hex>`.
    public static func isValidWeightsHash(_ value: String) -> Bool {
        isValidImageDigest(value) || isValidLowercaseHex64(value)
    }

    /// Constant-time equality for sensitive digests / MACs.
    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) {
            diff |= x ^ y
        }
        return diff == 0
    }

    /// Canonical unpadded base64url decode (rejects padding, non-canonical trailing bits, or non-alphabet bytes).
    public static func canonicalBase64URLDecode(_ part: String) -> Data? {
        guard !part.isEmpty else { return nil }
        // Reject padding or non-base64url characters explicitly.
        for b in part.utf8 {
            let valid = (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
                (b >= 48 && b <= 57) || b == 45 || b == 95
            if !valid { return nil }
        }
        var b64 = part.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem == 1 { return nil }
        if rem > 0 { b64 += String(repeating: "=", count: 4 - rem) }
        guard let decoded = Data(base64Encoded: b64), !decoded.isEmpty else { return nil }
        // Re-encode to ensure canonical form (no non-zero unused trailing bits).
        guard base64URLEncode(decoded) == part else { return nil }
        return decoded
    }

    /// Canonical unpadded base64url encode.
    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
