// TEEGCPAttestationVerifier.swift — Hardened Google Confidential Space OIDC verifier
// for Intel TDX + NVIDIA H100 CC (`gcp-tee-gen`) and legacy `sync/v1` with strict role separation.
//
// Critical security order of operations:
//   1. Enforce bounded token size (`<= 65536` bytes) and 3-part canonical base64url structure.
//   2. Parse ONLY the bounded compact JWT header (`<= 4096` bytes) with `StrictJSONParser`:
//      require `alg == "RS256"`, `crit == nil`, non-empty `kid`. Do NOT parse payload bytes yet!
//   3. Fetch JWKS from pinned `gcpJWKSURL` via hardened `EphemeralTransport`, build RSA `SecKey`,
//      and verify `SecKeyVerifySignature` over original ASCII `header.payload` FIRST.
//   4. ONLY AFTER RS256 signature verification succeeds, parse payload bytes with `StrictJSONParser`
//      (rejecting duplicate keys, non-integer timestamps, trailing commas, excessive depth).
//   5. Enforce issuer, role-specific audience, temporal bounds, TDX + Secure Boot + non-debug,
//      H100 GPU CC (`submods.nvidia_gpu`), ordered `eat_nonce`, container digest, no overrides,
//      exact `monitoring_enabled == {"memory": false}`, project, service account, swversion, zone.
import CryptoKit
import Foundation
import Security

/// Minimal JWKS fetcher protocol for dependency injection in tests.
public protocol TEEJWKSProvider: Sendable {
    func jwks(from url: URL) async throws -> Data
}

/// Production JWKS fetcher using `EphemeralTransport` (no cache, no cookies, no proxies, no redirects).
public struct EphemeralGoogleJWKSProvider: TEEJWKSProvider {
    public init() {}

    public func jwks(from url: URL) async throws -> Data {
        guard url == TEEProtocolConstants.gcpJWKSURL else {
            throw URLError(.badURL)
        }
        let session = EphemeralTransport.makeSession(timeoutForRequest: 20, timeoutForResource: 30)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(from: url)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              response.url == url else {
            throw URLError(.badServerResponse)
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < TEEProtocolConstants.maxJWKSBytes else {
                throw URLError(.dataLengthExceedsMaximum)
            }
            data.append(byte)
        }
        return data
    }
}

/// Strict role separation between Private Generation (`tee-gen/v1`, H100 CC required)
/// and legacy sync (`sync/v1`, TDX-only single nonce).
public enum TEEAttestationRole: Sendable, Equatable {
    case teeGen(
        jobID: String,
        manifestHash: Data,
        ephEd25519PubKey: Data,
        tlsSPKISHA256: Data?
    )
    case legacySync
    /// Key Broker v2 (Intel TDX only, NO H100 block). `eat_nonce == [challenge, identity]` where
    /// `identityDocCanonical` is the canonical `tl.broker-identity/v2` JSON bytes.
    case keyBrokerV2(identityDocCanonical: Data)
    /// Brokered batch worker (Intel TDX + H100 CC). `expectedEatNonces` are the two hex64 nonces
    /// recomputed independently by the caller from the signed release receipt.
    case brokeredWorker(expectedEatNonces: [String])

    public var expectedAudience: String {
        switch self {
        case .teeGen: return TEEProtocolConstants.teeGenAudience
        case .legacySync: return TEEProtocolConstants.legacySyncAudience
        case .keyBrokerV2: return TEEProtocolConstants.keyBrokerV2Audience
        case .brokeredWorker: return TEEProtocolConstants.batchWorkerAudience
        }
    }

    var requiresH100: Bool {
        switch self {
        case .teeGen, .brokeredWorker: return true
        case .legacySync, .keyBrokerV2: return false
        }
    }
}

/// Input evidence for `TEEGCPAttestationVerifier`.
public struct TEEGCPAttestationInput: Sendable, Equatable {
    public let oidcJWT: String
    public let ephX25519PubKey: Data
    public let attestationProvider: String?
    public let localDevFake: Bool?

    public init(
        oidcJWT: String,
        ephX25519PubKey: Data,
        attestationProvider: String? = "gcp",
        localDevFake: Bool? = nil
    ) {
        self.oidcJWT = oidcJWT
        self.ephX25519PubKey = ephX25519PubKey
        self.attestationProvider = attestationProvider
        self.localDevFake = localDevFake
    }
}

/// Verified enclave summary extracted from a verified Confidential Space JWT.
public struct VerifiedTEEEnclaveSummary: Sendable, Equatable {
    public let hwModel: String
    public let gpuHwModel: String?
    public let gpuCCMode: String?
    public let gpuCCFeature: String?
    public let secureBoot: Bool
    public let swVersion: Int?
    public let dbgStat: String
    public let zone: String?
    public let imageDigest: String
    public let projectID: String
    public let serviceAccount: String
    public let verifiedAt: Date
    public let expiresAt: Date
    /// The GCE instance the token was issued to, when it names one.
    public var instanceID: String? = nil
}

/// Opaque capability minted ONLY by `TEEGCPAttestationVerifier` upon full verification
/// of a `.teeGen` H100 CC attestation. Consumed by `DirectJobKeyRelease` so key release
/// can never pair unverified keys, JWTs, or job IDs.
public struct VerifiedTEEJobAttestation: Sendable, Equatable {
    public let jobID: String
    public let manifestHash: Data
    public let ephX25519PubKey: Data
    public let ephEd25519PubKey: Data
    public let tlsSPKISHA256: Data?
    public let oidcJWTSha256: Data
    public let imageDigest: String
    public let verifiedAt: Date
    public let expiresAt: Date
    public let summary: VerifiedTEEEnclaveSummary

    internal init(
        jobID: String,
        manifestHash: Data,
        ephX25519PubKey: Data,
        ephEd25519PubKey: Data,
        tlsSPKISHA256: Data?,
        oidcJWTSha256: Data,
        imageDigest: String,
        verifiedAt: Date,
        expiresAt: Date,
        summary: VerifiedTEEEnclaveSummary
    ) {
        self.jobID = jobID
        self.manifestHash = manifestHash
        self.ephX25519PubKey = ephX25519PubKey
        self.ephEd25519PubKey = ephEd25519PubKey
        self.tlsSPKISHA256 = tlsSPKISHA256
        self.oidcJWTSha256 = oidcJWTSha256
        self.imageDigest = imageDigest
        self.verifiedAt = verifiedAt
        self.expiresAt = expiresAt
        self.summary = summary
    }

    public func isExpired(at date: Date = Date()) -> Bool {
        date > expiresAt
    }
}

public struct TEEGCPAttestationResult: Sendable, Equatable {
    public let ok: Bool
    public let reportHash: Data
    public let measurementHex: String
    public let expiresAt: Date?
    public let failureReason: String?
    public let summary: VerifiedTEEEnclaveSummary?
    public let verifiedJobAttestation: VerifiedTEEJobAttestation?
}

/// Hardened Google Confidential Space OIDC verifier (zero external dependencies).
public struct TEEGCPAttestationVerifier: Sendable {
    public let approvedImageDigests: Set<String>
    public let projectID: String
    public let serviceAccount: String
    public let minSwVersion: Int?
    public let allowedZonePrefixes: [String]?
    private let jwksProvider: TEEJWKSProvider
    private let now: @Sendable () -> Date

    public init(
        imageDigest: String,
        projectID: String,
        serviceAccount: String,
        minSwVersion: Int? = TEEProtocolConstants.defaultMinSwVersion,
        allowedZonePrefixes: [String]? = TEEProtocolConstants.defaultAllowedZonePrefixes,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.approvedImageDigests = [imageDigest]
        self.projectID = projectID
        self.serviceAccount = serviceAccount
        self.minSwVersion = minSwVersion
        self.allowedZonePrefixes = allowedZonePrefixes
        self.jwksProvider = jwksProvider
        self.now = now
    }

    /// Pins taken directly from a verified `broker-release-v1` (broker role) or similar signed source.
    public init(
        approvedImageDigests: Set<String>,
        projectID: String,
        serviceAccount: String,
        minSwVersion: Int?,
        allowedZonePrefixes: [String]? = TEEProtocolConstants.defaultAllowedZonePrefixes,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.approvedImageDigests = approvedImageDigests
        self.projectID = projectID
        self.serviceAccount = serviceAccount
        self.minSwVersion = minSwVersion
        self.allowedZonePrefixes = allowedZonePrefixes
        self.jwksProvider = jwksProvider
        self.now = now
    }

    public init(
        policy: VerifiedReleasePolicy,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.approvedImageDigests = policy.approvedImageDigests
        self.projectID = policy.projectID
        self.serviceAccount = policy.serviceAccount
        self.minSwVersion = policy.minSwVersion
        self.allowedZonePrefixes = policy.allowedZonePrefixes
        self.jwksProvider = jwksProvider
        self.now = now
    }

    /// Full verification enforcing RS256-before-payload-parse and role-specific claims.
    public func verify(
        _ input: TEEGCPAttestationInput,
        clientNonce: Data,
        role: TEEAttestationRole
    ) async -> TEEGCPAttestationResult {
        let token = input.oidcJWT
        let reportHash = TEEProtocolConstants.sha256Data(Data(token.utf8))

        func fail(_ reason: String) -> TEEGCPAttestationResult {
            TEEGCPAttestationResult(
                ok: false,
                reportHash: reportHash,
                measurementHex: "",
                expiresAt: nil,
                failureReason: reason,
                summary: nil,
                verifiedJobAttestation: nil
            )
        }

        // 0. Validate verifier policy configuration (fail closed).
        guard !approvedImageDigests.isEmpty,
              approvedImageDigests.allSatisfy(TEEProtocolConstants.isValidImageDigest),
              !projectID.isEmpty,
              !serviceAccount.isEmpty else {
            return fail("Configure an approved GCP image digest, project, and service account first.")
        }
        if let minSwVersion, minSwVersion <= 0 {
            return fail("Invalid minimum Confidential Space OS version policy.")
        }
        if let allowedZonePrefixes,
           allowedZonePrefixes.isEmpty || allowedZonePrefixes.contains(where: \.isEmpty) {
            return fail("Invalid allowed GCE zone prefix policy.")
        }

        // 1. Validate envelope & bounds.
        guard input.localDevFake == nil,
              input.attestationProvider == nil || input.attestationProvider == "gcp" else {
            return fail("Expected production Google Confidential Space evidence.")
        }
        guard !token.isEmpty,
              token.utf8.count <= TEEProtocolConstants.maxTokenBytes,
              input.ephX25519PubKey.count == 32,
              (16...64).contains(clientNonce.count) else {
            return fail("Invalid attestation token size, nonce length, or ephemeral X25519 public key.")
        }

        if case .keyBrokerV2(let identityDoc) = role {
            guard clientNonce.count == 32, !identityDoc.isEmpty else {
                return fail("Invalid key-broker role binding parameters.")
            }
        }
        if case .brokeredWorker(let nonces) = role {
            guard clientNonce.count >= 16, nonces.count == 2,
                  nonces.allSatisfy({ $0.count == 64 }) else {
                return fail("Invalid brokered-worker role binding parameters.")
            }
        }
        if case .teeGen(let jobID, let manifestHash, let ephEd25519PubKey, let tlsSPKI) = role {
            guard !jobID.isEmpty,
                  clientNonce.count == 32,
                  manifestHash.count == 32,
                  ephEd25519PubKey.count == 32,
                  tlsSPKI == nil || tlsSPKI?.count == 32 else {
                return fail("Invalid tee-gen role binding parameters.")
            }
        }

        // 2. Split compact JWS and decode base64url canonically.
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let headerBytes = TEEProtocolConstants.canonicalBase64URLDecode(parts[0]),
              let payloadBytes = TEEProtocolConstants.canonicalBase64URLDecode(parts[1]),
              let signatureBytes = TEEProtocolConstants.canonicalBase64URLDecode(parts[2]) else {
            return fail("Malformed compact JWS structure or non-canonical base64url.")
        }

        // 3. Parse ONLY the bounded compact header BEFORE signature verification.
        //    Payload bytes are NOT parsed until RS256 signature verification succeeds!
        guard headerBytes.count <= TEEProtocolConstants.maxHeaderBytes,
              let header = try? StrictJSONParser.parseObject(
                  headerBytes,
                  maxBytes: TEEProtocolConstants.maxHeaderBytes,
                  maxDepth: 4
              ),
              header["alg"]?.stringValue == "RS256",
              header["crit"] == nil,
              let kid = header["kid"]?.stringValue, !kid.isEmpty else {
            return fail("Invalid Google attestation header.")
        }

        // 4. Fetch JWKS from pinned Google URL (never token-controlled jku/x5u/iss)
        //    and verify RS256 signature over original ASCII `header.payload` FIRST.
        let jwksData: Data
        do {
            jwksData = try await jwksProvider.jwks(from: TEEProtocolConstants.gcpJWKSURL)
        } catch {
            return fail("Could not obtain Google's attestation signing keys.")
        }

        guard jwksData.count <= TEEProtocolConstants.maxJWKSBytes,
              let jwksObj = try? StrictJSONParser.parseObject(
                  jwksData,
                  maxBytes: TEEProtocolConstants.maxJWKSBytes,
                  maxDepth: 8
              ),
              let rawKeys = jwksObj["keys"]?.arrayValue else {
            return fail("Invalid Google signing key document.")
        }

        let matchingKeys = rawKeys.compactMap { $0.objectValue }.filter { $0["kid"]?.stringValue == kid }
        guard matchingKeys.count == 1,
              let entry = matchingKeys.first,
              entry["kty"]?.stringValue == "RSA",
              entry["alg"] == nil || entry["alg"]?.stringValue == "RS256",
              entry["use"] == nil || entry["use"]?.stringValue == "sig",
              let nStr = entry["n"]?.stringValue,
              let eStr = entry["e"]?.stringValue,
              let modulus = TEEProtocolConstants.canonicalBase64URLDecode(nStr),
              let exponent = TEEProtocolConstants.canonicalBase64URLDecode(eStr),
              let rsaKey = Self.makeRSAPublicKey(modulus: modulus, exponent: exponent) else {
            return fail("Google attestation signing key is missing or invalid.")
        }

        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        guard SecKeyVerifySignature(
            rsaKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            signingInput as CFData,
            signatureBytes as CFData,
            nil
        ) else {
            return fail("Google attestation signature is invalid.")
        }

        // 5. ONLY AFTER RS256 verification succeeds, parse payload with StrictJSONParser.
        let claims: [String: StrictJSONValue]
        do {
            claims = try StrictJSONParser.parseObject(
                payloadBytes,
                maxBytes: TEEProtocolConstants.maxTokenBytes,
                maxDepth: 16
            )
        } catch {
            return fail("Invalid or ambiguous signed JWT payload JSON.")
        }

        // 6. Verify issuer, role-specific audience, and absence of fake markers.
        guard claims["iss"]?.stringValue == TEEProtocolConstants.gcpIssuer else {
            return fail("Invalid Google attestation issuer.")
        }
        guard claims["aud"]?.stringValue == role.expectedAudience else {
            return fail("Attestation audience does not match expected role.")
        }
        guard claims["x-ms-local-dev-fake"] == nil,
              claims["x-google-local-dev-fake"] == nil,
              claims["x-nvidia-local-dev-fake"] == nil,
              claims["local_dev_fake"] == nil else {
            return fail("Local development fake markers are forbidden.")
        }

        // 7. Strict exact-integer temporal claims check.
        let verifiedAt = now()
        let clock = verifiedAt.timeIntervalSince1970
        guard let expInt = claims["exp"]?.safeUnsignedInt,
              let iatInt = claims["iat"]?.safeUnsignedInt,
              let nbfInt = claims["nbf"]?.safeUnsignedInt else {
            return fail("Google attestation has missing or non-integer temporal claims.")
        }
        let exp = Double(expInt)
        let iat = Double(iatInt)
        let nbf = Double(nbfInt)
        guard exp > clock,
              nbf <= clock + TEEProtocolConstants.maxClockSkewSeconds,
              iat <= clock + TEEProtocolConstants.maxClockSkewSeconds,
              clock - iat <= TEEProtocolConstants.maxAttestationAgeSeconds,
              exp > iat,
              nbf < exp else {
            return fail("Google attestation is expired, stale, or has invalid temporal claims.")
        }

        // 8. Verify Confidential Space TDX platform claims.
        guard claims["swname"]?.stringValue == TEEProtocolConstants.expectedSwName,
              let hwModel = claims["hwmodel"]?.stringValue,
              hwModel == TEEProtocolConstants.expectedHwModel,
              let dbgStat = claims["dbgstat"]?.stringValue,
              dbgStat == TEEProtocolConstants.expectedDbgStat,
              let secureBoot = claims["secboot"]?.boolValue,
              secureBoot else {
            return fail("Requires production Confidential Space on Intel TDX with Secure Boot.")
        }

        // 9. Verify ordered `eat_nonce` binding for the role.
        switch role {
        case .legacySync:
            let expected = TEEProtocolConstants.legacySyncBindingNonce(
                nonce: clientNonce,
                publicKey: input.ephX25519PubKey
            )
            let matchesSingle = claims["eat_nonce"]?.stringValue == expected
            let matchesArray = claims["eat_nonce"]?.stringArrayValue == [expected]
            guard matchesSingle || matchesArray else {
                return fail("Attestation does not bind this request and server encryption key.")
            }

        case .keyBrokerV2(let identityDoc):
            let expectedNonces = TEEProtocolConstants.keyBrokerV2EatNonces(
                clientNonce: clientNonce,
                identityDocCanonical: identityDoc
            )
            guard claims["eat_nonce"]?.stringArrayValue == expectedNonces else {
                return fail("Attestation eat_nonce list does not match key-broker v2 challenge and identity.")
            }

        case .brokeredWorker(let expectedNonces):
            guard claims["eat_nonce"]?.stringArrayValue == expectedNonces else {
                return fail("Attestation eat_nonce list does not match brokered worker binding.")
            }

        case .teeGen(let jobID, let manifestHash, let ephEd25519PubKey, let tlsSPKI):
            var expectedNonces = [
                TEEProtocolConstants.teeGenX25519Nonce(
                    clientNonce: clientNonce,
                    ephX25519PubKey: input.ephX25519PubKey
                ),
                TEEProtocolConstants.teeGenJobNonce(
                    clientNonce: clientNonce,
                    ephEd25519PubKey: ephEd25519PubKey,
                    jobID: jobID,
                    manifestHash: manifestHash
                ),
            ]
            if let tlsSPKI {
                expectedNonces.append(
                    TEEProtocolConstants.teeGenTLSNonce(
                        clientNonce: clientNonce,
                        tlsSPKISHA256: tlsSPKI
                    )
                )
            }
            guard claims["eat_nonce"]?.stringArrayValue == expectedNonces else {
                return fail("Attestation eat_nonce list does not match ordered tee-gen job binding.")
            }
        }

        // 10. Verify submods: container, confidential_space, gce, and service account.
        guard let submods = claims["submods"]?.objectValue,
              let container = submods["container"]?.objectValue,
              let space = submods["confidential_space"]?.objectValue,
              let gce = submods["gce"]?.objectValue,
              let imageDigest = container["image_digest"]?.stringValue,
              approvedImageDigests.contains(imageDigest),
              let supportAttributes = space["support_attributes"]?.stringArrayValue,
              supportAttributes.contains("STABLE"),
              let monitoring = space["monitoring_enabled"]?.objectValue,
              monitoring.count == 1,
              monitoring["memory"]?.boolValue == false,
              gce["project_id"]?.stringValue == projectID,
              claims["google_service_accounts"]?.stringArrayValue == [serviceAccount] else {
            return fail("Workload image, project, service identity, or protection policy does not match.")
        }

        if supportAttributes.contains(where: { $0.lowercased().contains("debug") }) {
            return fail("Debug Confidential Space images are forbidden.")
        }

        if let cmdOverride = container["cmd_override"] {
            guard cmdOverride.stringArrayValue == [] else {
                return fail("Workload command overrides are forbidden.")
            }
        }
        if let envOverride = container["env_override"] {
            guard let envDict = envOverride.objectValue, envDict.isEmpty else {
                return fail("Workload environment overrides are forbidden.")
            }
        }

        let swVersion = Self.parseSwVersion(claims["swversion"])
        if let minSwVersion {
            guard let swVersion, swVersion >= minSwVersion else {
                return fail("Confidential Space OS version is missing or below minimum (\(minSwVersion)).")
            }
        }

        let zone = gce["zone"]?.stringValue
        if let allowedZonePrefixes {
            guard let zone, !zone.isEmpty,
                  allowedZonePrefixes.contains(where: { prefix in
                      zone.hasPrefix(prefix) && (!prefix.hasSuffix("-") || zone.count > prefix.count)
                  }) else {
                return fail("Workload GCE zone is missing or outside allowed zone prefixes.")
            }
        }

        // 11. For `.teeGen` role, enforce NVIDIA H100 GPU Confidential Computing claims.
        var gpuHwModel: String?
        var gpuCCMode: String?
        var gpuCCFeature: String?
        if role.requiresH100 {
            guard let nvidiaGPU = submods["nvidia_gpu"]?.objectValue,
                  let ccMode = nvidiaGPU["cc_mode"]?.stringValue,
                  ccMode == TEEProtocolConstants.expectedGPUCCMode,
                  let ccFeature = nvidiaGPU["cc_feature"]?.stringValue,
                  ccFeature == TEEProtocolConstants.expectedGPUCCFeature,
                  let gpus = nvidiaGPU["gpus"]?.arrayValue,
                  gpus.count == 1,
                  let gpu0 = gpus[0].objectValue,
                  let model = gpu0["hwmodel"]?.stringValue,
                  model == TEEProtocolConstants.expectedGPUHwModel else {
                return fail("Requires NVIDIA H100 Confidential Computing (cc_mode=ON, cc_feature=SPT, 1x GCP_NVIDIA_H100).")
            }
            gpuHwModel = model
            gpuCCMode = ccMode
            gpuCCFeature = ccFeature
        }

        let expiresAt = Date(timeIntervalSince1970: min(exp, iat + TEEProtocolConstants.maxAttestationAgeSeconds))
        let summary = VerifiedTEEEnclaveSummary(
            hwModel: hwModel,
            gpuHwModel: gpuHwModel,
            gpuCCMode: gpuCCMode,
            gpuCCFeature: gpuCCFeature,
            secureBoot: secureBoot,
            swVersion: swVersion,
            dbgStat: dbgStat,
            zone: zone,
            imageDigest: imageDigest,
            projectID: projectID,
            serviceAccount: serviceAccount,
            verifiedAt: verifiedAt,
            expiresAt: expiresAt,
            instanceID: gce["instance_id"]?.stringValue
        )

        let jobCapability: VerifiedTEEJobAttestation?
        if case .teeGen(let jobID, let manifestHash, let ephEd25519PubKey, let tlsSPKI) = role {
            jobCapability = VerifiedTEEJobAttestation(
                jobID: jobID,
                manifestHash: manifestHash,
                ephX25519PubKey: input.ephX25519PubKey,
                ephEd25519PubKey: ephEd25519PubKey,
                tlsSPKISHA256: tlsSPKI,
                oidcJWTSha256: reportHash,
                imageDigest: imageDigest,
                verifiedAt: verifiedAt,
                expiresAt: expiresAt,
                summary: summary
            )
        } else {
            jobCapability = nil
        }

        return TEEGCPAttestationResult(
            ok: true,
            reportHash: reportHash,
            measurementHex: String(imageDigest.dropFirst(7)),
            expiresAt: expiresAt,
            failureReason: nil,
            summary: summary,
            verifiedJobAttestation: jobCapability
        )
    }

    // MARK: - Helpers

    private static func parseSwVersion(_ value: StrictJSONValue?) -> Int? {
        guard let arr = value?.arrayValue, let first = arr.first else { return nil }
        switch first {
        case .string(let text):
            guard !text.isEmpty,
                  text.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else {
                return nil
            }
            return Int(text)
        case .int(let n):
            guard n >= 0, n <= Int64(Int.max) else { return nil }
            return Int(n)
        default:
            return nil
        }
    }

    /// Constructs a PKCS#1 RSAPublicKey `SecKey` from raw big-endian modulus `n` and exponent `e`.
    /// Self-contained ASN.1 DER encoder with zero external target dependencies.
    public static func makeRSAPublicKey(modulus: Data, exponent: Data) -> SecKey? {
        guard modulus.count >= 256, !exponent.isEmpty else { return nil }
        func derInteger(_ raw: Data) -> Data {
            var bytes = raw
            while bytes.count > 1 && bytes.first == 0x00 {
                bytes.removeFirst()
            }
            if let first = bytes.first, (first & 0x80) != 0 {
                bytes.insert(0x00, at: 0)
            }
            return derTLV(tag: 0x02, value: bytes)
        }
        func derTLV(tag: UInt8, value: Data) -> Data {
            var out = Data([tag])
            let len = value.count
            if len < 0x80 {
                out.append(UInt8(len))
            } else if len < 0x100 {
                out.append(0x81)
                out.append(UInt8(len))
            } else {
                out.append(0x82)
                out.append(UInt8((len >> 8) & 0xFF))
                out.append(UInt8(len & 0xFF))
            }
            out.append(value)
            return out
        }
        let body = derInteger(modulus) + derInteger(exponent)
        let pkcs1 = derTLV(tag: 0x30, value: body)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: modulus.count * 8,
        ]
        return SecKeyCreateWithData(pkcs1 as CFData, attrs as CFDictionary, nil)
    }
}
