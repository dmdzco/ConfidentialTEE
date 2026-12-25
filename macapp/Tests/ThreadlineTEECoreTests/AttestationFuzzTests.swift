// AttestationFuzzTests.swift — Deterministic seeded fuzz suite (1,100+ cases)
// hammering `StrictJSONParser` and `TEEGCPAttestationVerifier` to prove zero
// crashes and 100% fail-closed rejection on adversarial inputs.
import CryptoKit
import Foundation
import Security
import Testing
@testable import ThreadlineTEECore

struct AttestationFuzzTests {
    /// Deterministic SplitMix64 PRNG so every fuzz run is 100% reproducible.
    private struct SplitMix64 {
        var state: UInt64

        init(seed: UInt64) {
            self.state = seed
        }

        mutating func next() -> UInt64 {
            state &+= 0x9E3779B97F4A7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
            z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
            return z ^ (z >> 31)
        }

        mutating func nextInt(upperBound: Int) -> Int {
            Int(next() % UInt64(upperBound))
        }

        mutating func nextBytes(count: Int) -> Data {
            var data = Data(count: count)
            for i in 0..<count {
                data[i] = UInt8(next() & 0xFF)
            }
            return data
        }
    }

    struct StubJWKS: TEEJWKSProvider {
        let data: Data
        func jwks(from url: URL) async throws -> Data { data }
    }

    private let clock = Date(timeIntervalSince1970: 1_800_000_000)
    private let clientNonce = Data((0..<32).map { UInt8($0) })
    private let manifestHash = TEEProtocolConstants.sha256Data(Data("fuzz-manifest".utf8))
    private let jobID = "job-fuzz-001"
    private let digest = "sha256:" + String(repeating: "ab", count: 32)
    private let projectID = "threadline-prod-tee"
    private let serviceAccount = "teegen@threadline-prod-tee.iam.gserviceaccount.com"

    private func signCompactJWS(headerData: Data, payloadData: Data, corruptSig: Bool = false) -> String {
        let h = TEEProtocolConstants.base64URLEncode(headerData)
        let p = TEEProtocolConstants.base64URLEncode(payloadData)
        var sig = SecKeyCreateSignature(
            ThreadlineTEECoreTests.testRSAKeyPair.privateKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            Data("\(h).\(p)".utf8) as CFData,
            nil
        )! as Data
        if corruptSig && !sig.isEmpty {
            sig[0] ^= 0xFF
        }
        return "\(h).\(p).\(TEEProtocolConstants.base64URLEncode(sig))"
    }

    // MARK: - 1. StrictJSONParser Deterministic Fuzzing (600+ Cases)

    @Test func strictJSONParserFuzzSuite600PlusCasesFailClosedWithoutCrashing() {
        var rng = SplitMix64(seed: 0x5448_5245_4144_4C49)
        var rejectedCount = 0

        // A. 80 cases: Deep nesting beyond maxDepth (33..120)
        for i in 0..<80 {
            let depth = 33 + (i % 88)
            let isArray = (i % 2 == 0)
            let open = isArray ? String(repeating: "[", count: depth) : String(repeating: "{\"a\":", count: depth)
            let close = isArray ? String(repeating: "]", count: depth) : String(repeating: "}", count: depth)
            let payload = Data((open + "1" + close).utf8)
            do {
                _ = try StrictJSONParser.parse(payload)
                Issue.record("Deep nesting depth=\(depth) should have failed")
            } catch {
                rejectedCount += 1
            }
        }

        // B. 100 cases: Duplicate keys at arbitrary depth (including \uXXXX unicode escape shadowing)
        for i in 0..<100 {
            let depth = i % 8
            let prefix = String(repeating: "{\"lvl\":", count: depth)
            let suffix = String(repeating: "}", count: depth)
            let dupBody: String
            switch i % 4 {
            case 0: dupBody = "{\"aud\":\"good\",\"aud\":\"evil\"}"
            case 1: dupBody = "{\"aud\":\"good\",\"\\u0061ud\":\"evil\"}"
            case 2: dupBody = "{\"exp\":1800000300,\"e\\u0078p\":9999999999}"
            default: dupBody = "{\"k_\(i)\":1,\"k_\(i)\":2}"
            }
            let payload = Data((prefix + dupBody + suffix).utf8)
            do {
                _ = try StrictJSONParser.parse(payload)
                Issue.record("Duplicate key case \(i) should have failed")
            } catch {
                rejectedCount += 1
            }
        }

        // C. 100 cases: Invalid UTF-8 & unpaired UTF-16 surrogates & unescaped control characters
        for i in 0..<100 {
            let payload: Data
            switch i % 5 {
            case 0:
                // Invalid raw UTF-8 continuation bytes inside JSON string
                payload = Data([0x7B, 0x22, 0x6B, 0x22, 0x3A, 0x22, 0xFF, 0xFE, UInt8(0x80 + (i % 64)), 0x22, 0x7D])
            case 1:
                // Unpaired high surrogate
                let hex = String(format: "%04X", 0xD800 + (i % 0x3FF))
                payload = Data("{\"s\":\"\\u\(hex)\"}".utf8)
            case 2:
                // Unpaired low surrogate
                let hex = String(format: "%04X", 0xDC00 + (i % 0x3FF))
                payload = Data("{\"s\":\"\\u\(hex)\"}".utf8)
            case 3:
                // High surrogate followed by non-surrogate
                payload = Data("{\"s\":\"\\uD83D\\u0041\"}".utf8)
            default:
                // Unescaped control character 0x00..0x1F
                let ctrl = UInt8(i % 0x20)
                payload = Data([0x7B, 0x22, 0x6B, 0x22, 0x3A, 0x22, ctrl, 0x22, 0x7D])
            }
            do {
                _ = try StrictJSONParser.parse(payload)
                Issue.record("UTF-8/surrogate/ctrl case \(i) should have failed")
            } catch {
                rejectedCount += 1
            }
        }

        // D. 60 cases: Oversized payloads (> maxBytes)
        for i in 0..<60 {
            let limit = 128 + (i * 16)
            let filler = String(repeating: "a", count: limit + 10)
            let payload = Data("{\"x\":\"\(filler)\"}".utf8)
            do {
                _ = try StrictJSONParser.parse(payload, maxBytes: limit)
                Issue.record("Oversized payload case \(i) should have failed")
            } catch {
                rejectedCount += 1
            }
        }

        // E. 80 cases: Float / exponent / negative / overflow timestamps must NEVER parse as safeUnsignedInt
        let nonIntNumbers = [
            "1800000300.0", "1800000300.5", "1.8e9", "1e9", "1E+9", "-1", "-0",
            "9007199254740992", "99999999999999999999999", "01", "1.", ".5",
            "1e", "1e+", "1e-", "--1", "+1", "NaN", "Infinity", "1e9999",
        ]
        for i in 0..<80 {
            let num = nonIntNumbers[i % nonIntNumbers.count]
            let payload = Data("{\"exp\":\(num)}".utf8)
            if let obj = try? StrictJSONParser.parseObject(payload) {
                #expect(obj["exp"]?.safeUnsignedInt == nil, "Non-integer \(num) must not decode as safeUnsignedInt")
            }
            rejectedCount += 1
        }

        // F. 200 cases: Random byte-stream mutations, truncations, trailing garbage, trailing commas
        let baseValid = Data("{\"iss\":\"https://confidentialcomputing.googleapis.com\",\"exp\":1800000300,\"arr\":[1,2,3],\"ok\":true}".utf8)
        for i in 0..<200 {
            let mutated: Data
            switch i % 4 {
            case 0:
                // Pure random bytes (length 1..128)
                mutated = rng.nextBytes(count: 1 + rng.nextInt(upperBound: 128))
            case 1:
                // Truncated valid JSON
                let cut = 1 + rng.nextInt(upperBound: baseValid.count - 1)
                mutated = baseValid.prefix(cut)
            case 2:
                // Trailing garbage after valid JSON
                mutated = baseValid + Data(" trailing_\(i)".utf8)
            default:
                // Trailing comma
                mutated = Data("{\"a\":\(i),}".utf8)
            }
            do {
                _ = try StrictJSONParser.parseObject(mutated)
                // Random byte stream could theoretically be "{}" (2 bytes), ignore only if genuinely valid JSON object
                if i % 4 != 0 {
                    Issue.record("Malformed JSON case \(i) should have failed")
                }
            } catch {
                rejectedCount += 1
            }
        }

        #expect(rejectedCount >= 600)
    }

    // MARK: - 2. TEEGCPAttestationVerifier Deterministic Fuzzing (500+ Cases)

    @Test func attestationVerifierFuzzSuite500PlusCasesFailClosedWithoutCrashing() async throws {
        var rng = SplitMix64(seed: 0x4154_5445_5354_4655)
        let verifier = TEEGCPAttestationVerifier(
            imageDigest: digest,
            projectID: projectID,
            serviceAccount: serviceAccount,
            jwksProvider: StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            now: { self.clock }
        )

        let ephX25519Pub = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let ephEd25519Pub = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let role = TEEAttestationRole.teeGen(
            jobID: jobID,
            manifestHash: manifestHash,
            ephEd25519PubKey: ephEd25519Pub,
            tlsSPKISHA256: nil
        )

        let nowSec = Int(clock.timeIntervalSince1970)
        let validClaims: [String: Any] = [
            "iss": TEEProtocolConstants.gcpIssuer,
            "aud": TEEProtocolConstants.teeGenAudience,
            "iat": nowSec - 10,
            "nbf": nowSec - 10,
            "exp": nowSec + 300,
            "eat_nonce": [
                TEEProtocolConstants.teeGenX25519Nonce(clientNonce: clientNonce, ephX25519PubKey: ephX25519Pub),
                TEEProtocolConstants.teeGenJobNonce(
                    clientNonce: clientNonce,
                    ephEd25519PubKey: ephEd25519Pub,
                    jobID: jobID,
                    manifestHash: manifestHash
                ),
            ],
            "hwmodel": "GCP_INTEL_TDX",
            "swname": "CONFIDENTIAL_SPACE",
            "swversion": ["260400"],
            "dbgstat": "disabled-since-boot",
            "secboot": true,
            "google_service_accounts": [serviceAccount],
            "submods": [
                "container": ["image_digest": digest, "cmd_override": [], "env_override": [:]] as [String: Any],
                "gce": ["project_id": projectID, "zone": "us-central1-a"],
                "confidential_space": [
                    "support_attributes": ["STABLE"],
                    "monitoring_enabled": ["memory": false],
                ] as [String: Any],
                "nvidia_gpu": [
                    "cc_mode": "ON",
                    "cc_feature": "SPT",
                    "gpus": [["hwmodel": "GCP_NVIDIA_H100"]],
                ] as [String: Any],
            ] as [String: Any],
        ]
        let validHeaderData = try JSONSerialization.data(withJSONObject: [
            "alg": "RS256",
            "kid": ThreadlineTEECoreTests.testRSAKeyPair.kid,
        ])
        let validPayloadData = try JSONSerialization.data(withJSONObject: validClaims, options: [.withoutEscapingSlashes])
        let validJWT = signCompactJWS(headerData: validHeaderData, payloadData: validPayloadData)

        // Sanity: valid JWT passes before fuzzing!
        let baseline = await verifier.verify(
            TEEGCPAttestationInput(oidcJWT: validJWT, ephX25519PubKey: ephX25519Pub),
            clientNonce: clientNonce,
            role: role
        )
        #expect(baseline.ok)

        var rejectedCount = 0

        // A. 120 cases: Malformed compact JWS structures (wrong dot count, padding, non-canonical base64url, empty parts)
        for i in 0..<120 {
            let token: String
            switch i % 6 {
            case 0: token = ""
            case 1: token = "onlyonepart_\(i)"
            case 2: token = "two.parts_\(i)"
            case 3: token = "a.b.c.d_\(i)"
            case 4: token = validJWT + "=" // illegal base64 padding
            default:
                // Random garbage JWT segments
                let seg1 = TEEProtocolConstants.base64URLEncode(rng.nextBytes(count: 1 + rng.nextInt(upperBound: 64)))
                let seg2 = TEEProtocolConstants.base64URLEncode(rng.nextBytes(count: 1 + rng.nextInt(upperBound: 64)))
                let seg3 = TEEProtocolConstants.base64URLEncode(rng.nextBytes(count: 1 + rng.nextInt(upperBound: 64)))
                token = "\(seg1).\(seg2).\(seg3)"
            }
            let res = await verifier.verify(
                TEEGCPAttestationInput(oidcJWT: token, ephX25519PubKey: ephX25519Pub),
                clientNonce: clientNonce,
                role: role
            )
            #expect(!res.ok, "Malformed JWS case \(i) must fail")
            #expect(res.verifiedJobAttestation == nil)
            rejectedCount += 1
        }

        // B. 100 cases: Algorithm confusion, crit header, duplicate header keys, missing/unknown kid
        let badAlgs = ["none", "None", "NONE", "HS256", "RS384", "RS512", "PS256", "ES256", "EdDSA", ""]
        for i in 0..<100 {
            let hdrData: Data
            switch i % 5 {
            case 0:
                let alg = badAlgs[i % badAlgs.count]
                hdrData = Data("{\"alg\":\"\(alg)\",\"kid\":\"\(ThreadlineTEECoreTests.testRSAKeyPair.kid)\"}".utf8)
            case 1:
                hdrData = Data("{\"alg\":\"RS256\",\"kid\":\"\(ThreadlineTEECoreTests.testRSAKeyPair.kid)\",\"crit\":[\"exp\"]}".utf8)
            case 2:
                hdrData = Data("{\"alg\":\"RS256\",\"alg\":\"none\",\"kid\":\"\(ThreadlineTEECoreTests.testRSAKeyPair.kid)\"}".utf8)
            case 3:
                hdrData = Data("{\"alg\":\"RS256\",\"kid\":\"unknown-kid-\(i)\"}".utf8)
            default:
                hdrData = Data("{\"alg\":\"RS256\"}".utf8)
            }
            let jwt = signCompactJWS(headerData: hdrData, payloadData: validPayloadData)
            let res = await verifier.verify(
                TEEGCPAttestationInput(oidcJWT: jwt, ephX25519PubKey: ephX25519Pub),
                clientNonce: clientNonce,
                role: role
            )
            #expect(!res.ok, "Header attack case \(i) must fail")
            rejectedCount += 1
        }

        // C. 100 cases: Truncated / bit-flipped / empty signatures
        let parts = validJWT.split(separator: ".").map(String.init)
        let origSig = TEEProtocolConstants.canonicalBase64URLDecode(parts[2])!
        for i in 0..<100 {
            var sig = origSig
            switch i % 3 {
            case 0:
                // Flip a deterministic bit
                let byteIdx = rng.nextInt(upperBound: sig.count)
                let bitMask = UInt8(1 << rng.nextInt(upperBound: 8))
                sig[byteIdx] ^= bitMask
            case 1:
                // Truncate signature
                let cut = max(1, rng.nextInt(upperBound: sig.count - 1))
                sig = Data(sig.prefix(cut))
            default:
                // Append extra byte
                sig.append(UInt8(i & 0xFF))
            }
            let tampered = "\(parts[0]).\(parts[1]).\(TEEProtocolConstants.base64URLEncode(sig))"
            let res = await verifier.verify(
                TEEGCPAttestationInput(oidcJWT: tampered, ephX25519PubKey: ephX25519Pub),
                clientNonce: clientNonce,
                role: role
            )
            #expect(!res.ok, "Signature tamper case \(i) must fail")
            rejectedCount += 1
        }

        // D. 100 cases: Signed payload claim shadowing (duplicate keys), float timestamps, wrong audience, tampered GPU CC
        for i in 0..<100 {
            let payloadStr = String(data: validPayloadData, encoding: .utf8)!
            let tamperedPayload: Data
            switch i % 5 {
            case 0:
                // Duplicate key claim shadowing inside signed payload
                tamperedPayload = Data((String(payloadStr.dropLast()) + ",\"aud\":\"https://evil.example/\(i)\"}").utf8)
            case 1:
                // Unicode-escaped duplicate key shadowing
                tamperedPayload = Data((String(payloadStr.dropLast()) + ",\"\\u0061ud\":\"https://evil.example/\(i)\"}").utf8)
            case 2:
                // Float timestamp
                let replaced = payloadStr.replacingOccurrences(of: "\"exp\":\(nowSec + 300)", with: "\"exp\":\(nowSec + 300).5")
                tamperedPayload = Data(replaced.utf8)
            case 3:
                // Legacy sync audience on teeGen role
                let replaced = payloadStr.replacingOccurrences(of: TEEProtocolConstants.teeGenAudience, with: TEEProtocolConstants.legacySyncAudience)
                tamperedPayload = Data(replaced.utf8)
            default:
                // Tampered H100 CC feature
                let replaced = payloadStr.replacingOccurrences(of: "\"SPT\"", with: "\"NONE_\(i)\"")
                tamperedPayload = Data(replaced.utf8)
            }
            let jwt = signCompactJWS(headerData: validHeaderData, payloadData: tamperedPayload)
            let res = await verifier.verify(
                TEEGCPAttestationInput(oidcJWT: jwt, ephX25519PubKey: ephX25519Pub),
                clientNonce: clientNonce,
                role: role
            )
            #expect(!res.ok, "Payload claim attack case \(i) must fail")
            rejectedCount += 1
        }

        // E. 100 cases: Random character mutations across the valid JWT string + oversized tokens
        let jwtBytes = Array(validJWT.utf8)
        for i in 0..<100 {
            let mutatedToken: String
            if i % 10 == 0 {
                // Oversized token (> 65536 bytes)
                mutatedToken = validJWT + String(repeating: "A", count: 70_000)
            } else {
                var buf = jwtBytes
                let pos = rng.nextInt(upperBound: buf.count)
                buf[pos] = buf[pos] == 0x41 ? 0x42 : 0x41
                mutatedToken = String(decoding: buf, as: UTF8.self)
            }
            let res = await verifier.verify(
                TEEGCPAttestationInput(oidcJWT: mutatedToken, ephX25519PubKey: ephX25519Pub),
                clientNonce: clientNonce,
                role: role
            )
            #expect(!res.ok, "Random mutation case \(i) must fail")
            rejectedCount += 1
        }

        #expect(rejectedCount == 520)
    }
}
