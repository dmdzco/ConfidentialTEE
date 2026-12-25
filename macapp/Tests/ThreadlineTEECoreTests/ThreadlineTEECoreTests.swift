// ThreadlineTEECoreTests.swift — Comprehensive security perimeter test suite for ThreadlineTEECore.
import CryptoKit
import Foundation
import Security
import SQLite3
import Testing
@testable import ThreadlineTEECore

struct ThreadlineTEECoreTests {
    // MARK: - Deterministic Test Key Material

    static let testRSAKeyPair: (privateKey: SecKey, jwks: Data, kid: String) = {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        let priv = SecKeyCreateRandomKey(attrs as CFDictionary, &error)!
        let pub = SecKeyCopyPublicKey(priv)!
        let pkcs1 = SecKeyCopyExternalRepresentation(pub, &error)! as Data
        let (n, e) = extractRSAModulusAndExponent(pkcs1: pkcs1)
        let kid = "test-gcp-cs-kid-1"
        let jwksObj: [String: Any] = [
            "keys": [[
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": kid,
                "n": TEEProtocolConstants.base64URLEncode(n),
                "e": TEEProtocolConstants.base64URLEncode(e),
            ]],
        ]
        let jwksData = try! JSONSerialization.data(withJSONObject: jwksObj)
        return (priv, jwksData, kid)
    }()

    /// Minimal ASN.1 DER parser for PKCS#1 RSAPublicKey `SEQUENCE { INTEGER n, INTEGER e }`.
    private static func extractRSAModulusAndExponent(pkcs1: Data) -> (Data, Data) {
        let bytes = Array(pkcs1)
        var i = 0
        func readLen() -> Int {
            let b = bytes[i]; i += 1
            if b < 0x80 { return Int(b) }
            let count = Int(b & 0x7F)
            var len = 0
            for _ in 0..<count {
                len = (len << 8) | Int(bytes[i]); i += 1
            }
            return len
        }
        precondition(bytes[i] == 0x30); i += 1
        _ = readLen()
        func readInt() -> Data {
            precondition(bytes[i] == 0x02); i += 1
            let len = readLen()
            var d = Data(bytes[i..<(i + len)])
            i += len
            if d.first == 0x00 && d.count > 1 { d.removeFirst() }
            return d
        }
        return (readInt(), readInt())
    }

    struct StubJWKS: TEEJWKSProvider {
        let data: Data
        func jwks(from url: URL) async throws -> Data { data }
    }

    let clock = Date(timeIntervalSince1970: 1_800_000_000)
    let clientNonce = Data(0..<32)
    let manifestHash = TEEProtocolConstants.sha256Data(Data("input-manifest-v1".utf8))
    let jobID = "job-2026-12-03-001"
    let tenantID = "tenant-alice"
    let digest = "sha256:" + String(repeating: "ab", count: 32)
    let weightsHash = String(repeating: "cd", count: 32)
    let projectID = "threadline-prod-tee"
    let serviceAccount = "teegen@threadline-prod-tee.iam.gserviceaccount.com"

    func signJWT(header: [String: Any]? = nil, payloadData: Data, corruptSignature: Bool = false) throws -> String {
        let hdr = header ?? ["alg": "RS256", "kid": Self.testRSAKeyPair.kid]
        let h = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: hdr))
        let p = TEEProtocolConstants.base64URLEncode(payloadData)
        var sig = SecKeyCreateSignature(
            Self.testRSAKeyPair.privateKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            Data("\(h).\(p)".utf8) as CFData,
            nil
        )! as Data
        if corruptSignature { sig[0] ^= 0xFF }
        return "\(h).\(p).\(TEEProtocolConstants.base64URLEncode(sig))"
    }

    func validTeeGenClaims(
        ephX25519Pub: Data,
        ephEd25519Pub: Data,
        tlsSPKI: Data? = nil,
        overrideAudience: String? = nil
    ) -> [String: Any] {
        let nowSec = Int(clock.timeIntervalSince1970)
        var nonces = [
            TEEProtocolConstants.teeGenX25519Nonce(clientNonce: clientNonce, ephX25519PubKey: ephX25519Pub),
            TEEProtocolConstants.teeGenJobNonce(
                clientNonce: clientNonce,
                ephEd25519PubKey: ephEd25519Pub,
                jobID: jobID,
                manifestHash: manifestHash
            ),
        ]
        if let tlsSPKI {
            nonces.append(TEEProtocolConstants.teeGenTLSNonce(clientNonce: clientNonce, tlsSPKISHA256: tlsSPKI))
        }
        return [
            "iss": TEEProtocolConstants.gcpIssuer,
            "aud": overrideAudience ?? TEEProtocolConstants.teeGenAudience,
            "iat": nowSec - 10,
            "nbf": nowSec - 10,
            "exp": nowSec + 300,
            "eat_nonce": nonces,
            "hwmodel": "GCP_INTEL_TDX",
            "swname": "CONFIDENTIAL_SPACE",
            "swversion": ["260400"],
            "dbgstat": "disabled-since-boot",
            "secboot": true,
            "google_service_accounts": [serviceAccount],
            "submods": [
                "container": [
                    "image_digest": digest,
                    "cmd_override": [],
                    "env_override": [:],
                ] as [String: Any],
                "gce": [
                    "project_id": projectID,
                    "zone": "us-central1-a",
                ],
                "confidential_space": [
                    "support_attributes": ["STABLE"],
                    "monitoring_enabled": ["memory": false],
                ] as [String: Any],
                "nvidia_gpu": [
                    "cc_mode": "ON",
                    "cc_feature": "SPT",
                    "gpus": [
                        ["hwmodel": "GCP_NVIDIA_H100"],
                    ],
                ] as [String: Any],
            ] as [String: Any],
        ]
    }

    func makeVerifier() -> TEEGCPAttestationVerifier {
        TEEGCPAttestationVerifier(
            imageDigest: digest,
            projectID: projectID,
            serviceAccount: serviceAccount,
            jwksProvider: StubJWKS(data: Self.testRSAKeyPair.jwks),
            now: { clock }
        )
    }

    // MARK: - 1. RS256-Before-Parse Verification

    @Test func rs256SignatureVerifiedBeforePayloadJSONIsParsed() async throws {
        let ephX = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let ephEd = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        // Hostile non-JSON garbage payload (would fail StrictJSONParser immediately if parsed first).
        let garbagePayload = Data("{{{NOT_VALID_JSON_AT_ALL!!!\0\u{01}".utf8)
        let forgedJWT = try signJWT(payloadData: garbagePayload, corruptSignature: true)
        let input = TEEGCPAttestationInput(oidcJWT: forgedJWT, ephX25519PubKey: ephX)
        let role = TEEAttestationRole.teeGen(
            jobID: jobID,
            manifestHash: manifestHash,
            ephEd25519PubKey: ephEd,
            tlsSPKISHA256: nil
        )
        let result = await makeVerifier().verify(input, clientNonce: clientNonce, role: role)
        #expect(!result.ok)
        #expect(result.failureReason == "Google attestation signature is invalid.")

        // Same garbage payload WITH a valid signature now fails at payload parsing stage.
        let signedGarbageJWT = try signJWT(payloadData: garbagePayload, corruptSignature: false)
        let result2 = await makeVerifier().verify(
            TEEGCPAttestationInput(oidcJWT: signedGarbageJWT, ephX25519PubKey: ephX),
            clientNonce: clientNonce,
            role: role
        )
        #expect(!result2.ok)
        #expect(result2.failureReason == "Invalid or ambiguous signed JWT payload JSON.")
    }

    @Test func headerRejectsCritNonRS256AndOversizedHeader() async throws {
        let ephX = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let ephEd = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let payload = try JSONSerialization.data(withJSONObject: validTeeGenClaims(ephX25519Pub: ephX, ephEd25519Pub: ephEd))
        let role = TEEAttestationRole.teeGen(jobID: jobID, manifestHash: manifestHash, ephEd25519PubKey: ephEd, tlsSPKISHA256: nil)

        for badHeader in [
            ["alg": "none", "kid": Self.testRSAKeyPair.kid],
            ["alg": "RS256", "kid": Self.testRSAKeyPair.kid, "crit": ["exp"]],
            ["alg": "RS256", "kid": ""],
            ["alg": "RS256", "kid": Self.testRSAKeyPair.kid, "pad": String(repeating: "x", count: 5000)],
        ] as [[String: Any]] {
            let jwt = try signJWT(header: badHeader, payloadData: payload)
            let res = await makeVerifier().verify(
                TEEGCPAttestationInput(oidcJWT: jwt, ephX25519PubKey: ephX),
                clientNonce: clientNonce,
                role: role
            )
            #expect(!res.ok)
        }
    }

    // MARK: - 2. Strict JSON Duplicate-Key & Type Rejection

    @Test func strictJSONRejectsDuplicatesEscapedDuplicatesTrailingCommasAndDepthBombs() throws {
        // Duplicate key (direct)
        #expect(throws: StrictJSONError.duplicateKey("a")) {
            _ = try StrictJSONParser.parse(Data(#"{"a":1,"a":2}"#.utf8))
        }
        // Duplicate key via \uXXXX escape
        #expect(throws: StrictJSONError.duplicateKey("aud")) {
            _ = try StrictJSONParser.parse(Data(#"{"\u0061ud":"x","aud":"y"}"#.utf8))
        }
        // Nested duplicate key
        #expect(throws: StrictJSONError.duplicateKey("k")) {
            _ = try StrictJSONParser.parse(Data(#"{"outer":{"k":true,"k":false}}"#.utf8))
        }
        // Trailing comma
        #expect(throws: StrictJSONError.self) {
            _ = try StrictJSONParser.parse(Data(#"{"a":1,}"#.utf8))
        }
        // Depth bomb
        let deep = String(repeating: "[", count: 40) + String(repeating: "]", count: 40)
        #expect(throws: StrictJSONError.depthLimitExceeded(maxDepth: 32)) {
            _ = try StrictJSONParser.parse(Data(deep.utf8))
        }
        // Size limit
        #expect(throws: StrictJSONError.inputTooLarge(maxBytes: 16)) {
            _ = try StrictJSONParser.parse(Data(String(repeating: " ", count: 20).utf8), maxBytes: 16)
        }
        // Float vs Int distinction
        let parsed = try StrictJSONParser.parseObject(Data(#"{"i":1800000300,"f":1800000300.0}"#.utf8))
        #expect(parsed["i"]?.safeUnsignedInt == 1_800_000_300)
        #expect(parsed["f"]?.safeUnsignedInt == nil)

        // Canonical sorted compact JSON
        let canonical = CanonicalJSON.encode(.object([
            "z": .int(1),
            "a": .null,
            "m": .string("hello"),
        ]))
        #expect(String(data: canonical, encoding: .utf8) == #"{"a":null,"m":"hello","z":1}"#)
    }

    // MARK: - 3. H100 GPU CC Attestation Positive & Negative Claims

    @Test func h100GPUCCPositiveWith2And3OrderedNonces() async throws {
        let ephX = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let ephEd = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let tlsSPKI = TEEProtocolConstants.sha256Data(Data("leaf-spki-der".utf8))

        // 2-nonce (no TLS SPKI)
        let payload2 = try JSONSerialization.data(withJSONObject: validTeeGenClaims(ephX25519Pub: ephX, ephEd25519Pub: ephEd))
        let jwt2 = try signJWT(payloadData: payload2)
        let res2 = await makeVerifier().verify(
            TEEGCPAttestationInput(oidcJWT: jwt2, ephX25519PubKey: ephX),
            clientNonce: clientNonce,
            role: .teeGen(jobID: jobID, manifestHash: manifestHash, ephEd25519PubKey: ephEd, tlsSPKISHA256: nil)
        )
        #expect(res2.ok)
        let cap2 = try #require(res2.verifiedJobAttestation)
        #expect(cap2.jobID == jobID)
        #expect(cap2.summary.gpuHwModel == "GCP_NVIDIA_H100")
        #expect(cap2.summary.gpuCCMode == "ON")
        #expect(cap2.summary.gpuCCFeature == "SPT")

        // 3-nonce (with TLS SPKI pin)
        let payload3 = try JSONSerialization.data(
            withJSONObject: validTeeGenClaims(ephX25519Pub: ephX, ephEd25519Pub: ephEd, tlsSPKI: tlsSPKI)
        )
        let jwt3 = try signJWT(payloadData: payload3)
        let res3 = await makeVerifier().verify(
            TEEGCPAttestationInput(oidcJWT: jwt3, ephX25519PubKey: ephX),
            clientNonce: clientNonce,
            role: .teeGen(jobID: jobID, manifestHash: manifestHash, ephEd25519PubKey: ephEd, tlsSPKISHA256: tlsSPKI)
        )
        #expect(res3.ok)
        #expect(res3.verifiedJobAttestation?.tlsSPKISHA256 == tlsSPKI)
    }

    @Test func h100GPUCCNegativeClaimsAndRoleConfusionFailClosed() async throws {
        let ephX = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let ephEd = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let role = TEEAttestationRole.teeGen(jobID: jobID, manifestHash: manifestHash, ephEd25519PubKey: ephEd, tlsSPKISHA256: nil)

        func mutate(_ edit: (inout [String: Any]) -> Void) async throws -> TEEGCPAttestationResult {
            var c = validTeeGenClaims(ephX25519Pub: ephX, ephEd25519Pub: ephEd)
            edit(&c)
            let jwt = try signJWT(payloadData: try JSONSerialization.data(withJSONObject: c))
            return await makeVerifier().verify(
                TEEGCPAttestationInput(oidcJWT: jwt, ephX25519PubKey: ephX),
                clientNonce: clientNonce,
                role: role
            )
        }

        // Missing nvidia_gpu submod
        #expect(!(try await mutate { var s = $0["submods"] as! [String: Any]; s.removeValue(forKey: "nvidia_gpu"); $0["submods"] = s }).ok)
        // cc_mode != ON
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var g = s["nvidia_gpu"] as! [String: Any]; g["cc_mode"] = "OFF"; s["nvidia_gpu"] = g; $0["submods"] = s
        }).ok)
        // cc_feature != SPT
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var g = s["nvidia_gpu"] as! [String: Any]; g["cc_feature"] = "PPCIE"; s["nvidia_gpu"] = g; $0["submods"] = s
        }).ok)
        // Wrong GPU hwmodel
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var g = s["nvidia_gpu"] as! [String: Any]; g["gpus"] = [["hwmodel": "GCP_NVIDIA_L4"]]; s["nvidia_gpu"] = g; $0["submods"] = s
        }).ok)
        // Multiple GPUs (gpus.count != 1)
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var g = s["nvidia_gpu"] as! [String: Any]
            g["gpus"] = [["hwmodel": "GCP_NVIDIA_H100"], ["hwmodel": "GCP_NVIDIA_H100"]]
            s["nvidia_gpu"] = g; $0["submods"] = s
        }).ok)
        // Case-insensitive DEBUG in support_attributes
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var cs = s["confidential_space"] as! [String: Any]
            cs["support_attributes"] = ["STABLE", "DeBuG"]
            s["confidential_space"] = cs; $0["submods"] = s
        }).ok)
        // Extra key in monitoring_enabled
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var cs = s["confidential_space"] as! [String: Any]
            cs["monitoring_enabled"] = ["memory": false, "cpu": false]
            s["confidential_space"] = cs; $0["submods"] = s
        }).ok)
        // Non-empty cmd_override / env_override
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var ct = s["container"] as! [String: Any]; ct["cmd_override"] = ["/bin/sh"]; s["container"] = ct; $0["submods"] = s
        }).ok)
        #expect(!(try await mutate {
            var s = $0["submods"] as! [String: Any]
            var ct = s["container"] as! [String: Any]; ct["env_override"] = ["DEBUG": "1"]; s["container"] = ct; $0["submods"] = s
        }).ok)
        // Role confusion: legacy sync audience rejected for tee-gen role
        #expect(!(try await mutate { $0["aud"] = TEEProtocolConstants.legacySyncAudience }).ok)
        // Reordered eat_nonce list rejected
        #expect(!(try await mutate {
            let arr = $0["eat_nonce"] as! [String]
            $0["eat_nonce"] = Array(arr.reversed())
        }).ok)
    }

    // MARK: - 4. Signed Release Policy + Offline Rekor Inclusion Verifier

    @Test func signedReleasePolicyEnforcesThresholdAndAntiRollback() throws {
        let rootPriv1 = Curve25519.Signing.PrivateKey()
        let rootPriv2 = Curve25519.Signing.PrivateKey()
        let rootsJSON = CanonicalJSON.encode(.object([
            "min_policy_version": .int(2),
            "root_keys": .array([
                .object(["ed25519_pubkey_b64": .string(rootPriv1.publicKey.rawRepresentation.base64EncodedString()), "key_id": .string("root-1")]),
                .object(["ed25519_pubkey_b64": .string(rootPriv2.publicKey.rawRepresentation.base64EncodedString()), "key_id": .string("root-2")]),
            ]),
            "schema_version": .int(1),
            "signature_threshold": .int(2),
        ]))
        let anchor = try CompiledRootTrustAnchor.parse(jsonData: rootsJSON)
        let store = InMemoryTEEKeyStore()
        let verifier = ReleaseTrustPolicyVerifier(trustAnchor: anchor, keyStore: store, now: { clock })

        func makeEnvelope(version: Int64, expiresOffset: Int64 = 3600, signers: [(String, Curve25519.Signing.PrivateKey)]) throws -> SignedReleasePolicyEnvelope {
            let nowSec = Int64(clock.timeIntervalSince1970)
            let payload = CanonicalJSON.encode(.object([
                "allowed_image_digests": .array([.string(digest)]),
                "allowed_weights_hashes": .array([.string(weightsHash)]),
                "allowed_zone_prefixes": .array([.string("us-")]),
                "expires_at": .int(nowSec + expiresOffset),
                "issued_at": .int(nowSec - 60),
                "min_swversion": .int(260400),
                "policy_version": .int(version),
                "project_id": .string(projectID),
                "service_account": .string(serviceAccount),
            ]))
            let sigs = try signers.map { (id, key) in
                SignedReleasePolicyEnvelope.SignatureEntry(keyID: id, signature: try key.signature(for: payload))
            }
            return SignedReleasePolicyEnvelope(canonicalPayload: payload, signatures: sigs)
        }

        // Single signature fails threshold 2 (duplicate key_id also rejected)
        let oneSig = try makeEnvelope(version: 3, signers: [("root-1", rootPriv1), ("root-1", rootPriv1)])
        #expect(throws: ReleasePolicyError.thresholdNotMet(valid: 1, required: 2)) {
            _ = try verifier.verifyAndAccept(oneSig)
        }

        // Version 1 below compiled min_policy_version (2) rejected
        let belowCompiled = try makeEnvelope(version: 1, signers: [("root-1", rootPriv1), ("root-2", rootPriv2)])
        #expect(throws: ReleasePolicyError.policyVersionRollback(found: 1, minimumRequired: 2)) {
            _ = try verifier.verifyAndAccept(belowCompiled)
        }

        // Version 3 accepted and advances persisted floor to 3
        let v3 = try makeEnvelope(version: 3, signers: [("root-1", rootPriv1), ("root-2", rootPriv2)])
        let verified = try verifier.verifyAndAccept(v3)
        #expect(verified.policyVersion == 3)
        #expect(verified.isImageApproved(digest))
        #expect(verified.isWeightsHashApproved(weightsHash))

        // Rollback to version 2 rejected after version 3 accepted
        let v2Rollback = try makeEnvelope(version: 2, signers: [("root-1", rootPriv1), ("root-2", rootPriv2)])
        #expect(throws: ReleasePolicyError.policyVersionRollback(found: 2, minimumRequired: 3)) {
            _ = try verifier.verifyAndAccept(v2Rollback)
        }

        // Expired policy rejected
        let expired = try makeEnvelope(version: 4, expiresOffset: -10, signers: [("root-1", rootPriv1), ("root-2", rootPriv2)])
        #expect(throws: ReleasePolicyError.policyExpired) {
            _ = try verifier.verifyAndAccept(expired)
        }
    }

    @Test func offlineRekorInclusionProofVerifiesMerklePathAndRejectsTampering() throws {
        // Build a 3-leaf RFC 6962 Merkle tree:
        //         root = H(0x01 || H(0x01 || L0 || L1) || L2)
        let subjectHex = String(repeating: "ab", count: 32)
        func hashedRekord(_ hex: String, kind: String = "hashedrekord", alg: String = "sha256") -> Data {
            Data("{\"apiVersion\":\"0.0.1\",\"kind\":\"\(kind)\",\"spec\":{\"data\":{\"hash\":{\"algorithm\":\"\(alg)\",\"value\":\"\(hex)\"}}}}".utf8)
        }
        let e0 = hashedRekord(String(repeating: "00", count: 32))
        let e1 = hashedRekord(subjectHex)
        let e2 = hashedRekord(String(repeating: "22", count: 32))
        let l0 = RekorInclusionVerifier.rfc6962LeafHash(e0)
        let l1 = RekorInclusionVerifier.rfc6962LeafHash(e1)
        let l2 = RekorInclusionVerifier.rfc6962LeafHash(e2)
        let h01 = RekorInclusionVerifier.rfc6962NodeHash(left: l0, right: l1)
        let root = RekorInclusionVerifier.rfc6962NodeHash(left: h01, right: l2)

        // Sign checkpoint with P-256 (matching Rekor's ECDSA P-256 log key)
        let rekorPriv = P256.Signing.PrivateKey()
        let logIDHex = TEEProtocolConstants.sha256Hex(rekorPriv.publicKey.x963Representation)
        let origin = "rekor.sigstore.dev - 120596"
        let checkpointBody = "\(origin)\n3\n\(root.base64EncodedString())\n"
        let sigDER = try rekorPriv.signature(for: Data(checkpointBody.utf8)).derRepresentation

        let logKey = CompiledRootTrustAnchor.RekorLogKey(
            logIDHex: logIDHex,
            origin: origin,
            publicKeyBytes: rekorPriv.publicKey.x963Representation,
            algorithm: .ecdsaP256SHA256
        )
        let verifier = RekorInclusionVerifier(rekorLogs: [logKey])

        // Audit path for leaf index 1 in tree size 3 is [l0, l2]
        let validBundle = RekorInclusionBundle(
            logIDHex: logIDHex,
            logIndex: 1,
            treeSize: 3,
            entryBytes: e1,
            inclusionProofHashes: [l0, l2],
            checkpointBody: checkpointBody,
            checkpointSignature: sigDER
        )
        let verified = try verifier.verify(validBundle, expectedSHA256Hex: subjectHex.uppercased())
        #expect(verified.logIndex == 1)
        #expect(verified.treeSize == 3)
        #expect(verified.checkpointRootHex == TEEProtocolConstants.hexEncode(root))

        // Tampered audit path fails with merkleRootMismatch
        var badSibling = l2
        badSibling[0] ^= 0x01
        let tamperedProof = RekorInclusionBundle(
            logIDHex: logIDHex,
            logIndex: 1,
            treeSize: 3,
            entryBytes: e1,
            inclusionProofHashes: [l0, badSibling],
            checkpointBody: checkpointBody,
            checkpointSignature: sigDER
        )
        #expect(throws: RekorVerificationError.merkleRootMismatch) {
            _ = try verifier.verify(tamperedProof, expectedSHA256Hex: subjectHex)
        }

        // Forged checkpoint signature fails with invalidCheckpointSignature
        var badSig = sigDER
        badSig[badSig.count - 1] ^= 0xFF
        let forgedCheckpoint = RekorInclusionBundle(
            logIDHex: logIDHex,
            logIndex: 1,
            treeSize: 3,
            entryBytes: e1,
            inclusionProofHashes: [l0, l2],
            checkpointBody: checkpointBody,
            checkpointSignature: badSig
        )
        #expect(throws: RekorVerificationError.invalidCheckpointSignature) {
            _ = try verifier.verify(forgedCheckpoint, expectedSHA256Hex: subjectHex)
        }

        // Wrong subject digest fails with entryDigestMismatch
        #expect(throws: RekorVerificationError.entryDigestMismatch) {
            _ = try verifier.verify(validBundle, expectedSHA256Hex: String(repeating: "ff", count: 32))
        }
        // Prefixed form ("sha256:<hex>") is not an exact hash.value match.
        #expect(throws: RekorVerificationError.entryDigestMismatch) {
            _ = try verifier.verify(validBundle, expectedSHA256Hex: "sha256:" + subjectHex)
        }

        // Substring smuggling: hex appears elsewhere in a hashedrekord entry but hash.value differs.
        let smuggled = Data("{\"apiVersion\":\"0.0.1\",\"kind\":\"hashedrekord\",\"spec\":{\"data\":{\"hash\":{\"algorithm\":\"sha256\",\"value\":\"\(String(repeating: "11", count: 32))\"},\"image_digest\":\"sha256:\(subjectHex)\"}}}".utf8)
        #expect(throws: RekorVerificationError.entryDigestMismatch) {
            try RekorInclusionVerifier.requireHashedRekordSubject(smuggled, expectedSHA256Hex: subjectHex)
        }
        // Non-JSON blob containing the hex.
        #expect(throws: RekorVerificationError.entryNotHashedRekord) {
            try RekorInclusionVerifier.requireHashedRekordSubject(Data("junk \(subjectHex) junk".utf8), expectedSHA256Hex: subjectHex)
        }
        // Wrong kind / wrong algorithm.
        #expect(throws: RekorVerificationError.entryNotHashedRekord) {
            try RekorInclusionVerifier.requireHashedRekordSubject(hashedRekord(subjectHex, kind: "intoto"), expectedSHA256Hex: subjectHex)
        }
        #expect(throws: RekorVerificationError.entryDigestMismatch) {
            try RekorInclusionVerifier.requireHashedRekordSubject(hashedRekord(subjectHex, alg: "sha512"), expectedSHA256Hex: subjectHex)
        }
        // Base64-wrapped Rekor body is accepted.
        try RekorInclusionVerifier.requireHashedRekordSubject(
            Data(hashedRekord(subjectHex).base64EncodedString().utf8), expectedSHA256Hex: subjectHex)
    }

    // MARK: - 5. TLS SPKI Pinning & Ephemeral Transport

    @Test func tlsSPKIPinningMatchesExactKeyAndRejectsMismatch() throws {
        let rsaPub = SecKeyCopyPublicKey(Self.testRSAKeyPair.privateKey)!
        let pin = try #require(TLSSPKIPinningDelegate.spkiSHA256(for: rsaPub))
        #expect(pin.count == 32)

        let goodDelegate = TLSSPKIPinningDelegate(pinnedSPKISHA256s: [pin], pinnedHost: "tee.byblio.ai")
        #expect(goodDelegate.matchesPin(publicKey: rsaPub))

        // Different pin fails closed
        let wrongPin = TEEProtocolConstants.sha256Data(Data("other-spki".utf8))
        let wrongDelegate = TLSSPKIPinningDelegate(pinnedSPKISHA256s: [wrongPin], pinnedHost: "tee.byblio.ai")
        #expect(!wrongDelegate.matchesPin(publicKey: rsaPub))

        // Empty pin set fails closed
        let emptyDelegate = TLSSPKIPinningDelegate(pinnedSPKISHA256s: [], pinnedHost: "tee.byblio.ai")
        #expect(!emptyDelegate.matchesPin(publicKey: rsaPub))
    }

    @Test func ephemeralSessionDisablesCachingCookiesProxiesAndEnforcesTLS12() {
        let cfg = EphemeralTransport.makeConfiguration()
        #expect(cfg.urlCache == nil)
        #expect(cfg.httpCookieStorage == nil)
        #expect(cfg.httpShouldSetCookies == false)
        #expect(cfg.urlCredentialStorage == nil)
        #expect((cfg.connectionProxyDictionary ?? [:]).isEmpty)
        #expect(cfg.tlsMinimumSupportedProtocolVersion == .TLSv12)
        #expect(cfg.requestCachePolicy == .reloadIgnoringLocalAndRemoteCacheData)
    }

    // MARK: - 6. Direct HPKE Key Release + Output Artifact Round-Trip + Local Graph v2 + Anti-Rollback

    @Test func directJobKeyReleaseAndOutputArtifactRoundTripWithAntiRollback() async throws {
        // Setup enclave ephemeral keys & verify H100 CC attestation
        let enclaveXPriv = Curve25519.KeyAgreement.PrivateKey()
        let enclaveEdPriv = Curve25519.Signing.PrivateKey()
        let claims = validTeeGenClaims(
            ephX25519Pub: enclaveXPriv.publicKey.rawRepresentation,
            ephEd25519Pub: enclaveEdPriv.publicKey.rawRepresentation
        )
        let jwt = try signJWT(payloadData: try JSONSerialization.data(withJSONObject: claims))
        let attRes = await makeVerifier().verify(
            TEEGCPAttestationInput(oidcJWT: jwt, ephX25519PubKey: enclaveXPriv.publicKey.rawRepresentation),
            clientNonce: clientNonce,
            role: .teeGen(
                jobID: jobID,
                manifestHash: manifestHash,
                ephEd25519PubKey: enclaveEdPriv.publicKey.rawRepresentation,
                tlsSPKISHA256: nil
            )
        )
        let attestation = try #require(attRes.verifiedJobAttestation)

        // Mac-side keys & monotonic sequence store
        let keyStore = InMemoryTEEKeyStore()
        let clientExportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let bundleKey1 = Data(repeating: 0x42, count: 32)

        // Step A: Seal per-job key release (seq = 1, prev_manifest_hash = null, prior_state_key = null)
        let sealedKR = try DirectJobKeyRelease.sealJobKeyRelease(
            attestation: attestation,
            tenantID: tenantID,
            bundleKeys: ["bundle-001": bundleKey1],
            priorStateKey: nil,
            clientExportKey: clientExportKey,
            seq: 1,
            prevManifestHash: nil,
            seqStore: seqStore,
            now: clock
        )

        // Enclave opens key release and verifies ONLY public export key was sent (never private key)
        let openedKR = try DirectJobKeyRelease.openJobKeyRelease(
            sealedKR,
            enclavePrivateKey: enclaveXPriv,
            oidcJWTSha256: attestation.oidcJWTSha256
        )
        #expect(openedKR.bundleKeys == ["bundle-001": bundleKey1])
        #expect(openedKR.priorStateKey == nil)
        #expect(openedKR.clientExportPubKey == clientExportKey.publicKeyData)
        #expect(openedKR.seq == 1)
        #expect(openedKR.prevManifestHash == nil)

        // Step B: Enclave builds Schema v2 graph.db + graph-state.json, seals with K_graph & S_next
        let graphDBBytes = try makeSyntheticGraphV2SQLite()
        let graphStateBytes = Data(#"{"seq":1,"entities":2}"#.utf8)
        let kGraph = Data(repeating: 0xA1, count: 32)
        let sNext = Data(repeating: 0xB2, count: 32)

        let graphAAD = DirectJobKeyRelease.memberAAD(
            imageDigest: digest, jobID: jobID, member: "graph.db",
            prevManifestHash: nil, seq: 1, tenantID: tenantID, weightsHash: weightsHash
        )
        let stateAAD = DirectJobKeyRelease.memberAAD(
            imageDigest: digest, jobID: jobID, member: "graph-state.json",
            prevManifestHash: nil, seq: 1, tenantID: tenantID, weightsHash: weightsHash
        )
        let encGraph = try ChaChaPoly.seal(graphDBBytes, using: SymmetricKey(data: kGraph), authenticating: graphAAD).combined
        let encState = try ChaChaPoly.seal(graphStateBytes, using: SymmetricKey(data: sNext), authenticating: stateAAD).combined

        let wrappedKeys = try DirectJobKeyRelease.wrapArtifactKeys(
            kGraph: kGraph,
            sNext: sNext,
            clientExportPubKey: openedKR.clientExportPubKey,
            jobID: jobID
        )

        let manifestBytes = CanonicalJSON.encode(.object([
            "image_digest": .string(digest),
            "job_id": .string(jobID),
            "members": .object([
                "graph-state.json": .object([
                    "key_role": .string("state"),
                    "sha256": .string(TEEProtocolConstants.sha256Hex(graphStateBytes)),
                ]),
                "graph.db": .object([
                    "key_role": .string("graph"),
                    "sha256": .string(TEEProtocolConstants.sha256Hex(graphDBBytes)),
                ]),
            ]),
            "prev_manifest_hash": .null,
            "seq": .int(1),
            "tenant_id": .string(tenantID),
            "weights_hash": .string(weightsHash),
        ]))
        let manifestSig = try enclaveEdPriv.signature(for: manifestBytes)

        let artifact = EncryptedOutputArtifact(
            manifestBytes: manifestBytes,
            manifestSignature: manifestSig,
            wrappedArtifactKeys: wrappedKeys,
            encryptedMembers: [
                "graph.db": encGraph,
                "graph-state.json": encState,
            ]
        )

        // Tampered signature must fail BEFORE parsing or advancing seqStore
        var badSig = manifestSig
        badSig[0] ^= 0xFF
        #expect(throws: DirectJobKeyReleaseError.invalidManifestSignature) {
            _ = try DirectJobKeyRelease.openOutputArtifact(
                EncryptedOutputArtifact(
                    manifestBytes: manifestBytes,
                    manifestSignature: badSig,
                    wrappedArtifactKeys: wrappedKeys,
                    encryptedMembers: artifact.encryptedMembers
                ),
                attestation: attestation,
                tenantID: tenantID,
                clientExportKey: clientExportKey,
                approvedWeightsHashes: [weightsHash],
                seqStore: seqStore,
                commitSequence: true
            )
        }
        #expect(try seqStore.state(for: tenantID).lastSeq == 0)

        // Valid open succeeds, returns decrypted members + S_next, and commits seq=1
        let opened = try DirectJobKeyRelease.openOutputArtifact(
            artifact,
            attestation: attestation,
            tenantID: tenantID,
            clientExportKey: clientExportKey,
            approvedWeightsHashes: [weightsHash],
            seqStore: seqStore,
            commitSequence: true
        )
        #expect(opened.seq == 1)
        #expect(opened.nextStateKey == sNext)
        #expect(opened.members["graph.db"] == graphDBBytes)
        #expect(opened.members["graph-state.json"] == graphStateBytes)

        // Verify decrypted graph.db opens cleanly in LocalGraphV2Reader
        let reader = try LocalGraphV2Reader(decryptedBytes: opened.members["graph.db"]!)
        let summary = try reader.inspectSummary(requiredTables: ["nodes", "edges", "schema_meta"])
        #expect(summary.schemaVersion == "2")
        #expect(summary.rowCounts["nodes"] == 2)

        // Anti-rollback: replaying seq=1 fails closed!
        #expect(throws: MonotonicSeqError.sequenceMismatch(expected: 2, got: 1)) {
            _ = try DirectJobKeyRelease.openOutputArtifact(
                artifact,
                attestation: attestation,
                tenantID: tenantID,
                clientExportKey: clientExportKey,
                approvedWeightsHashes: [weightsHash],
                seqStore: seqStore,
                commitSequence: true
            )
        }

        // Anti-rollback: skipping to seq=3 or wrong prev_manifest_hash fails closed!
        #expect(throws: MonotonicSeqError.sequenceMismatch(expected: 2, got: 3)) {
            try seqStore.validateNext(tenantID: tenantID, seq: 3, prevManifestHash: opened.manifestHash)
        }
        #expect(throws: MonotonicSeqError.prevManifestHashMismatch(expected: opened.manifestHash, got: String(repeating: "00", count: 32))) {
            try seqStore.validateNext(tenantID: tenantID, seq: 2, prevManifestHash: String(repeating: "00", count: 32))
        }
    }

    // MARK: - 7. Data Protection Keychain Fail-Closed Entitlement Check

    @Test func dataProtectionKeychainFailsClosedWithoutEntitlement() {
        #expect(throws: TEEKeyStoreError.missingDataProtectionEntitlement) {
            _ = try DataProtectionKeychainStore(
                service: "com.example.tee.test",
                accessGroup: "TEAMID.com.example.app",
                requireEntitlement: true,
                entitlementCheck: { _ in false }
            )
        }
    }

    // MARK: - 8. Static Source Guard

    @Test func coreSourcesUseNoPreferenceStoresRegexOrPrivateNetworkAddresses() throws {
        let coreDir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // ThreadlineTEECoreTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // macapp
            .appendingPathComponent("Sources/ThreadlineTEECore", isDirectory: true)

        let files = try FileManager.default.contentsOfDirectory(at: coreDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
        #expect(files.count >= 8)

        // Trust settings must not come from a mutable preference store, parsing stays strict and hand-written,
        // and no developer path or private network name ships in the sources.
        let forbidden = ["UserDefaults", "NSRegularExpression", "/Users/", ".ts.net"]
        let cgnatPattern = #"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"#
        var violations: [String] = []
        for file in files {
            let content = try String(contentsOf: file, encoding: .utf8)
            for token in forbidden where content.contains(token) {
                violations.append("\(file.lastPathComponent): \(token)")
            }
            if content.range(of: cgnatPattern, options: .regularExpression) != nil {
                violations.append("\(file.lastPathComponent): RFC6598-CGNAT-IP")
            }
        }
        #expect(violations.isEmpty, "Forbidden tokens found in ThreadlineTEECore: \(violations)")
    }

    // MARK: - 9. Cross-Language Byte-for-Byte Parity with Python Golden Vectors

    @Test func crossLanguagePythonGoldenVectorsMatchByteForByte() throws {
        let fixtureURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/teegen_vectors_v1.json")
        let fixtureData = try Data(contentsOf: fixtureURL)
        let root = try StrictJSONParser.parseObject(fixtureData)

        let inputs = try #require(root["inputs"]?.objectValue)
        let constants = try #require(root["constants"]?.objectValue)
        let eatNonce = try #require(root["eat_nonce"]?.objectValue)
        let keyRelease = try #require(root["key_release"]?.objectValue)
        let artifactWrap = try #require(root["artifact_wrap"]?.objectValue)
        let artifactMembers = try #require(root["artifact_members"]?.objectValue)
        let manifestSig = try #require(root["manifest_signature"]?.objectValue)

        // 0. Frozen constants parity
        #expect(constants["audience"]?.stringValue == TEEProtocolConstants.teeGenAudience)
        #expect(constants["key_release_info_prefix_utf8"]?.stringValue == String(data: TEEProtocolConstants.keyReleaseInfoPrefix, encoding: .utf8))
        #expect(constants["artifact_wrap_info_prefix_utf8"]?.stringValue == String(data: TEEProtocolConstants.artifactWrapInfoPrefix, encoding: .utf8))
        #expect(constants["eat_nonce_x25519_domain_hex"]?.stringValue == TEEProtocolConstants.hexEncode(TEEProtocolConstants.x25519NonceDomain))
        #expect(constants["eat_nonce_job_domain_hex"]?.stringValue == TEEProtocolConstants.hexEncode(TEEProtocolConstants.jobNonceDomain))
        #expect(constants["eat_nonce_tls_domain_hex"]?.stringValue == TEEProtocolConstants.hexEncode(TEEProtocolConstants.tlsNonceDomain))

        func reqHex(_ dict: [String: StrictJSONValue], _ key: String) throws -> Data {
            let hex = try #require(dict[key]?.stringValue)
            return try #require(TEEProtocolConstants.hexDecode(hex))
        }
        func reqB64(_ dict: [String: StrictJSONValue], _ key: String) throws -> Data {
            let b64 = try #require(dict[key]?.stringValue)
            return try #require(Data(base64Encoded: b64))
        }

        // Decode deterministic keys & inputs
        let clientNonce = try reqHex(inputs, "client_nonce_hex")
        let ephXPrivRaw = try reqHex(inputs, "eph_x25519_priv_hex")
        let ephXPubExpected = try reqHex(inputs, "eph_x25519_pub_hex")
        let ephEdSeedRaw = try reqHex(inputs, "eph_ed25519_seed_hex")
        let ephEdPubExpected = try reqHex(inputs, "eph_ed25519_pub_hex")
        let clientExportPrivRaw = try reqHex(inputs, "client_export_priv_hex")
        let clientExportPubExpected = try reqHex(inputs, "client_export_pub_hex")
        let tlsSPKI = try reqHex(inputs, "tls_spki_sha256_hex")
        let inputManifestHashHex = try #require(inputs["input_manifest_sha256"]?.stringValue)
        let runtimeManifestHash = try reqHex(inputs, "runtime_manifest_hash_hex")
        let vecJobID = try #require(inputs["job_id"]?.stringValue)
        let vecTenantID = try #require(inputs["tenant_id"]?.stringValue)
        let vecImageDigest = try #require(inputs["image_digest"]?.stringValue)
        let vecWeightsHash = try #require(inputs["weights_hash"]?.stringValue)
        let vecPrevManifestHash = try #require(inputs["prev_manifest_hash"]?.stringValue)
        let vecSeq = try #require(inputs["seq"]?.safeUnsignedInt)
        let vecOIDCJWT = try #require(inputs["oidc_jwt_utf8"]?.stringValue)

        let ephXPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: ephXPrivRaw)
        #expect(ephXPriv.publicKey.rawRepresentation == ephXPubExpected)
        let ephEdPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: ephEdSeedRaw)
        #expect(ephEdPriv.publicKey.rawRepresentation == ephEdPubExpected)
        let clientExportPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: clientExportPrivRaw)
        #expect(clientExportPriv.publicKey.rawRepresentation == clientExportPubExpected)
        let clientExportKey = TEEClientExportKey(ephemeralPrivateKey: clientExportPriv)

        // 1. 2-element and 3-element `eat_nonce` digests match Python byte-for-byte
        let n1 = TEEProtocolConstants.teeGenX25519Nonce(clientNonce: clientNonce, ephX25519PubKey: ephXPubExpected)
        let n2 = TEEProtocolConstants.teeGenJobNonce(
            clientNonce: clientNonce,
            ephEd25519PubKey: ephEdPubExpected,
            jobID: vecJobID,
            manifestHash: runtimeManifestHash
        )
        let n3 = TEEProtocolConstants.teeGenTLSNonce(clientNonce: clientNonce, tlsSPKISHA256: tlsSPKI)
        #expect([n1, n2] == eatNonce["without_tls"]?.stringArrayValue)
        #expect([n1, n2, n3] == eatNonce["with_tls"]?.stringArrayValue)

        // 2. HPKE key-release `info`, canonical `aad`, and opening the exact Python vector
        let jwtSHA = TEEProtocolConstants.sha256Data(Data(vecOIDCJWT.utf8))
        let krInfo = TEEProtocolConstants.keyReleaseHPKEInfo(oidcJWTSha256: jwtSHA)
        #expect(TEEProtocolConstants.hexEncode(krInfo) == keyRelease["info_hex"]?.stringValue)

        let krAAD = DirectJobKeyRelease.keyReleaseAAD(
            inputManifestSHA256: inputManifestHashHex,
            jobID: vecJobID,
            prevManifestHash: vecPrevManifestHash,
            seq: vecSeq,
            tenantID: vecTenantID
        )
        #expect(String(data: krAAD, encoding: .utf8) == keyRelease["aad_utf8"]?.stringValue)
        #expect(TEEProtocolConstants.sha256Hex(krAAD) == keyRelease["aad_sha256"]?.stringValue)

        let pySealedKR = try reqB64(keyRelease, "sealed_b64")
        let openedKR = try DirectJobKeyRelease.openJobKeyRelease(
            SealedJobKeyRelease(jobID: vecJobID, tenantID: vecTenantID, seq: vecSeq, aad: krAAD, sealedPayload: pySealedKR),
            enclavePrivateKey: ephXPriv,
            oidcJWTSha256: jwtSHA
        )
        #expect(openedKR.clientExportPubKey == clientExportPubExpected)
        #expect(openedKR.seq == vecSeq)
        #expect(openedKR.prevManifestHash == vecPrevManifestHash)
        #expect(openedKR.bundleKeys["bundle-001"] == Data(repeating: 0x71, count: 32))
        #expect(openedKR.priorStateKey == Data(repeating: 0x72, count: 32))

        // 3. `{K_graph, S_next}` HPKE artifact wrap opening from Python vector
        let wrapInfo = TEEProtocolConstants.artifactWrapHPKEInfo(jobID: vecJobID)
        #expect(String(data: wrapInfo, encoding: .utf8) == artifactWrap["info_utf8"]?.stringValue)
        let pyWrapped = try reqB64(artifactWrap, "wrapped_b64")
        let unwrappedBytes = try clientExportKey.openHPKE(pyWrapped, info: wrapInfo)
        let unwrappedObj = try StrictJSONParser.parseObject(unwrappedBytes)
        let kGraphExpected = try reqHex(artifactWrap, "k_graph_hex")
        let sNextExpected = try reqHex(artifactWrap, "s_next_hex")
        let kGraphFromPy = try reqB64(unwrappedObj, "K_graph")
        let sNextFromPy = try reqB64(unwrappedObj, "S_next")
        #expect(kGraphFromPy == kGraphExpected)
        #expect(sNextFromPy == sNextExpected)

        // 4. ChaCha20Poly1305 member AAD & decryption (`graph.db`, `graph-state.json`, `manifest.json`)
        for memberName in ["graph.db", "graph-state.json", "manifest.json"] {
            let entry = try #require(artifactMembers[memberName]?.objectValue)
            let swiftAAD = DirectJobKeyRelease.memberAAD(
                imageDigest: vecImageDigest,
                jobID: vecJobID,
                member: memberName,
                prevManifestHash: vecPrevManifestHash,
                seq: vecSeq,
                tenantID: vecTenantID,
                weightsHash: vecWeightsHash
            )
            #expect(String(data: swiftAAD, encoding: .utf8) == entry["aad_utf8"]?.stringValue)
            #expect(TEEProtocolConstants.sha256Hex(swiftAAD) == entry["aad_sha256"]?.stringValue)

            let keyBytes = try reqHex(entry, "key_hex")
            let sealedBlob = try reqB64(entry, "sealed_b64")
            let expectedPlain = try reqB64(entry, "plaintext_b64")
            let box = try ChaChaPoly.SealedBox(combined: sealedBlob)
            let decrypted = try ChaChaPoly.open(box, using: SymmetricKey(data: keyBytes), authenticating: swiftAAD)
            #expect(decrypted == expectedPlain)
        }

        // 5. Ed25519 manifest signature verification from Python vector
        let canonicalManifestStr = try #require(manifestSig["canonical_manifest_utf8"]?.stringValue)
        let canonicalManifest = Data(canonicalManifestStr.utf8)
        #expect(TEEProtocolConstants.sha256Hex(canonicalManifest) == manifestSig["manifest_sha256"]?.stringValue)
        let pySig = try reqB64(manifestSig, "signature_b64")
        let pySigFromHex = try reqHex(manifestSig, "signature_hex")
        #expect(pySig == pySigFromHex)
        #expect(ephEdPriv.publicKey.isValidSignature(pySig, for: canonicalManifest))

        // End-to-end: open the Python-sealed artifact via DirectJobKeyRelease.openOutputArtifact!
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        // Seed seq=1 with prev_manifest_hash so seq=2 is expected next
        try seqStore.commit(tenantID: vecTenantID, seq: 1, prevManifestHash: nil, manifestHash: vecPrevManifestHash)
        let syntheticSummary = VerifiedTEEEnclaveSummary(
            hwModel: "GCP_INTEL_TDX", gpuHwModel: "GCP_NVIDIA_H100", gpuCCMode: "ON", gpuCCFeature: "SPT",
            secureBoot: true, swVersion: 260400, dbgStat: "disabled-since-boot", zone: "us-central1-a",
            imageDigest: vecImageDigest, projectID: projectID, serviceAccount: serviceAccount,
            verifiedAt: clock, expiresAt: clock.addingTimeInterval(300)
        )
        let cap = VerifiedTEEJobAttestation(
            jobID: vecJobID, manifestHash: runtimeManifestHash,
            ephX25519PubKey: ephXPubExpected, ephEd25519PubKey: ephEdPubExpected,
            tlsSPKISHA256: tlsSPKI, oidcJWTSha256: jwtSHA,
            imageDigest: vecImageDigest, verifiedAt: clock,
            expiresAt: clock.addingTimeInterval(300), summary: syntheticSummary
        )
        let graphEntry = try #require(artifactMembers["graph.db"]?.objectValue)
        let stateEntry = try #require(artifactMembers["graph-state.json"]?.objectValue)
        let openedArtifact = try DirectJobKeyRelease.openOutputArtifact(
            EncryptedOutputArtifact(
                manifestBytes: canonicalManifest,
                manifestSignature: pySig,
                wrappedArtifactKeys: pyWrapped,
                encryptedMembers: [
                    "graph.db": try reqB64(graphEntry, "sealed_b64"),
                    "graph-state.json": try reqB64(stateEntry, "sealed_b64"),
                ]
            ),
            attestation: cap,
            tenantID: vecTenantID,
            clientExportKey: clientExportKey,
            approvedWeightsHashes: [vecWeightsHash],
            seqStore: seqStore,
            commitSequence: true
        )
        #expect(openedArtifact.seq == 2)
        #expect(openedArtifact.graphKey == kGraphExpected)
        #expect(openedArtifact.nextStateKey == sNextExpected)
        #expect(openedArtifact.manifestHash == manifestSig["manifest_sha256"]?.stringValue)
    }

    // MARK: - 10. Cross-Language Release Policy & Rekor Inclusion Parity (release_sign.py)

    @Test func crossLanguageReleasePolicyAndRekorFixtureParity() throws {
        let fixtureURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/release_policy_rekor_v1.json")
        let fixtureData = try Data(contentsOf: fixtureURL)
        let rootObj = try StrictJSONParser.parseObject(fixtureData)
        #expect(rootObj["schema_version"]?.stringValue == "threadline-release-rekor-fixture-v1")

        let nowEpoch = try #require(rootObj["now_epoch"]?.safeUnsignedInt)
        let expectedImageDigest = try #require(rootObj["expected_image_digest"]?.stringValue)
        let expectedWeightsHash = try #require(rootObj["expected_weights_hash"]?.stringValue)

        // Extract `mac_tee_core.roots_v1` as JSON bytes and parse via CompiledRootTrustAnchor.parse.
        let rawTop = try #require(try JSONSerialization.jsonObject(with: fixtureData) as? [String: Any])
        let rawMacCore = try #require(rawTop["mac_tee_core"] as? [String: Any])
        let rawRootsObj = try #require(rawMacCore["roots_v1"] as? [String: Any])
        let rootsData = try JSONSerialization.data(withJSONObject: rawRootsObj, options: [.sortedKeys])
        let anchor = try CompiledRootTrustAnchor.parse(jsonData: rootsData)
        #expect(anchor.schemaVersion == 1)
        #expect(anchor.signatureThreshold == 2)
        #expect(anchor.rootKeys.count == 3)
        #expect(anchor.rekorLogs.count == 2)

        let macCore = try #require(rootObj["mac_tee_core"]?.objectValue)
        let envObj = try #require(macCore["signed_policy_envelope"]?.objectValue)
        let payloadB64 = try #require(envObj["canonical_payload_b64"]?.stringValue)
        let canonicalPayload = try #require(Data(base64Encoded: payloadB64))
        let expectedPolicySHA256 = try #require(envObj["policy_sha256_hex"]?.stringValue)
        #expect(TEEProtocolConstants.sha256Hex(canonicalPayload) == expectedPolicySHA256)

        let rawSigs = try #require(envObj["signatures"]?.arrayValue)
        let sigEntries: [SignedReleasePolicyEnvelope.SignatureEntry] = try rawSigs.map { item in
            let sObj = try #require(item.objectValue)
            let keyID = try #require(sObj["key_id"]?.stringValue)
            let sigB64 = try #require(sObj["signature_b64"]?.stringValue)
            let sigData = try #require(Data(base64Encoded: sigB64))
            return SignedReleasePolicyEnvelope.SignatureEntry(keyID: keyID, signature: sigData)
        }
        let envelope = SignedReleasePolicyEnvelope(canonicalPayload: canonicalPayload, signatures: sigEntries)

        // 1. Verify signed release policy envelope with ReleaseTrustPolicyVerifier.
        let keyStore = InMemoryTEEKeyStore()
        let verifier = ReleaseTrustPolicyVerifier(
            trustAnchor: anchor,
            keyStore: keyStore,
            now: { Date(timeIntervalSince1970: TimeInterval(nowEpoch)) }
        )
        let verifiedPolicy = try verifier.verifyAndAccept(envelope)
        #expect(verifiedPolicy.policyVersion == 2)
        #expect(verifiedPolicy.policySHA256Hex == expectedPolicySHA256)
        #expect(verifiedPolicy.isImageApproved(expectedImageDigest))
        #expect(verifiedPolicy.isWeightsHashApproved(expectedWeightsHash))
        #expect(try verifier.currentMinimumPolicyVersion() == 2)

        // 2. Verify both Ed25519 and ECDSA P-256 Rekor inclusion proofs from Python fixture.
        let rekorVerifier = RekorInclusionVerifier(trustAnchor: anchor)
        func parseRekorBundle(_ key: String) throws -> (RekorInclusionBundle, String, String) {
            let rObj = try #require(macCore[key]?.objectValue)
            let logIDHex = try #require(rObj["log_id_hex"]?.stringValue)
            let logIndex = try #require(rObj["log_index"]?.safeUnsignedInt)
            let treeSize = try #require(rObj["tree_size"]?.safeUnsignedInt)
            let entryB64 = try #require(rObj["entry_bytes_b64"]?.stringValue)
            let entryBytes = try #require(Data(base64Encoded: entryB64))
            let proofB64s = try #require(rObj["inclusion_proof_hashes_b64"]?.stringArrayValue)
            let proofHexs = try #require(rObj["inclusion_proof_hashes_hex"]?.stringArrayValue)
            #expect(proofB64s.count == proofHexs.count)
            let proofHashes: [Data] = try zip(proofB64s, proofHexs).map { b64, hex in
                let d1 = try #require(Data(base64Encoded: b64))
                let d2 = try #require(TEEProtocolConstants.hexDecode(hex))
                #expect(d1 == d2)
                return d1
            }
            let checkpointBody = try #require(rObj["checkpoint_body"]?.stringValue)
            let checkpointSigB64 = try #require(rObj["checkpoint_signature_b64"]?.stringValue)
            let checkpointSig = try #require(Data(base64Encoded: checkpointSigB64))
            let expectedLeaf = try #require(rObj["expected_leaf_hash_hex"]?.stringValue)
            let expectedRoot = try #require(rObj["expected_root_hash_hex"]?.stringValue)
            let bundle = RekorInclusionBundle(
                logIDHex: logIDHex,
                logIndex: logIndex,
                treeSize: treeSize,
                entryBytes: entryBytes,
                inclusionProofHashes: proofHashes,
                checkpointBody: checkpointBody,
                checkpointSignature: checkpointSig
            )
            return (bundle, expectedLeaf, expectedRoot)
        }

        for fixtureKey in ["rekor_inclusion_ed25519", "rekor_inclusion_p256"] {
            let (bundle, expectedLeaf, expectedRoot) = try parseRekorBundle(fixtureKey)
            let verifiedRekor = try rekorVerifier.verify(bundle, expectedSHA256Hex: expectedPolicySHA256)
            #expect(verifiedRekor.leafHashHex == expectedLeaf)
            #expect(verifiedRekor.checkpointRootHex == expectedRoot)
            // Image digest / weights hash substrings in the entry must NOT satisfy the subject binding.
            let imgHex = String(expectedImageDigest.dropFirst("sha256:".count))
            #expect(throws: RekorVerificationError.entryDigestMismatch) {
                _ = try rekorVerifier.verify(bundle, expectedSHA256Hex: imgHex)
            }
            #expect(throws: RekorVerificationError.entryDigestMismatch) {
                _ = try rekorVerifier.verify(bundle, expectedSHA256Hex: expectedImageDigest)
            }

            // Fail-closed: tampered checkpoint signature must fail before trusting root.
            var badSig = bundle.checkpointSignature
            badSig[0] ^= 0xFF
            let tamperedSigBundle = RekorInclusionBundle(
                logIDHex: bundle.logIDHex,
                logIndex: bundle.logIndex,
                treeSize: bundle.treeSize,
                entryBytes: bundle.entryBytes,
                inclusionProofHashes: bundle.inclusionProofHashes,
                checkpointBody: bundle.checkpointBody,
                checkpointSignature: badSig
            )
            #expect(throws: RekorVerificationError.invalidCheckpointSignature) {
                try rekorVerifier.verify(tamperedSigBundle)
            }

            // Fail-closed: tampered checkpoint body must fail signature verification.
            let tamperedBodyBundle = RekorInclusionBundle(
                logIDHex: bundle.logIDHex,
                logIndex: bundle.logIndex,
                treeSize: bundle.treeSize,
                entryBytes: bundle.entryBytes,
                inclusionProofHashes: bundle.inclusionProofHashes,
                checkpointBody: bundle.checkpointBody + "x",
                checkpointSignature: bundle.checkpointSignature
            )
            #expect(throws: RekorVerificationError.invalidCheckpointSignature) {
                try rekorVerifier.verify(tamperedBodyBundle)
            }

            // Fail-closed: tampered Merkle audit path must fail with merkleRootMismatch.
            var badProof = bundle.inclusionProofHashes
            badProof[0][0] ^= 0x01
            let tamperedProofBundle = RekorInclusionBundle(
                logIDHex: bundle.logIDHex,
                logIndex: bundle.logIndex,
                treeSize: bundle.treeSize,
                entryBytes: bundle.entryBytes,
                inclusionProofHashes: badProof,
                checkpointBody: bundle.checkpointBody,
                checkpointSignature: bundle.checkpointSignature
            )
            #expect(throws: RekorVerificationError.merkleRootMismatch) {
                try rekorVerifier.verify(tamperedProofBundle)
            }
        }

        // 3. Fail-closed: tampered root key breaks 2-of-3 signature threshold.
        var tamperedRootKeys = anchor.rootKeys
        var badPub = tamperedRootKeys[0].ed25519PublicKey
        badPub[0] ^= 0xFF
        tamperedRootKeys[0] = CompiledRootTrustAnchor.RootKey(
            keyID: tamperedRootKeys[0].keyID,
            ed25519PublicKey: badPub
        )
        let tamperedAnchor = CompiledRootTrustAnchor(
            schemaVersion: anchor.schemaVersion,
            minPolicyVersion: anchor.minPolicyVersion,
            signatureThreshold: anchor.signatureThreshold,
            rootKeys: tamperedRootKeys,
            rekorLogs: anchor.rekorLogs
        )
        let tamperedRootVerifier = ReleaseTrustPolicyVerifier(
            trustAnchor: tamperedAnchor,
            now: { Date(timeIntervalSince1970: TimeInterval(nowEpoch)) }
        )
        #expect(throws: ReleasePolicyError.thresholdNotMet(valid: 1, required: 2)) {
            try tamperedRootVerifier.verifyAndAccept(envelope)
        }

        // 4. Fail-closed: rolled-back policy_version (below stored floor or compiled floor) must fail.
        let higherFloorStore = InMemoryTEEKeyStore()
        try higherFloorStore.save(
            account: ReleaseTrustPolicyVerifier.policyVersionStoreAccount,
            data: Data("3".utf8)
        )
        let rollbackVerifier = ReleaseTrustPolicyVerifier(
            trustAnchor: anchor,
            keyStore: higherFloorStore,
            now: { Date(timeIntervalSince1970: TimeInterval(nowEpoch)) }
        )
        #expect(throws: ReleasePolicyError.policyVersionRollback(found: 2, minimumRequired: 3)) {
            try rollbackVerifier.verifyAndAccept(envelope)
        }
    }

    // MARK: - 11. Synthetic a3-highgpu-1g Confidential Space JWT (made-up machine, test signing key)

    @Test func syntheticH100CCConfidentialSpaceJWTVerifiesEndToEnd() async throws {
        let fixtureURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/synthetic_h100_cc_fixture.json")
        let rootObj = try StrictJSONParser.parseObject(Data(try String(contentsOf: fixtureURL, encoding: .utf8).utf8))
        let oidcJWT = try #require(rootObj["oidc_jwt"]?.stringValue)
        let nonceInputs = try #require(rootObj["nonce_inputs"]?.objectValue)
        let jwksValue = try #require(rootObj["jwks"])
        let jwksData = CanonicalJSON.encode(jwksValue)

        let clientNonceB64 = try #require(nonceInputs["client_nonce_b64url"]?.stringValue)
        let clientNonceData = try #require(TEEProtocolConstants.canonicalBase64URLDecode(clientNonceB64))
        let ephXB64 = try #require(nonceInputs["eph_x25519_pub_b64"]?.stringValue)
        let ephX = try #require(Data(base64Encoded: ephXB64))
        let ephEdB64 = try #require(nonceInputs["eph_ed25519_pub_b64"]?.stringValue)
        let ephEd = try #require(Data(base64Encoded: ephEdB64))
        let jobIDReal = try #require(nonceInputs["job_id"]?.stringValue)
        let manifestHex = try #require(nonceInputs["runtime_manifest_hash_hex"]?.stringValue)
        let manifestData = try #require(TEEProtocolConstants.hexDecode(manifestHex))

        // Pin verifier clock inside the synthetic token's [iat, exp] window (2026-12-04T18:40:36Z).
        let tokenWindowNow = Date(timeIntervalSince1970: 1_796_409_636)
        let jwksProvider = StubJWKS(data: jwksData)
        let realDigest = "sha256:ee6b506d5d2b9b2f39c16dafe3a55750d82781e56eaa47d1310076faee2c8765"
        let realVerifier = TEEGCPAttestationVerifier(
            imageDigest: realDigest,
            projectID: "example-tee-lab",
            serviceAccount: "tl-h100-example@example-tee-lab.iam.gserviceaccount.com",
            minSwVersion: 261100,
            allowedZonePrefixes: ["us-"],
            jwksProvider: jwksProvider,
            now: { tokenWindowNow }
        )

        let okResult = await realVerifier.verify(
            TEEGCPAttestationInput(oidcJWT: oidcJWT, ephX25519PubKey: ephX),
            clientNonce: clientNonceData,
            role: .teeGen(jobID: jobIDReal, manifestHash: manifestData, ephEd25519PubKey: ephEd, tlsSPKISHA256: nil)
        )
        #expect(okResult.ok)
        let verified = try #require(okResult.verifiedJobAttestation)
        #expect(verified.summary.hwModel == "GCP_INTEL_TDX")
        #expect(verified.summary.gpuHwModel == "GCP_NVIDIA_H100")
        #expect(verified.summary.gpuCCMode == "ON")
        #expect(verified.summary.gpuCCFeature == "SPT")
        #expect(verified.summary.swVersion == 261100)
        #expect(verified.summary.zone == "us-central1-a")

        // Fail closed on wrong image digest against the synthetic token.
        let wrongDigestVerifier = TEEGCPAttestationVerifier(
            imageDigest: "sha256:" + String(repeating: "0", count: 64),
            projectID: "example-tee-lab",
            serviceAccount: "tl-h100-example@example-tee-lab.iam.gserviceaccount.com",
            minSwVersion: 261100,
            allowedZonePrefixes: ["us-"],
            jwksProvider: jwksProvider,
            now: { tokenWindowNow }
        )
        let badDigestRes = await wrongDigestVerifier.verify(
            TEEGCPAttestationInput(oidcJWT: oidcJWT, ephX25519PubKey: ephX),
            clientNonce: clientNonceData,
            role: .teeGen(jobID: jobIDReal, manifestHash: manifestData, ephEd25519PubKey: ephEd, tlsSPKISHA256: nil)
        )
        #expect(!badDigestRes.ok)

        // Fail closed on wrong client nonce against the synthetic token.
        let badNonceRes = await realVerifier.verify(
            TEEGCPAttestationInput(oidcJWT: oidcJWT, ephX25519PubKey: ephX),
            clientNonce: Data(repeating: 0xAA, count: 32),
            role: .teeGen(jobID: jobIDReal, manifestHash: manifestData, ephEd25519PubKey: ephEd, tlsSPKISHA256: nil)
        )
        #expect(!badNonceRes.ok)
    }

    @Test func liveHardwareArtifactVerification() async throws {
        guard let verifyPath = ProcessInfo.processInfo.environment["TL_LIVE_TEE_VERIFY_JSON"],
              !verifyPath.isEmpty else {
            return
        }

        let bundleData = try Data(contentsOf: URL(fileURLWithPath: verifyPath))
        let rootObj = try StrictJSONParser.parseObject(bundleData, maxBytes: 32 * 1024 * 1024, maxDepth: 16)
        let jobIDLive = try #require(rootObj["job_id"]?.stringValue)
        let tenantIDLive = try #require(rootObj["tenant_id"]?.stringValue)
        let exportPrivB64 = try #require(rootObj["export_priv_raw_b64"]?.stringValue)
        let rawExportPriv = try #require(Data(base64Encoded: exportPrivB64))
        let expectedImageDigest = try #require(rootObj["worker_image_digest"]?.stringValue)
        let expectedWeightsHash = try #require(rootObj["worker_weights_hash"]?.stringValue)
        let resDoc = try #require(rootObj["result_doc"]?.objectValue)

        // 1. Verify the bundled policy and its Rekor inclusion from Resources/TEE/.
        let macappRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let trustDir = macappRoot.appendingPathComponent("Resources/TEE")
        let rootsData = try Data(contentsOf: trustDir.appendingPathComponent("roots-v1.json"))
        let policyObj = try StrictJSONParser.parseObject(Data(contentsOf: trustDir.appendingPathComponent("signed-policy.json")))
        let rekorObj = try StrictJSONParser.parseObject(Data(contentsOf: trustDir.appendingPathComponent("rekor-bundle.json")))

        let anchor = try CompiledRootTrustAnchor.parse(jsonData: rootsData)
        let policyPayloadB64 = try #require(policyObj["canonical_payload_b64"]?.stringValue)
        let canonicalPayload = try #require(Data(base64Encoded: policyPayloadB64))
        let rawSigs = try #require(policyObj["signatures"]?.arrayValue)
        let sigEntries: [SignedReleasePolicyEnvelope.SignatureEntry] = try rawSigs.map { item in
            let sObj = try #require(item.objectValue)
            let kID = try #require(sObj["key_id"]?.stringValue)
            let sigB64 = try #require(sObj["signature_b64"]?.stringValue)
            let sigData = try #require(Data(base64Encoded: sigB64))
            return SignedReleasePolicyEnvelope.SignatureEntry(keyID: kID, signature: sigData)
        }
        let policyVerifier = ReleaseTrustPolicyVerifier(trustAnchor: anchor, keyStore: InMemoryTEEKeyStore())
        let verifiedPolicy = try policyVerifier.verifyAndAccept(
            SignedReleasePolicyEnvelope(canonicalPayload: canonicalPayload, signatures: sigEntries)
        )
        #expect(verifiedPolicy.policyVersion >= 7)
        #expect(verifiedPolicy.isImageApproved(expectedImageDigest))
        #expect(verifiedPolicy.isWeightsHashApproved(expectedWeightsHash))

        let rekorEntryB64 = try #require(rekorObj["entry_bytes_b64"]?.stringValue)
        let rekorEntryBytes = try #require(Data(base64Encoded: rekorEntryB64))
        let rekorProofB64s = try #require(rekorObj["inclusion_proof_hashes_b64"]?.stringArrayValue)
        let rekorProofHashes: [Data] = try rekorProofB64s.map { try #require(Data(base64Encoded: $0)) }
        let rekorCkptSigB64 = try #require(rekorObj["checkpoint_signature_b64"]?.stringValue)
        let rekorCkptSig = try #require(Data(base64Encoded: rekorCkptSigB64))
        let rekorBundle = RekorInclusionBundle(
            logIDHex: try #require(rekorObj["log_id_hex"]?.stringValue),
            logIndex: try #require(rekorObj["log_index"]?.safeUnsignedInt),
            treeSize: try #require(rekorObj["tree_size"]?.safeUnsignedInt),
            entryBytes: rekorEntryBytes,
            inclusionProofHashes: rekorProofHashes,
            checkpointBody: try #require(rekorObj["checkpoint_body"]?.stringValue),
            checkpointSignature: rekorCkptSig
        )
        let rekorRes = try RekorInclusionVerifier(trustAnchor: anchor).verify(
            rekorBundle,
            expectedSHA256Hex: verifiedPolicy.policySHA256Hex
        )
        #expect(!rekorRes.checkpointRootHex.isEmpty)

        // 2. Verify live Google JWKS RS256 signature + TDX/H100 CC claims on real H100 worker JWT.
        let wAtt = try #require(resDoc["worker_attestation"]?.objectValue)
        let workerJWT = try #require(wAtt["oidc_jwt"]?.stringValue)
        let workerXB64 = try #require(wAtt["worker_x25519_pub_b64"]?.stringValue)
        let workerXPub = try #require(Data(base64Encoded: workerXB64))
        let workerEdB64 = try #require(wAtt["worker_ed25519_pub_b64"]?.stringValue)
        let workerEdPub = try #require(Data(base64Encoded: workerEdB64))
        let rmHashHex = try #require(wAtt["runtime_manifest_hash_hex"]?.stringValue)
        let rmHashData = try #require(TEEProtocolConstants.hexDecode(rmHashHex))

        let jwtParts = workerJWT.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        #expect(jwtParts.count == 3)
        let hdrData = try #require(TEEProtocolConstants.canonicalBase64URLDecode(jwtParts[0]))
        let hdrObj = try StrictJSONParser.parseObject(hdrData)
        let kid = try #require(hdrObj["kid"]?.stringValue)
        let jwksData = try await EphemeralGoogleJWKSProvider().jwks(from: TEEProtocolConstants.gcpJWKSURL)
        let jwksObj = try StrictJSONParser.parseObject(jwksData, maxBytes: TEEProtocolConstants.maxJWKSBytes, maxDepth: 8)
        let jwkArray = try #require(jwksObj["keys"]?.arrayValue)
        let jwkEntry = try #require(jwkArray.compactMap { $0.objectValue }.first { $0["kid"]?.stringValue == kid })
        let nB64 = try #require(jwkEntry["n"]?.stringValue)
        let eB64 = try #require(jwkEntry["e"]?.stringValue)
        let modulus = try #require(TEEProtocolConstants.canonicalBase64URLDecode(nB64))
        let exponent = try #require(TEEProtocolConstants.canonicalBase64URLDecode(eB64))
        let rsaKey = try #require(TEEGCPAttestationVerifier.makeRSAPublicKey(modulus: modulus, exponent: exponent))
        let sigBytes = try #require(TEEProtocolConstants.canonicalBase64URLDecode(jwtParts[2]))
        let sigValid = SecKeyVerifySignature(rsaKey, .rsaSignatureMessagePKCS1v15SHA256, Data("\(jwtParts[0]).\(jwtParts[1])".utf8) as CFData, sigBytes as CFData, nil)
        #expect(sigValid)

        let claimsData = try #require(TEEProtocolConstants.canonicalBase64URLDecode(jwtParts[1]))
        let claims = try StrictJSONParser.parseObject(claimsData, maxBytes: TEEProtocolConstants.maxTokenBytes, maxDepth: 16)
        #expect(claims["iss"]?.stringValue == TEEProtocolConstants.gcpIssuer)
        #expect(claims["hwmodel"]?.stringValue == TEEProtocolConstants.expectedHwModel)
        #expect(claims["secboot"]?.boolValue == true)
        #expect(claims["dbgstat"]?.stringValue == TEEProtocolConstants.expectedDbgStat)
        let submods = try #require(claims["submods"]?.objectValue)
        let gpu = try #require(submods["nvidia_gpu"]?.objectValue)
        let cnt = try #require(submods["container"]?.objectValue)
        let gce = try #require(submods["gce"]?.objectValue)
        #expect(gpu["cc_mode"]?.stringValue == "ON")
        #expect(gpu["cc_feature"]?.stringValue == "SPT")
        #expect(cnt["image_digest"]?.stringValue == expectedImageDigest)
        #expect(gce["project_id"]?.stringValue == verifiedPolicy.projectID)
        let zone = try #require(gce["zone"]?.stringValue)
        #expect(verifiedPolicy.allowedZonePrefixes.contains { zone.hasPrefix($0) })

        let verifiedAtt = VerifiedTEEJobAttestation(
            jobID: jobIDLive,
            manifestHash: rmHashData,
            ephX25519PubKey: workerXPub,
            ephEd25519PubKey: workerEdPub,
            tlsSPKISHA256: nil,
            oidcJWTSha256: TEEProtocolConstants.sha256Data(Data(workerJWT.utf8)),
            imageDigest: expectedImageDigest,
            verifiedAt: Date(),
            expiresAt: Date().addingTimeInterval(3600),
            summary: VerifiedTEEEnclaveSummary(
                hwModel: "GCP_INTEL_TDX",
                gpuHwModel: "GCP_NVIDIA_H100",
                gpuCCMode: "ON",
                gpuCCFeature: "SPT",
                secureBoot: true,
                swVersion: 261100,
                dbgStat: "disabled-since-boot",
                zone: zone,
                imageDigest: expectedImageDigest,
                projectID: verifiedPolicy.projectID,
                serviceAccount: verifiedPolicy.serviceAccount,
                verifiedAt: Date(),
                expiresAt: Date().addingTimeInterval(3600)
            )
        )

        // 3. Open & decrypt real H100-sealed artifact via DirectJobKeyRelease.openOutputArtifact.
        let manB64 = try #require(resDoc["manifest_json_b64"]?.stringValue)
        let manifestBytes = try #require(Data(base64Encoded: manB64))
        let manSigB64 = try #require(resDoc["manifest_signature_b64"]?.stringValue)
        let manifestSig = try #require(Data(base64Encoded: manSigB64))
        let wrappedB64 = try #require(resDoc["wrapped_artifact_keys_b64"]?.stringValue)
        let wrappedKeys = try #require(Data(base64Encoded: wrappedB64))
        let rawMembers = try #require(resDoc["sealed_members"]?.objectValue)
        var encMembers: [String: Data] = [:]
        for (name, val) in rawMembers {
            let mB64 = try #require(val.stringValue)
            guard let mData = Data(base64Encoded: mB64) else {
                Issue.record("Invalid base64 for sealed member \(name)")
                return
            }
            encMembers[name] = mData
        }
        let clientPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: rawExportPriv)
        let exportKey = TEEClientExportKey(ephemeralPrivateKey: clientPriv)
        let opened = try DirectJobKeyRelease.openOutputArtifact(
            EncryptedOutputArtifact(
                manifestBytes: manifestBytes,
                manifestSignature: manifestSig,
                wrappedArtifactKeys: wrappedKeys,
                encryptedMembers: encMembers
            ),
            attestation: verifiedAtt,
            tenantID: tenantIDLive,
            clientExportKey: exportKey,
            approvedWeightsHashes: verifiedPolicy.approvedWeightsHashes,
            seqStore: MonotonicSeqStore(keyStore: InMemoryTEEKeyStore()),
            commitSequence: true
        )
        #expect(opened.seq == 1)
        let dbBytes = try #require(opened.members["graph.db"])
        let reader = try LocalGraphV2Reader(decryptedBytes: dbBytes)
        let dbSummary = try reader.inspectSummary()
        #expect((dbSummary.rowCounts["entities"] ?? 0) > 0)
        let telemetryBytes = try #require(opened.members["telemetry.json"])
        let telObj = try StrictJSONParser.parseObject(telemetryBytes)
        #expect(telObj["schema_version"]?.stringValue == "threadline-teegen-telemetry-v1")
        #expect(telObj["batch_size"]?.safeUnsignedInt == 4)
        let htmlBytes = try #require(opened.members["graph.html"])
        let stateBytes = try #require(opened.members["graph-state.json"])
        #expect(htmlBytes.count > 1000)
        #expect(stateBytes.count > 1000)
    }

    // MARK: - Helper: Synthetic Schema v2 SQLite DB

    private func makeSyntheticGraphV2SQLite() throws -> Data {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("test-v2-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }
        var db: OpaquePointer?
        precondition(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        let ddl = """
        CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO schema_meta VALUES ('schema_version', '2');
        CREATE TABLE nodes (id TEXT PRIMARY KEY, name TEXT);
        INSERT INTO nodes VALUES ('p1', 'Alice'), ('p2', 'Bob');
        CREATE TABLE edges (src TEXT, dst TEXT, kind TEXT);
        INSERT INTO edges VALUES ('p1', 'p2', 'friend');
        """
        precondition(sqlite3_exec(db, ddl, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)
        return try Data(contentsOf: tmp)
    }
}
