// P256RootKeyTests.swift — Additive ECDSA P-256 (as hardware tokens sign) root-key verification:
// 65B uncompressed SEC1 pubkeys, 64B raw r||s signatures over SHA-256(message), mixed with Ed25519.
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

struct P256RootKeyTests {
    typealias J = StrictJSONValue

    static let vector: [String: J] = {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("Fixtures/p256_roots_vector_v1.json")
        return try! StrictJSONParser.parseObject(Data(contentsOf: url), maxBytes: 4 * 1024 * 1024, maxDepth: 16)
    }()

    static func sigs(_ env: [String: J]) -> [SignedReleasePolicyEnvelope.SignatureEntry] {
        env["signatures"]!.arrayValue!.map {
            let o = $0.objectValue!
            return .init(keyID: o["key_id"]!.stringValue!, signature: Data(base64Encoded: o["signature_b64"]!.stringValue!)!)
        }
    }

    static func countValid(_ anchor: CompiledRootTrustAnchor, _ sigs: [SignedReleasePolicyEnvelope.SignatureEntry], message: Data) -> Int {
        let byID = Dictionary(uniqueKeysWithValues: anchor.rootKeys.map { ($0.keyID, $0) })
        var ok: Set<String> = []
        for s in sigs { if let k = byID[s.keyID], k.isValidSignature(s.signature, for: message) { ok.insert(s.keyID) } }
        return ok.count
    }

    @Test func pythonP256VectorVerifiesWorkerPolicyAndBrokerReleaseThreshold() throws {
        let rootsDoc = Self.vector["roots_doc"]!.objectValue!
        let anchor = try CompiledRootTrustAnchor.parse(jsonData: CanonicalJSON.encode(.object(rootsDoc)))
        #expect(anchor.rootKeys.map(\.algorithm) == [.ecdsaP256SHA256, .ecdsaP256SHA256, .ecdsaP256SHA256, .ed25519])
        #expect(anchor.signatureThreshold == 2)
        let now = Date(timeIntervalSince1970: TimeInterval(Self.vector["now"]!.safeUnsignedInt!))

        // Worker policy: full verifier path (threshold of P-256 signatures over the raw canonical payload).
        let wp = Self.vector["worker_policy_envelope"]!.objectValue!
        let payload = Data(base64Encoded: wp["canonical_payload_b64"]!.stringValue!)!
        let verified = try ReleaseTrustPolicyVerifier(trustAnchor: anchor, keyStore: nil, now: { now })
            .verifyAndAccept(SignedReleasePolicyEnvelope(canonicalPayload: payload, signatures: Self.sigs(wp)))
        #expect(verified.policySHA256Hex == wp["policy_sha256_hex"]!.stringValue!)

        // Broker release: mixed P-256 + Ed25519 over domain || payload.
        let br = Self.vector["broker_release_envelope"]!.objectValue!
        let brPayload = Data(base64Encoded: br["canonical_payload_b64"]!.stringValue!)!
        let msg = BrokerProtocol.releaseDomain + brPayload
        #expect(Self.countValid(anchor, Self.sigs(br), message: msg) >= anchor.signatureThreshold)
        #expect(TEEProtocolConstants.sha256Hex(brPayload) == br["release_sha256_hex"]!.stringValue!)
        // Worker-policy style (no domain) replay must not satisfy the broker-release threshold.
        #expect(Self.countValid(anchor, Self.sigs(br), message: brPayload) < anchor.signatureThreshold)
        // And a worker-policy signature set must not verify as a broker-release.
        #expect(Self.countValid(anchor, Self.sigs(wp), message: BrokerProtocol.releaseDomain + payload) < anchor.signatureThreshold)

        for n in Self.vector["negative"]!.arrayValue!.map({ $0.objectValue! }) {
            let env = n["envelope"]!.objectValue!
            let p = Data(base64Encoded: env["canonical_payload_b64"]!.stringValue!)!
            #expect(Self.countValid(anchor, Self.sigs(env), message: BrokerProtocol.releaseDomain + p) < anchor.signatureThreshold,
                    "\(n["name"]!.stringValue!)")
        }
    }

    @Test func generatedMixedRootsEnforceThresholdDerRejectionAndStrictParsing() throws {
        let p1 = P256.Signing.PrivateKey(), p2 = P256.Signing.PrivateKey(), ed = Curve25519.Signing.PrivateKey()
        func doc(keys: [J], threshold: Int = 2) -> Data {
            CanonicalJSON.encode(.object([
                "schema_version": .int(1), "min_policy_version": .int(1), "signature_threshold": .int(Int64(threshold)),
                "root_keys": .array(keys), "rekor_logs": .array([]),
            ]))
        }
        func p256Entry(_ id: String, _ k: P256.Signing.PrivateKey) -> J {
            .object(["key_id": .string(id), "algorithm": .string("ecdsa-p256-sha256"),
                     "pubkey_b64": .string(k.publicKey.x963Representation.base64EncodedString())])
        }
        let edEntry: J = .object(["key_id": .string("e1"), "ed25519_pubkey_b64": .string(ed.publicKey.rawRepresentation.base64EncodedString())])
        let anchor = try CompiledRootTrustAnchor.parse(jsonData: doc(keys: [p256Entry("p1", p1), p256Entry("p2", p2), edEntry]))
        let payload = Data("payload".utf8)
        let s1 = try p1.signature(for: payload).rawRepresentation
        let s2 = try p2.signature(for: payload).rawRepresentation
        let se = try ed.signature(for: payload)
        func count(_ sigs: [(String, Data)]) -> Int {
            Self.countValid(anchor, sigs.map { .init(keyID: $0.0, signature: $0.1) }, message: payload)
        }
        #expect(count([("p1", s1), ("p2", s2)]) == 2)
        #expect(count([("p1", s1), ("e1", se)]) == 2)
        #expect(count([("p1", s1), ("p1", s1)]) == 1)               // duplicate key_id counts once
        #expect(count([("p1", s2)]) == 0)                            // wrong signer
        #expect(count([("p1", try p1.signature(for: payload).derRepresentation)]) == 0)  // DER rejected
        var truncated = s1; truncated.removeLast()
        #expect(count([("p1", truncated)]) == 0)
        // Signature over a different message fails.
        #expect(Self.countValid(anchor, [.init(keyID: "p1", signature: s1)], message: Data("other".utf8)) == 0)

        // Strict parsing: duplicate key_id, unknown algorithm, compressed/short/invalid-point P-256 keys.
        #expect(throws: ReleasePolicyError.self) { _ = try CompiledRootTrustAnchor.parse(jsonData: doc(keys: [p256Entry("p1", p1), p256Entry("p1", p2)])) }
        let unknownAlg: J = .object(["key_id": .string("x"), "algorithm": .string("rsa-pss"), "pubkey_b64": .string("AAAA")])
        #expect(throws: ReleasePolicyError.self) { _ = try CompiledRootTrustAnchor.parse(jsonData: doc(keys: [unknownAlg, edEntry])) }
        let compressed: J = .object(["key_id": .string("c"), "algorithm": .string("ecdsa-p256-sha256"),
                                     "pubkey_b64": .string(p1.publicKey.compressedRepresentation.base64EncodedString())])
        #expect(throws: ReleasePolicyError.self) { _ = try CompiledRootTrustAnchor.parse(jsonData: doc(keys: [compressed, edEntry])) }
        var badPoint = p1.publicKey.x963Representation; badPoint[40] ^= 0xFF
        let invalid: J = .object(["key_id": .string("b"), "algorithm": .string("ecdsa-p256-sha256"), "pubkey_b64": .string(badPoint.base64EncodedString())])
        #expect(throws: ReleasePolicyError.self) { _ = try CompiledRootTrustAnchor.parse(jsonData: doc(keys: [invalid, edEntry])) }
    }

    @Test func productionRootsLockEvaluatesPinAndReleaseBlocksRuntimeOverride() {
        let data = Data("roots".utf8)
        #expect(ProductionRootsLock.evaluate(rootsData: data, expectedSHA256Hex: nil) == .unpinned)
        let h = TEEProtocolConstants.sha256Hex(data)
        #expect(ProductionRootsLock.evaluate(rootsData: data, expectedSHA256Hex: h) == .pinnedMatch)
        #expect(ProductionRootsLock.evaluate(rootsData: data, expectedSHA256Hex: h.uppercased()) == .pinnedMatch)
        if case .pinnedMismatch = ProductionRootsLock.evaluate(rootsData: Data("evil".utf8), expectedSHA256Hex: h) {} else {
            Issue.record("expected mismatch")
        }
        #if DEBUG
        #expect(ProductionRootsLock.runtimeRootsOverrideAllowed)
        #else
        #expect(!ProductionRootsLock.runtimeRootsOverrideAllowed)
        #endif
    }

    @Test func productionRootsLockPinsExpectedCeremonySHA256AndRejectsOtherRootsByDefault() throws {
        let expectedPin = "6ac959979d10b82979eef1da25fee81072001695612e76c4af46dac5966f8691"
        #expect(ProductionRootsLock.expectedProductionRootsSHA256 == expectedPin)

        // Default evaluation (using the compiled-in production pin) MUST reject non-matching bytes, never .unpinned.
        let unpinnedAttempt = ProductionRootsLock.evaluate(rootsData: Data("not-production-roots".utf8))
        guard case .pinnedMismatch(let actual) = unpinnedAttempt else {
            Issue.record("expected .pinnedMismatch for non-production roots, got \(unpinnedAttempt)")
            return
        }
        #expect(actual == TEEProtocolConstants.sha256Hex(Data("not-production-roots".utf8)))

        // If the production roots-v1.json is present in Resources/TEE/, verify it matches the compiled-in pin.
        let bundledRootsURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/TEE/roots-v1.json")
        if let bundledData = try? Data(contentsOf: bundledRootsURL) {
            #expect(ProductionRootsLock.evaluate(rootsData: bundledData) == .pinnedMatch)
        }
    }
}
