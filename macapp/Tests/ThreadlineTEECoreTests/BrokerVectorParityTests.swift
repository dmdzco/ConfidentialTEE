// BrokerVectorParityTests.swift — Cross-language golden-vector parity with
// `tee/key_broker/tests/fixtures/teebroker_vectors_v1.json` (byte-identical copy in Fixtures/).
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

@Suite(.serialized)
struct BrokerVectorParityTests {
    typealias J = StrictJSONValue

    static let root: [String: J] = {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("Fixtures/teebroker_vectors_v1.json")
        return try! StrictJSONParser.parseObject(Data(contentsOf: url), maxBytes: 8 * 1024 * 1024, maxDepth: 24)
    }()

    static func obj(_ v: J?) -> [String: J] { v!.objectValue! }
    static func str(_ o: [String: J], _ k: String) -> String { o[k]!.stringValue! }
    static func b64(_ o: [String: J], _ k: String) -> Data { Data(base64Encoded: str(o, k))! }
    static func canon(_ o: [String: J]) -> Data { CanonicalJSON.encode(.object(o)) }
    static func hex(_ o: [String: J], _ k: String) -> Data { TEEProtocolConstants.hexDecode(str(o, k))! }

    // MARK: broker-release-v1

    func bundle(_ o: [String: J]) -> RekorInclusionBundle {
        RekorInclusionBundle(
            logIDHex: Self.str(o, "log_id_hex"), logIndex: o["log_index"]!.safeUnsignedInt!,
            treeSize: o["tree_size"]!.safeUnsignedInt!, entryBytes: Self.b64(o, "entry_bytes_b64"),
            inclusionProofHashes: o["inclusion_proof_hashes_b64"]!.stringArrayValue!.map { Data(base64Encoded: $0)! },
            checkpointBody: Self.str(o, "checkpoint_body"), checkpointSignature: Self.b64(o, "checkpoint_signature_b64")
        )
    }

    @Test func brokerReleaseV1PythonVectorsVerifyAndNegativesReject() throws {
        let br = Self.obj(Self.root["broker_release_v1"])
        let anchor = try CompiledRootTrustAnchor.parse(jsonData: Self.canon(Self.obj(br["roots_doc"])))
        let now = Date(timeIntervalSince1970: TimeInterval(br["now"]!.safeUnsignedInt!))
        func run(_ env: [String: J], _ rekor: [String: J]) throws -> VerifiedBrokerRelease {
            try BrokerReleasePolicyVerifier(trustAnchor: anchor, keyStore: InMemoryTEEKeyStore(), now: { now })
                .verifyAndAccept(try SignedBrokerReleaseEnvelope.parse(jsonData: Self.canon(env)), rekorBundle: bundle(rekor))
        }
        let env = Self.obj(br["envelope"]), rekor = Self.obj(br["rekor_bundle"])
        let rel = try run(env, rekor)
        #expect(rel.releaseSHA256Hex == Self.str(br, "release_sha256_hex"))
        let payload = Self.obj(br["release_payload"])
        #expect(rel.releaseVersion == payload["release_version"]!.safeUnsignedInt!)
        #expect(rel.cobatchMode == Self.str(payload, "cobatch_mode"))
        #expect(rel.minWorkerPolicyVersion == payload["min_worker_policy_version"]!.safeUnsignedInt!)
        #expect(rel.audience == TEEProtocolConstants.keyBrokerV2Audience)
        // Swift canonicalization of the payload matches the signed Python bytes.
        #expect(Self.canon(payload) == Self.b64(env, "canonical_payload_b64"))

        let negatives = br["negative"]!.arrayValue!.map { Self.obj($0) }
        #expect(negatives.count >= 4)
        for n in negatives {
            let e = n["envelope"]?.objectValue ?? env
            let r = n["rekor_bundle"]?.objectValue ?? rekor
            #expect(throws: (any Error).self, "\(Self.str(n, "name"))") { _ = try run(e, r) }
        }
    }

    // MARK: identity v2

    @Test func identityV2PythonVectorsMatchAndNegativesReject() throws {
        let iv = Self.obj(Self.root["identity_v2"])
        let doc = Self.obj(iv["identity_doc"])
        let parsed = try BrokerProtocol.parseIdentityDoc(doc)
        #expect(parsed.canonical == Self.b64(iv, "identity_canonical_b64"))
        #expect(BrokerProtocol.identitySHA256Hex(parsed.canonical) == Self.str(iv, "identity_sha256"))
        let nonce = Self.hex(iv, "client_nonce_hex")
        let expected = iv["eat_nonces"]!.stringArrayValue!
        #expect(TEEProtocolConstants.keyBrokerV2EatNonces(clientNonce: nonce, identityDocCanonical: parsed.canonical) == expected)
        for n in iv["negative"]!.arrayValue!.map({ Self.obj($0) }) {
            let name = Self.str(n, "name")
            let bad = Self.obj(n["identity_doc"])
            switch Self.str(n, "expected") {
            case "reject_schema":
                #expect(throws: BrokerProtocolError.self, "\(name)") { _ = try BrokerProtocol.parseIdentityDoc(bad) }
            case "eat_nonce_1_mismatch":
                let c = try BrokerProtocol.parseIdentityDoc(bad).canonical
                #expect(TEEProtocolConstants.keyBrokerV2EatNonces(clientNonce: nonce, identityDocCanonical: c)[1] != expected[1], "\(name)")
            default:
                Issue.record("unknown expectation for \(name)")
            }
        }
    }

    // MARK: grant v2

    func brokerPriv() throws -> Curve25519.KeyAgreement.PrivateKey {
        let keys = Self.obj(Self.obj(Self.root["keys"])["broker_hpke"])
        return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Self.hex(keys, "priv_hex"))
    }

    @Test func grantV2PythonSealedOpensInSwiftAndNegativesReject() throws {
        let g = Self.obj(Self.root["grant_v2"])
        let identity = Self.obj(Self.root["identity_v2"])
        let identitySHA = Self.str(identity, "identity_sha256")
        let unsigned = Self.obj(g["unsigned_grant"])

        // Canonical bytes / tenant id / info / aad parity.
        #expect(Self.canon(unsigned) == Self.b64(g, "canonical_unsigned_b64"))
        let tenant = Self.obj(g["tenant"])
        #expect(TEEProtocolConstants.sha256Hex(Self.b64(tenant, "pub_b64")) == Self.str(tenant, "tenant_id"))
        let policy = Self.str(unsigned, "approved_worker_policy_sha256")
        let info = try BrokerProtocol.parkGrantInfo(brokerIdentitySHA256Hex: identitySHA, approvedWorkerPolicySHA256Hex: policy)
        #expect(TEEProtocolConstants.hexEncode(info) == Self.str(g, "hpke_info_hex"))
        let cob = Self.obj(unsigned["cobatch"])
        let aad = try BrokerProtocol.parkGrantAAD(
            grantID: Self.str(unsigned, "grant_id"), brokerBootID: Self.str(unsigned, "broker_boot_id"),
            brokerIdentitySHA256Hex: identitySHA, challengeID: Self.str(unsigned, "challenge_id"),
            tenantID: Self.str(unsigned, "tenant_id"),
            jobID: Self.str(unsigned, "job_id"), approvedWorkerPolicySHA256Hex: policy,
            cobatchMode: Self.str(cob, "mode"), cobatchMaxTenants: Int(cob["max_tenants"]!.int64Value!)
        )
        #expect(aad == Self.b64(g, "aad_b64"))

        // Python tenant signature verifies in Swift.
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: Self.b64(tenant, "pub_b64"))
        #expect(pub.isValidSignature(Self.b64(g, "tenant_sig_b64"), for: BrokerProtocol.sigDomainParkGrantV2 + Self.b64(g, "canonical_unsigned_b64")))
        // Swift signing with the same seed yields a signature valid under the same key.
        let seed = try Curve25519.Signing.PrivateKey(rawRepresentation: Self.hex(tenant, "seed_hex"))
        let mine = try seed.signature(for: BrokerProtocol.sigDomainParkGrantV2 + Self.b64(g, "canonical_unsigned_b64"))
        #expect(pub.isValidSignature(mine, for: BrokerProtocol.sigDomainParkGrantV2 + Self.b64(g, "canonical_unsigned_b64")))

        // Python-sealed grant opens in Swift with byte-identical plaintext.
        let opened = try ParkGrantSealer.openSealedGrant(
            sealed: Self.b64(g, "sealed_b64"), aad: Self.b64(g, "aad_b64"),
            brokerHPKEPrivateKey: try brokerPriv(), brokerIdentitySHA256Hex: identitySHA
        )
        #expect(opened.plaintext == Self.b64(g, "plaintext_b64"))
        #expect(opened.grantDigestHex == Self.str(g, "grant_digest_sha256"))
        #expect(opened.doc["tenant_id"]?.stringValue == Self.str(tenant, "tenant_id"))

        for n in g["negative"]!.arrayValue!.map({ Self.obj($0) }) {
            let layer = Self.str(n, "expected_layer")
            guard layer.hasPrefix("protocol:") else { continue }  // broker-state layer (boot/policy) is Python-only
            #expect(throws: (any Error).self, "\(Self.str(n, "name"))") {
                _ = try ParkGrantSealer.openSealedGrant(
                    sealed: Self.b64(n, "sealed_b64"), aad: Self.b64(n, "aad_b64"),
                    brokerHPKEPrivateKey: try self.brokerPriv(), brokerIdentitySHA256Hex: identitySHA
                )
            }
        }
    }

    @Test func cobatchConsentGrantsOpenInSwiftWithSharedMode() throws {
        let cc = Self.obj(Self.root["cobatch_consent"])
        let grants = Self.obj(cc["grants"])
        let identitySHA = Self.str(Self.obj(Self.root["identity_v2"]), "identity_sha256")
        var tenantIDs: Set<String> = []
        for (label, v) in grants {
            let g = Self.obj(v)
            let opened = try ParkGrantSealer.openSealedGrant(
                sealed: Self.b64(g, "sealed_b64"), aad: Self.b64(g, "aad_b64"),
                brokerHPKEPrivateKey: try brokerPriv(), brokerIdentitySHA256Hex: identitySHA
            )
            #expect(opened.plaintext == Self.b64(g, "plaintext_b64"), "\(label)")
            #expect(opened.doc["tenant_id"]?.stringValue == Self.str(g, "tenant_id"))
            let mode = opened.doc["cobatch"]?.objectValue?["mode"]?.stringValue
            #expect(mode == Self.str(Self.obj(g["cobatch"]), "mode"))
            tenantIDs.insert(Self.str(g, "tenant_id"))
        }
        #expect(tenantIDs.count == grants.count)
        #expect(!(cc["cases"]!.arrayValue!.isEmpty))
    }

    // MARK: release receipt v2 + Merkle

    func receiptAccepted(_ item: [String: J], workerJWT: String) -> Bool {
        let keys = Self.obj(Self.obj(Self.root["keys"])["broker_sign"])
        let receipt = Self.obj(item["receipt"])
        guard BrokerProtocol.verifyBrokerMessage(
            domain: BrokerProtocol.sigDomainBatchReleaseV2, body: .object(receipt),
            signatureB64: Self.str(item, "signature_b64"), brokerSignPub: Self.b64(keys, "pub_b64")
        ) else { return false }
        let leaf: J = .object([
            "grant_digest": receipt["grant_digest"]!, "grant_id": receipt["grant_id"]!, "job_id": receipt["job_id"]!,
            "released_envelope_sha256": receipt["released_envelope_sha256"]!, "tenant_id": receipt["tenant_id"]!,
        ])
        guard (try? BrokerProtocol.verifyBatchMerkleProof(
            leafDoc: leaf, proof: receipt["batch_merkle_proof"]!.arrayValue!, rootHex: Self.str(receipt, "batch_merkle_root")
        )) != nil else { return false }
        return Self.str(receipt, "worker_jwt_sha256") == TEEProtocolConstants.sha256Hex(Data(workerJWT.utf8))
    }

    @Test func releaseReceiptV2AndMerkleVectorsParityAndNegatives() throws {
        let rr = Self.obj(Self.root["release_receipt_v2"])
        let jwt = Self.str(rr, "worker_jwt")
        #expect(TEEProtocolConstants.sha256Hex(Data(jwt.utf8)) == Self.str(rr, "worker_jwt_sha256"))
        for item in rr["receipts"]!.arrayValue!.map({ Self.obj($0) }) { #expect(receiptAccepted(item, workerJWT: jwt)) }
        for item in rr["two_tenant_receipts"]!.arrayValue!.map({ Self.obj($0) }) {
            #expect(receiptAccepted(item, workerJWT: jwt))
            #expect(Self.obj(item["receipt"])["n_tenants"]?.int64Value == 2)
        }
        for n in rr["negative"]!.arrayValue!.map({ Self.obj($0) }) {
            #expect(!receiptAccepted(n, workerJWT: n["worker_jwt"]?.stringValue ?? jwt), "\(Self.str(n, "name"))")
        }
        // Merkle golden cases: leaf hashes, root, and every proof.
        for c in rr["merkle_cases"]!.arrayValue!.map({ Self.obj($0) }) {
            let leaves = c["leaf_docs"]!.arrayValue!
            let hashes = c["leaf_hashes_hex"]!.stringArrayValue!
            let proofs = c["proofs"]!.arrayValue!
            for (i, leaf) in leaves.enumerated() {
                #expect(TEEProtocolConstants.hexEncode(BrokerProtocol.batchLeafHash(leafDoc: leaf)) == hashes[i])
                try BrokerProtocol.verifyBatchMerkleProof(leafDoc: leaf, proof: proofs[i].arrayValue!, rootHex: Self.str(c, "root_hex"))
            }
        }
    }
}
