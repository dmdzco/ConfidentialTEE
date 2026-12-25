// DirectJobClientAndRecoveryTests.swift — End-to-end 5-step DirectJobClient protocol
// tests (over EphemeralTransport + mock URLProtocol) and Lost-Mac 24-word recovery drill.
import CryptoKit
import Foundation
import Security
import SQLite3
import Testing
@testable import ThreadlineTEECore

/// Thread-safe mock URLProtocol for deterministic HTTP protocol verification without network I/O.
final class MockTeegenURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var _handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    static func setHandler(_ handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?) {
        lock.lock()
        _handler = handler
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.lock()
        let handler = Self._handler
        Self.lock.unlock()

        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        var req = request
        if req.httpBody == nil, let stream = req.httpBodyStream {
            stream.open()
            var data = Data()
            let bufSize = 4096
            let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: bufSize)
            defer {
                buf.deallocate()
                stream.close()
            }
            while stream.hasBytesAvailable {
                let n = stream.read(buf, maxLength: bufSize)
                if n > 0 { data.append(buf, count: n) } else { break }
            }
            req.httpBody = data
        }
        do {
            let (resp, body) = try handler(req)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

@Suite(.serialized)
struct DirectJobClientAndRecoveryTests {
    struct StubJWKS: TEEJWKSProvider {
        let data: Data
        func jwks(from url: URL) async throws -> Data { data }
    }

    private let clock = Date(timeIntervalSince1970: 1_800_000_000)
    private let tenantID = "tenant-m2-alice"
    private let digest = "sha256:" + String(repeating: "ab", count: 32)
    private let weightsHash = String(repeating: "cd", count: 32)
    private let projectID = "threadline-prod-tee"
    private let serviceAccount = "teegen@threadline-prod-tee.iam.gserviceaccount.com"

    // MARK: - Helpers

    private func makeSchemaV2SQLite(entityNames: [String]) throws -> Data {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-graph-v2-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }
        var db: OpaquePointer?
        #expect(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        defer { sqlite3_close(db) }
        let createSQL = """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO schema_meta VALUES ('schema_version', '2');
            CREATE TABLE entities (id TEXT PRIMARY KEY, name TEXT, kind TEXT);
            """
        #expect(sqlite3_exec(db, createSQL, nil, nil, nil) == SQLITE_OK)
        for (idx, name) in entityNames.enumerated() {
            let sql = "INSERT INTO entities VALUES ('ent-\(idx)', '\(name)', 'person');"
            #expect(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
        }
        sqlite3_close(db)
        db = nil
        return try Data(contentsOf: tmp)
    }

    private func makeSignedPolicyAndRekor() throws -> (
        CompiledRootTrustAnchor,
        SignedReleasePolicyEnvelope,
        RekorInclusionBundle
    ) {
        let rootPriv = Curve25519.Signing.PrivateKey()
        let rekorPriv = Curve25519.Signing.PrivateKey()
        let logIDHex = TEEProtocolConstants.sha256Hex(rekorPriv.publicKey.rawRepresentation)
        let origin = "rekor.sigstore.dev - 2026"

        let anchor = CompiledRootTrustAnchor(
            minPolicyVersion: 1,
            signatureThreshold: 1,
            rootKeys: [.init(keyID: "root-1", ed25519PublicKey: rootPriv.publicKey.rawRepresentation)],
            rekorLogs: [.init(
                logIDHex: logIDHex,
                origin: origin,
                publicKeyBytes: rekorPriv.publicKey.rawRepresentation,
                algorithm: .ed25519
            )]
        )

        let nowSec = Int64(clock.timeIntervalSince1970)
        let policyPayload = CanonicalJSON.encode(.object([
            "allowed_image_digests": .array([.string(digest)]),
            "allowed_weights_hashes": .array([.string(weightsHash)]),
            "allowed_zone_prefixes": .array([.string("us-")]),
            "expires_at": .int(nowSec + 86_400),
            "issued_at": .int(nowSec - 60),
            "min_swversion": .int(260400),
            "policy_version": .int(1),
            "project_id": .string(projectID),
            "service_account": .string(serviceAccount),
        ]))
        let sig = try rootPriv.signature(for: policyPayload)
        let envelope = SignedReleasePolicyEnvelope(
            canonicalPayload: policyPayload,
            signatures: [.init(keyID: "root-1", signature: sig)]
        )

        let policySHAHex = TEEProtocolConstants.sha256Hex(policyPayload)
        let entryBytes = Data("{\"apiVersion\":\"0.0.1\",\"kind\":\"hashedrekord\",\"spec\":{\"data\":{\"hash\":{\"algorithm\":\"sha256\",\"value\":\"\(policySHAHex)\"}}}}".utf8)
        let leafHash = RekorInclusionVerifier.rfc6962LeafHash(entryBytes)
        let siblingHash = TEEProtocolConstants.sha256Data(Data("sibling-leaf".utf8))
        let rootHash = RekorInclusionVerifier.rfc6962NodeHash(left: leafHash, right: siblingHash)
        let checkpointBody = "\(origin)\n2\n\(rootHash.base64EncodedString())\n"
        let checkpointSig = try rekorPriv.signature(for: Data(checkpointBody.utf8))
        let rekorBundle = RekorInclusionBundle(
            logIDHex: logIDHex,
            logIndex: 0,
            treeSize: 2,
            entryBytes: entryBytes,
            inclusionProofHashes: [siblingHash],
            checkpointBody: checkpointBody,
            checkpointSignature: checkpointSig
        )
        return (anchor, envelope, rekorBundle)
    }

    private func signOIDCJWT(
        clientNonce: Data,
        jobID: String,
        runtimeManifestHash: Data,
        ephX25519Pub: Data,
        ephEd25519Pub: Data,
        tlsSPKI: Data? = nil,
        corruptGPUClaim: Bool = false
    ) throws -> String {
        let nowSec = Int(clock.timeIntervalSince1970)
        var nonces = [
            TEEProtocolConstants.teeGenX25519Nonce(clientNonce: clientNonce, ephX25519PubKey: ephX25519Pub),
            TEEProtocolConstants.teeGenJobNonce(
                clientNonce: clientNonce,
                ephEd25519PubKey: ephEd25519Pub,
                jobID: jobID,
                manifestHash: runtimeManifestHash
            ),
        ]
        if let tlsSPKI {
            nonces.append(TEEProtocolConstants.teeGenTLSNonce(clientNonce: clientNonce, tlsSPKISHA256: tlsSPKI))
        }
        let claims: [String: Any] = [
            "iss": TEEProtocolConstants.gcpIssuer,
            "aud": TEEProtocolConstants.teeGenAudience,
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
                    "cc_mode": corruptGPUClaim ? "OFF" : "ON",
                    "cc_feature": "SPT",
                    "gpus": [
                        ["hwmodel": "GCP_NVIDIA_H100"],
                    ],
                ] as [String: Any],
            ] as [String: Any],
        ]
        let hdr = ["alg": "RS256", "kid": ThreadlineTEECoreTests.testRSAKeyPair.kid]
        let h = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: hdr))
        let p = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: claims))
        let sig = SecKeyCreateSignature(
            ThreadlineTEECoreTests.testRSAKeyPair.privateKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            Data("\(h).\(p)".utf8) as CFData,
            nil
        )! as Data
        return "\(h).\(p).\(TEEProtocolConstants.base64URLEncode(sig))"
    }

    private func buildSealedArtifact(
        jobID: String,
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?,
        graphDBBytes: Data,
        graphStateBytes: Data,
        clientExportPubKey: Data,
        ephEd25519Priv: Curve25519.Signing.PrivateKey
    ) throws -> (EncryptedOutputArtifact, Data) {
        let kGraph = Data((0..<32).map { UInt8(($0 + Int(seq)) & 0xFF) })
        let sNext = Data((0..<32).map { UInt8(($0 + 100 + Int(seq)) & 0xFF) })
        let wrapped = try DirectJobKeyRelease.wrapArtifactKeys(
            kGraph: kGraph,
            sNext: sNext,
            clientExportPubKey: clientExportPubKey,
            jobID: jobID
        )

        let graphAAD = DirectJobKeyRelease.memberAAD(
            imageDigest: digest,
            jobID: jobID,
            member: "graph.db",
            prevManifestHash: prevManifestHash,
            seq: seq,
            tenantID: tenantID,
            weightsHash: weightsHash
        )
        let stateAAD = DirectJobKeyRelease.memberAAD(
            imageDigest: digest,
            jobID: jobID,
            member: "graph-state.json",
            prevManifestHash: prevManifestHash,
            seq: seq,
            tenantID: tenantID,
            weightsHash: weightsHash
        )
        let sealedGraph = try ChaChaPoly.seal(graphDBBytes, using: SymmetricKey(data: kGraph), authenticating: graphAAD).combined
        let sealedState = try ChaChaPoly.seal(graphStateBytes, using: SymmetricKey(data: sNext), authenticating: stateAAD).combined

        let manifestBytes = CanonicalJSON.encode(.object([
            "format_version": .string("threadline-artifact-bundle/v2"),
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
            "prev_manifest_hash": prevManifestHash.map { .string($0) } ?? .null,
            "seq": .int(Int64(seq)),
            "tenant_id": .string(tenantID),
            "weights_hash": .string(weightsHash),
        ]))
        let manifestSig = try ephEd25519Priv.signature(for: manifestBytes)
        let artifact = EncryptedOutputArtifact(
            manifestBytes: manifestBytes,
            manifestSignature: manifestSig,
            wrappedArtifactKeys: wrapped,
            encryptedMembers: [
                "graph.db": sealedGraph,
                "graph-state.json": sealedState,
            ]
        )
        return (artifact, sNext)
    }

    // MARK: - 1. Full 5-Step DirectJobClient E2E Test

    @Test func directJobClientRunsFull5StepProtocolAndDecryptsGraphLocally() async throws {
        defer { MockTeegenURLProtocol.setHandler(nil) }

        let (anchor, signedPolicy, rekorBundle) = try makeSignedPolicyAndRekor()
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let clientExportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let clientNonce = Data((0..<32).map { UInt8($0 + 7) })
        let jobID = "job-teegen-e2e-001"
        let runtimeManifestHash = TEEProtocolConstants.sha256Data(Data("runtime-weights-manifest-v1".utf8))
        let ephX25519Priv = Curve25519.KeyAgreement.PrivateKey()
        let ephEd25519Priv = Curve25519.Signing.PrivateKey()

        let bundleKey = Data(repeating: 0x42, count: 32)
        let bundle = EncryptedInputBundle(
            bundleID: "b-001",
            ciphertext: Data("opaque-encrypted-messages-chunk-1".utf8),
            bundleKey: bundleKey
        )
        let graphDB = try makeSchemaV2SQLite(entityNames: ["Alice", "Bob"])
        let graphState = Data("{\"cursor\":42}".utf8)

        let oidcJWT = try signOIDCJWT(
            clientNonce: clientNonce,
            jobID: jobID,
            runtimeManifestHash: runtimeManifestHash,
            ephX25519Pub: ephX25519Priv.publicKey.rawRepresentation,
            ephEd25519Pub: ephEd25519Priv.publicKey.rawRepresentation
        )
        let (sealedArtifact, expectedSNext) = try buildSealedArtifact(
            jobID: jobID,
            tenantID: tenantID,
            seq: 1,
            prevManifestHash: nil,
            graphDBBytes: graphDB,
            graphStateBytes: graphState,
            clientExportPubKey: clientExportKey.publicKeyData,
            ephEd25519Priv: ephEd25519Priv
        )

        var attestationPolls = 0
        var resultPolls = 0
        var uploadedBundleSHA: String?
        var enclaveDecryptedBundleKeys: [String: Data]?
        var sawAuthorizationHeader = false

        MockTeegenURLProtocol.setHandler { req in
            if req.value(forHTTPHeaderField: "Authorization") != nil {
                sawAuthorizationHeader = true
            }
            let url = req.url!
            let path = url.path
            let method = req.httpMethod ?? "GET"

            if method == "POST" && path == "/v1/teegen/jobs" {
                let obj = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                #expect(obj["tenant_id"]?.stringValue == self.tenantID)
                #expect(obj["seq"]?.safeUnsignedInt == 1)
                #expect(obj["prev_manifest_hash"] == .null)
                #expect(obj["bundle_ids"]?.stringArrayValue == ["b-001"])
                #expect(obj["client_nonce_b64"]?.stringValue == clientNonce.base64EncodedString())
                let body = CanonicalJSON.encode(.object([
                    "job_id": .string(jobID),
                    "key_release_timeout_seconds": .int(300),
                    "status": .string("awaiting_bundles"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
            }

            if method == "PUT" && path == "/v1/teegen/jobs/\(jobID)/bundles/b-001" {
                let hdrSHA = req.value(forHTTPHeaderField: "X-Bundle-SHA256")
                let bodyBytes = req.httpBody ?? Data()
                let actualSHA = TEEProtocolConstants.sha256Hex(bodyBytes)
                #expect(hdrSHA == actualSHA)
                uploadedBundleSHA = actualSHA
                let resp = CanonicalJSON.encode(.object([
                    "bundle_id": .string("b-001"),
                    "bytes": .int(Int64(bodyBytes.count)),
                    "sha256": .string(actualSHA),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }

            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/attestation" {
                attestationPolls += 1
                if attestationPolls == 1 {
                    let body = CanonicalJSON.encode(.object([
                        "attestation": .null,
                        "expires_at": .null,
                        "job_id": .string(jobID),
                        "status": .string("booting"),
                    ]))
                    return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
                }
                let body = CanonicalJSON.encode(.object([
                    "attestation": .object([
                        "eph_ed25519_pub_b64": .string(ephEd25519Priv.publicKey.rawRepresentation.base64EncodedString()),
                        "eph_x25519_pub_b64": .string(ephX25519Priv.publicKey.rawRepresentation.base64EncodedString()),
                        "image_digest": .string(self.digest),
                        "oidc_jwt": .string(oidcJWT),
                        "runtime_manifest_hash_hex": .string(TEEProtocolConstants.hexEncode(runtimeManifestHash)),
                        "tls_spki_sha256_hex": .null,
                        "weights_hash": .string(self.weightsHash),
                    ]),
                    "expires_at": .string("2026-12-04T06:00:00Z"),
                    "job_id": .string(jobID),
                    "status": .string("awaiting_key_release"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
            }

            if method == "POST" && path == "/v1/teegen/jobs/\(jobID)/key-release" {
                let obj = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                let sealedB64 = try #require(obj["sealed_key_release_b64"]?.stringValue)
                let aadStr = try #require(obj["aad_json"]?.stringValue)
                let sealed = SealedJobKeyRelease(
                    jobID: jobID,
                    tenantID: self.tenantID,
                    seq: 1,
                    aad: Data(aadStr.utf8),
                    sealedPayload: try #require(Data(base64Encoded: sealedB64))
                )
                let decrypted = try DirectJobKeyRelease.openJobKeyRelease(
                    sealed,
                    enclavePrivateKey: ephX25519Priv,
                    oidcJWTSha256: TEEProtocolConstants.sha256Data(Data(oidcJWT.utf8))
                )
                enclaveDecryptedBundleKeys = decrypted.bundleKeys
                #expect(decrypted.clientExportPubKey == clientExportKey.publicKeyData)
                let resp = CanonicalJSON.encode(.object([
                    "job_id": .string(jobID),
                    "status": .string("running"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }

            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/result" {
                resultPolls += 1
                if resultPolls == 1 {
                    return (HTTPURLResponse(url: url, statusCode: 202, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
                }
                let resp = CanonicalJSON.encode(.object([
                    "attempt_id": .string("att-1"),
                    "manifest_json_b64": .string(sealedArtifact.manifestBytes.base64EncodedString()),
                    "manifest_signature_b64": .string(sealedArtifact.manifestSignature.base64EncodedString()),
                    "prev_manifest_hash": .null,
                    "sealed_members": .object([
                        "graph-state.json": .string(sealedArtifact.encryptedMembers["graph-state.json"]!.base64EncodedString()),
                        "graph.db": .string(sealedArtifact.encryptedMembers["graph.db"]!.base64EncodedString()),
                        "manifest.json": .string(sealedArtifact.manifestBytes.base64EncodedString()),
                    ]),
                    "seq": .int(1),
                    "wrapped_artifact_keys_b64": .string(sealedArtifact.wrappedArtifactKeys.base64EncodedString()),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }

            Issue.record("Unexpected request: \(method) \(path)")
            return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
        }

        let cfg = DirectJobClientConfiguration(
            baseURL: URL(string: "https://scheduler.byblio.test")!,
            requireRekorInclusion: true,
            attestationPollInterval: 0,
            attestationMaxPolls: 5,
            resultPollInterval: 0,
            resultMaxPolls: 5
        )
        let client = try DirectJobClient(
            config: cfg,
            trustAnchor: anchor,
            policyKeyStore: keyStore,
            jwksProvider: StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockTeegenURLProtocol.self],
            nonceGenerator: { clientNonce },
            now: { self.clock },
            sleeper: { _ in }
        )

        final class StageRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private var items: [PrivateGenerationStage] = []
            func append(_ s: PrivateGenerationStage) {
                lock.lock()
                items.append(s)
                lock.unlock()
            }
            var snapshot: [PrivateGenerationStage] {
                lock.lock()
                defer { lock.unlock() }
                return items
            }
        }
        let stageRecorder = StageRecorder()
        let result = try await client.runJob(
            tenantID: tenantID,
            bundles: [bundle],
            priorStateKey: nil,
            clientExportKey: clientExportKey,
            seqStore: seqStore,
            signedPolicy: signedPolicy,
            rekorBundle: rekorBundle,
            commitSeqOnSuccess: true
        ) { stage in
            stageRecorder.append(stage)
        }
        let stages = stageRecorder.snapshot

        #expect(!sawAuthorizationHeader)
        #expect(uploadedBundleSHA == bundle.ciphertextSHA256Hex)
        #expect(enclaveDecryptedBundleKeys == ["b-001": bundleKey])
        #expect(attestationPolls == 2)
        #expect(resultPolls == 2)
        #expect(result.openedArtifact.seq == 1)
        #expect(result.openedArtifact.nextStateKey == expectedSNext)
        #expect(result.openedArtifact.members["graph-state.json"] == graphState)
        #expect(result.verifiedRekor != nil)
        #expect(try seqStore.state(for: tenantID).lastSeq == 1)

        let reader = try result.openLocalGraphReader()
        let summary = try reader.inspectSummary(requiredTables: ["entities", "schema_meta"])
        #expect(summary.schemaVersion == "2")
        #expect(summary.rowCounts["entities"] == 2)
        let rows = try reader.previewRows(table: "entities")
        #expect(rows.count == 2)
        #expect(rows.map { $0.values["name"] } == ["Alice", "Bob"])

        #expect(stages == [
            .uploadingEncryptedMessages,
            .waitingForEnclaveHandshake,
            .verifyingAttestation,
            .releasingJobKeys,
            .extractingPrivately,
            .decryptingLocally,
            .completed,
        ])
    }

    // MARK: - 2. Fail-Closed Before Key Release

    @Test func directJobClientRefusesKeyReleaseWhenH100AttestationFails() async throws {
        defer { MockTeegenURLProtocol.setHandler(nil) }

        let (anchor, signedPolicy, rekorBundle) = try makeSignedPolicyAndRekor()
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let clientExportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let clientNonce = Data((0..<32).map { UInt8($0 + 11) })
        let jobID = "job-teegen-fail-001"
        let runtimeManifestHash = TEEProtocolConstants.sha256Data(Data("runtime-manifest".utf8))
        let ephX25519Priv = Curve25519.KeyAgreement.PrivateKey()
        let ephEd25519Priv = Curve25519.Signing.PrivateKey()

        // GPU cc_mode = "OFF" -> MUST fail verification BEFORE /key-release!
        let badJWT = try signOIDCJWT(
            clientNonce: clientNonce,
            jobID: jobID,
            runtimeManifestHash: runtimeManifestHash,
            ephX25519Pub: ephX25519Priv.publicKey.rawRepresentation,
            ephEd25519Pub: ephEd25519Priv.publicKey.rawRepresentation,
            corruptGPUClaim: true
        )

        var keyReleaseCalled = false
        MockTeegenURLProtocol.setHandler { req in
            let url = req.url!
            let path = url.path
            let method = req.httpMethod ?? "GET"
            if method == "POST" && path == "/v1/teegen/jobs" {
                let body = CanonicalJSON.encode(.object([
                    "job_id": .string(jobID),
                    "key_release_timeout_seconds": .int(300),
                    "status": .string("awaiting_bundles"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
            }
            if method == "PUT" && path.contains("/bundles/") {
                let b = req.httpBody ?? Data()
                let resp = CanonicalJSON.encode(.object([
                    "bundle_id": .string("b-1"),
                    "bytes": .int(Int64(b.count)),
                    "sha256": .string(TEEProtocolConstants.sha256Hex(b)),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }
            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/attestation" {
                let body = CanonicalJSON.encode(.object([
                    "attestation": .object([
                        "eph_ed25519_pub_b64": .string(ephEd25519Priv.publicKey.rawRepresentation.base64EncodedString()),
                        "eph_x25519_pub_b64": .string(ephX25519Priv.publicKey.rawRepresentation.base64EncodedString()),
                        "image_digest": .string(self.digest),
                        "oidc_jwt": .string(badJWT),
                        "runtime_manifest_hash_hex": .string(TEEProtocolConstants.hexEncode(runtimeManifestHash)),
                        "tls_spki_sha256_hex": .null,
                        "weights_hash": .string(self.weightsHash),
                    ]),
                    "expires_at": .string("2026-12-04T06:00:00Z"),
                    "job_id": .string(jobID),
                    "status": .string("awaiting_key_release"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
            }
            if method == "POST" && path.contains("/key-release") {
                keyReleaseCalled = true
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
            }
            return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
        }

        let client = try DirectJobClient(
            config: DirectJobClientConfiguration(
                baseURL: URL(string: "https://scheduler.byblio.test")!,
                attestationPollInterval: 0,
                attestationMaxPolls: 2
            ),
            trustAnchor: anchor,
            policyKeyStore: keyStore,
            jwksProvider: StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockTeegenURLProtocol.self],
            nonceGenerator: { clientNonce },
            now: { self.clock },
            sleeper: { _ in }
        )

        let bundle = EncryptedInputBundle(bundleID: "b-1", ciphertext: Data("ct".utf8), bundleKey: Data(repeating: 9, count: 32))
        do {
            _ = try await client.runJob(
                tenantID: tenantID,
                bundles: [bundle],
                priorStateKey: nil,
                clientExportKey: clientExportKey,
                seqStore: seqStore,
                signedPolicy: signedPolicy,
                rekorBundle: rekorBundle,
                commitSeqOnSuccess: true
            )
            Issue.record("Expected attestation failure")
        } catch DirectJobClientError.attestationFailed(let reason) {
            #expect(reason.contains("H100"))
        }
        #expect(!keyReleaseCalled)
    }

    @Test func directJobClientRejectsInsecureHTTPBaseURL() throws {
        let (anchor, _, _) = try makeSignedPolicyAndRekor()
        #expect(throws: DirectJobClientError.insecureBaseURL) {
            _ = try DirectJobClient(
                config: DirectJobClientConfiguration(baseURL: URL(string: "http://evil.example.com")!),
                trustAnchor: anchor
            )
        }
    }

    @Test func encryptedInputBundleSealPlaintextRoundTripAndValidation() throws {
        let plaintext = Data("hello private generation messages".utf8)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "chunk-001", plaintext: plaintext)
        #expect(bundle.bundleID == "chunk-001")
        #expect(bundle.bundleKey.count == 32)
        #expect(bundle.ciphertext != plaintext)
        #expect(bundle.ciphertext.count >= 12 + plaintext.count + 16)

        let box = try ChaChaPoly.SealedBox(combined: bundle.ciphertext)
        let opened = try ChaChaPoly.open(
            box,
            using: SymmetricKey(data: bundle.bundleKey),
            authenticating: Data()
        )
        #expect(opened == plaintext)

        // Fresh key & ciphertext on every call
        let bundle2 = try EncryptedInputBundle.sealPlaintext(bundleID: "chunk-001", plaintext: plaintext)
        #expect(bundle2.bundleKey != bundle.bundleKey)
        #expect(bundle2.ciphertext != bundle.ciphertext)

        #expect(throws: DirectJobClientError.invalidBundleID("../bad")) {
            _ = try EncryptedInputBundle.sealPlaintext(bundleID: "../bad", plaintext: plaintext)
        }
        #expect(throws: DirectJobClientError.invalidBundleID("")) {
            _ = try EncryptedInputBundle.sealPlaintext(bundleID: "", plaintext: plaintext)
        }
    }

    @Test func directJobClientSendsBearerTokenOnAll5StepsRedactsErrorsAndExposesH100Defaults() async throws {
        defer { MockTeegenURLProtocol.setHandler(nil) }

        let (anchor, signedPolicy, rekorBundle) = try makeSignedPolicyAndRekor()
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let clientExportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let clientNonce = Data((0..<32).map { UInt8($0 + 19) })
        let jobID = "job-teegen-auth-001"
        let runtimeManifestHash = TEEProtocolConstants.sha256Data(Data("runtime-manifest-auth".utf8))
        let ephX25519Priv = Curve25519.KeyAgreement.PrivateKey()
        let ephEd25519Priv = Curve25519.Signing.PrivateKey()
        let bearerToken = "tok-secret-h100-bearer-987654321"

        let plaintextPayload = Data("{\"messages\":[{\"text\":\"hi\"}]}".utf8)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-auth-1", plaintext: plaintextPayload)
        let graphDB = try makeSchemaV2SQLite(entityNames: ["Alice"])
        let graphState = Data("{\"cursor\":7}".utf8)

        let oidcJWT = try signOIDCJWT(
            clientNonce: clientNonce,
            jobID: jobID,
            runtimeManifestHash: runtimeManifestHash,
            ephX25519Pub: ephX25519Priv.publicKey.rawRepresentation,
            ephEd25519Pub: ephEd25519Priv.publicKey.rawRepresentation
        )
        let (sealedArtifact, _) = try buildSealedArtifact(
            jobID: jobID,
            tenantID: tenantID,
            seq: 1,
            prevManifestHash: nil,
            graphDBBytes: graphDB,
            graphStateBytes: graphState,
            clientExportPubKey: clientExportKey.publicKeyData,
            ephEd25519Priv: ephEd25519Priv
        )

        var authHeadersByStep: [String: String] = [:]
        var enclaveOpenedPlaintext: Data?

        MockTeegenURLProtocol.setHandler { req in
            let url = req.url!
            let path = url.path
            let method = req.httpMethod ?? "GET"
            let authHeader = req.value(forHTTPHeaderField: "Authorization") ?? ""

            if method == "POST" && path == "/v1/teegen/jobs" {
                authHeadersByStep["create_job"] = authHeader
                let body = CanonicalJSON.encode(.object([
                    "job_id": .string(jobID),
                    "key_release_timeout_seconds": .int(300),
                    "status": .string("awaiting_bundles"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
            }
            if method == "PUT" && path == "/v1/teegen/jobs/\(jobID)/bundles/b-auth-1" {
                authHeadersByStep["upload_bundle"] = authHeader
                let b = req.httpBody ?? Data()
                let resp = CanonicalJSON.encode(.object([
                    "bundle_id": .string("b-auth-1"),
                    "bytes": .int(Int64(b.count)),
                    "sha256": .string(TEEProtocolConstants.sha256Hex(b)),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }
            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/attestation" {
                authHeadersByStep["attestation"] = authHeader
                let body = CanonicalJSON.encode(.object([
                    "attestation": .object([
                        "eph_ed25519_pub_b64": .string(ephEd25519Priv.publicKey.rawRepresentation.base64EncodedString()),
                        "eph_x25519_pub_b64": .string(ephX25519Priv.publicKey.rawRepresentation.base64EncodedString()),
                        "image_digest": .string(self.digest),
                        "oidc_jwt": .string(oidcJWT),
                        "runtime_manifest_hash_hex": .string(TEEProtocolConstants.hexEncode(runtimeManifestHash)),
                        "tls_spki_sha256_hex": .null,
                        "weights_hash": .string(self.weightsHash),
                    ]),
                    "expires_at": .string("2026-12-04T06:00:00Z"),
                    "job_id": .string(jobID),
                    "status": .string("awaiting_key_release"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
            }
            if method == "POST" && path == "/v1/teegen/jobs/\(jobID)/key-release" {
                authHeadersByStep["key_release"] = authHeader
                let obj = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                let sealed = SealedJobKeyRelease(
                    jobID: jobID,
                    tenantID: self.tenantID,
                    seq: 1,
                    aad: Data((obj["aad_json"]?.stringValue ?? "").utf8),
                    sealedPayload: Data(base64Encoded: obj["sealed_key_release_b64"]?.stringValue ?? "") ?? Data()
                )
                let opened = try DirectJobKeyRelease.openJobKeyRelease(
                    sealed,
                    enclavePrivateKey: ephX25519Priv,
                    oidcJWTSha256: TEEProtocolConstants.sha256Data(Data(oidcJWT.utf8))
                )
                let releasedKey = try #require(opened.bundleKeys["b-auth-1"])
                enclaveOpenedPlaintext = try ChaChaPoly.open(
                    try ChaChaPoly.SealedBox(combined: bundle.ciphertext),
                    using: SymmetricKey(data: releasedKey),
                    authenticating: Data()
                )
                let resp = CanonicalJSON.encode(.object([
                    "job_id": .string(jobID),
                    "status": .string("running"),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }
            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/result" {
                authHeadersByStep["result"] = authHeader
                let sealedGraph = sealedArtifact.encryptedMembers["graph.db"]!
                let resp = CanonicalJSON.encode(.object([
                    "attempt_id": .string("att-auth-1"),
                    "manifest_json_b64": .string(sealedArtifact.manifestBytes.base64EncodedString()),
                    "manifest_signature_b64": .string(sealedArtifact.manifestSignature.base64EncodedString()),
                    "prev_manifest_hash": .null,
                    "result_parts": .object([
                        "graph.db": .object([
                            "part_count": .int(2),
                            "sha256": .string(TEEProtocolConstants.sha256Hex(sealedGraph)),
                            "bytes": .int(Int64(sealedGraph.count)),
                        ]),
                    ]),
                    "sealed_members": .object([
                        "graph-state.json": .string(sealedArtifact.encryptedMembers["graph-state.json"]!.base64EncodedString()),
                    ]),
                    "seq": .int(1),
                    "wrapped_artifact_keys_b64": .string(sealedArtifact.wrappedArtifactKeys.base64EncodedString()),
                ]))
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, resp)
            }
            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/result-parts/graph.db/0" {
                let sealedGraph = sealedArtifact.encryptedMembers["graph.db"]!
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, Data(sealedGraph.prefix(sealedGraph.count / 2)))
            }
            if method == "GET" && path == "/v1/teegen/jobs/\(jobID)/result-parts/graph.db/1" {
                let sealedGraph = sealedArtifact.encryptedMembers["graph.db"]!
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, Data(sealedGraph.dropFirst(sealedGraph.count / 2)))
            }
            return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
        }

        let h100Preset = DirectJobClientConfiguration.productionH100Defaults(
            baseURL: URL(string: "https://scheduler.byblio.test")!,
            bearerToken: bearerToken
        )
        #expect(h100Preset.attestationMaxPolls == 240)
        #expect(h100Preset.resultMaxPolls == 720)
        #expect(h100Preset.allowInsecureLocalhost == false)
        #expect(h100Preset.bearerToken == bearerToken)

        let cfg = DirectJobClientConfiguration(
            baseURL: URL(string: "https://scheduler.byblio.test")!,
            bearerToken: bearerToken,
            requireRekorInclusion: true,
            attestationPollInterval: 0,
            attestationMaxPolls: 2,
            resultPollInterval: 0,
            resultMaxPolls: 2
        )
        let client = try DirectJobClient(
            config: cfg,
            trustAnchor: anchor,
            policyKeyStore: keyStore,
            jwksProvider: StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockTeegenURLProtocol.self],
            nonceGenerator: { clientNonce },
            now: { self.clock },
            sleeper: { _ in }
        )

        let chunkedRun = try await client.runJob(
            tenantID: tenantID,
            bundles: [bundle],
            priorStateKey: nil,
            clientExportKey: clientExportKey,
            seqStore: seqStore,
            signedPolicy: signedPolicy,
            rekorBundle: rekorBundle,
            commitSeqOnSuccess: true
        )
        #expect(chunkedRun.openedArtifact.members["graph.db"] == graphDB)
        #expect(chunkedRun.openedArtifact.members["graph-state.json"] == graphState)

        for step in ["create_job", "upload_bundle", "attestation", "key_release", "result"] {
            #expect(authHeadersByStep[step] == "Bearer \(bearerToken)")
        }
        #expect(enclaveOpenedPlaintext == plaintextPayload)

        // Verify tampered result part is rejected with SHA-256 mismatch before decryption.
        let sealedGraph = sealedArtifact.encryptedMembers["graph.db"]!
        let split = sealedGraph.count / 2
        var tamperedPart0 = Data(sealedGraph.prefix(split))
        tamperedPart0[0] ^= 0xff
        let tamperedPart0Snapshot = tamperedPart0
        let badArtifactResultObj: [String: StrictJSONValue] = [
            "sealed_members": .object([
                "graph-state.json": .string(sealedArtifact.encryptedMembers["graph-state.json"]!.base64EncodedString()),
            ]),
            "result_parts": .object([
                "graph.db": .object([
                    "part_count": .int(2),
                    "bytes": .int(Int64(sealedGraph.count)),
                    "sha256": .string(TEEProtocolConstants.sha256Hex(sealedGraph)),
                ]),
            ]),
        ]
        do {
            _ = try await SealedResultMemberLoader.loadMembers(
                resultObject: badArtifactResultObj,
                maxTotalBytes: cfg.maxResultBytes,
                pollInterval: 0,
                sleeper: { _ in },
                makeFieldError: { DirectJobClientError.responseFieldMismatch(step: "result", field: $0) },
                makeHTTPError: { code, _ in DirectJobClientError.httpStatus(step: "result_part", statusCode: code, bodyPreview: "") },
                fetchPart: { _, idx in
                    let body = idx == 0 ? tamperedPart0Snapshot : Data(sealedGraph.dropFirst(split))
                    return (body, HTTPURLResponse(url: URL(string: "https://scheduler.byblio.test")!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!)
                }
            )
            Issue.record("Expected SHA-256 mismatch on tampered chunk")
        } catch DirectJobClientError.responseFieldMismatch(let step, let field) {
            #expect(step == "result")
            #expect(field == "result_parts.graph.db.sha256")
        }

        // Verify bearerToken is redacted if echoed back in an HTTP error body
        MockTeegenURLProtocol.setHandler { req in
            let body = Data("error: bad token \(bearerToken) rejected".utf8)
            return (HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: nil)!, body)
        }
        do {
            _ = try await client.runJob(
                tenantID: tenantID,
                bundles: [bundle],
                priorStateKey: nil,
                clientExportKey: clientExportKey,
                seqStore: seqStore,
                signedPolicy: signedPolicy,
                rekorBundle: rekorBundle,
                commitSeqOnSuccess: true
            )
            Issue.record("Expected HTTP 500 error")
        } catch DirectJobClientError.httpStatus(let step, let statusCode, let bodyPreview) {
            #expect(step == "create_job")
            #expect(statusCode == 500)
            #expect(!bodyPreview.contains(bearerToken))
            #expect(bodyPreview.contains("[REDACTED]"))
        }
    }

    // MARK: - 3. 24-Word Recovery Phrase Unit Tests & Lost-Mac Recovery Drill

    @Test func recoveryPhraseWordlistAndChecksumValidation() throws {
        #expect(RecoveryPhrase.wordlist.count == 2048)
        // The official English BIP-39 list, pinned by the SHA-256 of its published text file.
        #expect(RecoveryPhrase.wordlist.first == "abandon")
        #expect(RecoveryPhrase.wordlist.last == "zoo")
        let listFile = Data((RecoveryPhrase.wordlist.joined(separator: "\n") + "\n").utf8)
        #expect(TEEProtocolConstants.sha256Hex(listFile) == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")
        #expect(Set(RecoveryPhrase.wordlist).count == 2048)
        #expect(Set(RecoveryPhrase.wordlist.map { String($0.prefix(4)) }).count == 2048)

        let entropy = Data((0..<32).map { UInt8($0 * 7 & 0xFF) })
        let phrase = try RecoveryPhrase(entropy: entropy)
        #expect(phrase.words.count == 24)

        let decoded = try RecoveryPhrase(phrase: phrase.phrase.uppercased())
        #expect(decoded.entropy == entropy)
        #expect(decoded.words == phrase.words)

        // Flip one word -> checksum MUST fail!
        var badWords = phrase.words
        let altWord = RecoveryPhrase.wordlist.first { $0 != badWords[0] }!
        badWords[0] = altWord
        #expect(throws: RecoveryPhraseError.invalidChecksum) {
            _ = try RecoveryPhrase(words: badWords)
        }

        // Unknown word -> rejected
        var unknownWords = phrase.words
        unknownWords[5] = "notawordxyz"
        #expect(throws: RecoveryPhraseError.unknownWord("notawordxyz", index: 5)) {
            _ = try RecoveryPhrase(words: unknownWords)
        }
    }

    @Test func lostMacRecoveryDrillRestoresKeyUnwrapsArtifactAndAdvancesSeq() async throws {
        // --- Mac A: Generate CLIENT_EXPORT_KEY + 24-word recovery phrase -> wrap backup ---
        let macAKeyStore = InMemoryTEEKeyStore()
        let macASeqStore = MonotonicSeqStore(keyStore: macAKeyStore)
        let macAKey = try TEEClientExportKey(keyStore: macAKeyStore, allowSecureEnclave: false)
        let phrase = try RecoveryPhrase.generate()
        let backup = try macAKey.sealForLocalRecoveryBackup(using: phrase)
        let backupJSON = backup.toCanonicalJSON()

        // Wrong phrase must fail to unwrap
        let wrongPhrase = try RecoveryPhrase.generate()
        #expect(throws: RecoveryPhraseError.unwrapFailed) {
            _ = try TEEClientExportKey.restoreFromLocalRecoveryBackup(
                try RecoveryKeyBackup.fromJSON(backupJSON),
                using: wrongPhrase,
                into: InMemoryTEEKeyStore(),
                allowSecureEnclave: false
            )
        }

        // --- Enclave seals Schema v2 artifact (seq = 1) to Mac A's public key ---
        let ephX25519Priv = Curve25519.KeyAgreement.PrivateKey()
        let ephEd25519Priv = Curve25519.Signing.PrivateKey()
        let runtimeManifestHash = TEEProtocolConstants.sha256Data(Data("manifest-v1".utf8))
        let clientNonce1 = Data(repeating: 0x11, count: 32)
        let jobID1 = "job-recovery-seq1"
        let jwt1 = try signOIDCJWT(
            clientNonce: clientNonce1,
            jobID: jobID1,
            runtimeManifestHash: runtimeManifestHash,
            ephX25519Pub: ephX25519Priv.publicKey.rawRepresentation,
            ephEd25519Pub: ephEd25519Priv.publicKey.rawRepresentation
        )
        let verifier = TEEGCPAttestationVerifier(
            imageDigest: digest,
            projectID: projectID,
            serviceAccount: serviceAccount,
            jwksProvider: StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            now: { self.clock }
        )
        let att1 = await verifier.verify(
            TEEGCPAttestationInput(oidcJWT: jwt1, ephX25519PubKey: ephX25519Priv.publicKey.rawRepresentation),
            clientNonce: clientNonce1,
            role: .teeGen(
                jobID: jobID1,
                manifestHash: runtimeManifestHash,
                ephEd25519PubKey: ephEd25519Priv.publicKey.rawRepresentation,
                tlsSPKISHA256: nil
            )
        )
        let verifiedAtt1 = try #require(att1.verifiedJobAttestation)

        let graphDB1 = try makeSchemaV2SQLite(entityNames: ["Maya", "Liam"])
        let graphState1 = Data("{\"generation\":1}".utf8)
        let (artifact1, sNext1) = try buildSealedArtifact(
            jobID: jobID1,
            tenantID: tenantID,
            seq: 1,
            prevManifestHash: nil,
            graphDBBytes: graphDB1,
            graphStateBytes: graphState1,
            clientExportPubKey: macAKey.publicKeyData,
            ephEd25519Priv: ephEd25519Priv
        )

        // Mac A verifies & opens seq=1, then Mac A is wiped (lost Mac!)
        let openedOnA = try DirectJobKeyRelease.openOutputArtifact(
            artifact1,
            attestation: verifiedAtt1,
            tenantID: tenantID,
            clientExportKey: macAKey,
            approvedWeightsHashes: [weightsHash],
            seqStore: macASeqStore,
            commitSequence: true
        )
        #expect(openedOnA.seq == 1)
        try macAKeyStore.delete(account: TEEClientExportKey.keychainAccount)

        // --- Simulated Fresh Mac B: Restore from 24 words + backup JSON ---
        let macBKeyStore = InMemoryTEEKeyStore()
        let macBSeqStore = MonotonicSeqStore(keyStore: macBKeyStore)
        let restoredPhrase = try RecoveryPhrase(phrase: phrase.phrase)
        let parsedBackup = try RecoveryKeyBackup.fromJSON(backupJSON)
        let macBKey = try TEEClientExportKey.restoreFromLocalRecoveryBackup(
            parsedBackup,
            using: restoredPhrase,
            into: macBKeyStore,
            allowSecureEnclave: false
        )
        #expect(macBKey.publicKeyData == macAKey.publicKeyData)
        #expect(macBKey.fingerprint == macAKey.fingerprint)

        // Mac B unwraps seq=1 artifact (graph.db + graph-state.json)
        let openedOnB1 = try DirectJobKeyRelease.openOutputArtifact(
            artifact1,
            attestation: verifiedAtt1,
            tenantID: tenantID,
            clientExportKey: macBKey,
            approvedWeightsHashes: [weightsHash],
            seqStore: macBSeqStore,
            commitSequence: true
        )
        #expect(openedOnB1.seq == 1)
        #expect(openedOnB1.nextStateKey == sNext1)
        #expect(openedOnB1.members["graph-state.json"] == graphState1)
        let reader1 = try LocalGraphV2Reader(decryptedBytes: try #require(openedOnB1.members["graph.db"]))
        #expect(try reader1.previewRows(table: "entities").map { $0.values["name"] } == ["Maya", "Liam"])

        // --- Verify seq advances cleanly to seq = 2 on Mac B with prevManifestHash = openedOnB1.manifestHash ---
        let jobID2 = "job-recovery-seq2"
        let clientNonce2 = Data(repeating: 0x22, count: 32)
        let jwt2 = try signOIDCJWT(
            clientNonce: clientNonce2,
            jobID: jobID2,
            runtimeManifestHash: runtimeManifestHash,
            ephX25519Pub: ephX25519Priv.publicKey.rawRepresentation,
            ephEd25519Pub: ephEd25519Priv.publicKey.rawRepresentation
        )
        let att2 = await verifier.verify(
            TEEGCPAttestationInput(oidcJWT: jwt2, ephX25519PubKey: ephX25519Priv.publicKey.rawRepresentation),
            clientNonce: clientNonce2,
            role: .teeGen(
                jobID: jobID2,
                manifestHash: runtimeManifestHash,
                ephEd25519PubKey: ephEd25519Priv.publicKey.rawRepresentation,
                tlsSPKISHA256: nil
            )
        )
        let verifiedAtt2 = try #require(att2.verifiedJobAttestation)

        let graphDB2 = try makeSchemaV2SQLite(entityNames: ["Maya", "Liam", "Noah"])
        let graphState2 = Data("{\"generation\":2}".utf8)
        let (artifact2, _) = try buildSealedArtifact(
            jobID: jobID2,
            tenantID: tenantID,
            seq: 2,
            prevManifestHash: openedOnB1.manifestHash,
            graphDBBytes: graphDB2,
            graphStateBytes: graphState2,
            clientExportPubKey: macBKey.publicKeyData,
            ephEd25519Priv: ephEd25519Priv
        )

        let openedOnB2 = try DirectJobKeyRelease.openOutputArtifact(
            artifact2,
            attestation: verifiedAtt2,
            tenantID: tenantID,
            clientExportKey: macBKey,
            approvedWeightsHashes: [weightsHash],
            seqStore: macBSeqStore,
            commitSequence: true
        )
        #expect(openedOnB2.seq == 2)
        #expect(openedOnB2.prevManifestHash == openedOnB1.manifestHash)
        #expect(try macBSeqStore.state(for: tenantID).lastSeq == 2)
        let reader2 = try LocalGraphV2Reader(decryptedBytes: try #require(openedOnB2.members["graph.db"]))
        #expect(try reader2.previewRows(table: "entities").count == 3)
    }
}
