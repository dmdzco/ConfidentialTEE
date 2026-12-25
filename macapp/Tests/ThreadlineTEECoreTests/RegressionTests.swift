// RegressionTests.swift — Regression tests for trust floors, TLS binding, broker restarts, job IDs and grant replay.
import CryptoKit
import Foundation
import Security
import Testing
@testable import ThreadlineTEECore

/// Dedicated mock URLProtocol for `RegressionTests` direct-client tests (avoids sharing
/// static handler state with `DirectJobClientAndRecoveryTests` when suites run in parallel).
private final class MockRegressionTeegenURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var _handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    static func setHandler(_ h: ((URLRequest) throws -> (HTTPURLResponse, Data))?) { lock.lock(); _handler = h; lock.unlock() }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock(); let h = Self._handler; Self.lock.unlock()
        guard let h else { client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost)); return }
        var req = request
        if req.httpBody == nil, let stream = req.httpBodyStream {
            stream.open(); var data = Data(); let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 4096)
            defer { buf.deallocate(); stream.close() }
            while stream.hasBytesAvailable { let n = stream.read(buf, maxLength: 4096); if n > 0 { data.append(buf, count: n) } else { break } }
            req.httpBody = data
        }
        do {
            let (resp, body) = try h(req)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}

/// Dedicated mock URLProtocol for `RegressionTests` brokered-client tests (avoids sharing
/// static handler state with `BrokeredJobClientTests` when suites run in parallel).
private final class MockRegressionBrokerURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var _handler: ((URLRequest) throws -> (Int, Data))?
    static func setHandler(_ h: ((URLRequest) throws -> (Int, Data))?) { lock.lock(); _handler = h; lock.unlock() }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock(); let h = Self._handler; Self.lock.unlock()
        guard let h else { client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost)); return }
        var req = request
        if req.httpBody == nil, let stream = req.httpBodyStream {
            stream.open(); var data = Data(); let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 4096)
            defer { buf.deallocate(); stream.close() }
            while stream.hasBytesAvailable { let n = stream.read(buf, maxLength: 4096); if n > 0 { data.append(buf, count: n) } else { break } }
            req.httpBody = data
        }
        do {
            let (code, body) = try h(req)
            let resp = HTTPURLResponse(url: req.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}

@Suite(.serialized)
struct RegressionTests {
    private let helper = BrokerClientTests()
    private let clock = BrokerClientTests.nowDate
    private let baseURL = URL(string: "https://teegen.bug-sweep.test")!

    // MARK: - Helpers

    private func makeSignedPolicy(
        trust: BrokerClientTests.Trust,
        version: Int64,
        zones: [String] = ["us-"]
    ) throws -> (SignedReleasePolicyEnvelope, RekorInclusionBundle) {
        let nowSec = BrokerClientTests.nowEpoch
        let payload = CanonicalJSON.encode(.object([
            "allowed_image_digests": .array([.string(helper.workerImage)]),
            "allowed_weights_hashes": .array([.string(helper.weights)]),
            "allowed_zone_prefixes": .array(zones.map { .string($0) }),
            "expires_at": .int(nowSec + 86_400),
            "issued_at": .int(nowSec - 60),
            "min_swversion": .int(260400),
            "policy_version": .int(version),
            "project_id": .string(helper.project),
            "service_account": .string(helper.workerSA),
        ]))
        let sig = try trust.rootPriv.signature(for: payload)
        let env = SignedReleasePolicyEnvelope(
            canonicalPayload: payload,
            signatures: [.init(keyID: "root-1", signature: sig)]
        )
        let rekor = try helper.rekorBundle(trust, subjectHex: TEEProtocolConstants.sha256Hex(payload))
        return (env, rekor)
    }

    private func signDirectOIDCJWT(
        clientNonce: Data,
        jobID: String,
        runtimeManifestHash: Data,
        ephX25519Pub: Data,
        ephEd25519Pub: Data,
        tlsSPKI: Data? = nil,
        zone: String = "us-central1-a"
    ) throws -> String {
        let nowSec = BrokerClientTests.nowEpoch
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
            "google_service_accounts": [helper.workerSA],
            "submods": [
                "container": [
                    "image_digest": helper.workerImage,
                    "cmd_override": [],
                    "env_override": [:],
                ] as [String: Any],
                "gce": [
                    "project_id": helper.project,
                    "zone": zone,
                ],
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
        let kp = ThreadlineTEECoreTests.testRSAKeyPair
        let h = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: ["alg": "RS256", "kid": kp.kid]))
        let p = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: claims))
        let sig = SecKeyCreateSignature(kp.privateKey, .rsaSignatureMessagePKCS1v15SHA256, Data("\(h).\(p)".utf8) as CFData, nil)! as Data
        return "\(h).\(p).\(TEEProtocolConstants.base64URLEncode(sig))"
    }

    // MARK: - Unlogged / Incompatible Policies Must Never Poison Anti-Rollback Floor

    @Test func directJobClientDoesNotAdvancePolicyFloorWhenRekorFailsOrMissing() async throws {
        defer { MockRegressionTeegenURLProtocol.setHandler(nil) }
        let trust = helper.makeTrust()
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let exportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-1", plaintext: Data("synthetic".utf8))

        let (v99Policy, _) = try makeSignedPolicy(trust: trust, version: 99)
        let wrongRekor = try helper.rekorBundle(trust, subjectHex: String(repeating: "aa", count: 32))

        var networkCalls = 0
        MockRegressionTeegenURLProtocol.setHandler { req in
            networkCalls += 1
            return (HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
        }

        let client = try DirectJobClient(
            config: DirectJobClientConfiguration(baseURL: baseURL, requireRekorInclusion: true, attestationPollInterval: 0, resultPollInterval: 0),
            trustAnchor: trust.anchor,
            policyKeyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionTeegenURLProtocol.self],
            now: { self.clock },
            sleeper: { _ in }
        )

        // 1. Missing Rekor bundle fails closed with .rekorInclusionRequired and does NOT advance floor.
        do {
            _ = try await client.runJob(
                tenantID: "t-m2", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: v99Policy, rekorBundle: nil, commitSeqOnSuccess: true
            )
            Issue.record("expected rekorInclusionRequired")
        } catch DirectJobClientError.rekorInclusionRequired {}

        #expect(networkCalls == 0)
        #expect(try ReleaseTrustPolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore).currentMinimumPolicyVersion() == 1)

        // 2. Mismatched Rekor bundle fails closed and STILL does NOT advance floor.
        do {
            _ = try await client.runJob(
                tenantID: "t-m2", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: v99Policy, rekorBundle: wrongRekor, commitSeqOnSuccess: true
            )
            Issue.record("expected RekorVerificationError")
        } catch is RekorVerificationError {}

        #expect(networkCalls == 0)
        #expect(try ReleaseTrustPolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore).currentMinimumPolicyVersion() == 1)

        // 3. A legitimate v5 policy is still accepted because v99 never poisoned the Keychain floor.
        let (v5Policy, _) = try makeSignedPolicy(trust: trust, version: 5)
        let verified = try ReleaseTrustPolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore, now: { self.clock }).verify(v5Policy)
        #expect(verified.policyVersion == 5)
    }

    @Test func brokeredJobClientDoesNotAdvanceFloorsWhenRekorOrWorkerFloorFails() async throws {
        defer { MockRegressionBrokerURLProtocol.setHandler(nil) }
        let trust = helper.makeTrust()
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let exportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-1", plaintext: Data("synthetic".utf8))

        let client = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, requireRekorInclusion: true, statusPollInterval: 0),
            trustAnchor: trust.anchor,
            keyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self],
            now: { self.clock },
            sleeper: { _ in }
        )

        // Case A: Policy v50 missing Rekor -> policy floor stays 1.
        let (v50Policy, v50Rekor) = try makeSignedPolicy(trust: trust, version: 50)
        let relPayload = helper.releasePayload(version: 10, minWorker: 60)
        let relEnv = try helper.sign(trust, relPayload)
        let relRekor = try helper.rekorBundle(trust, subjectHex: TEEProtocolConstants.sha256Hex(relPayload))

        do {
            _ = try await client.run(
                bundles: [bundle], priorStateKey: nil, clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: v50Policy, policyRekorBundle: nil,
                brokerRelease: relEnv, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
            Issue.record("expected rekorInclusionRequired")
        } catch BrokeredJobClientError.rekorInclusionRequired {}
        #expect(try ReleaseTrustPolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore).currentMinimumPolicyVersion() == 1)
        #expect(try BrokerReleasePolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore).currentMinimumReleaseVersion() == 1)

        // Case B: Policy v50 has valid Rekor, release v10 requires minWorker=60 -> fails workerPolicyBelowBrokerFloor, NEITHER floor advances!
        do {
            _ = try await client.run(
                bundles: [bundle], priorStateKey: nil, clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: v50Policy, policyRekorBundle: v50Rekor,
                brokerRelease: relEnv, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
            Issue.record("expected workerPolicyBelowBrokerFloor")
        } catch BrokerReleaseError.workerPolicyBelowBrokerFloor(found: 50, minimumRequired: 60) {}
        #expect(try ReleaseTrustPolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore).currentMinimumPolicyVersion() == 1)
        #expect(try BrokerReleasePolicyVerifier(trustAnchor: trust.anchor, keyStore: keyStore).currentMinimumReleaseVersion() == 1)
    }

    // MARK: - TLS SPKI Channel Binding Without Static Pins

    @Test func directJobClientEnforcesObservedTLSSPKIWhenRequireTLSSPKIBindingIsTrue() async throws {
        defer { MockRegressionTeegenURLProtocol.setHandler(nil) }
        let trust = helper.makeTrust()
        let (signedPolicy, rekorBundle) = try makeSignedPolicy(trust: trust, version: 1)
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let exportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-1", plaintext: Data("synthetic".utf8))

        let clientNonce = Data(repeating: 0x33, count: 32)
        let jobID = "job-m3-tls"
        let runtimeHash = TEEProtocolConstants.sha256Data(Data("rt".utf8))
        let ephX = Curve25519.KeyAgreement.PrivateKey()
        let ephEd = Curve25519.Signing.PrivateKey()
        let attestedSPKI = Data(repeating: 0xAB, count: 32)
        let wrongObservedSPKI = Data(repeating: 0xCD, count: 32)

        let jwt = try signDirectOIDCJWT(
            clientNonce: clientNonce,
            jobID: jobID,
            runtimeManifestHash: runtimeHash,
            ephX25519Pub: ephX.publicKey.rawRepresentation,
            ephEd25519Pub: ephEd.publicKey.rawRepresentation,
            tlsSPKI: attestedSPKI
        )

        var keyReleaseCalled = false
        MockRegressionTeegenURLProtocol.setHandler { req in
            let url = req.url!
            switch (req.httpMethod ?? "GET", url.path) {
            case ("POST", "/v1/teegen/jobs"):
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["job_id": .string(jobID), "key_release_timeout_seconds": .int(300), "status": .string("awaiting_bundles")])))
            case ("PUT", "/v1/teegen/jobs/\(jobID)/bundles/b-1"):
                let b = req.httpBody ?? Data()
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["bundle_id": .string("b-1"), "bytes": .int(Int64(b.count)), "sha256": .string(TEEProtocolConstants.sha256Hex(b))])))
            case ("GET", "/v1/teegen/jobs/\(jobID)/attestation"):
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object([
                            "attestation": .object([
                                "eph_ed25519_pub_b64": .string(ephEd.publicKey.rawRepresentation.base64EncodedString()),
                                "eph_x25519_pub_b64": .string(ephX.publicKey.rawRepresentation.base64EncodedString()),
                                "image_digest": .string(self.helper.workerImage),
                                "oidc_jwt": .string(jwt),
                                "runtime_manifest_hash_hex": .string(TEEProtocolConstants.hexEncode(runtimeHash)),
                                "tls_spki_sha256_hex": .string(TEEProtocolConstants.hexEncode(attestedSPKI)),
                                "weights_hash": .string(self.helper.weights),
                            ]),
                            "job_id": .string(jobID),
                            "status": .string("awaiting_key_release"),
                        ])))
            case ("POST", "/v1/teegen/jobs/\(jobID)/key-release"):
                keyReleaseCalled = true
                return (HTTPURLResponse(url: url, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
            default:
                return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
            }
        }

        // Config has requireTLSSPKIBinding = true and NO static pinnedSPKISHA256s.
        let cfg = DirectJobClientConfiguration(
            baseURL: baseURL,
            pinnedSPKISHA256s: nil,
            requireTLSSPKIBinding: true,
            requireRekorInclusion: true,
            attestationPollInterval: 0,
            resultPollInterval: 0
        )

        // 1. Observed SPKIs empty -> MUST fail closed BEFORE key-release!
        let clientNil = try DirectJobClient(
            config: cfg, trustAnchor: trust.anchor, policyKeyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionTeegenURLProtocol.self], nonceGenerator: { clientNonce },
            now: { self.clock }, sleeper: { _ in }
        )
        do {
            _ = try await clientNil.runJob(
                tenantID: "t-m3", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: signedPolicy, rekorBundle: rekorBundle, commitSeqOnSuccess: true
            )
            Issue.record("expected tlsSPKIPinMismatch when observedSPKIs is empty")
        } catch DirectJobClientError.tlsSPKIPinMismatch {}
        #expect(!keyReleaseCalled)

        // 2. Observed SPKIs contains a different SPKI (or multiple SPKIs including a rogue one) -> MUST fail closed BEFORE key-release!
        let clientMismatch = try DirectJobClient(
            config: cfg, trustAnchor: trust.anchor, policyKeyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionTeegenURLProtocol.self], nonceGenerator: { clientNonce },
            now: { self.clock }, sleeper: { _ in }
        )
        clientMismatch.testObservedTLSSPKIs = { [attestedSPKI, wrongObservedSPKI] }
        do {
            _ = try await clientMismatch.runJob(
                tenantID: "t-m3", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: signedPolicy, rekorBundle: rekorBundle, commitSeqOnSuccess: true
            )
            Issue.record("expected tlsSPKIPinMismatch when observedSPKIs != {attestedSPKI}")
        } catch DirectJobClientError.tlsSPKIPinMismatch {}
        #expect(!keyReleaseCalled)

        // 3. Observed SPKIs == {attestedSPKI} -> passes TLS binding and reaches key-release!
        let clientMatch = try DirectJobClient(
            config: cfg, trustAnchor: trust.anchor, policyKeyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionTeegenURLProtocol.self], nonceGenerator: { clientNonce },
            now: { self.clock }, sleeper: { _ in }
        )
        clientMatch.testObservedTLSSPKIs = { [attestedSPKI] }
        do {
            _ = try await clientMatch.runJob(
                tenantID: "t-m3", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: signedPolicy, rekorBundle: rekorBundle, commitSeqOnSuccess: true
            )
        } catch DirectJobClientError.httpStatus(step: "key_release", statusCode: 500, bodyPreview: _) {
            // Reached key_release (proving TLS channel binding + OIDC verification succeeded).
        }
        #expect(keyReleaseCalled)

        // 4. EphemeralTransport exposes the delegate via makeSessionWithDelegate and enforces max connections.
        let (session, delegate) = EphemeralTransport.makeSessionWithDelegate(
            pinnedSPKISHA256s: nil, httpMaximumConnectionsPerHost: 1
        )
        defer { session.invalidateAndCancel() }
        #expect(delegate.observedSPKISHA256 == nil)
        #expect(delegate.observedSPKISHA256s.isEmpty)
        #expect(session.configuration.httpMaximumConnectionsPerHost == 1)
        #expect(session.delegate === delegate)
    }

    // MARK: - Multi_tenant_worker_digests Tolerant Parse + Fail-Closed Decision Gates

    @Test func optInSharedReleaseToleratesParseForSingleTenantAndFailsClosedOnMultiTenantDecisions() async throws {
        let trust = helper.makeTrust()
        // 1. Policy parse remains tolerant of empty multi_tenant_worker_digests under opt_in_shared_tee_v1
        //    so existing signed policies still allow single-tenant (cobatch == "none") jobs.
        var payloadObj = try StrictJSONParser.parseObject(helper.releasePayload(cobatch: "opt_in_shared_tee_v1"))
        payloadObj["multi_tenant_worker_digests"] = .array([])
        let emptyMTPayload = CanonicalJSON.encode(.object(payloadObj))
        let v = BrokerReleasePolicyVerifier(trustAnchor: trust.anchor, keyStore: InMemoryTEEKeyStore(), now: { self.clock })
        let emptyMTRel = try v.verifyAndAccept(
            try helper.sign(trust, emptyMTPayload),
            rekorBundle: try helper.rekorBundle(trust, subjectHex: TEEProtocolConstants.sha256Hex(emptyMTPayload))
        )
        #expect(emptyMTRel.cobatchMode == "opt_in_shared_tee_v1")
        #expect(emptyMTRel.multiTenantWorkerDigests.isEmpty)

        // 2. Single-tenant grant ("none") still seals cleanly under emptyMTRel,
        //    while shared_tee_v1 grant sealing FAILS CLOSED before parking!
        let (sharedBrokerID, _, pol, _) = try await helper.brokerWithSharedSigner(cobatch: "opt_in_shared_tee_v1")
        let sealer = ParkGrantSealer(keyStore: InMemoryTEEKeyStore())
        _ = try sealer.sealGrant(
            helper.input(grantID: "grant-single-ok", cobatch: "none", maxTenants: 1),
            broker: sharedBrokerID, workerPolicy: pol, brokerRelease: emptyMTRel, now: clock
        )
        #expect(throws: ParkGrantSealerError.invalidInput("broker release has empty multi_tenant_worker_digests")) {
            _ = try sealer.sealGrant(
                self.helper.input(grantID: "grant-shared-fail", cobatch: "shared_tee_v1", maxTenants: 2),
                broker: sharedBrokerID, workerPolicy: pol, brokerRelease: emptyMTRel, now: self.clock
            )
        }

        // 3. ParkGrantSealer.verifyReleaseReceipt fails closed when nTenants > 1 and multiTenantWorkerDigests is empty.
        var c = try await helper.makeReleaseCase(mutateReceipt: {
            $0["n_jobs"] = .int(2)
            $0["n_tenants"] = .int(2)
            $0["isolation_profile"] = .string("shared_tee_3phase_subproc_v1")
        }, shared: true)
        c.rel = emptyMTRel
        do {
            _ = try await helper.verifyRelease(c)
            Issue.record("expected failure when multiTenantWorkerDigests is empty for nTenants > 1")
        } catch let e as ParkGrantSealerError {
            #expect(e == .releaseReceiptInvalid("worker image not approved for multi-tenant batches"))
        }
    }

    // MARK: - Completed Brokered Job Survives Key Broker Restart

    @Test func resumePendingCollectsAlreadyCompletedJobAfterBrokerRestart() async throws {
        defer { MockRegressionBrokerURLProtocol.setHandler(nil) }
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let exportKey = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        let seqStore = MonotonicSeqStore(keyStore: store)
        let (policy, policyRekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()

        // Step 1: Park the job normally, then simulate app closing before completion (status times out while parked).
        var brokerRebooted = false
        var jobCompleted = false
        var attestCallsAfterReboot = 0
        MockRegressionBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            if brokerRebooted && path == "broker/attestation" {
                attestCallsAfterReboot += 1
                // Return a completely different boot_id and signer (rebooted broker).
                return (503, Data("{\"detail\":\"broker_restarting\"}".utf8))
            }
            if path == "jobs/\(sim.jobID)/status" {
                if jobCompleted {
                    return (200, sim.json(["status": .string("completed")]))
                }
                return (200, sim.json(["status": .string("parked")]))
            }
            return try sim.handle(req)
        }

        let client1 = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 1),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self],
            now: { self.clock }, sleeper: { _ in }
        )
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "chunk-0", plaintext: Data("synthetic".utf8))
        do {
            _ = try await client1.run(
                bundles: [bundle], priorStateKey: nil, clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: policyRekor,
                brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
            Issue.record("expected resultTimedOut while lid closed")
        } catch BrokeredJobClientError.resultTimedOut {}

        let pending = try #require(try client1.pendingJob())

        // Step 2: Worker finishes the job, THEN Key Broker reboots/goes down.
        jobCompleted = true
        brokerRebooted = true

        // Step 3: User reopens app -> resumePending polls /status FIRST, sees completed,
        // verifies release receipt against park-time attested rec.signPubB64/rec.bootID, and decrypts!
        let client2 = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 3),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self],
            now: { self.clock }, sleeper: { _ in }
        )
        let res = try await client2.resumePending(
            clientExportKey: exportKey, seqStore: seqStore,
            signedPolicy: policy, policyRekorBundle: policyRekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: true
        )
        #expect(res.jobID == pending.jobID)
        #expect(res.grantID == pending.grantID)
        #expect(res.brokerIdentity == nil)
        #expect(res.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(attestCallsAfterReboot == 0)
        #expect(try client2.pendingJob() == nil)
        #expect(try client2.parkGrantSealer.record(grantID: pending.grantID)?.state == .released)
    }

    // MARK: - Job_id Path-Traversal Validation & Fail-Fast Terminal Statuses

    @Test func directAndBrokeredClientsRejectPathTraversalJobIDs() async throws {
        defer {
            MockRegressionTeegenURLProtocol.setHandler(nil)
            MockRegressionBrokerURLProtocol.setHandler(nil)
        }
        let trust = helper.makeTrust()
        let (signedPolicy, rekorBundle) = try makeSignedPolicy(trust: trust, version: 1)
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let exportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-1", plaintext: Data("synthetic".utf8))

        var paths: [String] = []
        MockRegressionTeegenURLProtocol.setHandler { req in
            paths.append(req.url!.path)
            return (HTTPURLResponse(url: req.url!, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!,
                    CanonicalJSON.encode(.object(["job_id": .string("../../admin/pwn"), "key_release_timeout_seconds": .int(300), "status": .string("queued")])))
        }
        let directClient = try DirectJobClient(
            config: DirectJobClientConfiguration(baseURL: baseURL, bearerToken: "secret", attestationPollInterval: 0, resultPollInterval: 0),
            trustAnchor: trust.anchor, policyKeyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionTeegenURLProtocol.self], now: { self.clock }, sleeper: { _ in }
        )
        do {
            _ = try await directClient.runJob(
                tenantID: "t-m9", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: signedPolicy, rekorBundle: rekorBundle, commitSeqOnSuccess: true
            )
            Issue.record("expected responseFieldMismatch for invalid job_id")
        } catch DirectJobClientError.responseFieldMismatch(step: "create_job", field: "job_id") {}
        #expect(paths == ["/v1/teegen/jobs"])

        // Brokered client also rejects path-traversal job_id.
        let sim = BrokerSim()
        let (bPol, bRekor) = try sim.signedPolicy()
        let (bRel, bRelRekor) = try sim.brokerRelease()
        var brokerPaths: [String] = []
        MockRegressionBrokerURLProtocol.setHandler { req in
            let p = req.url!.path
            brokerPaths.append(p)
            if p == "/v1/teegen/jobs" {
                return (201, sim.json(["job_id": .string("../escape"), "status": .string("queued")]))
            }
            return try sim.handle(req)
        }
        let brokerClient = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, bearerToken: "secret", statusPollInterval: 0),
            trustAnchor: sim.trust.anchor, keyStore: InMemoryTEEKeyStore(),
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self], now: { self.clock }, sleeper: { _ in }
        )
        do {
            _ = try await brokerClient.run(
                bundles: [bundle], priorStateKey: nil, clientExportKey: exportKey, seqStore: MonotonicSeqStore(keyStore: InMemoryTEEKeyStore()),
                signedPolicy: bPol, policyRekorBundle: bRekor, brokerRelease: bRel, brokerReleaseRekorBundle: bRelRekor,
                commitSeqOnSuccess: true
            )
            Issue.record("expected invalidResponse for invalid brokered job_id")
        } catch BrokeredJobClientError.invalidResponse(step: "create_job", detail: "job_id") {}
        #expect(brokerPaths.filter { $0.contains("bundles") }.isEmpty)
    }

    @Test func directJobClientFailsFastOnTimedOutAttestationAnd409TerminalResult() async throws {
        defer { MockRegressionTeegenURLProtocol.setHandler(nil) }
        let trust = helper.makeTrust()
        let (signedPolicy, rekorBundle) = try makeSignedPolicy(trust: trust, version: 1)
        let keyStore = InMemoryTEEKeyStore()
        let seqStore = MonotonicSeqStore(keyStore: keyStore)
        let exportKey = try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: false)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-1", plaintext: Data("synthetic".utf8))
        let clientNonce = Data(repeating: 0x55, count: 32)
        let jobID = "job-m9-fast"

        // 1. pollAttestation fails immediately on "timed_out" (1 poll, not 10).
        var attPolls = 0
        MockRegressionTeegenURLProtocol.setHandler { req in
            let url = req.url!
            switch (req.httpMethod ?? "GET", url.path) {
            case ("POST", "/v1/teegen/jobs"):
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["job_id": .string(jobID), "key_release_timeout_seconds": .int(300), "status": .string("queued")])))
            case ("PUT", "/v1/teegen/jobs/\(jobID)/bundles/b-1"):
                let b = req.httpBody ?? Data()
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["bundle_id": .string("b-1"), "bytes": .int(Int64(b.count)), "sha256": .string(TEEProtocolConstants.sha256Hex(b))])))
            case ("GET", "/v1/teegen/jobs/\(jobID)/attestation"):
                attPolls += 1
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["attestation": .null, "job_id": .string(jobID), "status": .string("timed_out")])))
            default:
                return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
            }
        }
        let client = try DirectJobClient(
            config: DirectJobClientConfiguration(baseURL: baseURL, attestationPollInterval: 0, attestationMaxPolls: 10, resultPollInterval: 0, resultMaxPolls: 10),
            trustAnchor: trust.anchor, policyKeyStore: keyStore,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionTeegenURLProtocol.self], nonceGenerator: { clientNonce },
            now: { self.clock }, sleeper: { _ in }
        )
        do {
            _ = try await client.runJob(
                tenantID: "t-m9-att", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: signedPolicy, rekorBundle: rekorBundle, commitSeqOnSuccess: true
            )
            Issue.record("expected jobFailedOnServer(timed_out)")
        } catch DirectJobClientError.jobFailedOnServer(status: "timed_out") {}
        #expect(attPolls == 1)

        // 2. pollResult fails immediately on 409 detail="result unavailable in status failed" (1 poll, not 10).
        let runtimeHash = TEEProtocolConstants.sha256Data(Data("rt".utf8))
        let ephX = Curve25519.KeyAgreement.PrivateKey()
        let ephEd = Curve25519.Signing.PrivateKey()
        let jwt = try signDirectOIDCJWT(
            clientNonce: clientNonce, jobID: jobID, runtimeManifestHash: runtimeHash,
            ephX25519Pub: ephX.publicKey.rawRepresentation, ephEd25519Pub: ephEd.publicKey.rawRepresentation
        )
        var resultPolls = 0
        MockRegressionTeegenURLProtocol.setHandler { req in
            let url = req.url!
            switch (req.httpMethod ?? "GET", url.path) {
            case ("POST", "/v1/teegen/jobs"):
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["job_id": .string(jobID), "key_release_timeout_seconds": .int(300), "status": .string("queued")])))
            case ("PUT", "/v1/teegen/jobs/\(jobID)/bundles/b-1"):
                let b = req.httpBody ?? Data()
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["bundle_id": .string("b-1"), "bytes": .int(Int64(b.count)), "sha256": .string(TEEProtocolConstants.sha256Hex(b))])))
            case ("GET", "/v1/teegen/jobs/\(jobID)/attestation"):
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object([
                            "attestation": .object([
                                "eph_ed25519_pub_b64": .string(ephEd.publicKey.rawRepresentation.base64EncodedString()),
                                "eph_x25519_pub_b64": .string(ephX.publicKey.rawRepresentation.base64EncodedString()),
                                "image_digest": .string(self.helper.workerImage),
                                "oidc_jwt": .string(jwt),
                                "runtime_manifest_hash_hex": .string(TEEProtocolConstants.hexEncode(runtimeHash)),
                                "tls_spki_sha256_hex": .null,
                                "weights_hash": .string(self.helper.weights),
                            ]),
                            "job_id": .string(jobID),
                            "status": .string("awaiting_key_release"),
                        ])))
            case ("POST", "/v1/teegen/jobs/\(jobID)/key-release"):
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["job_id": .string(jobID), "status": .string("running")])))
            case ("GET", "/v1/teegen/jobs/\(jobID)/result"):
                resultPolls += 1
                return (HTTPURLResponse(url: url, statusCode: 409, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        CanonicalJSON.encode(.object(["detail": .string("result unavailable in status failed")])))
            default:
                return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
            }
        }
        do {
            _ = try await client.runJob(
                tenantID: "t-m9-res", bundles: [bundle], priorStateKey: nil,
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: signedPolicy, rekorBundle: rekorBundle, commitSeqOnSuccess: true
            )
            Issue.record("expected jobFailedOnServer(failed)")
        } catch DirectJobClientError.jobFailedOnServer(status: "failed") {}
        #expect(resultPolls == 1)
    }

    // MARK: - Broker allowedZonePrefixes & Duplicate rekor_logs

    @Test func brokerAttestationPropagatesAllowedZonePrefixesFromBrokerRelease() async throws {
        let trust = helper.makeTrust()
        var payloadObj = try StrictJSONParser.parseObject(helper.releasePayload())
        payloadObj["allowed_zone_prefixes"] = .array([.string("europe-west4-")])
        let euPayload = CanonicalJSON.encode(.object(payloadObj))
        let euRel = try helper.verifiedRelease(trust: trust, payload: euPayload)
        #expect(euRel.allowedZonePrefixes == ["europe-west4-"])

        let pol = helper.workerPolicy()
        let keys = BrokerClientTests.BrokerKeys()
        let doc = helper.identityDoc(keys, policySHA: pol.policySHA256Hex)
        let nonces = TEEProtocolConstants.keyBrokerV2EatNonces(
            clientNonce: helper.clientNonce,
            identityDocCanonical: CanonicalJSON.encode(.object(doc))
        )

        // Build JWT with zone = europe-west4-a.
        let nowSec = BrokerClientTests.nowEpoch
        let claims: [String: Any] = [
            "iss": TEEProtocolConstants.gcpIssuer,
            "aud": TEEProtocolConstants.keyBrokerV2Audience,
            "iat": nowSec - 10, "nbf": nowSec - 10, "exp": nowSec + 300,
            "eat_nonce": nonces, "hwmodel": "GCP_INTEL_TDX", "swname": "CONFIDENTIAL_SPACE",
            "swversion": ["260400"], "dbgstat": "disabled-since-boot", "secboot": true,
            "google_service_accounts": [helper.brokerSA],
            "submods": [
                "container": ["image_digest": helper.brokerImage, "cmd_override": [], "env_override": [:]] as [String: Any],
                "gce": ["project_id": helper.project, "zone": "europe-west4-a"],
                "confidential_space": ["support_attributes": ["STABLE"], "monitoring_enabled": ["memory": false]] as [String: Any],
            ] as [String: Any],
        ]
        let kp = ThreadlineTEECoreTests.testRSAKeyPair
        let h = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: ["alg": "RS256", "kid": kp.kid]))
        let p = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: claims))
        let sig = SecKeyCreateSignature(kp.privateKey, .rsaSignatureMessagePKCS1v15SHA256, Data("\(h).\(p)".utf8) as CFData, nil)! as Data
        let euJWT = "\(h).\(p).\(TEEProtocolConstants.base64URLEncode(sig))"

        // Accepted under EU broker release, rejected under US-only broker release.
        let verified = try await helper.attestationVerifier(euRel).verify(
            .init(identityDoc: doc, oidcJWT: euJWT),
            clientNonce: helper.clientNonce,
            macVerifiedWorkerPolicy: pol
        )
        #expect(verified.bootID == keys.bootID)

        let usRel = try helper.verifiedRelease(trust: trust)
        do {
            _ = try await helper.attestationVerifier(usRel).verify(
                .init(identityDoc: doc, oidcJWT: euJWT),
                clientNonce: helper.clientNonce,
                macVerifiedWorkerPolicy: pol
            )
            Issue.record("expected EU broker to fail under US-only broker release")
        } catch BrokerAttestationError.oidcVerificationFailed {}
    }

    @Test func compiledRootTrustAnchorRejectsDuplicateRekorLogIDs() throws {
        let rootPriv = Curve25519.Signing.PrivateKey()
        let rekorPriv = Curve25519.Signing.PrivateKey()
        let dupLogID = TEEProtocolConstants.sha256Hex(rekorPriv.publicKey.rawRepresentation)
        let pubB64 = rekorPriv.publicKey.rawRepresentation.base64EncodedString()
        let json = CanonicalJSON.encode(.object([
            "schema_version": .int(1),
            "min_policy_version": .int(1),
            "signature_threshold": .int(1),
            "root_keys": .array([.object([
                "key_id": .string("root-1"),
                "ed25519_pubkey_b64": .string(rootPriv.publicKey.rawRepresentation.base64EncodedString()),
            ])]),
            "rekor_logs": .array([
                .object(["log_id_hex": .string(dupLogID), "origin": .string("rekor-a"), "algorithm": .string("ed25519"), "pubkey_b64": .string(pubB64)]),
                .object(["log_id_hex": .string(dupLogID), "origin": .string("rekor-b"), "algorithm": .string("ed25519"), "pubkey_b64": .string(pubB64)]),
            ]),
        ]))
        #expect(throws: ReleasePolicyError.invalidRootBundle("invalid rekor_log entry")) {
            _ = try CompiledRootTrustAnchor.parse(jsonData: json)
        }
    }

    // MARK: - Challenge_id Binding in Grant v2 Plaintext & AAD

    @Test func grantV2BindsChallengeIDInPlaintextAndAADAndRejectsMismatch() async throws {
        let (id, keys, pol, _) = try await helper.verifiedBroker()
        let sealer = ParkGrantSealer(keyStore: InMemoryTEEKeyStore())
        let sealed = try sealer.sealGrant(
            helper.input(grantID: "grant-t1", challengeID: "chk-one-time-42"),
            broker: id, workerPolicy: pol, now: clock
        )
        #expect(sealed.challengeID == "chk-one-time-42")
        let aadObj = try StrictJSONParser.parseObject(sealed.aad)
        #expect(aadObj["challenge_id"]?.stringValue == "chk-one-time-42")
        #expect(aadObj.count == 9)

        let opened = try ParkGrantSealer.openSealedGrant(
            sealed: sealed.sealedPayload, aad: sealed.aad,
            brokerHPKEPrivateKey: keys.hpke, brokerIdentitySHA256Hex: id.identitySHA256Hex
        )
        #expect(opened.doc["challenge_id"]?.stringValue == "chk-one-time-42")

        // Swapping challenge_id in AAD must fail HPKE open / AAD verification.
        let wrongAAD = try BrokerProtocol.parkGrantAAD(
            grantID: "grant-t1", brokerBootID: id.bootID,
            brokerIdentitySHA256Hex: id.identitySHA256Hex,
            challengeID: "chk-different-99",
            tenantID: sealed.tenantID, jobID: "job-1",
            approvedWorkerPolicySHA256Hex: pol.policySHA256Hex,
            cobatchMode: "none", cobatchMaxTenants: 1
        )
        #expect(throws: ParkGrantSealerError.grantOpenFailed("hpke")) {
            _ = try ParkGrantSealer.openSealedGrant(
                sealed: sealed.sealedPayload, aad: wrongAAD,
                brokerHPKEPrivateKey: keys.hpke, brokerIdentitySHA256Hex: id.identitySHA256Hex
            )
        }

        // Invalid challenge_id characters are rejected on sealGrant.
        #expect(throws: ParkGrantSealerError.invalidInput("grant fields")) {
            _ = try sealer.sealGrant(
                self.helper.input(grantID: "grant-t1-bad", challengeID: "../bad/id"),
                broker: id, workerPolicy: pol, now: self.clock
            )
        }
    }

    // MARK: - Broker flow, ID checks, migration and artifact members

    @Test func brokeredFlowAttestsAfterUploadRetriesChallengeExpiredOnceAndNeverResealsOnAlreadyConsumed() async throws {
        defer { MockRegressionBrokerURLProtocol.setHandler(nil) }

        // 1. Verify upload happens BEFORE broker/attestation, and challenge_expired retries at most once!
        let sim1 = BrokerSim()
        let store1 = InMemoryTEEKeyStore()
        let (pol1, rekor1) = try sim1.signedPolicy()
        let (rel1, relRekor1) = try sim1.brokerRelease()
        var trace: [String] = []
        var parkCalls = 0
        var result409Once = false
        var statusSeq = ["batched", "queued", "completed"]
        MockRegressionBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            trace.append("\(req.httpMethod ?? "GET") \(path)")
            if path == "jobs/\(sim1.jobID)/broker-park" {
                parkCalls += 1
                if parkCalls == 1 {
                    let bodyObj = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                    let grantID = bodyObj["grant_id"]?.stringValue ?? ""
                    let challengeID = bodyObj["challenge_id"]?.stringValue ?? ""
                    let payloadBytes = CanonicalJSON.encode(.object([
                        "broker_boot_id": .string(sim1.keys.bootID),
                        "challenge_id": .string(challengeID),
                        "expired_at_unix": .int(Int64(self.clock.timeIntervalSince1970)),
                        "grant_id": .string(grantID),
                        "job_id": .string(sim1.jobID),
                        "schema": .string(BrokerProtocol.challengeExpiredSchema),
                    ]))
                    let sig = try sim1.brokerSign.signature(for: BrokerProtocol.sigDomainChallengeExpired + payloadBytes)
                    let resp = CanonicalJSON.encode(.object([
                        "detail": .string("challenge_expired"),
                        "expired_challenge_proof": .object([
                            "payload_b64": .string(payloadBytes.base64EncodedString()),
                            "signature_b64": .string(sig.base64EncodedString()),
                        ]),
                    ]))
                    return (409, resp)
                }
            }
            if path == "jobs/\(sim1.jobID)/status" {
                let next = statusSeq.isEmpty ? "completed" : statusSeq.removeFirst()
                return (200, sim1.json(["status": .string(next)]))
            }
            if path == "jobs/\(sim1.jobID)/result", !result409Once {
                result409Once = true
                return (409, Data("{\"detail\":\"result_not_ready_yet\"}".utf8))
            }
            return try sim1.handle(req)
        }

        let client1 = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 6),
            trustAnchor: sim1.trust.anchor, keyStore: store1,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self], now: { self.clock }, sleeper: { _ in }
        )
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "chunk-0", plaintext: Data("synthetic".utf8))
        let res1 = try await client1.run(
            bundles: [bundle], priorStateKey: nil,
            clientExportKey: try TEEClientExportKey(keyStore: store1, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store1),
            signedPolicy: pol1, policyRekorBundle: rekor1,
            brokerRelease: rel1, brokerReleaseRekorBundle: relRekor1,
            commitSeqOnSuccess: true
        )
        #expect(res1.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        let uploadIdx = try #require(trace.firstIndex(of: "PUT jobs/\(sim1.jobID)/bundles/chunk-0"))
        let attestIdx = try #require(trace.firstIndex(of: "GET broker/attestation"))
        #expect(uploadIdx < attestIdx) // upload completed BEFORE broker/attestation
        #expect(parkCalls == 2)        // retried once after challenge_expired

        // 2. grant_already_consumed NEVER re-seals; proceeds directly to status polling & receipt verification!
        let sim2 = BrokerSim()
        let store2 = InMemoryTEEKeyStore()
        let (pol2, rekor2) = try sim2.signedPolicy()
        let (rel2, relRekor2) = try sim2.brokerRelease()
        var parkAttempts2 = 0
        MockRegressionBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            if path == "jobs/\(sim2.jobID)/broker-park" {
                parkAttempts2 += 1
                // Actually let sim2 open/store the grant as if the broker consumed it before our ack was lost!
                _ = try sim2.handle(req)
                return (409, Data("{\"detail\":\"grant_already_consumed\"}".utf8))
            }
            return try sim2.handle(req)
        }
        let client2 = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 6),
            trustAnchor: sim2.trust.anchor, keyStore: store2,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self], now: { self.clock }, sleeper: { _ in }
        )
        let res2 = try await client2.run(
            bundles: [bundle], priorStateKey: nil,
            clientExportKey: try TEEClientExportKey(keyStore: store2, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store2),
            signedPolicy: pol2, policyRekorBundle: rekor2,
            brokerRelease: rel2, brokerReleaseRekorBundle: relRekor2,
            commitSeqOnSuccess: true
        )
        #expect(parkAttempts2 == 1) // NEVER re-sealed on grant_already_consumed
        #expect(sim2.attestCalls == 1)
        #expect(res2.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))

        // 2b. The broker's `job_already_consumed` also proceeds without re-sealing.
        let sim2b = BrokerSim()
        let store2b = InMemoryTEEKeyStore()
        let (pol2b, rekor2b) = try sim2b.signedPolicy()
        let (rel2b, relRekor2b) = try sim2b.brokerRelease()
        var parkAttempts2b = 0
        MockRegressionBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            if path == "jobs/\(sim2b.jobID)/broker-park" {
                parkAttempts2b += 1
                _ = try sim2b.handle(req)
                return (409, Data("{\"detail\":\"job_already_consumed\"}".utf8))
            }
            return try sim2b.handle(req)
        }
        let client2b = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 6),
            trustAnchor: sim2b.trust.anchor, keyStore: store2b,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockRegressionBrokerURLProtocol.self], now: { self.clock }, sleeper: { _ in }
        )
        let res2b = try await client2b.run(
            bundles: [bundle], priorStateKey: nil,
            clientExportKey: try TEEClientExportKey(keyStore: store2b, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store2b),
            signedPolicy: pol2b, policyRekorBundle: rekor2b,
            brokerRelease: rel2b, brokerReleaseRekorBundle: relRekor2b,
            commitSeqOnSuccess: true
        )
        #expect(parkAttempts2b == 1) // NEVER re-sealed on job_already_consumed
        #expect(sim2b.attestCalls == 1)
        #expect(res2b.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))

        // 3. Pre-update Codable records (no challengeID field) still decode cleanly.
        let legacyPendingJSON = Data("""
        {"jobID":"job-old-1","grantID":"grant-old-1","tenantID":"\(String(repeating: "a", count: 64))","seq":1,"prevManifestHash":null,"inputManifestSHA256":"\(String(repeating: "b", count: 64))","allowedImageDigests":["\(helper.workerImage)"],"allowedWeightsHashes":["\(helper.weights)"],"cobatchMode":"none","cobatchMaxTenants":1}
        """.utf8)
        let decodedPending = try JSONDecoder().decode(BrokeredPendingJob.self, from: legacyPendingJSON)
        #expect(decodedPending.jobID == "job-old-1")
    }

    @Test func isValidIDRejectsDotsTraversalAndNewlinesAndRecordRejectsTamperedJobID() throws {
        // Invalid IDs (dots, leading punctuation, slashes, percent-encoding, newline, empty, >128 chars)
        for bad in ["", ".", "..", "../etc", "a/b", "%2e%2e", "id\n", "-dash", "_under", ":colon", String(repeating: "a", count: 129)] {
            #expect(!BrokerProtocol.isValidID(bad), "expected invalid ID: \(bad)")
        }
        // Valid IDs
        for good in ["job-1", "chk-0123456789abcdef0123456789abcdef", "A.b_c:1-2", String(repeating: "z", count: 128)] {
            #expect(BrokerProtocol.isValidID(good), "expected valid ID: \(good)")
        }
        // Tampered persisted ParkedGrantRecord with jobID = ".." fails closed on load.
        let store = InMemoryTEEKeyStore()
        let badRec = ParkedGrantRecord(
            grantID: "grant-ok", jobID: "..", bootID: String(repeating: "0", count: 64),
            signPubB64: Data(repeating: 1, count: 32).base64EncodedString(),
            identityHash: String(repeating: "a", count: 64), policySHA256: String(repeating: "b", count: 64),
            grantDigest: String(repeating: "c", count: 64), cobatchMode: "none", cobatchMaxTenants: 1, state: .parked
        )
        try store.save(account: ParkGrantSealer.grantAccountPrefix + "grant-ok", data: try JSONEncoder().encode(badRec))
        #expect(throws: ParkGrantSealerError.persistenceFailure) {
            _ = try ParkGrantSealer(keyStore: store).record(grantID: "grant-ok")
        }
    }

    @Test func migrationCoversAllFourStatesNeverRegressesAndReadOnlyChecksNeverMintKeys() throws {
        let h1 = String(repeating: "11", count: 32)
        let h2 = String(repeating: "22", count: 32)
        let h3 = String(repeating: "33", count: 32)
        let h4 = String(repeating: "44", count: 32)
        let canonical = String(repeating: "cc", count: 32)
        let legacy = "local-tenant"

        // Read-only helpers NEVER mint keys on an empty store.
        let emptyStore = InMemoryTEEKeyStore()
        #expect(try TEEClientExportKey.loadExisting(keyStore: emptyStore) == nil)
        #expect(try ParkGrantSealer(keyStore: emptyStore).existingTenantID() == nil)
        #expect(try emptyStore.load(account: TEEClientExportKey.keychainAccount) == nil)
        #expect(try emptyStore.load(account: ParkGrantSealer.tenantKeyAccount) == nil)

        // State 1: Neither
        let s1 = MonotonicSeqStore(keyStore: InMemoryTEEKeyStore())
        #expect(try s1.migrateLegacyIfNeeded(from: legacy, to: canonical) == false)
        #expect(try s1.expectedNext(for: canonical).seq == 1)

        // State 2: Brokered-only (canonical=2, legacy=0)
        let s2 = MonotonicSeqStore(keyStore: InMemoryTEEKeyStore())
        try s2.commit(tenantID: canonical, seq: 1, prevManifestHash: nil, manifestHash: h1)
        try s2.commit(tenantID: canonical, seq: 2, prevManifestHash: h1, manifestHash: h2)
        #expect(try s2.migrateLegacyIfNeeded(from: legacy, to: canonical) == false)
        #expect(try s2.expectedNext(for: canonical) == (seq: 3, prevManifestHash: h2))

        // State 3: Direct-only (legacy=2, canonical=0) -> migrates to seq=3, keeps legacy until canonical commits 3
        let s3 = MonotonicSeqStore(keyStore: InMemoryTEEKeyStore())
        try s3.commit(tenantID: legacy, seq: 1, prevManifestHash: nil, manifestHash: h1)
        try s3.commit(tenantID: legacy, seq: 2, prevManifestHash: h1, manifestHash: h2)
        #expect(try s3.migrateLegacyIfNeeded(from: legacy, to: canonical) == true)
        #expect(try s3.expectedNext(for: canonical) == (seq: 3, prevManifestHash: h2))
        // Legacy is STILL present before canonical commits 3.
        try s3.clearLegacyIfSuperseded(legacyTenantID: legacy, canonicalTenantID: canonical)
        #expect(try s3.state(for: legacy).lastSeq == 2)
        // Once canonical commits 3, clearLegacyIfSuperseded removes legacy.
        try s3.commit(tenantID: canonical, seq: 3, prevManifestHash: h2, manifestHash: h3)
        try s3.clearLegacyIfSuperseded(legacyTenantID: legacy, canonicalTenantID: canonical)
        #expect(try s3.state(for: legacy).lastSeq == 0)

        // State 4: Both (legacy=3, canonical=1) + downgrade check (legacy advances to 4 -> canonical re-migrates to 5)
        let s4 = MonotonicSeqStore(keyStore: InMemoryTEEKeyStore())
        try s4.commit(tenantID: canonical, seq: 1, prevManifestHash: nil, manifestHash: h1)
        try s4.commit(tenantID: legacy, seq: 1, prevManifestHash: nil, manifestHash: h1)
        try s4.commit(tenantID: legacy, seq: 2, prevManifestHash: h1, manifestHash: h2)
        try s4.commit(tenantID: legacy, seq: 3, prevManifestHash: h2, manifestHash: h3)
        #expect(try s4.migrateLegacyIfNeeded(from: legacy, to: canonical) == true)
        #expect(try s4.expectedNext(for: canonical) == (seq: 4, prevManifestHash: h3))
        // Simulate downgrade advancing legacy to 4 -> re-upgrade advances canonical to 5 (never regresses!).
        try s4.commit(tenantID: legacy, seq: 4, prevManifestHash: h3, manifestHash: h4)
        #expect(try s4.migrateLegacyIfNeeded(from: legacy, to: canonical) == true)
        #expect(try s4.expectedNext(for: canonical) == (seq: 5, prevManifestHash: h4))
    }

    @Test func openOutputArtifactHandlesOptionalGraphHTMLAndRejectsStrippedSignedMember() throws {
        let store = InMemoryTEEKeyStore()
        let exportKey = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        let ephEd = Curve25519.Signing.PrivateKey()
        let jobID = "job-s2t8"
        let tid = String(repeating: "ee", count: 32)
        let kGraph = Data(repeating: 0x11, count: 32)
        let sNext = Data(repeating: 0x22, count: 32)
        let wrapped = try DirectJobKeyRelease.wrapArtifactKeys(
            kGraph: kGraph, sNext: sNext, clientExportPubKey: exportKey.publicKeyData, jobID: jobID
        )
        let summary = VerifiedTEEEnclaveSummary(
            hwModel: "GCP_INTEL_TDX", gpuHwModel: "GCP_NVIDIA_H100", gpuCCMode: "ON", gpuCCFeature: "SPT",
            secureBoot: true, swVersion: 260400, dbgStat: "disabled-since-boot", zone: "us-central1-a",
            imageDigest: helper.workerImage, projectID: helper.project, serviceAccount: helper.workerSA,
            verifiedAt: clock, expiresAt: clock.addingTimeInterval(300)
        )
        let att = VerifiedTEEJobAttestation(
            jobID: jobID, manifestHash: Data(repeating: 0x33, count: 32),
            ephX25519PubKey: Data(repeating: 0x44, count: 32),
            ephEd25519PubKey: ephEd.publicKey.rawRepresentation,
            tlsSPKISHA256: nil, oidcJWTSha256: Data(repeating: 0x55, count: 32),
            imageDigest: helper.workerImage, verifiedAt: clock, expiresAt: clock.addingTimeInterval(300),
            summary: summary
        )
        func makeBundle(seq: UInt64, prev: String?, includeGraphHTMLInManifest: Bool, stripGraphHTML: Bool) throws -> EncryptedOutputArtifact {
            let dbBytes = Data("db-\(seq)".utf8)
            let stateBytes = Data("{\"seq\":\(seq)}".utf8)
            let htmlBytes = Data("<html>dial</html>".utf8)
            func seal(_ name: String, _ pt: Data, _ key: Data) throws -> Data {
                let aad = DirectJobKeyRelease.memberAAD(
                    imageDigest: helper.workerImage, jobID: jobID, member: name,
                    prevManifestHash: prev, seq: seq, tenantID: tid, weightsHash: helper.weights
                )
                return try ChaChaPoly.seal(pt, using: SymmetricKey(data: key), authenticating: aad).combined
            }
            var mObj: [String: StrictJSONValue] = [
                "graph.db": .object(["key_role": .string("graph"), "sha256": .string(TEEProtocolConstants.sha256Hex(dbBytes))]),
                "graph-state.json": .object(["key_role": .string("state"), "sha256": .string(TEEProtocolConstants.sha256Hex(stateBytes))]),
            ]
            var enc: [String: Data] = [
                "graph.db": try seal("graph.db", dbBytes, kGraph),
                "graph-state.json": try seal("graph-state.json", stateBytes, sNext),
            ]
            if includeGraphHTMLInManifest {
                mObj["graph.html"] = .object(["key_role": .string("graph"), "sha256": .string(TEEProtocolConstants.sha256Hex(htmlBytes))])
                if !stripGraphHTML {
                    enc["graph.html"] = try seal("graph.html", htmlBytes, kGraph)
                }
            }
            let manifest = CanonicalJSON.encode(.object([
                "format_version": .string("threadline-artifact-bundle/v2"),
                "image_digest": .string(helper.workerImage), "job_id": .string(jobID),
                "members": .object(mObj), "prev_manifest_hash": prev.map { .string($0) } ?? .null,
                "seq": .int(Int64(seq)), "tenant_id": .string(tid), "weights_hash": .string(helper.weights),
            ]))
            return EncryptedOutputArtifact(
                manifestBytes: manifest, manifestSignature: try ephEd.signature(for: manifest),
                wrappedArtifactKeys: wrapped, encryptedMembers: enc
            )
        }

        let seqStore = MonotonicSeqStore(keyStore: InMemoryTEEKeyStore())
        // 1. Bundle WITH graph.html succeeds.
        let b1 = try makeBundle(seq: 1, prev: nil, includeGraphHTMLInManifest: true, stripGraphHTML: false)
        let o1 = try DirectJobKeyRelease.openOutputArtifact(
            b1, attestation: att, tenantID: tid, clientExportKey: exportKey,
            approvedWeightsHashes: [helper.weights], seqStore: seqStore, commitSequence: true
        )
        #expect(o1.members["graph.html"] == Data("<html>dial</html>".utf8))

        // 2. Bundle WITHOUT graph.html (e.g., withheld) succeeds cleanly.
        let b2 = try makeBundle(seq: 2, prev: o1.manifestHash, includeGraphHTMLInManifest: false, stripGraphHTML: false)
        let o2 = try DirectJobKeyRelease.openOutputArtifact(
            b2, attestation: att, tenantID: tid, clientExportKey: exportKey,
            approvedWeightsHashes: [helper.weights], seqStore: seqStore, commitSequence: true
        )
        #expect(o2.members["graph.html"] == nil)
        #expect(o2.members["graph.db"] == Data("db-2".utf8))

        // 3. Bundle where graph.html is in signed manifest but stripped from encryptedMembers FAILS CLOSED!
        let b3 = try makeBundle(seq: 3, prev: o2.manifestHash, includeGraphHTMLInManifest: true, stripGraphHTML: true)
        #expect(throws: DirectJobKeyReleaseError.missingEncryptedMember("graph.html")) {
            _ = try DirectJobKeyRelease.openOutputArtifact(
                b3, attestation: att, tenantID: tid, clientExportKey: exportKey,
                approvedWeightsHashes: [helper.weights], seqStore: seqStore, commitSequence: true
            )
        }
    }
}
