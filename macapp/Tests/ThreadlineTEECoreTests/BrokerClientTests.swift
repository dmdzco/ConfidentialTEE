// BrokerClientTests.swift — Key Broker v2 Swift client: release policy, attestation, Grant v2 sealing,
// park/release receipts, reboot detection, and GCP verifier alignment (all synthetic data).
import CryptoKit
import Foundation
import Security
import Testing
@testable import ThreadlineTEECore

@Suite(.serialized)
struct BrokerClientTests {
    typealias Stub = ThreadlineTEECoreTests.StubJWKS
    static let nowEpoch: Int64 = 1_800_000_000
    static let nowDate = Date(timeIntervalSince1970: TimeInterval(nowEpoch))
    static let clock: @Sendable () -> Date = { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) }

    let brokerImage = "sha256:" + String(repeating: "b1", count: 32)
    let workerImage = "sha256:" + String(repeating: "a2", count: 32)
    let weights = String(repeating: "c3", count: 32)
    let project = "threadline-prod-tee"
    let brokerSA = "broker@threadline-prod-tee.iam.gserviceaccount.com"
    let workerSA = "teegen@threadline-prod-tee.iam.gserviceaccount.com"

    // MARK: Fixtures

    struct Trust {
        let anchor: CompiledRootTrustAnchor
        let rootPriv: Curve25519.Signing.PrivateKey
        let rekorPriv: Curve25519.Signing.PrivateKey
        let logIDHex: String
        let origin: String
    }

    func makeTrust(threshold: Int = 1, minBrokerRelease: UInt64 = 1) -> Trust {
        let root = Curve25519.Signing.PrivateKey()
        let rekor = Curve25519.Signing.PrivateKey()
        let logID = TEEProtocolConstants.sha256Hex(rekor.publicKey.rawRepresentation)
        let origin = "rekor.sigstore.dev - 2026"
        let anchor = CompiledRootTrustAnchor(
            minPolicyVersion: 1, minBrokerReleaseVersion: minBrokerRelease, signatureThreshold: threshold,
            rootKeys: [.init(keyID: "root-1", ed25519PublicKey: root.publicKey.rawRepresentation)],
            rekorLogs: [.init(logIDHex: logID, origin: origin, publicKeyBytes: rekor.publicKey.rawRepresentation, algorithm: .ed25519)]
        )
        return Trust(anchor: anchor, rootPriv: root, rekorPriv: rekor, logIDHex: logID, origin: origin)
    }

    func rekorBundle(_ t: Trust, subjectHex: String) throws -> RekorInclusionBundle {
        let entry = Data("{\"apiVersion\":\"0.0.1\",\"kind\":\"hashedrekord\",\"spec\":{\"data\":{\"hash\":{\"algorithm\":\"sha256\",\"value\":\"\(subjectHex)\"}}}}".utf8)
        let leaf = RekorInclusionVerifier.rfc6962LeafHash(entry)
        let sib = TEEProtocolConstants.sha256Data(Data("sibling".utf8))
        let root = RekorInclusionVerifier.rfc6962NodeHash(left: leaf, right: sib)
        let body = "\(t.origin)\n2\n\(root.base64EncodedString())\n"
        return RekorInclusionBundle(
            logIDHex: t.logIDHex, logIndex: 0, treeSize: 2, entryBytes: entry, inclusionProofHashes: [sib],
            checkpointBody: body, checkpointSignature: try t.rekorPriv.signature(for: Data(body.utf8))
        )
    }

    func releasePayload(version: Int64 = 1, expiresOffset: Int64 = 86_400, minWorker: Int64 = 1,
                        audience: String = TEEProtocolConstants.keyBrokerV2Audience,
                        cobatch: String = "single_tenant") -> Data {
        CanonicalJSON.encode(.object([
            "schema": .string("tl.broker-release/v1"),
            "release_version": .int(version),
            "issued_at": .int(Self.nowEpoch - 60),
            "expires_at": .int(Self.nowEpoch + expiresOffset),
            "allowed_image_digests": .array([.string(brokerImage)]),
            "hwmodel": .string("GCP_INTEL_TDX"),
            "min_swversion": .int(260400),
            "require_support_attribute": .string("STABLE"),
            "project_id": .string(project),
            "service_account": .string(brokerSA),
            "audience": .string(audience),
            "cobatch_mode": .string(cobatch),
            "multi_tenant_worker_digests": .array(cobatch == "single_tenant" ? [] : [.string(workerImage)]),
            "min_worker_policy_version": .int(minWorker),
            "max_grant_ttl_seconds": .int(86_400),
        ]))
    }

    func sign(_ t: Trust, _ payload: Data, domain: Data = BrokerProtocol.releaseDomain) throws -> SignedBrokerReleaseEnvelope {
        SignedBrokerReleaseEnvelope(
            canonicalPayload: payload,
            signatures: [.init(keyID: "root-1", signature: try t.rootPriv.signature(for: domain + payload))]
        )
    }

    func verifiedRelease(
        trust t: Trust, store: TEEKeyStore = InMemoryTEEKeyStore(), payload: Data? = nil
    ) throws -> VerifiedBrokerRelease {
        let p = payload ?? releasePayload()
        return try BrokerReleasePolicyVerifier(trustAnchor: t.anchor, keyStore: store, now: Self.clock)
            .verifyAndAccept(try sign(t, p), rekorBundle: try rekorBundle(t, subjectHex: TEEProtocolConstants.sha256Hex(p)))
    }

    func workerPolicy(version: UInt64 = 7, sha: String = String(repeating: "7a", count: 32)) -> VerifiedReleasePolicy {
        VerifiedReleasePolicy(
            policyVersion: version, minSwVersion: 260400, allowedZonePrefixes: ["us-"], projectID: project,
            serviceAccount: workerSA, approvedImageDigests: [workerImage], approvedWeightsHashes: [weights],
            issuedAt: Self.nowDate.addingTimeInterval(-60), expiresAt: Self.nowDate.addingTimeInterval(86_400),
            policySHA256Hex: sha
        )
    }

    struct BrokerKeys {
        let hpke = Curve25519.KeyAgreement.PrivateKey()
        let sign = Curve25519.Signing.PrivateKey()
        let bootID = String(repeating: "0b", count: 32)
    }

    func identityDoc(_ k: BrokerKeys, policySHA: String, policyVersion: Int64 = 7, boot: String? = nil,
                     cobatch: String = "single_tenant") -> [String: StrictJSONValue] {
        [
            "schema": .string("tl.broker-identity/v2"),
            "boot_id": .string(boot ?? k.bootID),
            "hpke_pub_b64": .string(k.hpke.publicKey.rawRepresentation.base64EncodedString()),
            "sign_pub_b64": .string(k.sign.publicKey.rawRepresentation.base64EncodedString()),
            "active_policy_sha256": .string(policySHA),
            "active_policy_version": .int(policyVersion),
            "cobatch_mode": .string(cobatch),
            "max_grant_ttl_seconds": .int(86_400),
        ]
    }

    func makeJWT(
        audience: String, nonces: [String], image: String, sa: String, supportAttrs: [String] = ["STABLE"],
        gpu: Bool = false, instanceID: String? = nil, extra: [String: Any] = [:]
    ) throws -> String {
        var gce = ["project_id": project, "zone": "us-central1-a"]
        gce["instance_id"] = instanceID
        var submods: [String: Any] = [
            "container": ["image_digest": image, "cmd_override": [], "env_override": [:]] as [String: Any],
            "gce": gce,
            "confidential_space": ["support_attributes": supportAttrs, "monitoring_enabled": ["memory": false]] as [String: Any],
        ]
        if gpu {
            submods["nvidia_gpu"] = ["cc_mode": "ON", "cc_feature": "SPT", "gpus": [["hwmodel": "GCP_NVIDIA_H100"]]] as [String: Any]
        }
        var claims: [String: Any] = [
            "iss": TEEProtocolConstants.gcpIssuer, "aud": audience,
            "iat": Self.nowEpoch - 10, "nbf": Self.nowEpoch - 10, "exp": Self.nowEpoch + 300,
            "eat_nonce": nonces, "hwmodel": "GCP_INTEL_TDX", "swname": "CONFIDENTIAL_SPACE",
            "swversion": ["260400"], "dbgstat": "disabled-since-boot", "secboot": true,
            "google_service_accounts": [sa], "submods": submods,
        ]
        for (k, v) in extra { claims[k] = v }
        let kp = ThreadlineTEECoreTests.testRSAKeyPair
        let h = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: ["alg": "RS256", "kid": kp.kid]))
        let p = TEEProtocolConstants.base64URLEncode(try JSONSerialization.data(withJSONObject: claims))
        let sig = SecKeyCreateSignature(kp.privateKey, .rsaSignatureMessagePKCS1v15SHA256, Data("\(h).\(p)".utf8) as CFData, nil)! as Data
        return "\(h).\(p).\(TEEProtocolConstants.base64URLEncode(sig))"
    }

    let clientNonce = Data((0..<32).map { UInt8($0 &+ 5) })

    func brokerJWT(doc: [String: StrictJSONValue], nonce: Data? = nil, audience: String = TEEProtocolConstants.keyBrokerV2Audience,
                   image: String? = nil, supportAttrs: [String] = ["STABLE"], extra: [String: Any] = [:]) throws -> String {
        try makeJWT(
            audience: audience,
            nonces: TEEProtocolConstants.keyBrokerV2EatNonces(clientNonce: nonce ?? clientNonce, identityDocCanonical: CanonicalJSON.encode(.object(doc))),
            image: image ?? brokerImage, sa: brokerSA, supportAttrs: supportAttrs, extra: extra
        )
    }

    func verifiedBroker(
        policy: VerifiedReleasePolicy? = nil, keys: BrokerKeys = BrokerKeys(), trust: Trust? = nil
    ) async throws -> (VerifiedBrokerIdentity, BrokerKeys, VerifiedReleasePolicy, VerifiedBrokerRelease) {
        let pol = policy ?? workerPolicy()
        let rel = try verifiedRelease(trust: trust ?? makeTrust())
        let doc = identityDoc(keys, policySHA: pol.policySHA256Hex, policyVersion: Int64(pol.policyVersion))
        let id = try await BrokerAttestationVerifier(release: rel, jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock)
            .verify(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc)), clientNonce: clientNonce, macVerifiedWorkerPolicy: pol)
        return (id, keys, pol, rel)
    }

    func attestationVerifier(_ rel: VerifiedBrokerRelease) -> BrokerAttestationVerifier {
        BrokerAttestationVerifier(release: rel, jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock)
    }

    // MARK: BrokerReleasePolicy

    @Test func brokerReleaseVerifiesAndPersistsHighWaterMark() throws {
        let t = makeTrust()
        let store = InMemoryTEEKeyStore()
        let rel = try verifiedRelease(trust: t, store: store, payload: releasePayload(version: 5))
        #expect(rel.releaseVersion == 5)
        #expect(rel.cobatchMode == "single_tenant")
        #expect(rel.releaseSHA256Hex == TEEProtocolConstants.sha256Hex(releasePayload(version: 5)))
        #expect(try BrokerReleasePolicyVerifier(trustAnchor: t.anchor, keyStore: store).currentMinimumReleaseVersion() == 5)
        // Rollback to version 4 (validly signed + in Rekor) must fail.
        #expect(throws: BrokerReleaseError.releaseVersionRollback(found: 4, minimumRequired: 5)) {
            _ = try self.verifiedRelease(trust: t, store: store, payload: self.releasePayload(version: 4))
        }
    }

    @Test func brokerReleaseRejectsBadSignatureDomainRekorExpiryAndFloor() throws {
        let t = makeTrust()
        let p = releasePayload()
        let rekor = try rekorBundle(t, subjectHex: TEEProtocolConstants.sha256Hex(p))
        let v = BrokerReleasePolicyVerifier(trustAnchor: t.anchor, keyStore: InMemoryTEEKeyStore(), now: Self.clock)
        // Signature without the broker-release domain (worker-policy style replay).
        #expect(throws: BrokerReleaseError.thresholdNotMet(valid: 0, required: 1)) {
            _ = try v.verifyAndAccept(try self.sign(t, p, domain: Data()), rekorBundle: rekor)
        }
        // Rekor entry for a different subject (e.g. image digest / other payload).
        #expect(throws: BrokerReleaseError.rekor(.entryDigestMismatch)) {
            _ = try v.verifyAndAccept(try self.sign(t, p), rekorBundle: try self.rekorBundle(t, subjectHex: String(repeating: "11", count: 32)))
        }
        // Expired.
        let expired = releasePayload(expiresOffset: -5)
        #expect(throws: BrokerReleaseError.expired) {
            _ = try v.verifyAndAccept(try self.sign(t, expired), rekorBundle: try self.rekorBundle(t, subjectHex: TEEProtocolConstants.sha256Hex(expired)))
        }
        // Wrong audience (v1).
        let v1 = releasePayload(audience: "https://byblio.ai/threadline/attestation/key-broker/v1")
        #expect(throws: BrokerReleaseError.invalidPayload("audience")) {
            _ = try v.verifyAndAccept(try self.sign(t, v1), rekorBundle: try self.rekorBundle(t, subjectHex: TEEProtocolConstants.sha256Hex(v1)))
        }
        // Compiled floor.
        let t3 = makeTrust(minBrokerRelease: 3)
        let low = releasePayload(version: 2)
        #expect(throws: BrokerReleaseError.releaseVersionRollback(found: 2, minimumRequired: 3)) {
            _ = try BrokerReleasePolicyVerifier(trustAnchor: t3.anchor, keyStore: nil, now: Self.clock)
                .verifyAndAccept(try self.sign(t3, low), rekorBundle: try self.rekorBundle(t3, subjectHex: TEEProtocolConstants.sha256Hex(low)))
        }
        // min_worker_policy_version enforced against Mac-verified worker policy.
        let rel = try verifiedRelease(trust: t, payload: releasePayload(minWorker: 9))
        #expect(throws: BrokerReleaseError.workerPolicyBelowBrokerFloor(found: 7, minimumRequired: 9)) {
            try rel.requireWorkerPolicy(self.workerPolicy(version: 7))
        }
    }

    // MARK: BrokerAttestationVerifier

    @Test func brokerAttestationVerifiesPinsFromReleaseAndBindsIdentity() async throws {
        let (id, keys, pol, _) = try await verifiedBroker()
        #expect(id.bootID == keys.bootID)
        #expect(id.activePolicySHA256 == pol.policySHA256Hex)
        #expect(id.identitySHA256Hex == TEEProtocolConstants.sha256Hex(id.identityCanonical))
        #expect(id.hpkePub == keys.hpke.publicKey.rawRepresentation)
    }

    @Test func brokerAttestationNegativesFailClosed() async throws {
        let t = makeTrust()
        let rel = try verifiedRelease(trust: t)
        let pol = workerPolicy()
        let keys = BrokerKeys()
        let doc = identityDoc(keys, policySHA: pol.policySHA256Hex)
        let v = attestationVerifier(rel)

        func expectFail(_ response: BrokerAttestationResponse, nonce: Data? = nil, policy: VerifiedReleasePolicy? = nil,
                        _ match: (BrokerAttestationError) -> Bool, sourceLocation: SourceLocation = #_sourceLocation) async {
            do {
                _ = try await v.verify(response, clientNonce: nonce ?? clientNonce, macVerifiedWorkerPolicy: policy ?? pol)
                Issue.record("expected failure", sourceLocation: sourceLocation)
            } catch let e as BrokerAttestationError {
                #expect(match(e), "\(e)", sourceLocation: sourceLocation)
            } catch { Issue.record("wrong error \(error)", sourceLocation: sourceLocation) }
        }
        func isOIDC(_ e: BrokerAttestationError) -> Bool { if case .oidcVerificationFailed = e { return true }; return false }

        // Unsigned / garbage JWT.
        await expectFail(.init(identityDoc: doc, oidcJWT: "a.b.c"), isOIDC)
        // Replayed challenge (wrong client nonce).
        await expectFail(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc)), nonce: Data(repeating: 9, count: 32), isOIDC)
        // Identity doc swapped after attestation (eat_nonce[1] mismatch).
        var tampered = doc; tampered["sign_pub_b64"] = .string(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString())
        await expectFail(.init(identityDoc: tampered, oidcJWT: try brokerJWT(doc: doc)), isOIDC)
        // v1 audience.
        await expectFail(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc, audience: "https://byblio.ai/threadline/attestation/key-broker/v1")), isOIDC)
        // Unpinned broker image.
        await expectFail(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc, image: workerImage)), isOIDC)
        // Debug support attribute (substring, case-insensitive).
        await expectFail(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc, supportAttrs: ["STABLE", "Some-DeBuG-image"])), isOIDC)
        // Fake markers.
        await expectFail(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc, extra: ["x-nvidia-local-dev-fake": true])), isOIDC)
        // Broker rebooted onto an older (still signed) worker policy.
        let older = identityDoc(keys, policySHA: String(repeating: "6f", count: 32), policyVersion: 6)
        await expectFail(.init(identityDoc: older, oidcJWT: try brokerJWT(doc: older)), { $0 == .activePolicyMismatch })
        // Cobatch mode differs from the signed release.
        let multi = identityDoc(keys, policySHA: pol.policySHA256Hex, cobatch: "opt_in_isolated_v1")
        await expectFail(.init(identityDoc: multi, oidcJWT: try brokerJWT(doc: multi)), { $0 == .cobatchModeMismatch })
        // Extra / missing identity fields.
        var extra = doc; extra["cross_tenant_allowed"] = .bool(true)
        await expectFail(.init(identityDoc: extra, oidcJWT: try brokerJWT(doc: extra)), { if case .invalidIdentityDocument = $0 { return true }; return false })
        // Worker policy below release floor.
        let relHigh = try verifiedRelease(trust: t, payload: releasePayload(minWorker: 9))
        do {
            _ = try await attestationVerifier(relHigh).verify(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc)), clientNonce: clientNonce, macVerifiedWorkerPolicy: pol)
            Issue.record("expected failure")
        } catch let e as BrokerAttestationError { #expect(e == .workerPolicyBelowBrokerFloor) }
    }

    @Test func keyBrokerRoleDoesNotRequireH100ButTeeGenAndWorkerDo() async throws {
        let doc = identityDoc(BrokerKeys(), policySHA: String(repeating: "7a", count: 32))
        let verifier = TEEGCPAttestationVerifier(
            approvedImageDigests: [brokerImage], projectID: project, serviceAccount: brokerSA, minSwVersion: 260400,
            jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock
        )
        let canonical = CanonicalJSON.encode(.object(doc))
        let hpke = Data(repeating: 1, count: 32)
        let ok = await verifier.verify(.init(oidcJWT: try brokerJWT(doc: doc), ephX25519PubKey: hpke), clientNonce: clientNonce, role: .keyBrokerV2(identityDocCanonical: canonical))
        #expect(ok.ok)
        // Brokered worker without nvidia_gpu block is rejected.
        let nonces = ["a", "b"].map { TEEProtocolConstants.sha256Hex(Data($0.utf8)) }
        let wv = TEEGCPAttestationVerifier(
            approvedImageDigests: [workerImage], projectID: project, serviceAccount: workerSA, minSwVersion: 260400,
            jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock
        )
        let noGPU = try makeJWT(audience: TEEProtocolConstants.batchWorkerAudience, nonces: nonces, image: workerImage, sa: workerSA, gpu: false)
        let r1 = await wv.verify(.init(oidcJWT: noGPU, ephX25519PubKey: hpke), clientNonce: clientNonce, role: .brokeredWorker(expectedEatNonces: nonces))
        #expect(!r1.ok)
        let withGPU = try makeJWT(audience: TEEProtocolConstants.batchWorkerAudience, nonces: nonces, image: workerImage, sa: workerSA, gpu: true)
        let r2 = await wv.verify(.init(oidcJWT: withGPU, ephX25519PubKey: hpke), clientNonce: clientNonce, role: .brokeredWorker(expectedEatNonces: nonces))
        #expect(r2.ok)
        // Wrong ordered nonces.
        let r3 = await wv.verify(.init(oidcJWT: withGPU, ephX25519PubKey: hpke), clientNonce: clientNonce, role: .brokeredWorker(expectedEatNonces: nonces.reversed()))
        #expect(!r3.ok)
    }

    // MARK: Grant sealing

    func input(grantID: String = "grant-1", challengeID: String = "chk-1", ttl: Int = 3600, images: [String]? = nil,
               cobatch: String = "none", maxTenants: Int = 1) -> ParkGrantInput {
        ParkGrantInput(
            grantID: grantID, jobID: "job-1", seq: 1, prevManifestHash: nil,
            inputManifestSHA256: String(repeating: "d4", count: 32),
            bundleKeys: ["bundle-1": Data(repeating: 7, count: 32)], priorStateKey: nil,
            clientExportPubKey: Data(repeating: 9, count: 32),
            allowedWorkerImageDigests: images ?? [workerImage], allowedWorkerWeightsHashes: [weights],
            challengeID: challengeID, ttlSeconds: ttl,
            cobatchMode: cobatch, cobatchMaxTenants: maxTenants
        )
    }

    @Test func grantV2SealsOpensAndBindsTenantIdentity() async throws {
        let (id, keys, pol, _) = try await verifiedBroker()
        let sealer = ParkGrantSealer(keyStore: InMemoryTEEKeyStore())
        let sealed = try sealer.sealGrant(input(), broker: id, workerPolicy: pol, now: Self.nowDate)
        #expect(sealed.tenantID == TEEProtocolConstants.sha256Hex(try sealer.tenantPublicKey()))
        #expect(try sealer.tenantID() == sealed.tenantID)
        let opened = try ParkGrantSealer.openSealedGrant(
            sealed: sealed.sealedPayload, aad: sealed.aad, brokerHPKEPrivateKey: keys.hpke, brokerIdentitySHA256Hex: id.identitySHA256Hex
        )
        #expect(opened.grantDigestHex == sealed.grantDigestHex)
        #expect(opened.doc["tenant_id"]?.stringValue == sealed.tenantID)
        #expect(opened.doc["max_attempts"]?.int64Value == 1)
        #expect(opened.doc["cobatch"]?.objectValue?["mode"]?.stringValue == "none")
        // Tenant key is persistent: a second sealer on the same store reuses it.
        let store = InMemoryTEEKeyStore()
        #expect(try ParkGrantSealer(keyStore: store).tenantID() == ParkGrantSealer(keyStore: store).tenantID())
        // Tampered AAD / wrong identity pin / wrong key all fail.
        var badAAD = sealed.aad; badAAD[badAAD.count - 3] ^= 0x01
        #expect(throws: (any Error).self) {
            _ = try ParkGrantSealer.openSealedGrant(sealed: sealed.sealedPayload, aad: badAAD, brokerHPKEPrivateKey: keys.hpke, brokerIdentitySHA256Hex: id.identitySHA256Hex)
        }
        #expect(throws: (any Error).self) {
            _ = try ParkGrantSealer.openSealedGrant(sealed: sealed.sealedPayload, aad: sealed.aad, brokerHPKEPrivateKey: Curve25519.KeyAgreement.PrivateKey(), brokerIdentitySHA256Hex: id.identitySHA256Hex)
        }
        var flipped = sealed.sealedPayload; flipped[flipped.count - 1] ^= 0x01
        #expect(throws: (any Error).self) {
            _ = try ParkGrantSealer.openSealedGrant(sealed: flipped, aad: sealed.aad, brokerHPKEPrivateKey: keys.hpke, brokerIdentitySHA256Hex: id.identitySHA256Hex)
        }
    }

    @Test func grantV2RejectsPolicyMismatchTTLWideningAndDuplicates() async throws {
        let (id, _, pol, _) = try await verifiedBroker()
        let sealer = ParkGrantSealer(keyStore: InMemoryTEEKeyStore())
        #expect(throws: ParkGrantSealerError.policyMismatch) {
            _ = try sealer.sealGrant(self.input(), broker: id, workerPolicy: self.workerPolicy(sha: String(repeating: "00", count: 32)), now: Self.nowDate)
        }
        #expect(throws: ParkGrantSealerError.ttlOutOfBounds) { _ = try sealer.sealGrant(self.input(ttl: 59), broker: id, workerPolicy: pol, now: Self.nowDate) }
        #expect(throws: ParkGrantSealerError.ttlOutOfBounds) { _ = try sealer.sealGrant(self.input(ttl: 86_401), broker: id, workerPolicy: pol, now: Self.nowDate) }
        #expect(throws: ParkGrantSealerError.invalidInput("grant widens worker policy")) {
            _ = try sealer.sealGrant(self.input(images: ["sha256:" + String(repeating: "ee", count: 32)]), broker: id, workerPolicy: pol, now: Self.nowDate)
        }
        _ = try sealer.sealGrant(input(), broker: id, workerPolicy: pol, now: Self.nowDate)
    }

    // MARK: Park receipt / reboot

    func parkReceipt(_ s: SealedParkGrant, id: VerifiedBrokerIdentity, keys: BrokerKeys?, signWith: Curve25519.Signing.PrivateKey?,
                     digest: String? = nil) -> [String: StrictJSONValue] {
        let ack: [String: StrictJSONValue] = [
            "approved_worker_policy_sha256": .string(s.approvedWorkerPolicySHA256Hex),
            "broker_boot_id": .string(s.brokerBootID),
            "broker_ed25519_pub_b64": .string(id.signPub.base64EncodedString()),
            "broker_identity_sha256": .string(s.brokerIdentitySHA256Hex),
            "cobatch": BrokerProtocol.cobatchValue(mode: s.cobatchMode, maxTenants: s.cobatchMaxTenants),
            "expires_in_seconds": .int(3600),
            "grant_digest": .string(digest ?? s.grantDigestHex),
            "grant_id": .string(s.grantID),
            "input_manifest_sha256": .string(String(repeating: "d4", count: 32)),
            "job_id": .string(s.jobID),
            "max_attempts": .int(1),
            "prev_manifest_hash": .null,
            "seq": .int(1),
            "tenant_id": .string(s.tenantID),
        ]
        // `signWith == nil` means: use the key whose pub is in `id` (must be passed by caller via brokerSigner()).
        let signer = signWith ?? lastBrokerSigner
        let sig = try! signer.signature(for: BrokerProtocol.sigDomainParkAck + CanonicalJSON.encode(.object(ack)))
        return ["ack": .object(ack), "signature_b64": .string(sig.base64EncodedString())]
    }

    var lastBrokerSigner: Curve25519.Signing.PrivateKey { Self.sharedSigner }
    static let sharedSigner = Curve25519.Signing.PrivateKey()

    /// Verified broker identity whose `sign_pub` is `Self.sharedSigner` (so tests can forge receipts).
    func brokerWithSharedSigner(bootID: String? = nil, cobatch: String = "single_tenant") async throws -> (VerifiedBrokerIdentity, BrokerKeys, VerifiedReleasePolicy, VerifiedBrokerRelease) {
        let t = makeTrust()
        let rel = try verifiedRelease(trust: t, payload: releasePayload(cobatch: cobatch))
        let pol = workerPolicy()
        let keys = BrokerKeys()
        var doc = identityDoc(keys, policySHA: pol.policySHA256Hex, boot: bootID, cobatch: cobatch)
        doc["sign_pub_b64"] = .string(Self.sharedSigner.publicKey.rawRepresentation.base64EncodedString())
        let id = try await attestationVerifier(rel).verify(.init(identityDoc: doc, oidcJWT: try brokerJWT(doc: doc)), clientNonce: clientNonce, macVerifiedWorkerPolicy: pol)
        return (id, keys, pol, rel)
    }

    @Test func parkReceiptPersistsRecordAndRebootMarksGrantLost() async throws {
        let (id, _, pol, _) = try await brokerWithSharedSigner()
        let store = InMemoryTEEKeyStore()
        let sealer = ParkGrantSealer(keyStore: store)
        let sealed = try sealer.sealGrant(input(), broker: id, workerPolicy: pol, now: Self.nowDate)
        // Forged park receipt (wrong signer) and wrong digest both fail.
        #expect(throws: ParkGrantSealerError.parkReceiptInvalid("signature")) {
            _ = try sealer.verifyParkReceipt(self.parkReceipt(sealed, id: id, keys: nil, signWith: Curve25519.Signing.PrivateKey()), for: sealed, broker: id)
        }
        #expect(throws: ParkGrantSealerError.parkReceiptInvalid("fields")) {
            _ = try sealer.verifyParkReceipt(self.parkReceipt(sealed, id: id, keys: nil, signWith: nil, digest: String(repeating: "00", count: 64)), for: sealed, broker: id)
        }
        #expect(try sealer.record(grantID: "grant-1") == nil)
        let rec = try sealer.verifyParkReceipt(parkReceipt(sealed, id: id, keys: nil, signWith: nil), for: sealed, broker: id)
        #expect(rec.bootID == id.bootID && rec.identityHash == id.identitySHA256Hex && rec.policySHA256 == pol.policySHA256Hex)
        #expect(rec.signPubB64 == id.signPub.base64EncodedString())
        // Same boot passes; re-sealing the same grant_id is refused.
        try sealer.requireSameBoot(grantID: "grant-1", current: id)
        #expect(throws: ParkGrantSealerError.duplicateGrant(grantID: "grant-1")) {
            _ = try sealer.sealGrant(self.input(), broker: id, workerPolicy: pol, now: Self.nowDate)
        }
        // Broker reboots (new boot_id): grant is marked lost, stays lost, never re-sealed.
        let (rebooted, _, _, _) = try await brokerWithSharedSigner(bootID: String(repeating: "0c", count: 32))
        #expect(throws: ParkGrantSealerError.brokerRebooted(grantID: "grant-1")) {
            try sealer.requireSameBoot(grantID: "grant-1", current: rebooted)
        }
        #expect(try sealer.record(grantID: "grant-1")?.state == .lost)
        #expect(throws: ParkGrantSealerError.grantLost(grantID: "grant-1")) {
            try sealer.requireSameBoot(grantID: "grant-1", current: id)
        }
        #expect(throws: ParkGrantSealerError.grantNotFound(grantID: "nope")) {
            try sealer.requireSameBoot(grantID: "nope", current: id)
        }
    }

    // MARK: Release receipt

    struct ReleaseCase {
        var receipt: [String: StrictJSONValue]
        var jwt: String
        var sealer: ParkGrantSealer
        var id: VerifiedBrokerIdentity
        var pol: VerifiedReleasePolicy
        var rel: VerifiedBrokerRelease
    }

    func makeReleaseCase(
        mutateReceipt: ((inout [String: StrictJSONValue]) -> Void)? = nil,
        jwtGPU: Bool = true,
        badNonceInJWT: Bool = false,
        shared: Bool = false,
        grantMaxTenants: Int = 2
    ) async throws -> ReleaseCase {
        let (id, _, pol, rel) = try await brokerWithSharedSigner(cobatch: shared ? "opt_in_shared_tee_v1" : "single_tenant")
        let sealer = ParkGrantSealer(keyStore: InMemoryTEEKeyStore())
        var inp = input()
        if shared { inp = input(cobatch: "shared_tee_v1", maxTenants: grantMaxTenants) }
        let sealed = try sealer.sealGrant(inp, broker: id, workerPolicy: pol, now: Self.nowDate)
        _ = try sealer.verifyParkReceipt(parkReceipt(sealed, id: id, keys: nil, signWith: nil), for: sealed, broker: id)

        let brokerNonce = Data(repeating: 0x42, count: 32)
        let workerX = Data(repeating: 0x11, count: 32)
        let workerEd = Data(repeating: 0x22, count: 32)
        let batchID = "batch-1", attemptID = "attempt-1"
        let commitment = String(repeating: "c1", count: 32), runtime = String(repeating: "e5", count: 32)
        let nonces = try BrokerProtocol.batchWorkerEatNonces(
            brokerNonce: brokerNonce, brokerBootID: id.bootID, workerX25519Pub: workerX, workerEd25519Pub: workerEd,
            batchID: batchID, attemptID: attemptID, batchCommitmentHex: commitment, runtimeManifestHashHex: runtime
        )
        let jwt = try makeJWT(
            audience: TEEProtocolConstants.batchWorkerAudience,
            nonces: badNonceInJWT ? nonces.reversed() : nonces, image: workerImage, sa: workerSA, gpu: jwtGPU
        )
        let envHash = String(repeating: "f6", count: 32)
        let leaf: StrictJSONValue = .object([
            "grant_digest": .string(sealed.grantDigestHex), "grant_id": .string("grant-1"), "job_id": .string("job-1"),
            "released_envelope_sha256": .string(envHash), "tenant_id": .string(sealed.tenantID),
        ])
        // Two-leaf tree: [ours, sibling].
        let sibling = TEEProtocolConstants.sha256Data(Data("other".utf8))
        let root = BrokerProtocol.batchNodeHash(left: BrokerProtocol.batchLeafHash(leafDoc: leaf), right: sibling)
        var receipt: [String: StrictJSONValue] = [
            "schema": .string("tl.broker-release-receipt/v2"),
            "attempt_id": .string(attemptID), "batch_commitment": .string(commitment), "batch_id": .string(batchID),
            "batch_merkle_proof": .array([.object(["hash_hex": .string(TEEProtocolConstants.hexEncode(sibling)), "side": .string("right")])]),
            "batch_merkle_root": .string(TEEProtocolConstants.hexEncode(root)),
            "broker_boot_id": .string(id.bootID), "broker_ed25519_pub_b64": .string(id.signPub.base64EncodedString()),
            "broker_nonce_b64": .string(brokerNonce.base64EncodedString()),
            "grant_digest": .string(sealed.grantDigestHex), "grant_id": .string("grant-1"),
            "input_manifest_sha256": .string(String(repeating: "d4", count: 32)),
            "isolation_profile": .string("single_tenant_3phase_v1"), "job_id": .string("job-1"),
            "n_jobs": .int(1), "n_tenants": .int(1), "policy_sha256_hex": .string(pol.policySHA256Hex),
            "prev_manifest_hash": .null, "released_envelope_sha256": .string(envHash),
            "runtime_manifest_hash": .string(runtime), "seq": .int(1), "tenant_id": .string(sealed.tenantID),
            "verified_at_unix": .int(Self.nowEpoch),
            "worker_eat_nonces": .array(nonces.map { .string($0) }),
            "worker_ed25519_pub_b64": .string(workerEd.base64EncodedString()),
            "worker_image_digest": .string(workerImage),
            "worker_jwt_sha256": .string(TEEProtocolConstants.sha256Hex(Data(jwt.utf8))),
            "worker_weights_hash": .string(weights),
            "worker_x25519_pub_b64": .string(workerX.base64EncodedString()),
        ]
        mutateReceipt?(&receipt)
        return ReleaseCase(receipt: receipt, jwt: jwt, sealer: sealer, id: id, pol: pol, rel: rel)
    }

    func signedReceipt(_ c: ReleaseCase) throws -> [String: StrictJSONValue] {
        let sig = try Self.sharedSigner.signature(for: BrokerProtocol.sigDomainBatchReleaseV2 + CanonicalJSON.encode(.object(c.receipt)))
        return ["receipt": .object(c.receipt), "signature_b64": .string(sig.base64EncodedString())]
    }

    func verifyRelease(_ c: ReleaseCase, jwt: String? = nil) async throws -> VerifiedReleaseReceipt {
        try await c.sealer.verifyReleaseReceipt(
            try signedReceipt(c), workerJWT: jwt ?? c.jwt, broker: c.id, workerPolicy: c.pol, brokerRelease: c.rel,
            jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock
        )
    }

    @Test func releaseReceiptVerifiesMerkleJWTHashNoncesAndWorkerOIDC() async throws {
        let c = try await makeReleaseCase()
        let r = try await verifyRelease(c)
        #expect(r.workerImageDigest == workerImage && r.nTenants == 1)
        #expect(try c.sealer.record(grantID: "grant-1")?.state == .released)
    }

    @Test func releaseReceiptNegativesFailClosed() async throws {
        func expectRelease(_ c: ReleaseCase, jwt: String? = nil, _ match: (ParkGrantSealerError) -> Bool, sourceLocation: SourceLocation = #_sourceLocation) async {
            do { _ = try await verifyRelease(c, jwt: jwt); Issue.record("expected failure", sourceLocation: sourceLocation) }
            catch let e as ParkGrantSealerError { #expect(match(e), "\(e)", sourceLocation: sourceLocation) }
            catch { Issue.record("wrong error \(error)", sourceLocation: sourceLocation) }
        }
        func isReceipt(_ e: ParkGrantSealerError) -> Bool { if case .releaseReceiptInvalid = e { return true }; return false }

        // JWT swapped for another valid-looking JWT: hash must bind.
        let base = try await makeReleaseCase()
        let other = try makeJWT(audience: TEEProtocolConstants.batchWorkerAudience, nonces: ["x", "y"], image: workerImage, sa: workerSA, gpu: true)
        await expectRelease(base, jwt: other) { $0 == .workerJWTHashMismatch }
        // Tampered Merkle root / proof.
        await expectRelease(try await makeReleaseCase(mutateReceipt: { $0["batch_merkle_root"] = .string(String(repeating: "aa", count: 32)) }), isReceipt)
        // Declared worker nonces differ from independent recomputation.
        await expectRelease(try await makeReleaseCase(mutateReceipt: { $0["worker_eat_nonces"] = .array([.string(String(repeating: "1", count: 64)), .string(String(repeating: "2", count: 64))]) }), isReceipt)
        // Policy substitution.
        await expectRelease(try await makeReleaseCase(mutateReceipt: { $0["policy_sha256_hex"] = .string(String(repeating: "5e", count: 64)) }), isReceipt)
        // Co-batched tenants.
        await expectRelease(try await makeReleaseCase(mutateReceipt: { $0["n_tenants"] = .int(2) }), isReceipt)
        // Unapproved worker image in receipt.
        await expectRelease(try await makeReleaseCase(mutateReceipt: { $0["worker_image_digest"] = .string("sha256:" + String(repeating: "99", count: 32)) }), isReceipt)
        // Worker JWT whose eat_nonce differs from receipt-derived nonces (and hash binds to the bad JWT).
        let badNonce = try await makeReleaseCase(badNonceInJWT: true)
        await expectRelease(badNonce) { if case .workerAttestationFailed = $0 { return true }; return false }
        // Worker JWT without H100 CC block.
        let noGPU = try await makeReleaseCase(jwtGPU: false)
        await expectRelease(noGPU) { if case .workerAttestationFailed = $0 { return true }; return false }
        // Wrong receipt signer.
        let c = try await makeReleaseCase()
        let forged = try Curve25519.Signing.PrivateKey().signature(for: BrokerProtocol.sigDomainBatchReleaseV2 + CanonicalJSON.encode(.object(c.receipt)))
        do {
            _ = try await c.sealer.verifyReleaseReceipt(
                ["receipt": .object(c.receipt), "signature_b64": .string(forged.base64EncodedString())],
                workerJWT: c.jwt, broker: c.id, workerPolicy: c.pol, brokerRelease: c.rel,
                jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock
            )
            Issue.record("expected failure")
        } catch let e as ParkGrantSealerError { #expect(e == .releaseReceiptInvalid("signature")) }
        // Broker rebooted: receipt from the new boot must not release the old grant.
        let (rebooted, _, _, _) = try await brokerWithSharedSigner(bootID: String(repeating: "0d", count: 32))
        do {
            _ = try await c.sealer.verifyReleaseReceipt(
                try signedReceipt(c), workerJWT: c.jwt, broker: rebooted, workerPolicy: c.pol, brokerRelease: c.rel,
                jwksProvider: Stub(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks), now: Self.clock
            )
            Issue.record("expected failure")
        } catch let e as ParkGrantSealerError { #expect(e == .brokerRebooted(grantID: "grant-1")) }
    }

    @Test func sharedTeeCobatchRequiresAttestedOptInAndGrantConsent() async throws {
        // Single-tenant broker refuses shared_tee_v1 grants.
        let (sid, _, spol, _) = try await verifiedBroker()
        #expect(throws: ParkGrantSealerError.invalidInput("broker not opted in to shared_tee_v1")) {
            _ = try ParkGrantSealer(keyStore: InMemoryTEEKeyStore()).sealGrant(self.input(cobatch: "shared_tee_v1", maxTenants: 2), broker: sid, workerPolicy: spol, now: Self.nowDate)
        }
        // Opted-in broker: 2-tenant batch verifies; exceeding max_tenants / none-grant fails.
        var ok = try await makeReleaseCase(mutateReceipt: {
            $0["n_jobs"] = .int(2); $0["n_tenants"] = .int(2); $0["isolation_profile"] = .string("shared_tee_3phase_subproc_v1")
        }, shared: true)
        let r = try await verifyRelease(ok)
        #expect(r.nTenants == 2)
        ok = try await makeReleaseCase(mutateReceipt: {
            $0["n_jobs"] = .int(3); $0["n_tenants"] = .int(3); $0["isolation_profile"] = .string("shared_tee_3phase_subproc_v1")
        }, shared: true, grantMaxTenants: 2)
        do { _ = try await verifyRelease(ok); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .releaseReceiptInvalid("n_tenants exceeds grant max_tenants")) }
        // A "none" grant on a single-tenant broker cannot be released into a 2-tenant batch.
        let none = try await makeReleaseCase(mutateReceipt: { $0["n_jobs"] = .int(2); $0["n_tenants"] = .int(2) })
        do { _ = try await verifyRelease(none); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .releaseReceiptInvalid("n_tenants exceeds grant max_tenants")) }
        // Worker image missing from multi_tenant_worker_digests is refused.
        let t = makeTrust()
        let strictRel = try verifiedRelease(trust: t, payload: CanonicalJSON.encode(.object(
            try StrictJSONParser.parseObject(releasePayload(cobatch: "opt_in_shared_tee_v1")).merging(
                ["multi_tenant_worker_digests": .array([.string("sha256:" + String(repeating: "dd", count: 32))])]) { $1 })))
        var c2 = try await makeReleaseCase(mutateReceipt: {
            $0["n_jobs"] = .int(2); $0["n_tenants"] = .int(2); $0["isolation_profile"] = .string("shared_tee_3phase_subproc_v1")
        }, shared: true)
        c2.rel = strictRel
        do { _ = try await verifyRelease(c2); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .releaseReceiptInvalid("worker image not approved for multi-tenant batches")) }

        // A shared worker needs a release that opted in to sharing, also when only one person was released in this step.
        var alone = try await makeReleaseCase(mutateReceipt: {
            $0["isolation_profile"] = .string("shared_tee_3phase_subproc_v1")
        }, shared: true)
        alone.rel = try verifiedRelease(trust: t, payload: releasePayload())
        do { _ = try await verifyRelease(alone); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .releaseReceiptInvalid("multi-tenant batch not allowed by grant")) }

        // Single-tenant ("none") grant verifies isolationProfile/cobatchMode/isVerifiedSingleTenant
        // and rejects shared_tee_3phase_subproc_v1 even when n_tenants == 1.
        let singleOk = try await makeReleaseCase(shared: false)
        let singleVerified = try await verifyRelease(singleOk)
        #expect(singleVerified.nTenants == 1)
        #expect(singleVerified.isolationProfile == BrokerProtocol.isolationProfileSingleTenant)
        #expect(singleVerified.cobatchMode == "none")
        #expect(singleVerified.isVerifiedSingleTenant == true)

        let sharedSingleTenant = try await makeReleaseCase(shared: true)
        let sharedVerified = try await verifyRelease(sharedSingleTenant)
        #expect(sharedVerified.nTenants == 1)
        #expect(sharedVerified.cobatchMode == "shared_tee_v1")
        #expect(sharedVerified.isVerifiedSingleTenant == false)

        let badProfileForNone = try await makeReleaseCase(mutateReceipt: {
            $0["isolation_profile"] = .string("shared_tee_3phase_subproc_v1")
        }, shared: false)
        do { _ = try await verifyRelease(badProfileForNone); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError {
            #expect(e == .releaseReceiptInvalid("single-tenant grant requires single_tenant_3phase_v1 profile"))
        }
    }

    // MARK: Swift-sealed Grant v2 artifact for Python verification

    /// Always verifies the committed `swift_sealed_grant_v2.json` opens in Swift. When
    /// `TL_EMIT_SWIFT_GRANT_V2=<path>` is set, (re)generates a fresh Swift-sealed artifact there.
    @Test func swiftSealedGrantV2ArtifactRoundTripsAndOptionallyEmits() async throws {
        let (id, keys, pol, _) = try await verifiedBroker()
        let sealer = ParkGrantSealer(keyStore: InMemoryTEEKeyStore())
        let sealed = try sealer.sealGrant(input(), broker: id, workerPolicy: pol, now: Self.nowDate)
        let artifact: StrictJSONValue = .object([
            "schema": .string("tl.swift-sealed-grant-v2-artifact/v1"),
            "note": .string("TEST-ONLY synthetic keys. Python must open_park_grant() this with broker_hpke_priv_b64."),
            "aad_b64": .string(sealed.aad.base64EncodedString()),
            "sealed_b64": .string(sealed.sealedPayload.base64EncodedString()),
            "broker_hpke_priv_b64": .string(keys.hpke.rawRepresentation.base64EncodedString()),
            "broker_identity_sha256": .string(id.identitySHA256Hex),
            "identity_doc": .object(try StrictJSONParser.parseObject(id.identityCanonical)),
            "approved_worker_policy_sha256": .string(pol.policySHA256Hex),
            "grant_digest_hex": .string(sealed.grantDigestHex),
            "challenge_id": .string(sealed.challengeID),
            "tenant_id": .string(sealed.tenantID),
            "tenant_pub_b64": .string(try sealer.tenantPublicKey().base64EncodedString()),
            "grant_id": .string("grant-1"), "job_id": .string("job-1"),
            "expect_bundle_keys": .object(["bundle-1": .string(Data(repeating: 7, count: 32).base64EncodedString())]),
            "expect_client_export_pubkey_b64": .string(Data(repeating: 9, count: 32).base64EncodedString()),
        ])
        if let path = ProcessInfo.processInfo.environment["TL_EMIT_SWIFT_GRANT_V2"], !path.isEmpty {
            try CanonicalJSON.encode(artifact).write(to: URL(fileURLWithPath: path))
        }
        // Committed artifact must open under its own embedded broker key.
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/swift_sealed_grant_v2.json")
        let data = try #require(try? Data(contentsOf: url), "set TL_EMIT_SWIFT_GRANT_V2 to this path to generate it")
        let obj = try StrictJSONParser.parseObject(data)
        func b64(_ k: String) throws -> Data {
            let str = try #require(obj[k]?.stringValue)
            return try #require(Data(base64Encoded: str))
        }
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: try b64("broker_hpke_priv_b64"))
        let identityHash = try #require(obj["broker_identity_sha256"]?.stringValue)
        let opened = try ParkGrantSealer.openSealedGrant(
            sealed: try b64("sealed_b64"), aad: try b64("aad_b64"),
            brokerHPKEPrivateKey: priv, brokerIdentitySHA256Hex: identityHash
        )
        #expect(opened.grantDigestHex == obj["grant_digest_hex"]?.stringValue)
    }
}
