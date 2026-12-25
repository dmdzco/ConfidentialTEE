// BrokeredTrustSelectionTests.swift — A worker rollout must not need a Mac release.
//
// The app holds several signed trust pairs (bundled, cached, from the update manifest), verifies each offline, and a
// build uses the pair the broker's attestation matches. Floors move only for that pair, only after the match.
// Synthetic data only; the broker is the in-process simulation of BrokeredJobClientTests.
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

// These share the one simulated scheduler of BrokeredJobClientTests (a single URLProtocol handler), so they run in its serialized suite.
extension BrokeredJobClientTests {

    // MARK: Fixtures

    /// A signed worker policy of `version` (a different version is a different hash), with its Rekor proof.
    private func trustPolicy(_ sim: BrokerSim, version: Int64, weights: String? = nil) throws -> (SignedReleasePolicyEnvelope, RekorInclusionBundle, String) {
        let now = BrokerClientTests.nowEpoch
        let payload = CanonicalJSON.encode(.object([
            "allowed_image_digests": .array([.string(sim.h.workerImage)]), "allowed_weights_hashes": .array([.string(weights ?? sim.h.weights)]),
            "allowed_zone_prefixes": .array([.string("us-")]), "expires_at": .int(now + 86_400), "issued_at": .int(now - 60),
            "min_swversion": .int(260400), "policy_version": .int(version), "project_id": .string(sim.h.project), "service_account": .string(sim.h.workerSA),
        ]))
        let sha = TEEProtocolConstants.sha256Hex(payload)
        let env = SignedReleasePolicyEnvelope(canonicalPayload: payload, signatures: [.init(keyID: "root-1", signature: try sim.trust.rootPriv.signature(for: payload))])
        return (env, try sim.h.rekorBundle(sim.trust, subjectHex: sha), sha)
    }

    /// A signed broker release of `version` that lists `image` as the broker image.
    private func trustRelease(_ sim: BrokerSim, version: Int64, image: String? = nil) throws -> (SignedBrokerReleaseEnvelope, RekorInclusionBundle) {
        let now = BrokerClientTests.nowEpoch
        let payload = CanonicalJSON.encode(.object([
            "schema": .string("tl.broker-release/v1"), "release_version": .int(version),
            "issued_at": .int(now - 60), "expires_at": .int(now + 86_400),
            "allowed_image_digests": .array([.string(image ?? sim.h.brokerImage)]), "hwmodel": .string("GCP_INTEL_TDX"),
            "min_swversion": .int(260400), "require_support_attribute": .string("STABLE"),
            "project_id": .string(sim.h.project), "service_account": .string(sim.h.brokerSA),
            "audience": .string(TEEProtocolConstants.keyBrokerV2Audience), "cobatch_mode": .string("single_tenant"),
            "multi_tenant_worker_digests": .array([]), "min_worker_policy_version": .int(1), "max_grant_ttl_seconds": .int(86_400),
        ]))
        return (try sim.h.sign(sim.trust, payload), try sim.h.rekorBundle(sim.trust, subjectHex: TEEProtocolConstants.sha256Hex(payload)))
    }

    private func trustCandidate(_ sim: BrokerSim, policyVersion: Int64, releaseVersion: Int64, origin: BrokeredTrustOrigin,
                           brokerImage: String? = nil, weights: String? = nil) throws -> BrokeredTrustCandidate {
        let (p, pr, _) = try trustPolicy(sim, version: policyVersion, weights: weights)
        let (r, rr) = try trustRelease(sim, version: releaseVersion, image: brokerImage)
        return BrokeredTrustCandidate(signedPolicy: p, policyRekorBundle: pr, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: origin)
    }

    /// A sim whose broker runs the policy of `version` 7 (what `BrokerSim.signedPolicy()` signs).
    private func activeSim() throws -> (BrokerSim, BrokeredTrustCandidate) {
        let sim = BrokerSim()
        let (p, pr) = try sim.signedPolicy()
        let (r, rr) = try sim.brokerRelease()
        return (sim, BrokeredTrustCandidate(signedPolicy: p, policyRekorBundle: pr, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: .manifest))
    }

    private func trustClient(_ sim: BrokerSim, store: TEEKeyStore, minPolicy: UInt64 = 1, minRelease: UInt64 = 1) throws -> BrokeredJobClient {
        MockBrokerURLProtocol.setHandler { try sim.handle($0) }
        let counter = NSLock(); nonisolated(unsafe) var n: UInt8 = 0x10
        return try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: base, bearerToken: "tok-secret", statusPollInterval: 0, statusMaxPolls: 6,
                                                   minimumPolicyVersion: minPolicy, minimumReleaseVersion: minRelease),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            nonceGenerator: { counter.lock(); defer { counter.unlock() }; n &+= 1; return Data(repeating: n, count: 32) },
            now: BrokerClientTests.clock, sleeper: { _ in }
        )
    }

    private func trustFloors(_ sim: BrokerSim, _ store: TEEKeyStore) throws -> (policy: UInt64, release: UInt64) {
        (try ReleaseTrustPolicyVerifier(trustAnchor: sim.trust.anchor, keyStore: store).currentMinimumPolicyVersion(),
         try BrokerReleasePolicyVerifier(trustAnchor: sim.trust.anchor, keyStore: store).currentMinimumReleaseVersion())
    }

    // MARK: The broker decides which pair a build uses

    @Test func theCandidateTheBrokerAttestsIsSelectedAndOnlyItsFloorsMove() async throws {
        let (sim, active) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        // A newer, valid, bundled pair the broker does NOT run, then the pair it does run.
        let newerButNotRunning = try trustCandidate(sim, policyVersion: 9, releaseVersion: 3, origin: .bundled)
        let selection = try await trustClient(sim, store: store).preflightBroker(candidates: [newerButNotRunning, active])
        #expect(selection.origin == .manifest)
        #expect(selection.trust.policy.policyVersion == 7)
        #expect(selection.broker.activePolicyVersion == 7)
        let f = try trustFloors(sim, store)
        #expect(f.policy == 7, "only the matched pair's version becomes the floor, not the unmatched v9")
        #expect(f.release == selection.trust.release.releaseVersion)
        #expect(selection.droppedCandidateCount == 0)
    }

    @Test func whenNoCandidateMatchesTheBrokerTheErrorIsTrustUpdateNeededAndNoFloorMoves() async throws {
        let (sim, _) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let other8 = try trustCandidate(sim, policyVersion: 8, releaseVersion: 2, origin: .bundled)
        let other9 = try trustCandidate(sim, policyVersion: 9, releaseVersion: 3, origin: .manifest)
        await #expect(throws: BrokeredJobClientError.trustUpdateNeeded) {
            _ = try await self.trustClient(sim, store: store).preflightBroker(candidates: [other8, other9])
        }
        #expect(try trustFloors(sim, store) == (1, 1), "an unmatched pair never moves a floor")
    }

    @Test func aBrokerImageTheCandidateReleaseDoesNotListIsTrustUpdateNeededNotTampering() async throws {
        let (sim, active) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        // Same policy the broker runs, but a release that lists a different broker image: the broker moved to a new image.
        let (p, pr) = (active.signedPolicy, active.policyRekorBundle)
        let (r, rr) = try trustRelease(sim, version: 4, image: "sha256:" + String(repeating: "dd", count: 32))
        let staleRelease = BrokeredTrustCandidate(signedPolicy: p, policyRekorBundle: pr, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: .bundled)
        await #expect(throws: BrokeredJobClientError.trustUpdateNeeded) {
            _ = try await self.trustClient(sim, store: store).preflightBroker(candidates: [staleRelease])
        }
    }

    @Test func aTiedCandidateWithTheHighestReleaseVersionWinsWhateverTheOrder() async throws {
        let (sim, active) = try activeSim()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let (r2, rr2) = try trustRelease(sim, version: 2)
        let (r3, rr3) = try trustRelease(sim, version: 3)
        func tied(_ r: SignedBrokerReleaseEnvelope, _ rr: RekorInclusionBundle, _ origin: BrokeredTrustOrigin) -> BrokeredTrustCandidate {
            BrokeredTrustCandidate(signedPolicy: active.signedPolicy, policyRekorBundle: active.policyRekorBundle, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: origin)
        }
        for order in [[tied(r2, rr2, .bundled), tied(r3, rr3, .cached)], [tied(r3, rr3, .cached), tied(r2, rr2, .bundled)]] {
            let store = InMemoryTEEKeyStore()
            let selection = try await trustClient(sim, store: store).preflightBroker(candidates: order)
            #expect(selection.trust.release.releaseVersion == 3)
            #expect(selection.origin == .cached)
            #expect(try trustFloors(sim, store).release == 3)
        }
    }

    @Test func aBadAttestationIsStillATamperingErrorNotTrustUpdateNeeded() async throws {
        let (sim, active) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        MockBrokerURLProtocol.setHandler { req in
            if req.url?.path.hasSuffix("/broker/attestation") == true {
                let comps = URLComponents(url: req.url!, resolvingAgainstBaseURL: false)!
                let nonce = Data(base64Encoded: comps.queryItems!.first { $0.name == "client_nonce_b64" }!.value!)!
                let doc = sim.identity()
                // A Google-signed token for the wrong audience: the attestation itself is bad.
                let jwt = try sim.h.brokerJWT(doc: doc, nonce: nonce, audience: "https://not-the-broker.example")
                return (200, sim.json(["challenge_id": .null, "identity_doc": .object(doc), "oidc_jwt": .string(jwt), "broker_epoch_id": .string(sim.keys.bootID)]))
            }
            return try sim.handle(req)
        }
        do {
            _ = try await BrokeredJobClient(
                config: BrokeredJobClientConfiguration(baseURL: base, statusPollInterval: 0),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self], now: BrokerClientTests.clock, sleeper: { _ in }
            ).preflightBroker(candidates: [active])
            Issue.record("expected the attestation to be refused")
        } catch let error as BrokerAttestationError {
            guard case .oidcVerificationFailed = error else { Issue.record("wrong attestation error \(error)"); return }
        } catch {
            Issue.record("a bad attestation must keep its own error, got \(error)")
        }
        #expect(try trustFloors(sim, store) == (1, 1))
    }

    @Test func aCandidateBelowTheProductionFloorOrTheKeychainFloorIsDroppedAndCounted() async throws {
        let (sim, active) = try activeSim()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        // Production floor above the only candidate: refused as a rollback, never selected.
        let store = InMemoryTEEKeyStore()
        await #expect(throws: ReleasePolicyError.policyVersionRollback(found: 7, minimumRequired: 8)) {
            _ = try await self.trustClient(sim, store: store, minPolicy: 8).preflightBroker(candidates: [active])
        }
        await #expect(throws: BrokerReleaseError.releaseVersionRollback(found: 1, minimumRequired: 2)) {
            _ = try await self.trustClient(sim, store: InMemoryTEEKeyStore(), minRelease: 2).preflightBroker(candidates: [active])
        }
        // A Keychain floor above it (a pair already used): the old pair stays out, and the eligible one is still picked.
        let high = InMemoryTEEKeyStore()
        try high.save(account: ReleaseTrustPolicyVerifier.policyVersionStoreAccount, data: Data("8".utf8))
        let newer = try trustCandidate(sim, policyVersion: 8, releaseVersion: 5, origin: .bundled)
        await #expect(throws: BrokeredJobClientError.trustUpdateNeeded) {
            _ = try await self.trustClient(sim, store: high).preflightBroker(candidates: [active, newer])
        }
        #expect(try trustFloors(sim, high).policy == 8, "a floor is never lowered")
    }

    @Test func aCandidateThatFailsVerificationIsDroppedWhileAnotherStillWorks() async throws {
        let (sim, active) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        var forged = try trustCandidate(sim, policyVersion: 9, releaseVersion: 3, origin: .manifest)
        forged = BrokeredTrustCandidate(
            signedPolicy: SignedReleasePolicyEnvelope(canonicalPayload: forged.signedPolicy.canonicalPayload,
                                                      signatures: [.init(keyID: "root-1", signature: Data(repeating: 1, count: 64))]),
            policyRekorBundle: forged.policyRekorBundle, brokerRelease: forged.brokerRelease,
            brokerReleaseRekorBundle: forged.brokerReleaseRekorBundle, origin: .manifest
        )
        let selection = try await trustClient(sim, store: store).preflightBroker(candidates: [forged, active])
        #expect(selection.trust.policy.policyVersion == 7)
        #expect(selection.droppedCandidateCount == 1)
    }

    // MARK: The single-pair API commits floors after the match, not before

    @Test func theSinglePairPreflightMovesNoFloorWhenTheBrokerDoesNotMatch() async throws {
        let (sim, _) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let other = try trustCandidate(sim, policyVersion: 9, releaseVersion: 3, origin: .bundled)
        await #expect(throws: BrokerAttestationError.activePolicyMismatch) {
            _ = try await self.trustClient(sim, store: store).preflightBroker(
                signedPolicy: other.signedPolicy, policyRekorBundle: other.policyRekorBundle,
                brokerRelease: other.brokerRelease, brokerReleaseRekorBundle: other.brokerReleaseRekorBundle
            )
        }
        #expect(try trustFloors(sim, store) == (1, 1), "no floor may move before the broker was attested")
    }

    @Test func theSinglePairPreflightCommitsFloorsAfterTheBrokerMatches() async throws {
        let (sim, active) = try activeSim()
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await trustClient(sim, store: store).preflightBroker(
            signedPolicy: active.signedPolicy, policyRekorBundle: active.policyRekorBundle,
            brokerRelease: active.brokerRelease, brokerReleaseRekorBundle: active.brokerReleaseRekorBundle
        )
        #expect(try trustFloors(sim, store) == (7, 1))
    }

    @Test func verifyingACandidateOfflineNeverMovesAFloor() throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let c = try trustCandidate(sim, policyVersion: 12, releaseVersion: 5, origin: .manifest)
        let evaluator = BrokeredTrustEvaluator(trustAnchor: sim.trust.anchor, keyStore: store, now: BrokerClientTests.clock)
        let verified = try evaluator.verify(c)
        #expect(verified.policy.policyVersion == 12 && verified.release.releaseVersion == 5)
        #expect(try trustFloors(sim, store) == (1, 1))
        try evaluator.commitFloors(verified)
        #expect(try trustFloors(sim, store) == (12, 5))
        // A lower pair afterwards cannot lower them.
        try evaluator.commitFloors(try evaluator.verify(try trustCandidate(sim, policyVersion: 12, releaseVersion: 5, origin: .cached)))
        #expect(try trustFloors(sim, store) == (12, 5))
    }

    // MARK: A parked job re-runs the same selection

    @Test func aParkedJobReplayIsRefusedWithTrustUpdateNeededWhenTheBrokerMovedOnAndWorksWhenItDidNot() async throws {
        let sim = BrokerSim(mode: .lostParkReply)
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let c = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, c, store: store) }
        let pending = try #require(try c.pendingJob())
        #expect(pending.pendingPark != nil)
        let (p, pr) = try sim.signedPolicy()
        let (r, rr) = try sim.brokerRelease()
        let moved = try trustCandidate(sim, policyVersion: 9, releaseVersion: 3, origin: .bundled)
        let key = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)

        await #expect(throws: BrokeredJobClientError.trustUpdateNeeded) {
            _ = try await c.resumePending(clientExportKey: key, seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: moved.signedPolicy,
                                          policyRekorBundle: moved.policyRekorBundle, brokerRelease: moved.brokerRelease,
                                          brokerReleaseRekorBundle: moved.brokerReleaseRekorBundle, commitSeqOnSuccess: true,
                                          trustCandidates: [moved])
        }
        #expect(sim.parkCalls == 1, "nothing is replayed to a broker the app cannot verify")
        #expect(try c.pendingJob() != nil, "the parked job is kept")

        // A job whose broker still runs the policy it was parked under resumes: the replay is sent, once.
        let sim2 = BrokerSim(mode: .lostParkReply)
        let store2 = InMemoryTEEKeyStore()
        let c2 = try makeClient(sim2, store: store2)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim2, c2, store: store2) }
        let pending2 = try #require(try c2.pendingJob())
        let (p2, pr2) = try sim2.signedPolicy(); let (r2, rr2) = try sim2.brokerRelease()
        let active2 = BrokeredTrustCandidate(signedPolicy: p2, policyRekorBundle: pr2, brokerRelease: r2, brokerReleaseRekorBundle: rr2, origin: .cached)
        let result = try await c2.resumePending(clientExportKey: try TEEClientExportKey(keyStore: store2, allowSecureEnclave: false),
                                                seqStore: MonotonicSeqStore(keyStore: store2), signedPolicy: p2, policyRekorBundle: pr2,
                                                brokerRelease: r2, brokerReleaseRekorBundle: rr2, commitSeqOnSuccess: true,
                                                trustCandidates: [try trustCandidate(sim2, policyVersion: 9, releaseVersion: 3, origin: .bundled), active2])
        #expect(result.jobID == pending2.jobID)
        #expect(sim2.parkCalls == 2)
    }

    @Test func aParkedStatusResumeAlsoRunsTheSelection() async throws {
        let sim = BrokerSim(mode: .replayThenTimeout)
        let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let c = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, c, store: store) }
        let (p, pr) = try sim.signedPolicy(); let (r, rr) = try sim.brokerRelease()
        let key = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        // First resume replays the park (broker still on its policy).
        await #expect(throws: BrokeredJobClientError.resultTimedOut) {
            _ = try await c.resumePending(clientExportKey: key, seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: p, policyRekorBundle: pr,
                                          brokerRelease: r, brokerReleaseRekorBundle: rr, commitSeqOnSuccess: true)
        }
        // Now the job reports `parked`: a moved-on broker is refused with the typed error.
        let moved = try trustCandidate(sim, policyVersion: 9, releaseVersion: 3, origin: .bundled)
        await #expect(throws: BrokeredJobClientError.trustUpdateNeeded) {
            _ = try await c.resumePending(clientExportKey: key, seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: p, policyRekorBundle: pr,
                                          brokerRelease: r, brokerReleaseRekorBundle: rr, commitSeqOnSuccess: true, trustCandidates: [moved])
        }
        #expect(try c.pendingJob() != nil)
    }
}

// MARK: - Documents, loader, cache

struct BrokeredTrustDocumentsTests {
    private func documents(_ sim: BrokerSim, rootsSHA: String = "aa", policyVersion: Int64 = 7) throws -> BrokeredTrustDocuments {
        func text(_ data: Data) -> String { String(data: data, encoding: .utf8)! }
        func policyJSON(_ e: SignedReleasePolicyEnvelope) -> String {
            text(try! JSONSerialization.data(withJSONObject: [
                "canonical_payload_b64": e.canonicalPayload.base64EncodedString(),
                "policy_sha256_hex": TEEProtocolConstants.sha256Hex(e.canonicalPayload),
                "signatures": e.signatures.map { ["key_id": $0.keyID, "signature_b64": $0.signature.base64EncodedString()] },
            ], options: [.sortedKeys]))
        }
        func releaseJSON(_ e: SignedBrokerReleaseEnvelope) -> String {
            text(try! JSONSerialization.data(withJSONObject: [
                "canonical_payload_b64": e.canonicalPayload.base64EncodedString(),
                "signatures": e.signatures.map { ["key_id": $0.keyID, "signature_b64": $0.signature.base64EncodedString()] },
            ], options: [.sortedKeys]))
        }
        func rekorJSON(_ b: RekorInclusionBundle) -> String {
            text(try! JSONSerialization.data(withJSONObject: [
                "log_id_hex": b.logIDHex, "log_index": b.logIndex, "tree_size": b.treeSize,
                "entry_bytes_b64": b.entryBytes.base64EncodedString(), "checkpoint_body": b.checkpointBody,
                "checkpoint_signature_b64": b.checkpointSignature.base64EncodedString(),
                "inclusion_proof_hashes_b64": b.inclusionProofHashes.map { $0.base64EncodedString() },
            ], options: [.sortedKeys]))
        }
        let (p, pr) = try sim.signedPolicy(); let (r, rr) = try sim.brokerRelease()
        return BrokeredTrustDocuments(signedPolicy: policyJSON(p), policyRekorBundle: rekorJSON(pr), signedBrokerRelease: releaseJSON(r),
                                      brokerReleaseRekorBundle: rekorJSON(rr), rootsSHA256: rootsSHA)
    }

    @Test func documentsParseIntoAVerifiableCandidate() throws {
        let sim = BrokerSim()
        let docs = try documents(sim)
        let candidate = try docs.candidate(origin: .manifest)
        #expect(candidate.documents == docs)
        let verified = try BrokeredTrustEvaluator(trustAnchor: sim.trust.anchor, keyStore: nil, now: BrokerClientTests.clock).verify(candidate)
        #expect(verified.policy.policyVersion == 7)
    }

    @Test func theLoaderDropsOtherRootsMalformedAndRepeatedPairsAndKeepsTheOrder() throws {
        let sim = BrokerSim()
        let good = try documents(sim, rootsSHA: "AA")  // the pin is compared case-insensitively
        let otherRoots = try documents(sim, rootsSHA: "bb")
        var malformed = good
        malformed = BrokeredTrustDocuments(signedPolicy: "{not json", policyRekorBundle: good.policyRekorBundle, signedBrokerRelease: good.signedBrokerRelease,
                                           brokerReleaseRekorBundle: good.brokerReleaseRekorBundle, rootsSHA256: "aa")
        let result = BrokeredTrustCandidateLoader.load(bundled: good, cached: otherRoots, manifest: malformed, pinnedRootsSHA256: "aa")
        #expect(result.candidates.map(\.origin) == [.bundled])
        #expect(result.dropped == 2)
        // The same pair held twice (cached equals bundled) is one candidate and is not "dropped".
        let again = BrokeredTrustCandidateLoader.load(bundled: good, cached: good, manifest: good, pinnedRootsSHA256: "aa")
        #expect(again.candidates.count == 1 && again.dropped == 0)
        #expect(BrokeredTrustCandidateLoader.load(bundled: nil, cached: nil, manifest: nil, pinnedRootsSHA256: "aa").candidates.isEmpty)
    }

    @Test func aPairOverFortyEightKiBIsNeverParsed() throws {
        let sim = BrokerSim()
        let good = try documents(sim)
        let big = BrokeredTrustDocuments(signedPolicy: good.signedPolicy + String(repeating: " ", count: BrokeredTrustDocuments.maxTotalBytes),
                                         policyRekorBundle: good.policyRekorBundle, signedBrokerRelease: good.signedBrokerRelease,
                                         brokerReleaseRekorBundle: good.brokerReleaseRekorBundle, rootsSHA256: "aa")
        #expect(throws: BrokeredTrustFiles.Error.tooLarge) { try big.candidate(origin: .manifest) }
        #expect(BrokeredTrustCandidateLoader.load(bundled: big, cached: nil, manifest: nil, pinnedRootsSHA256: "aa").dropped == 1)
    }

    @Test func theCacheIsOwnerOnlyAtomicAndReadsBackExactly() throws {
        let sim = BrokerSim()
        let docs = try documents(sim)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("trust-cache-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = BrokeredTrustCache(directory: dir.appendingPathComponent("trust", isDirectory: true))
        #expect(cache.load() == nil)
        try cache.save(docs)
        #expect(cache.load() == docs)
        func mode(_ url: URL) throws -> Int { try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as! Int }
        #expect(try mode(cache.directory) == 0o700)
        #expect(try mode(cache.currentDirectory) == 0o700)
        for name in try FileManager.default.contentsOfDirectory(atPath: cache.currentDirectory.path) {
            #expect(try mode(cache.currentDirectory.appendingPathComponent(name)) == 0o600, "\(name)")
        }
        // Replacing it swaps the whole set and leaves no staging folder behind.
        let next = BrokeredTrustDocuments(signedPolicy: docs.signedPolicy + " ", policyRekorBundle: docs.policyRekorBundle,
                                          signedBrokerRelease: docs.signedBrokerRelease, brokerReleaseRekorBundle: docs.brokerReleaseRekorBundle, rootsSHA256: "aa")
        try cache.save(next)
        #expect(cache.load() == next)
        #expect(try FileManager.default.contentsOfDirectory(atPath: cache.directory.path) == ["current"])
    }

    @Test func aMissingOrTamperedCacheFileReadsAsNoCache() throws {
        let sim = BrokerSim()
        let docs = try documents(sim)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("trust-cache-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = BrokeredTrustCache(directory: dir.appendingPathComponent("trust", isDirectory: true))
        try cache.save(docs)
        try FileManager.default.removeItem(at: cache.currentDirectory.appendingPathComponent(BrokeredTrustCache.fileNames.release))
        #expect(cache.load() == nil)
        // A symlink in place of a file is not a regular file.
        try cache.save(docs)
        let target = cache.currentDirectory.appendingPathComponent(BrokeredTrustCache.fileNames.policy)
        try FileManager.default.removeItem(at: target)
        try FileManager.default.createSymbolicLink(at: target, withDestinationURL: cache.currentDirectory.appendingPathComponent(BrokeredTrustCache.fileNames.roots))
        #expect(cache.load() == nil)
    }
}
