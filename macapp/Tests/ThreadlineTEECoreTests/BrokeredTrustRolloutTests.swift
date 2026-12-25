// BrokeredTrustRolloutTests.swift — Rules for rolling out a new signed trust pair.
//
// BrokeredTrustSelectionTests uses pairs of a different version to stand for "a pair the broker does not run". These tests
// cover the harder cases: a pair that DOES match what the broker attests but must still be refused (forged signature, expired, below a
// production floor), and what a rollout does to the anti-rollback floors. Synthetic data only; the broker is the in-process
// simulation of BrokeredJobClientTests, so these run in its serialized suite.
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

extension BrokeredJobClientTests {

    // MARK: Fixtures

    private func rolloutActivePair(_ sim: BrokerSim, origin: BrokeredTrustOrigin) throws -> BrokeredTrustCandidate {
        let (p, pr) = try sim.signedPolicy()
        let (r, rr) = try sim.brokerRelease()
        return BrokeredTrustCandidate(signedPolicy: p, policyRekorBundle: pr, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: origin)
    }

    /// A pair of another policy version (so the broker, which runs the sim's v7 policy, does not match it).
    private func rolloutOtherPair(_ sim: BrokerSim, policyVersion: Int64, origin: BrokeredTrustOrigin) throws -> BrokeredTrustCandidate {
        let now = BrokerClientTests.nowEpoch
        let payload = CanonicalJSON.encode(.object([
            "allowed_image_digests": .array([.string(sim.h.workerImage)]), "allowed_weights_hashes": .array([.string(sim.h.weights)]),
            "allowed_zone_prefixes": .array([.string("us-")]), "expires_at": .int(now + 86_400), "issued_at": .int(now - 60),
            "min_swversion": .int(260400), "policy_version": .int(policyVersion), "project_id": .string(sim.h.project), "service_account": .string(sim.h.workerSA),
        ]))
        let env = SignedReleasePolicyEnvelope(canonicalPayload: payload, signatures: [.init(keyID: "root-1", signature: try sim.trust.rootPriv.signature(for: payload))])
        let rekor = try sim.h.rekorBundle(sim.trust, subjectHex: TEEProtocolConstants.sha256Hex(payload))
        let (r, rr) = try sim.brokerRelease()
        return BrokeredTrustCandidate(signedPolicy: env, policyRekorBundle: rekor, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: origin)
    }

    private func rolloutClient(_ sim: BrokerSim, store: TEEKeyStore, minPolicy: UInt64 = 1, minRelease: UInt64 = 1,
                           now: @escaping @Sendable () -> Date = BrokerClientTests.clock) throws -> BrokeredJobClient {
        MockBrokerURLProtocol.setHandler { try sim.handle($0) }
        let counter = NSLock(); nonisolated(unsafe) var n: UInt8 = 0x40
        return try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: base, bearerToken: "tok-secret", statusPollInterval: 0, statusMaxPolls: 6,
                                                   minimumPolicyVersion: minPolicy, minimumReleaseVersion: minRelease),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            nonceGenerator: { counter.lock(); defer { counter.unlock() }; n &+= 1; return Data(repeating: n, count: 32) },
            now: now, sleeper: { _ in }
        )
    }

    private func rolloutFloors(_ sim: BrokerSim, _ store: TEEKeyStore) throws -> (policy: UInt64, release: UInt64) {
        (try ReleaseTrustPolicyVerifier(trustAnchor: sim.trust.anchor, keyStore: store).currentMinimumPolicyVersion(),
         try BrokerReleasePolicyVerifier(trustAnchor: sim.trust.anchor, keyStore: store).currentMinimumReleaseVersion())
    }

    // MARK: A pair that matches the broker's policy hash is still refused when its documents are not good

    @Test func aPairWhoseHashMatchesTheBrokerButWhosePolicySignatureIsForgedIsNeverSelected() async throws {
        let sim = BrokerSim()
        let honest = try rolloutActivePair(sim, origin: .bundled)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        // The attacker knows the broker's policy bytes (they are public) and attaches a signature of their own.
        let forged = BrokeredTrustCandidate(
            signedPolicy: SignedReleasePolicyEnvelope(canonicalPayload: honest.signedPolicy.canonicalPayload,
                                                      signatures: [.init(keyID: "root-1", signature: Data(repeating: 0x42, count: 64))]),
            policyRekorBundle: honest.policyRekorBundle, brokerRelease: honest.brokerRelease,
            brokerReleaseRekorBundle: honest.brokerReleaseRekorBundle, origin: .manifest
        )
        let alone = InMemoryTEEKeyStore()
        do {
            _ = try await rolloutClient(sim, store: alone).preflightBroker(candidates: [forged])
            Issue.record("a forged policy signature must never be selected, even when its hash is the broker's")
        } catch {}
        #expect(try rolloutFloors(sim, alone) == (1, 1), "a refused pair moves no floor")

        // Next to an honest copy, the forgery is dropped and counted, and the honest one is used.
        let store = InMemoryTEEKeyStore()
        let selection = try await rolloutClient(sim, store: store).preflightBroker(candidates: [forged, honest])
        #expect(selection.origin == .bundled)
        #expect(selection.droppedCandidateCount == 1)
    }

    @Test func aPairWhoseBrokerReleaseIsSignedByAStrangerIsNeverSelected() async throws {
        let sim = BrokerSim()
        let honest = try rolloutActivePair(sim, origin: .manifest)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let stranger = BrokerClientTests().makeTrust()   // other root and Rekor keys
        let payload = honest.brokerRelease.canonicalPayload
        let badRelease = try sim.h.sign(stranger, payload)
        let forged = BrokeredTrustCandidate(
            signedPolicy: honest.signedPolicy, policyRekorBundle: honest.policyRekorBundle, brokerRelease: badRelease,
            brokerReleaseRekorBundle: honest.brokerReleaseRekorBundle, origin: .manifest
        )
        let store = InMemoryTEEKeyStore()
        do {
            _ = try await rolloutClient(sim, store: store).preflightBroker(candidates: [forged])
            Issue.record("a broker release signed by keys the roots do not trust must never be selected")
        } catch {}
        #expect(try rolloutFloors(sim, store) == (1, 1))
    }

    @Test func anExpiredPairThatTheBrokerStillRunsIsNeverSelectedAndMovesNoFloor() async throws {
        let sim = BrokerSim()
        let active = try rolloutActivePair(sim, origin: .cached)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let store = InMemoryTEEKeyStore()
        let later: @Sendable () -> Date = { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch + 2 * 86_400)) }
        do {
            _ = try await rolloutClient(sim, store: store, now: later).preflightBroker(candidates: [active])
            Issue.record("an expired pair must never be selected")
        } catch {}
        #expect(try rolloutFloors(sim, store) == (1, 1))
    }

    // MARK: A floor from the build keeps out an older pair even when the broker runs exactly that pair

    @Test func aPairBelowTheProductionFloorThatTheBrokerRunsIsRefusedWhileAnotherPairDoesNotMatch() async throws {
        let sim = BrokerSim()
        let running = try rolloutActivePair(sim, origin: .manifest)                                      // policy 7, what the broker runs
        let newerNotRunning = try rolloutOtherPair(sim, policyVersion: 9, origin: .bundled)              // what the app ships, not yet on the broker
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let store = InMemoryTEEKeyStore()
        // A fresh install (Keychain floor 1) whose build floor is 8: the older pair 7 is offered and refused.
        await #expect(throws: BrokeredJobClientError.trustUpdateNeeded) {
            _ = try await self.rolloutClient(sim, store: store, minPolicy: 8).preflightBroker(candidates: [newerNotRunning, running])
        }
        #expect(try rolloutFloors(sim, store) == (1, 1), "nothing was selected, so no floor moved")
    }

    // MARK: The floor follows the pair the broker matched, and never goes back

    @Test func aRolloutPairFromTheManifestIsMatchedAndTheStalePairCanNeverBeUsedAgain() async throws {
        let sim = BrokerSim()
        let stale = try rolloutOtherPair(sim, policyVersion: 5, origin: .bundled)     // the app was built against policy 5
        let rolledOut = try rolloutActivePair(sim, origin: .manifest)                 // the broker moved to policy 7; the manifest carries it
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let store = InMemoryTEEKeyStore()
        let selection = try await rolloutClient(sim, store: store).preflightBroker(candidates: [stale, rolledOut])
        #expect(selection.origin == .manifest)
        #expect(selection.trust.policy.policyVersion == 7)
        #expect(selection.droppedCandidateCount == 0)
        #expect(try rolloutFloors(sim, store).policy == 7, "the floor is the matched pair's, not the stale one's")

        // Afterwards the stale pair is below the floor: it is never eligible again, so with only it the app needs an update.
        do {
            _ = try await rolloutClient(sim, store: store).preflightBroker(candidates: [stale])
            Issue.record("a pair below an earned floor must not be selected")
        } catch let error as ReleasePolicyError {
            guard case .policyVersionRollback(let found, let minimum) = error else { Issue.record("wrong error \(error)"); return }
            #expect(found == 5 && minimum == 7)
        } catch BrokeredJobClientError.trustUpdateNeeded {
        } catch {
            Issue.record("unexpected error \(error)")
        }
        #expect(try rolloutFloors(sim, store).policy == 7, "a floor never goes down")
    }

    @Test func aManifestPairNewerThanTheBrokerNeverMovesAFloorBeyondWhatTheBrokerRuns() async throws {
        let sim = BrokerSim()
        let running = try rolloutActivePair(sim, origin: .bundled)
        let newer = try rolloutOtherPair(sim, policyVersion: 8, origin: .manifest)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        for order in [[running, newer], [newer, running]] {
            let store = InMemoryTEEKeyStore()
            let selection = try await rolloutClient(sim, store: store).preflightBroker(candidates: order)
            #expect(selection.origin == .bundled)
            #expect(try rolloutFloors(sim, store).policy == 7, "the fetched v8 pair is not used and does not raise the floor")
        }
    }
}
