// BrokeredUpdatesTests.swift — Background updates against the in-process scheduler and broker of BrokeredJobClientTests.
// Synthetic data only.
import Foundation
import Testing
@testable import ThreadlineTEECore

// These share the one simulated scheduler of BrokeredJobClientTests, so they run in its serialized suite.
extension BrokeredJobClientTests {
    private static let runsAt: Int64 = 1_900_000_000

    /// A scheduler that takes updates and holds them until the run.
    private func holdingSim() -> BrokerSim {
        let sim = BrokerSim()
        sim.holdUntil = Self.runsAt
        sim.statusScript = ["completed"]
        return sim
    }

    private func updateClient(_ sim: BrokerSim, store: TEEKeyStore) throws -> BrokeredJobClient {
        MockBrokerURLProtocol.setHandler { try sim.handle($0) }
        return try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: base, bearerToken: "tok-secret", statusPollInterval: 0, statusMaxPolls: 4),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self], now: BrokerClientTests.clock, sleeper: { _ in }
        )
    }

    private func trust(_ sim: BrokerSim) throws -> BrokeredTrustCandidate {
        let (policy, rekor) = try sim.signedPolicy()
        let (release, releaseRekor) = try sim.brokerRelease()
        return BrokeredTrustCandidate(signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: release, brokerReleaseRekorBundle: releaseRekor, origin: .bundled)
    }

    private func send(_ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore) async throws -> Date? {
        try await client.sendUpdate(
            bundles: try bundles(), priorStateKey: nil, clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store), trust: try trust(sim)
        )
    }

    private func check(_ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore, collect: Bool = true) async throws -> BrokeredUpdateStep {
        let pair = try trust(sim)
        return try await client.checkUpdate(
            collect: collect, clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store), fallbackTrust: pair, trustCandidates: [pair]
        )
    }

    // MARK: The schedule

    @Test func theScheduleIsReadAndAnOldOrSwitchedOffSchedulerTakesNoUpdates() async throws {
        let sim = BrokerSim(); let client = try updateClient(sim, store: InMemoryTEEKeyStore())
        defer { MockBrokerURLProtocol.setHandler(nil) }
        #expect(try await client.updateSchedule() == .disabled, "404 from a scheduler that does not know updates")
        sim.updatesReply = ["enabled": .bool(false)]
        #expect(try await client.updateSchedule() == .disabled)
        sim.updatesReply = ["enabled": .bool(true), "accepting": .bool(true), "opens_at": .int(100), "runs_at": .int(200), "closes_at": .int(300)]
        #expect(try await client.updateSchedule() == BrokeredUpdateSchedule(
            isEnabled: true, isAccepting: true, opensAt: Date(timeIntervalSince1970: 100), runsAt: Date(timeIntervalSince1970: 200),
            closesAt: Date(timeIntervalSince1970: 300)
        ))
    }

    // MARK: Sending

    @Test func anUpdateIsParkedAndLeftWaiting() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        #expect(try await send(sim, client, store: store) == Date(timeIntervalSince1970: TimeInterval(Self.runsAt)))
        #expect(sim.createBody["kind"]?.stringValue == "update")
        #expect(sim.statusCalls == 0, "sending does not wait for a result")
        let pending = try #require(try client.pendingJob())
        #expect(pending.isBackgroundUpdate == true)
        #expect(pending.heldUntilUnix == UInt64(Self.runsAt))
        #expect(pending.pendingPark == nil)
    }

    @Test func aBuildNeverNamesAKind() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await run(sim, client, store: store)
        #expect(sim.createBody["kind"] == nil, "an older scheduler refuses a field it does not know")
    }

    @Test func aClosedOrSwitchedOffRunIsSaidAndLeavesNothingBehind() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.refuseCreate = ["detail": .string("updates_closed"), "opens_at": .int(500)]
        await #expect(throws: BrokeredJobClientError.updatesClosed(opensAt: Date(timeIntervalSince1970: 500))) { _ = try await self.send(sim, client, store: store) }
        sim.refuseCreate = ["detail": .string("updates_disabled")]
        await #expect(throws: BrokeredJobClientError.updatesDisabled) { _ = try await self.send(sim, client, store: store) }
        #expect(try client.pendingJob() == nil)
        #expect(sim.uploaded.isEmpty)
    }

    @Test func anUpdateThatBreaksOffWhileUploadingGivesTheAccountItsPlaceBack() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.failUploads = true
        await #expect(throws: URLError.self) { _ = try await self.send(sim, client, store: store) }
        #expect(try client.pendingJob() == nil)
        #expect(sim.calls.last == "POST jobs/\(sim.jobID)/cancel")
    }

    @Test func aBuildThatBreaksOffWhileUploadingIsNotCancelled() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.failUploads = true
        await #expect(throws: URLError.self) { _ = try await self.run(sim, client, store: store) }
        #expect(!sim.calls.contains { $0.hasSuffix("/cancel") })
    }

    // MARK: Looking at it

    @Test func aWaitingUpdateIsLookedAtOnceAndCollectedWhenItIsDone() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.answers = Data("saved answers".utf8)
        _ = try await send(sim, client, store: store)
        guard case .waiting(let until) = try await check(sim, client, store: store) else { Issue.record("it waits"); return }
        #expect(until == Date(timeIntervalSince1970: TimeInterval(Self.runsAt)))
        #expect(sim.statusCalls == 1, "one look, no polling")

        sim.holdUntil = nil
        sim.statusScript = ["running", "completed"]
        guard case .running = try await check(sim, client, store: store) else { Issue.record("it runs"); return }
        #expect(try client.pendingJob()?.heldUntilUnix == nil)
        guard case .ready = try await check(sim, client, store: store, collect: false) else { Issue.record("it is ready"); return }
        #expect(!sim.calls.contains("GET jobs/\(sim.jobID)/result"), "a result that was not asked for stays there")
        guard case .finished(let result) = try await check(sim, client, store: store) else { Issue.record("it is done"); return }
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(result.openedArtifact.members["answers.bin"] == Data("saved answers".utf8))
        #expect(try client.pendingJob() != nil, "it is forgotten only once the caller has installed it")
    }

    /// The broker's memory holds the keys, so a restart ends a waiting update and it may be sent again.
    @Test func aBrokerRestartEndsAWaitingUpdate() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        sim.restartOnPark = (bootID: String(repeating: "0e", count: 32), policySHA: nil, image: nil)
        sim.settleRestart()
        await #expect(throws: (any Error).self) { _ = try await self.check(sim, client, store: store) }
        #expect(try client.pendingJob()?.serverConfirmedTerminal == true)
        #expect(try client.discardLostPending())
        #expect(try await send(sim, client, store: store) != nil)
    }

    // MARK: Update now, and dropping it

    @Test(arguments: [nil, "not_waiting"] as [String?])
    func updateNowMakesItABuildThatIsFollowed(refusal: String?) async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        sim.refuseStart = refusal
        try await client.startUpdate()
        sim.holdUntil = nil
        #expect(try client.pendingJob()?.isBackgroundUpdate == nil)
        #expect(try client.pendingJob()?.heldUntilUnix == nil)
        #expect(try await client.cancelUpdate() == .alreadyStarted, "a build cannot be cancelled")
        #expect(!sim.calls.contains { $0.hasSuffix("/cancel") })
        let pair = try trust(sim)
        let result = try await client.resumePending(
            clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: pair.signedPolicy, policyRekorBundle: pair.policyRekorBundle, brokerRelease: pair.brokerRelease,
            brokerReleaseRekorBundle: pair.brokerReleaseRekorBundle, commitSeqOnSuccess: true
        )
        #expect(result.jobID == sim.jobID)
    }

    @Test func aStartThatFailsLeavesTheUpdateWaiting() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        sim.refuseStart = "something_else"
        await #expect(throws: BrokeredJobClientError.self) { try await client.startUpdate() }
        #expect(try client.pendingJob()?.isBackgroundUpdate == true)
    }

    @Test func aCancelledUpdateIsForgottenAndABuildCanStart() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        let grantID = try #require(try client.pendingJob()?.grantID)
        #expect(try await client.cancelUpdate() == .cancelled)
        #expect(try client.pendingJob() == nil)
        #expect(try client.parkGrantSealer.record(grantID: grantID)?.state == .lost)
        #expect(try await client.cancelUpdate() == .cancelled, "nothing left to cancel")
        sim.holdUntil = nil
        #expect(try await run(sim, client, store: store).jobID == sim.jobID)
    }

    @Test(arguments: [(404, "job_not_found"), (403, "forbidden")])
    func anUpdateTheServiceDoesNotHaveForThisAccountIsForgotten(code: Int, detail: String) async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        sim.refuseCancel = (code, detail)
        #expect(try await client.cancelUpdate() == .cancelled)
        #expect(try client.pendingJob() == nil)
    }

    @Test func anUpdateThatStartedOrCouldNotBeAskedAboutIsKept() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        sim.refuseCancel = (409, "already_started")
        #expect(try await client.cancelUpdate() == .alreadyStarted)
        sim.refuseCancel = (503, "")
        await #expect(throws: BrokeredJobClientError.serviceUnavailable("service_unavailable_503")) { _ = try await client.cancelUpdate() }
        #expect(try client.pendingJob()?.isBackgroundUpdate == true)
    }

    /// A pending job saved by an app from before updates is a build.
    @Test func aPendingJobWithoutTheNewFieldsIsABuild() async throws {
        let sim = holdingSim(); let store = InMemoryTEEKeyStore(); let client = try updateClient(sim, store: store)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        _ = try await send(sim, client, store: store)
        let pending = try #require(try client.pendingJob())
        var saved = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(pending)) as? [String: Any])
        saved["isBackgroundUpdate"] = nil
        saved["heldUntilUnix"] = nil
        let old = try JSONDecoder().decode(BrokeredPendingJob.self, from: JSONSerialization.data(withJSONObject: saved))
        #expect(old.isBackgroundUpdate == nil && old.heldUntil == nil && old.jobID == pending.jobID)
    }
}
