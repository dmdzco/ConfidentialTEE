// StuckBuildTests.swift — A build the server gave up on must always leave a way to start a new one, and a build the
// server may still have must never be dropped.
//
//  - the broker signed that a grant came too late, and the replacement did not go through;
//  - the broker restarted, or changed its policy, between the attestation and the park;
//  - a refusal the broker did not sign is only the scheduler's word, and never ends a build by itself.
//
// Synthetic data only; the server is the in-process simulation of BrokeredJobClientTests.
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

/// A key store that stops saving build state, as if the app quit there or the Keychain was locked.
final class StoppingStore: TEEKeyStore, @unchecked Sendable {
    let wrapped = InMemoryTEEKeyStore()
    private let lock = NSLock()
    private var savesLeft: Int
    private var _stopped = false
    private let accounts: [String]
    init(savesLeft: Int = .max, accounts: [String] = [BrokeredJobClient.pendingAccountPrefix, ParkGrantSealer.grantAccountPrefix]) {
        self.savesLeft = savesLeft
        self.accounts = accounts
    }
    var stopped: Bool {
        get { lock.withLock { _stopped } }
        set { lock.withLock { _stopped = newValue; if !newValue { savesLeft = .max } } }
    }
    func load(account: String) throws -> Data? { try wrapped.load(account: account) }
    func create(account: String, data: Data) throws -> Data { try wrapped.create(account: account, data: data) }
    func delete(account: String) throws { try wrapped.delete(account: account) }
    func save(account: String, data: Data) throws {
        if accounts.contains(where: account.hasPrefix) {
            try lock.withLock {
                if savesLeft <= 0 { _stopped = true }
                if _stopped { throw TEEKeyStoreError.invalidEnvelope }
                savesLeft -= 1
            }
        }
        try wrapped.save(account: account, data: data)
    }
}

// These share the one simulated scheduler of BrokeredJobClientTests, so they run in its serialized suite.
extension BrokeredJobClientTests {
    private static let otherBoot = String(repeating: "0e", count: 32)
    private static let otherPolicy = String(repeating: "9b", count: 32)

    /// A client as a launched app has it: random nonces, so two launches never repeat a grant id.
    private func launch(_ sim: BrokerSim, store: TEEKeyStore, consent: Bool = false, lockFile: URL? = nil) throws -> BrokeredJobClient {
        MockBrokerURLProtocol.setHandler { try sim.handle($0) }
        return try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: base, bearerToken: "tok-secret", cobatchConsent: consent, statusPollInterval: 0, statusMaxPolls: 6, lockFileURL: lockFile),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self], now: BrokerClientTests.clock, sleeper: { _ in }
        )
    }

    private func resume(
        _ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore, candidates: [BrokeredTrustCandidate]? = nil, stages: StageLog = StageLog()
    ) async throws -> BrokeredJobRunResult {
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease(cobatch: sim.modeCobatch)
        return try await client.resumePending(
            clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: true, trustCandidates: candidates, onStageChange: { stages.add($0) }
        )
    }

    /// The error of `work`, or nil when it succeeds.
    private func failure(_ work: () async throws -> BrokeredJobRunResult) async -> (any Error)? {
        do { _ = try await work(); return nil } catch { return error }
    }

    private func isLost(_ stages: StageLog) -> Bool {
        stages.all.contains { if case .lost = $0 { return true }; return false }
    }

    /// What "Start a new build" does: forget the ended build, then run a new one to its result. The scheduler still counts the
    /// old, never started job for a while, and the app must not call that a running build.
    private func startNewBuild(_ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore) async throws {
        #expect(try client.discardLostPending(), "the ended build must be forgettable")
        sim.activeJobStatus = "queued"
        #expect(await failure { try await self.run(sim, client, store: store) } as? BrokeredJobClientError == .earlierJobNotStarted(jobID: sim.jobID))
        #expect(try client.pendingJob() == nil)
        sim.activeJobStatus = nil
        let result = try await run(sim, client, store: store)
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(try client.pendingJob() == nil)
    }

    /// The build is still there, is not called lost, and cannot be thrown away.
    private func expectKept(_ client: BrokeredJobClient, grantID: String) throws {
        let kept = try #require(try client.pendingJob())
        #expect(kept.grantID == grantID)
        #expect(kept.pendingPark != nil, "the sealed grant is kept so that the same one can be sent again")
        #expect(kept.serverConfirmedTerminal != true)
        #expect(try client.parkGrantSealer.record(grantID: grantID)?.state == .parked)
        #expect(try client.discardLostPending() == false)
        #expect(try client.pendingJob() != nil)
    }

    // MARK: The grant came too late and the replacement did not go through

    @Test func aGrantTheBrokerSignedAsTooLateCanBeReplacedByANewBuildWhenTheReplacementFails() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusFollowsGrant = true
        sim.expireNextGrants = 1
        sim.failAttestation = (call: 2, error: URLError(.networkConnectionLost))   // offline before the replacement is sealed
        let client = try launch(sim, store: store)
        let error = await failure { try await self.run(sim, client, store: store) }
        #expect((error as? URLError)?.code == .networkConnectionLost)

        let pending = try #require(try client.pendingJob())
        #expect(pending.serverConfirmedTerminal == true)
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .lost)
        // A relaunch says the build is lost, which is what offers "Start a new build".
        let relaunched = try launch(sim, store: store)
        #expect(await failure { try await self.resume(sim, relaunched, store: store) } as? ParkGrantSealerError == .grantLost(grantID: pending.grantID))
        try await startNewBuild(sim, relaunched, store: store)
    }

    @Test func aReplacementGrantMakesTheBuildLiveAgain() async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusFollowsGrant = true
        let client = try launch(sim, store: store)
        // The first grant is too late; the replacement is accepted but its reply is lost.
        sim.expireNextGrants = 1
        nonisolated(unsafe) var parks = 0
        MockBrokerURLProtocol.setHandler { req in
            let answer = try sim.handle(req)
            if req.url!.path.hasSuffix("/broker-park") { parks += 1; if parks == 2 { throw URLError(.networkConnectionLost) } }
            return answer
        }
        #expect(await failure { try await self.run(sim, client, store: store) } is URLError)
        let pending = try #require(try client.pendingJob())
        #expect(!sim.expiredGrants.contains(pending.grantID))
        try expectKept(client, grantID: pending.grantID)
        let result = try await resume(sim, client, store: store)
        #expect(result.grantID == pending.grantID)
    }

    /// The app may stop between any two saves. Whatever is on disk then, a relaunch collects the build or can start another.
    @Test func whereverTheAppStopsAroundAReplacementThereIsAWayOut() async throws {
        defer { MockBrokerURLProtocol.setHandler(nil) }
        var stoppedRuns = 0
        for saves in 0..<20 {
            let sim = BrokerSim(); let store = StoppingStore(savesLeft: saves)
            sim.statusFollowsGrant = true
            sim.expireNextGrants = 1
            let client = try launch(sim, store: store)
            MockBrokerURLProtocol.setHandler { req in
                if store.stopped { throw URLError(.notConnectedToInternet) }
                return try sim.handle(req)
            }
            let error = await failure { try await self.run(sim, client, store: store) }
            guard store.stopped else { #expect(error == nil); break }
            stoppedRuns += 1

            let relaunched = try launch(sim, store: store.wrapped)
            if try relaunched.pendingJob() == nil {
                _ = try await run(sim, relaunched, store: store.wrapped)
            } else if await failure({ try await self.resume(sim, relaunched, store: store.wrapped) }) != nil {
                #expect(try relaunched.pendingJob()?.serverConfirmedTerminal == true, "stuck after \(saves) saves")
                try await startNewBuild(sim, relaunched, store: store.wrapped)
            }
            #expect(try relaunched.pendingJob() == nil)
        }
        #expect(stoppedRuns >= 6, "the loop must reach past the replacement's own saves")
    }

    /// A Mac left stuck: the grant is recorded lost, and the saved build was never marked as ended.
    private func stuckMac(_ sim: BrokerSim, store: TEEKeyStore) async throws -> (BrokeredJobClient, BrokeredPendingJob) {
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } is URLError)
        let pending = try #require(try client.pendingJob())
        try client.parkGrantSealer.markLost(grantID: pending.grantID)
        #expect(pending.serverConfirmedTerminal != true)
        #expect(try client.discardLostPending() == false)
        return (client, pending)
    }

    @Test func aMacAlreadyStuckRecoversOnceTheBrokerRepeatsThatTheGrantCameTooLate() async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let (client, pending) = try await stuckMac(sim, store: store)
        sim.statusScript = ["queued"]
        sim.expireNextGrants = 1   // the broker signs the proof for this grant when it is replayed
        #expect(await failure { try await self.resume(sim, client, store: store) } as? BrokeredJobClientError == .grantLost(grantID: pending.grantID))
        sim.statusScript = []
        try await startNewBuild(sim, client, store: store)
    }

    @Test(arguments: ["failed", "expired", "timed_out"])
    func aMacAlreadyStuckRecoversOnceTheServerSaysTheJobEnded(status: String) async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let (client, pending) = try await stuckMac(sim, store: store)
        sim.statusScript = [status]
        #expect(await failure { try await self.resume(sim, client, store: store) } as? BrokeredJobClientError == .grantLost(grantID: pending.grantID))
        sim.statusScript = []
        try await startNewBuild(sim, client, store: store)
    }

    /// The same state can also mean "the broker restarted and the app stopped before saving that", and then the job may have finished.
    @Test func aMacAlreadyStuckCollectsABuildThatDidFinish() async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let (client, pending) = try await stuckMac(sim, store: store)
        sim.statusScript = ["completed"]
        let result = try await resume(sim, client, store: store)
        #expect(result.grantID == pending.grantID)
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .released)
        #expect(sim.parkCalls == 1, "a finished build is collected, not sent again")
    }

    @Test func aMacAlreadyStuckKeepsTheBuildWhileOfflineAndOnlyEverSendsTheSameGrant() async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let (client, pending) = try await stuckMac(sim, store: store)
        MockBrokerURLProtocol.setHandler { _ in throw URLError(.notConnectedToInternet) }
        #expect(await failure { try await self.resume(sim, client, store: store) } is URLError)
        try expectKept(client, grantID: pending.grantID)
        MockBrokerURLProtocol.setHandler { try sim.handle($0) }
        sim.statusScript = ["queued", "completed"]
        #expect(try await resume(sim, client, store: store).grantID == pending.grantID)
        #expect(sim.parkCalls == 2)
        #expect(sim.parkBody == sim.firstParkBody, "never sealed again")
    }

    /// "Lost" is only said once it is saved: saying it before leaves a "Start a new build" that does nothing.
    /// Either half can fail: the saved build, or the grant's record.
    @Test(arguments: [BrokeredJobClient.pendingAccountPrefix, ParkGrantSealer.grantAccountPrefix])
    func aBuildThatCouldNotBeSavedAsEndedIsNotCalledLost(failing: String) async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = StoppingStore(accounts: [failing])
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } is URLError)
        let pending = try #require(try client.pendingJob())
        sim.statusScript = ["failed"]
        store.stopped = true
        let stages = StageLog()
        #expect(await failure { try await self.resume(sim, client, store: store, stages: stages) } is TEEKeyStoreError)
        #expect(!isLost(stages))
        store.stopped = false
        #expect(await failure { try await self.resume(sim, client, store: store) } as? BrokeredJobClientError == .grantLost(grantID: pending.grantID))
        sim.statusScript = []
        try await startNewBuild(sim, client, store: store)
    }

    // MARK: The broker restarted or changed its policy during the park

    /// A new boot, or the same boot with another active policy (which changes the identity the grant was sealed to).
    private static let restarts: [(bootID: String?, policySHA: String?, image: String?)] = [(otherBoot, nil, nil), (nil, otherPolicy, nil), (otherBoot, otherPolicy, nil)]

    @Test(arguments: restarts.indices)
    func aBrokerThatRestartedDuringTheParkEndsTheBuildSoANewOneCanStart(_ i: Int) async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusFollowsGrant = true
        sim.restartOnPark = Self.restarts[i]
        let client = try launch(sim, store: store)
        let stages = StageLog()
        let error = await failure { try await self.run(sim, client, store: store, stages: stages) }
        let pending = try #require(try client.pendingJob())
        #expect(error as? BrokeredJobClientError == .brokerEpochMismatch(grantID: pending.grantID))
        #expect(isLost(stages))
        #expect(pending.serverConfirmedTerminal == true)
        sim.restartOnPark = (Self.otherBoot, nil, nil)   // back on the policy this app has, still restarted
        sim.settleRestart()
        try await startNewBuild(sim, client, store: store)
    }

    @Test(arguments: restarts.indices)
    func aBrokerThatRestartedBeforeTheReplayEndsTheBuildToo(_ i: Int) async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } is URLError)
        let pending = try #require(try client.pendingJob())
        sim.statusScript = ["queued"]
        sim.restartOnPark = Self.restarts[i]
        let stages = StageLog()
        #expect(await failure { try await self.resume(sim, client, store: store, stages: stages) } as? BrokeredJobClientError == .brokerEpochMismatch(grantID: pending.grantID))
        #expect(isLost(stages))
        #expect(sim.parkCalls == 2)
        // A relaunch does not replay the dead grant.
        #expect(await failure { try await self.resume(sim, client, store: store) } as? ParkGrantSealerError == .grantLost(grantID: pending.grantID))
        #expect(sim.parkCalls == 2)
        sim.statusScript = []
        sim.restartOnPark = (Self.otherBoot, nil, nil)
        sim.settleRestart()
        try await startNewBuild(sim, client, store: store)
    }

    /// The scheduler alone says that the broker changed or that the grant came too late, and may say it on `/status` too. The
    /// broker holds the grant, and its own attestation says that it is still the same one.
    @Test(arguments: ["broker_epoch_mismatch", "policy_mismatch", "challenge_expired"], [false, true])
    func aRefusalTheBrokerDidNotSignNeverEndsTheBuild(claim: String, alsoOnStatus: Bool) async throws {
        let sim = BrokerSim(mode: alsoOnStatus ? .epoch409OnStatus : .normal); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        if !alsoOnStatus { sim.statusScript = ["queued"] }
        sim.parkRefusal = claim
        let client = try launch(sim, store: store)
        let stages = StageLog()
        #expect(await failure { try await self.run(sim, client, store: store, stages: stages) } as? BrokeredJobClientError == .serviceUnavailable("park_refusal_unconfirmed"))
        let pending = try #require(try client.pendingJob())
        #expect(sim.parkedGrantDoc != nil, "the broker holds the grant")
        #expect(sim.attestCalls == 2, "the broker itself was asked")
        for _ in 0..<2 {
            #expect(await failure { try await self.resume(sim, client, store: store, stages: stages) } as? BrokeredJobClientError == .serviceUnavailable("park_refusal_unconfirmed"))
            try expectKept(client, grantID: pending.grantID)
        }
        #expect(!isLost(stages))
        // Once the relay is honest again the same grant goes through.
        sim.parkRefusal = nil
        sim.statusScript = ["queued", "completed"]
        #expect(try await resume(sim, client, store: store).grantID == pending.grantID)
        #expect(sim.parkBody == sim.firstParkBody)
    }

    @Test func aRestartThatCannotBeCheckedKeepsTheBuild() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusScript = ["queued"]
        sim.restartOnPark = (Self.otherBoot, nil, nil)
        sim.failAttestation = (call: 2, error: URLError(.timedOut))
        let client = try launch(sim, store: store)
        let stages = StageLog()
        #expect(await (failure { try await self.run(sim, client, store: store, stages: stages) } as? URLError)?.code == .timedOut)
        let pending = try #require(try client.pendingJob())
        try expectKept(client, grantID: pending.grantID)
        sim.failAttestation = (call: 3, error: URLError(.timedOut))
        #expect(await (failure { try await self.resume(sim, client, store: store, stages: stages) } as? URLError)?.code == .timedOut)
        try expectKept(client, grantID: pending.grantID)
        #expect(!isLost(stages))
        // The next try reaches the broker, and only then is the build ended.
        #expect(await failure { try await self.resume(sim, client, store: store) } as? BrokeredJobClientError == .brokerEpochMismatch(grantID: pending.grantID))
        #expect(try client.discardLostPending())
    }

    /// A broker image this app has no signed release for cannot be believed, so the build waits for the trust update.
    @Test func aRestartOntoAnImageTheAppDoesNotKnowKeepsTheBuildAndAsksForTheTrustUpdate() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusScript = ["queued"]
        sim.restartOnPark = (Self.otherBoot, nil, "sha256:" + String(repeating: "dd", count: 32))
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } as? BrokeredJobClientError == .trustUpdateNeeded)
        try expectKept(client, grantID: try #require(try client.pendingJob()).grantID)
    }

    /// Only a job that a worker has, or finished, is followed without asking the broker. A word the app does not know is not that.
    @Test(arguments: ["", "pending", "created"])
    func anUnknownStatusDoesNotHideARestart(status: String) async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusScript = [status]
        sim.restartOnPark = (Self.otherBoot, nil, nil)
        let client = try launch(sim, store: store)
        let stages = StageLog()
        let error = await failure { try await self.run(sim, client, store: store, stages: stages) }
        let pending = try #require(try client.pendingJob())
        #expect(error as? BrokeredJobClientError == .brokerEpochMismatch(grantID: pending.grantID))
        #expect(!stages.all.contains(.parked(grantID: pending.grantID)), "the broker refused the grant")
        #expect(try client.discardLostPending())
    }

    /// A refused pass is an unsigned answer too: the broker may hold the grant, so the build is kept and collected later.
    @Test(arguments: [402, 403])
    func aPassRefusedAtTheParkNeverForgetsTheBuild(statusCode: Int) async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.parkRefusalStatus = statusCode
        sim.parkRefusal = "dedicated_entitlement_required"
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } as? BrokeredJobClientError
            == .entitlementRejected(statusCode: statusCode, detail: "dedicated_entitlement_required"))
        #expect(sim.parkedGrantDoc != nil, "the broker holds the grant")
        let pending = try #require(try client.pendingJob())
        try expectKept(client, grantID: pending.grantID)
        sim.statusScript = ["completed"]
        #expect(try await resume(sim, client, store: store).grantID == pending.grantID)
        #expect(sim.parkCalls == 1)
    }

    /// The job was accepted and ran under the old broker; only the reply to a later park talks about the new one.
    @Test(arguments: [["queued", "completed"], ["queued", "running", "completed"], ["queued", "batched", "running", "completed"]])
    func aBuildThatRanUnderTheOldBrokerIsCollected(statuses: [String]) async throws {
        // Run path: the first `/status` is the one asked after the refusal.
        defer { MockBrokerURLProtocol.setHandler(nil) }
        for claim in ["broker_epoch_mismatch", "challenge_expired"] {
            let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
            sim.statusScript = Array(statuses.dropFirst())
            sim.parkRefusal = claim
            let ran = try await run(sim, try launch(sim, store: store), store: store)
            #expect(ran.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        }

        // Resume path: queued when first asked, taken by a worker before the replay was refused.
        let sim2 = BrokerSim(mode: .lostParkReply); let store2 = InMemoryTEEKeyStore()
        let client2 = try launch(sim2, store: store2)
        #expect(await failure { try await self.run(sim2, client2, store: store2) } is URLError)
        let pending = try #require(try client2.pendingJob())
        sim2.statusScript = statuses
        sim2.restartOnPark = (Self.otherBoot, nil, nil)
        #expect(try await resume(sim2, client2, store: store2).grantID == pending.grantID)
    }

    /// "It is running" is the scheduler's word too. If it is not true, the grant must still be there to send again.
    @Test func aSealedGrantIsKeptUntilTheBrokerAcknowledgesIt() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusScript = ["running"]
        sim.parkRefusal = "broker_epoch_mismatch"
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } as? BrokeredJobClientError == .resultTimedOut)
        let pending = try #require(try client.pendingJob())
        try expectKept(client, grantID: pending.grantID)
        sim.parkRefusal = nil
        sim.statusScript = ["queued", "completed"]
        #expect(try await resume(sim, client, store: store).grantID == pending.grantID)
        #expect(sim.parkBody == sim.firstParkBody)
    }

    /// The controller resumes with every signed pair it holds. After a rollout the broker matches a newer pair than the
    /// build's own, so the replay is sent, refused, and settled against that newer pair.
    @Test func aBuildSealedBeforeARolloutEndsWhenResumedWithTheNewerPair() async throws {
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } is URLError)
        let pending = try #require(try client.pendingJob())

        var policy = try StrictJSONParser.parseObject(sim.policyPayload)
        policy["allowed_weights_hashes"] = .array([.string(sim.h.weights), .string(String(repeating: "3c", count: 32))])
        let payload = CanonicalJSON.encode(.object(policy)), sha = TEEProtocolConstants.sha256Hex(payload)
        let (r, rr) = try sim.brokerRelease()
        let newer = BrokeredTrustCandidate(
            signedPolicy: SignedReleasePolicyEnvelope(canonicalPayload: payload, signatures: [.init(keyID: "root-1", signature: try sim.trust.rootPriv.signature(for: payload))]),
            policyRekorBundle: try sim.h.rekorBundle(sim.trust, subjectHex: sha), brokerRelease: r, brokerReleaseRekorBundle: rr, origin: .manifest)
        sim.statusScript = ["queued"]
        sim.restartOnPark = (Self.otherBoot, sha, nil)
        sim.settleRestart()
        #expect(await failure { try await self.resume(sim, client, store: store, candidates: [newer]) } as? BrokeredJobClientError == .brokerEpochMismatch(grantID: pending.grantID))
        #expect(sim.parkCalls == 2)
        #expect(try client.discardLostPending())
    }

    // MARK: Starting again after a build ended

    /// Two copies of the app. The first one's grant was proved too late: the build is saved as ended while its replacement,
    /// for the same job, is being made. "Start a new build" in the second copy must not take that build away.
    @Test func aSecondCopyOfTheAppCannotForgetABuildWhoseReplacementIsBeingMade() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.statusFollowsGrant = true
        sim.expireNextGrants = 1
        let first = try launch(sim, store: store), second = try launch(sim, store: store)
        nonisolated(unsafe) var discarded: Bool?
        nonisolated(unsafe) var endedOnDisk: Bool?
        MockBrokerURLProtocol.setHandler { req in
            if req.url!.path.hasSuffix("/broker/attestation"), sim.attestCalls == 1 {   // the attestation for the replacement
                endedOnDisk = try second.pendingJob()?.serverConfirmedTerminal
                discarded = try second.discardLostPending()
            }
            return try sim.handle(req)
        }
        let result = try await run(sim, first, store: store)
        #expect(endedOnDisk == true)
        #expect(discarded == false)
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
    }

    /// The same between two processes: what they share is the lock file that every run holds.
    @Test func anEndedBuildIsNotForgottenWhileAnotherProcessHoldsTheLock() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("stuck-build-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { MockBrokerURLProtocol.setHandler(nil); try? FileManager.default.removeItem(at: dir) }
        let lockFile = dir.appendingPathComponent("brokered-job.lock")
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        sim.expireNextGrants = 3   // the first grant and both replacements: the build has ended
        let client = try launch(sim, store: store, lockFile: lockFile)
        #expect(await failure { try await self.run(sim, client, store: store) } is BrokeredJobClientError)
        let held = open(lockFile.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        #expect(flock(held, LOCK_EX | LOCK_NB) == 0)
        #expect(try client.discardLostPending() == false)
        #expect(try client.pendingJob() != nil)
        flock(held, LOCK_UN); close(held)
        #expect(try client.discardLostPending())
    }

    /// Only a job no broker has a grant for is described as one that has not started.
    @Test(arguments: ["parked", "batched", "running"])
    func aBuildRunningElsewhereOnTheAccountIsStillCalledRunning(status: String) async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        defer { MockBrokerURLProtocol.setHandler(nil) }
        sim.activeJobStatus = status
        let client = try launch(sim, store: store)
        #expect(await failure { try await self.run(sim, client, store: store) } as? BrokeredJobClientError == .activeJobLimitReached(activeJobID: sim.jobID))
    }

    @Test func theWordsForAnEndedBuildAreTrueForEveryWayItCanEnd() {
        // The same card follows a late grant, a restart, a policy change, a failed job and an expired result.
        for cause in ["restart", "expire", "update", "lost"] { #expect(!EndedBuildCopy.lostExplanation.lowercased().contains(cause)) }
        let refused = (EndedBuildCopy.earlierJobHeadline + " " + EndedBuildCopy.earlierJobExplanation).lowercased()
        #expect(refused.contains("hasn’t started") && refused.contains("about 10 minutes"))
        for untrue in ["running", "resume", "cancel"] { #expect(!refused.contains(untrue)) }
    }
}
