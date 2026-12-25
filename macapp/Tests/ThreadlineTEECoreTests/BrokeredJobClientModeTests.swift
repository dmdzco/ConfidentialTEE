// BrokeredJobClientModeTests.swift — which mode a brokered job runs in and when it may carry the Dedicated pass:
//  - a build that asks to be shared and cannot be (signed release) is created solo, before anything is created;
//  - a job that asked to be shared never carries the pass, even after it fell back to solo, and neither does a
//    later resume of it;
//  - a paid solo job still carries its pass when it is re-parked on resume;
//  - the scheduler's daily limit answer (`429 daily_build_limit`) is recognised.
// These run inside `BrokeredJobClientTests` so they share its serialized use of the one mock URL protocol handler.
import Foundation
import Testing
@testable import ThreadlineTEECore

/// What one run sent to the scheduler, per request kind.
final class ModeRequestLog: @unchecked Sendable {
    private let lock = NSLock()
    private var _createModes: [String] = []
    private var _createPass: [String?] = []
    private var _parkPass: [String?] = []
    private var _status = "parked"
    var createModes: [String] { lock.withLock { _createModes } }
    var createPass: [String?] { lock.withLock { _createPass } }
    var parkPass: [String?] { lock.withLock { _parkPass } }
    var status: String { get { lock.withLock { _status } } set { lock.withLock { _status = newValue } } }
    func noteCreate(mode: String, pass: String?) { lock.withLock { _createModes.append(mode); _createPass.append(pass) } }
    func notePark(pass: String?) { lock.withLock { _parkPass.append(pass) } }
}

extension BrokeredJobClientTests {
    private static let storedPass = "tl-pass-secret-123"

    private func makeModeClient(
        _ sim: BrokerSim, store: TEEKeyStore, shared: Bool, fallback: Bool, token: String?
    ) throws -> BrokeredJobClient {
        try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(
                baseURL: URL(string: "https://sched.example.com")!, bearerToken: "tok-secret",
                cobatchConsent: shared, cobatchMaxTenants: shared ? 4 : 1, cobatchFallbackToSolo: fallback,
                entitlementToken: token, statusPollInterval: 0, statusMaxPolls: 6
            ),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
            sleeper: { _ in }
        )
    }

    /// Routes every request to `sim`, recording creates and parks. `intercept` may answer a request itself.
    private func install(
        _ sim: BrokerSim, _ log: ModeRequestLog,
        intercept: @escaping @Sendable (URLRequest, ModeRequestLog) throws -> (Int, Data)? = { _, _ in nil }
    ) {
        MockBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            let pass = req.value(forHTTPHeaderField: "X-Threadline-Entitlement")
            if req.httpMethod == "POST" && path == "jobs" {
                let body = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                log.noteCreate(mode: body["cobatch_mode"]?.stringValue ?? "", pass: pass)
            }
            if req.httpMethod == "POST" && path.hasSuffix("/broker-park") { log.notePark(pass: pass) }
            if let answer = try intercept(req, log) { return answer }
            return try sim.handle(req)
        }
    }

    private func runClient(
        _ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore,
        release: (SignedBrokerReleaseEnvelope, RekorInclusionBundle)? = nil
    ) async throws -> BrokeredJobRunResult {
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try release ?? sim.brokerRelease()
        return try await client.run(
            bundles: try bundles(), priorStateKey: nil,
            clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: true, clearPendingOnSuccess: false
        )
    }

    private func resume(_ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore) async throws -> BrokeredJobRunResult {
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()
        return try await client.resumePending(
            clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: true, clearPendingOnSuccess: false
        )
    }

    // MARK: Solo fallback decided from the signed release

    @Test func aSharedAskFallsBackToSoloFromAReleaseThatDoesNotAllowSharingBeforeAnythingIsCreated() async throws {
        let sim = BrokerSim()   // the signed release and the live broker are both single-tenant
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try makeModeClient(sim, store: store, shared: true, fallback: true, token: Self.storedPass)
        let result = try await runClient(sim, client, store: store)

        #expect(log.createModes == ["none"])    // the server was never asked for a shared job
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "none")
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["max_tenants"]?.int64Value == 1)
        #expect(result.receipt.isVerifiedSingleTenant)
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        // A build that asked to be shared never spends the pass, even though it ended up solo.
        #expect(log.createPass == [nil])
        #expect(log.parkPass == [nil])
        let pending = try #require(try client.pendingJob())
        #expect(pending.cobatchMode == "none")
        #expect(pending.cobatchMaxTenants == 1)
        #expect(pending.passWithheld == true)
    }

    @Test func withoutTheFallbackFlagANonSharedReleaseStillFailsClosedAndCreatesNothing() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try makeModeClient(sim, store: store, shared: true, fallback: false, token: nil)
        do { _ = try await runClient(sim, client, store: store); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .invalidInput("broker not opted in to shared_tee_v1")) }
        #expect(log.createModes.isEmpty)
        #expect(sim.parkBody.isEmpty)
        #expect(try client.pendingJob() == nil)
    }

    @Test func aSharedReleaseStaysSharedAndNeverCarriesThePass() async throws {
        let sim = BrokerSim(mode: .cobatchRelease)
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try makeModeClient(sim, store: store, shared: true, fallback: true, token: Self.storedPass)
        _ = try await runClient(sim, client, store: store, release: try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1"))
        #expect(log.createModes == ["shared_tee_v1"])
        #expect(log.createPass == [nil])
        #expect(log.parkPass == [nil])
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "shared_tee_v1")
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["max_tenants"]?.int64Value == 4)
        #expect(try client.pendingJob()?.passWithheld == true)
    }

    /// A release that is opted in to sharing with the given multi-tenant worker digests.
    private func optedInRelease(_ sim: BrokerSim, digests: [String]) throws -> (SignedBrokerReleaseEnvelope, RekorInclusionBundle) {
        var obj = try StrictJSONParser.parseObject(sim.h.releasePayload(cobatch: "opt_in_shared_tee_v1"))
        obj["multi_tenant_worker_digests"] = .array(digests.map { .string($0) })
        let payload = CanonicalJSON.encode(.object(obj))
        return (try sim.h.sign(sim.trust, payload), try sim.h.rekorBundle(sim.trust, subjectHex: TEEProtocolConstants.sha256Hex(payload)))
    }

    private static let disjointDigest = "sha256:" + String(repeating: "dd", count: 32)

    /// The two other refusal causes in `sharedWorkerImages` besides a release that is not opted in: an opted-in release
    /// that lists no multi-tenant worker digests, and one whose digests miss the worker policy. Both create solo.
    @Test(arguments: [[String](), [BrokeredJobClientTests.disjointDigest]])
    func aSharedAskFallsBackToSoloWhenTheOptedInReleaseHasNoUsableMultiTenantDigests(digests: [String]) async throws {
        let sim = BrokerSim(); sim.sharedBroker = true
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try makeModeClient(sim, store: store, shared: true, fallback: true, token: Self.storedPass)
        let result = try await runClient(sim, client, store: store, release: try optedInRelease(sim, digests: digests))

        #expect(log.createModes == ["none"])
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "none")
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["max_tenants"]?.int64Value == 1)
        #expect(result.receipt.isVerifiedSingleTenant)
        #expect(log.createPass == [nil])
        #expect(log.parkPass == [nil])
        #expect(try client.pendingJob()?.passWithheld == true)
    }

    /// Without the fallback flag the same two releases still fail closed before the job is created.
    @Test(arguments: [
        ([String](), "broker release has empty multi_tenant_worker_digests"),
        ([BrokeredJobClientTests.disjointDigest], "no approved multi-tenant worker image digests"),
    ])
    func withoutTheFallbackFlagEmptyOrDisjointDigestsStillRefuseBeforeCreatingTheJob(digests: [String], message: String) async throws {
        let sim = BrokerSim(); sim.sharedBroker = true
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try makeModeClient(sim, store: store, shared: true, fallback: false, token: nil)
        do { _ = try await runClient(sim, client, store: store, release: try optedInRelease(sim, digests: digests)); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .invalidInput(message)) }
        #expect(log.createModes.isEmpty)
        #expect(sim.parkBody.isEmpty)
        #expect(try client.pendingJob() == nil)
    }

    // MARK: The pass and a job that asked to be shared

    @Test func aStandardBuildNeverCarriesAStoredPassEvenAfterAFallbackToSoloFrom403() async throws {
        let sim = BrokerSim(mode: .cobatchRelease)
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log) { req, _ in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            guard req.httpMethod == "POST", path == "jobs",
                  let body = try? StrictJSONParser.parseObject(req.httpBody ?? Data()),
                  body["cobatch_mode"]?.stringValue == "shared_tee_v1" else { return nil }
            return (403, Data(#"{"detail":"shared_mode_disabled"}"#.utf8))
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }
        // The solo fallback on a refused create does not depend on the release flag.
        let client = try makeModeClient(sim, store: store, shared: true, fallback: false, token: Self.storedPass)
        let result = try await runClient(sim, client, store: store, release: try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1"))
        #expect(log.createModes == ["shared_tee_v1", "none"])
        #expect(log.createPass == [nil, nil])
        #expect(log.parkPass == [nil])
        #expect(result.receipt.isVerifiedSingleTenant)
        #expect(try client.pendingJob()?.passWithheld == true)
    }

    @Test func aFallbackSoloJobResumedWithAStoredPassNeverAttachesIt() async throws {
        let sim = BrokerSim(mode: .lostParkReply)   // the first park reply is lost, so the job is resumed and re-parked
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let first = try makeModeClient(sim, store: store, shared: true, fallback: true, token: Self.storedPass)
        await #expect(throws: (any Error).self) { _ = try await self.runClient(sim, first, store: store) }
        let pending = try #require(try first.pendingJob())
        #expect(pending.cobatchMode == "none")
        #expect(pending.pendingPark != nil)
        #expect(pending.passWithheld == true)

        // The person has since selected Dedicated and holds a pass: the controller gives a solo client the pass.
        let resumed = try makeModeClient(sim, store: store, shared: false, fallback: false, token: Self.storedPass)
        let result = try await resume(sim, resumed, store: store)
        #expect(result.jobID == pending.jobID)
        #expect(sim.parkCalls == 2)
        #expect(log.parkPass == [nil, nil])
    }

    @Test func aPaidSoloJobStillCarriesItsPassWhenResumedAndReParked() async throws {
        let sim = BrokerSim(mode: .lostParkReply)
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        install(sim, log)
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let first = try makeModeClient(sim, store: store, shared: false, fallback: false, token: "  \(Self.storedPass)  ")
        await #expect(throws: (any Error).self) { _ = try await self.runClient(sim, first, store: store) }
        #expect(try first.pendingJob()?.passWithheld == false)

        let resumed = try makeModeClient(sim, store: store, shared: false, fallback: false, token: Self.storedPass)
        _ = try await resume(sim, resumed, store: store)
        #expect(log.createPass == [Self.storedPass])
        #expect(log.parkPass == [Self.storedPass, Self.storedPass])
    }

    @Test func aSharedPendingJobNeverAttachesAPassOnResumeWhateverTheClientIsGiven() async throws {
        let sim = BrokerSim(mode: .cobatchRelease)
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        let lostFirstPark = NSLock()
        nonisolated(unsafe) var parkAttempts = 0
        install(sim, log) { req, _ in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            guard req.httpMethod == "POST", path.hasSuffix("/broker-park") else { return nil }
            let n: Int = lostFirstPark.withLock { parkAttempts += 1; return parkAttempts }
            if n == 1 { throw URLError(.networkConnectionLost) }
            return nil
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let first = try makeModeClient(sim, store: store, shared: true, fallback: true, token: nil)
        await #expect(throws: (any Error).self) {
            _ = try await self.runClient(sim, first, store: store, release: try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1"))
        }
        #expect(try first.pendingJob()?.cobatchMode == "shared_tee_v1")

        // A client that is (wrongly) given both a pass and the solo configuration still cannot attach it to a shared job.
        let resumed = try makeModeClient(sim, store: store, shared: false, fallback: false, token: Self.storedPass)
        _ = try await resume(sim, resumed, store: store)
        #expect(log.parkPass == [nil, nil])
    }

    @Test func aPendingJobSavedByAnEarlierBuildDecodesAndKeepsTheEarlierPassRule() throws {
        let job = BrokeredPendingJob(
            jobID: "job-1", grantID: "grant-1", tenantID: "tenant-1", seq: 1, prevManifestHash: nil,
            inputManifestSHA256: String(repeating: "a", count: 64), allowedImageDigests: [], allowedWeightsHashes: [],
            cobatchMode: "none", cobatchMaxTenants: 1
        )
        #expect(job.passWithheld == nil)
        var object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(job)) as? [String: Any])
        object.removeValue(forKey: "passWithheld")
        let legacy = try JSONSerialization.data(withJSONObject: object)
        #expect(try JSONDecoder().decode(BrokeredPendingJob.self, from: legacy).passWithheld == nil)

        var withheld = job
        withheld.passWithheld = true
        let roundTrip = try JSONDecoder().decode(BrokeredPendingJob.self, from: JSONEncoder().encode(withheld))
        #expect(roundTrip.passWithheld == true)
    }

    // MARK: A refused re-park on resume

    @Test func aResumeThatTheServerRefusesAsSharedModeDisabledKeepsTheBuildAndEndsOnlyOnConfirmedTerminal() async throws {
        let sim = BrokerSim(mode: .cobatchRelease)
        let store = InMemoryTEEKeyStore()
        let log = ModeRequestLog()
        let lock = NSLock()
        nonisolated(unsafe) var parkAttempts = 0
        install(sim, log) { req, log in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            if req.httpMethod == "GET", path.hasSuffix("/status") {
                return (200, sim.json(["status": .string(log.status)]))
            }
            guard req.httpMethod == "POST", path.hasSuffix("/broker-park") else { return nil }
            let n: Int = lock.withLock { parkAttempts += 1; return parkAttempts }
            if n == 1 { throw URLError(.networkConnectionLost) }
            return (403, Data(#"{"detail":"shared_mode_disabled"}"#.utf8))
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let client = try makeModeClient(sim, store: store, shared: true, fallback: true, token: nil)
        await #expect(throws: (any Error).self) {
            _ = try await self.runClient(sim, client, store: store, release: try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1"))
        }
        let pending = try #require(try client.pendingJob())

        // The scheduler now refuses shared parks: the build is kept (never abandoned or marked lost on the Mac's say-so).
        for _ in 0..<2 {
            await #expect(throws: BrokeredJobClientError.sharedModeDisabled) { _ = try await self.resume(sim, client, store: store) }
            let kept = try #require(try client.pendingJob())
            #expect(kept.pendingPark != nil)
            #expect(kept.serverConfirmedTerminal != true)
            #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state != .lost)
        }
        #expect(log.parkPass.allSatisfy { $0 == nil })

        // Once the server says the job ended, the next resume reports it terminal and the normal re-park path applies.
        log.status = "expired"
        await #expect(throws: BrokeredJobClientError.grantLost(grantID: pending.grantID)) { _ = try await self.resume(sim, client, store: store) }
        #expect(try client.pendingJob()?.serverConfirmedTerminal == true)
    }

    // MARK: Daily limit wire name

    @Test func theSchedulersDailyLimitAnswerIsRecognisedOnCreateAndOnPark() async throws {
        for detail in ["daily_build_limit", "daily_job_limit_reached"] {
            // On create.
            do {
                let sim = BrokerSim()
                let store = InMemoryTEEKeyStore()
                let log = ModeRequestLog()
                install(sim, log) { req, _ in
                    let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                    guard req.httpMethod == "POST", path == "jobs" else { return nil }
                    return (429, Data(#"{"detail":"\#(detail)"}"#.utf8))
                }
                let client = try makeModeClient(sim, store: store, shared: false, fallback: false, token: nil)
                await #expect(throws: BrokeredJobClientError.dailyLimitReached) { _ = try await self.runClient(sim, client, store: store) }
                #expect(try client.pendingJob() == nil)
            }
            // On park: the build stays recorded and is not marked lost.
            do {
                let sim = BrokerSim()
                let store = InMemoryTEEKeyStore()
                let log = ModeRequestLog()
                install(sim, log) { req, _ in
                    let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                    guard req.httpMethod == "POST", path.hasSuffix("/broker-park") else { return nil }
                    return (429, Data(#"{"detail":"\#(detail)"}"#.utf8))
                }
                let client = try makeModeClient(sim, store: store, shared: false, fallback: false, token: nil)
                await #expect(throws: BrokeredJobClientError.dailyLimitReached) { _ = try await self.runClient(sim, client, store: store) }
                let kept = try #require(try client.pendingJob())
                #expect(kept.serverConfirmedTerminal != true)
            }
        }
        MockBrokerURLProtocol.setHandler(nil)
    }
}
