// WorkerSharingTests.swift — What the app may say about the other people on the machine that ran a build.
//
// The signed receipt's `n_tenants` counts only the people released in the same step. The real numbers are in the
// broker-signed pool addendum beside it. Without a valid one the app knows only the limit in the person's own grant,
// and a finished build is never thrown away for it. Synthetic data only.
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

private let sharedProfile = "shared_tee_3phase_subproc_v1"
private let singleProfile = "single_tenant_3phase_v1"

struct PoolAddendumTests {
    /// Signed, and judged valid or not, by the broker's own Python code.
    static let vectors: [String: StrictJSONValue] = {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/pool_addendum_v1.json")
        return try! StrictJSONParser.parseObject(Data(contentsOf: url), maxBytes: 1 << 20, maxDepth: 12)
    }()

    @Test func theCheckAgreesWithTheBrokersPythonOnEveryVector() throws {
        let v = Self.vectors
        let pub = Data(base64Encoded: v["broker_ed25519_pub_b64"]!.stringValue!)!
        let receipt = v["receipt"]!.objectValue!
        let cases = v["cases"]!.arrayValue!.map { $0.objectValue! }
        #expect(cases.count == 28)
        for c in cases {
            let verified = try? BrokerProtocol.verifyPoolAddendum(c["pool_addendum"]!, brokerSignPub: pub, receipt: receipt)
            #expect((verified != nil) == c["valid"]!.boolValue!, "\(c["name"]!.stringValue!)")
        }
        let first = try BrokerProtocol.verifyPoolAddendum(cases[0]["pool_addendum"]!, brokerSignPub: pub, receipt: receipt)
        #expect(first.vmMode == "shared_pool")
        #expect(first.genTenantCount == 2 && first.generationCap == 4)
        #expect(first.instanceIDSHA256 == TEEProtocolConstants.sha256Hex(Data(v["instance_id"]!.stringValue!.utf8)))
        // Another broker's key, and a document that is not one at all.
        #expect(throws: (any Error).self) {
            _ = try BrokerProtocol.verifyPoolAddendum(cases[0]["pool_addendum"]!, brokerSignPub: Data(repeating: 7, count: 32), receipt: receipt)
        }
        for junk: StrictJSONValue in [.null, .string("x"), .array([]), .object([:]), .object(["addendum": .object([:]), "sig_b64": .null])] {
            #expect(throws: (any Error).self) { _ = try BrokerProtocol.verifyPoolAddendum(junk, brokerSignPub: pub, receipt: receipt) }
        }
    }

    // MARK: The wording

    @Test func theIsolationRowSaysWhatIsKnown() {
        func row(_ profile: String, _ n: Int, _ sharing: WorkerSharing?) -> String {
            WorkerSharing.isolationRow(profile: profile, nTenants: n, sharing: sharing)
        }
        #expect(row(singleProfile, 1, .alone) == "single_tenant_3phase_v1 · 1 tenant")
        #expect(row(singleProfile, 1, nil) == "single_tenant_3phase_v1 · 1 tenant")
        #expect(row(sharedProfile, 1, .shared(atRelease: 1, soFar: 1, limit: 4)) == "shared_tee_3phase_subproc_v1 · shared, 1 person when this build started, up to 4 in all")
        #expect(row(sharedProfile, 1, .shared(atRelease: 3, soFar: 3, limit: 4)) == "shared_tee_3phase_subproc_v1 · shared, 3 people when this build started, up to 4 in all")
        // Two people had finished before this build started: they were not there then, and they do count towards the limit.
        #expect(row(sharedProfile, 1, .shared(atRelease: 1, soFar: 3, limit: 4)) == "shared_tee_3phase_subproc_v1 · shared, 1 person when this build started, 3 so far, up to 4 in all")
        #expect(row(sharedProfile, 1, .sharedUpTo(limit: 4)) == "shared_tee_3phase_subproc_v1 · shared, up to 4 people")
        #expect(row(sharedProfile, 1, nil) == "shared_tee_3phase_subproc_v1 · shared")
    }

    @Test func aSharedWorkerIsNeverCalledOneTenant() {
        for sharing: WorkerSharing? in [nil, .alone, .sharedUpTo(limit: 1), .sharedUpTo(limit: 4), .shared(atRelease: 1, soFar: 1, limit: 1), .shared(atRelease: 1, soFar: 3, limit: 4)] {
            for n in 1...4 {
                let row = WorkerSharing.isolationRow(profile: sharedProfile, nTenants: n, sharing: sharing)
                #expect(row.contains("shared,") || row.hasSuffix("· shared"))
                #expect(!row.contains("tenant"))
                let lines = WorkerSharing.technicalLines(profile: sharedProfile, nTenants: n, sharing: sharing)
                #expect(!lines.contains("\nn_tenants="), "the receipt's count alone reads as everyone on the worker")
            }
        }
    }

    @Test func theCopiedReceiptNamesEachNumberForWhatItIs() {
        #expect(WorkerSharing.technicalLines(profile: sharedProfile, nTenants: 1, sharing: .shared(atRelease: 2, soFar: 3, limit: 4)) == """
        isolation_profile=shared_tee_3phase_subproc_v1
        tenants_released_together=1
        tenants_on_worker_at_release=2
        tenants_on_worker_so_far=3
        tenants_on_worker_limit=4
        """)
        #expect(WorkerSharing.technicalLines(profile: sharedProfile, nTenants: 1, sharing: .sharedUpTo(limit: 4)) == """
        isolation_profile=shared_tee_3phase_subproc_v1
        tenants_released_together=1
        tenants_on_worker_at_release=unknown
        tenants_on_worker_so_far=unknown
        tenants_on_worker_limit=4
        """)
        #expect(WorkerSharing.technicalLines(profile: sharedProfile, nTenants: 1, sharing: nil) == """
        isolation_profile=shared_tee_3phase_subproc_v1
        tenants_released_together=1
        tenants_on_worker_at_release=unknown
        tenants_on_worker_so_far=unknown
        tenants_on_worker_limit=unknown
        """)
        #expect(WorkerSharing.technicalLines(profile: singleProfile, nTenants: 1, sharing: .alone) == """
        isolation_profile=single_tenant_3phase_v1
        n_tenants=1
        """)
    }
}

// These share the one simulated scheduler of BrokeredJobClientTests, so they run in its serialized suite.
extension BrokeredJobClientTests {
    private static let instance = "1234567890123456789"

    /// A pool document for `receipt`, as the broker writes it: `now` people with a build running, `people` with the ones that
    /// had finished. `change` edits it before it is signed.
    private static func addendum(
        _ sim: BrokerSim, for receipt: [String: StrictJSONValue], now: Int64 = 1, people: Int64 = 2, change: ([String: StrictJSONValue]) -> [String: StrictJSONValue] = { $0 }
    ) throws -> StrictJSONValue {
        let doc = change([
            "schema": .string("tl.broker-pool-addendum/v1"), "receipt_sha256": .string(TEEProtocolConstants.sha256Hex(CanonicalJSON.encode(.object(receipt)))),
            "vm_mode": .string("shared_pool"), "instance_id_sha256": .string(TEEProtocolConstants.sha256Hex(Data(instance.utf8))),
            "generation": .int(1), "release_seq": .int(2), "concurrent_tenants": .int(now), "gen_tenant_count": .int(people),
            "generation_cap": .int(4), "broker_epoch": .string(String(repeating: "5c", count: 32)),
        ])
        let sig = try sim.brokerSign.signature(for: Data("threadline/broker-pool-addendum/v1\0".utf8) + CanonicalJSON.encode(.object(doc)))
        return .object(["addendum": .object(doc), "sig_b64": .string(sig.base64EncodedString())])
    }

    private func sharedSim() -> BrokerSim {
        let sim = BrokerSim(mode: .cobatchRelease)
        sim.isolationProfile = sharedProfile
        sim.workerInstanceID = Self.instance
        return sim
    }

    private func sharedRun(_ sim: BrokerSim) async throws -> BrokeredJobRunResult {
        let store = InMemoryTEEKeyStore()
        let result = try await run(sim, try makeClient(sim, store: store, consent: true), store: store,
                                   release: try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1"))
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        return result
    }

    @Test func aVerifiedPoolAddendumSaysHowManyPeopleWereOnTheWorker() async throws {
        defer { MockBrokerURLProtocol.setHandler(nil) }
        for (now, people): (Int64, Int64) in [(1, 1), (2, 2), (1, 3), (2, 4), (4, 4)] {
            let sim = sharedSim()
            sim.poolAddendum = { try Self.addendum(sim, for: $0, now: now, people: people) }
            let receipt = try await sharedRun(sim).receipt
            #expect(receipt.nTenants == 1, "the receipt itself still counts only this release")
            #expect(receipt.workerSharing == .shared(atRelease: Int(now), soFar: Int(people), limit: 4))
        }
    }

    /// The grant allows four people, so without a valid addendum that is all the app may say. The build is still opened.
    @Test func aMissingOrWrongPoolAddendumFallsBackToTheGrantsLimitAndKeepsTheBuild() async throws {
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let wrong: [(String, (BrokerSim, [String: StrictJSONValue]) throws -> StrictJSONValue?)] = [
            ("missing", { _, _ in nil }),
            ("null", { _, _ in .null }),
            ("not a document", { _, _ in .string("1 tenant") }),
            ("another broker's signature", { try Self.addendum(BrokerSim(), for: $1) }),
            ("edited after signing", { sim, receipt in
                var wrap = try Self.addendum(sim, for: receipt).objectValue!
                var doc = wrap["addendum"]!.objectValue!; doc["gen_tenant_count"] = .int(1); wrap["addendum"] = .object(doc)
                return .object(wrap)
            }),
            ("another receipt's", { sim, receipt in try Self.addendum(sim, for: receipt.merging(["job_id": .string("job-b2")]) { $1 }) }),
            ("another machine's", { sim, receipt in try Self.addendum(sim, for: receipt) { $0.merging(["instance_id_sha256": .string(String(repeating: "0a", count: 32))]) { $1 } } }),
            ("a single-use machine's", { sim, receipt in try Self.addendum(sim, for: receipt) { $0.merging(["vm_mode": .string("disposable")]) { $1 } } }),
        ]
        for (name, make) in wrong {
            let sim = sharedSim()
            sim.poolAddendum = { try make(sim, $0) }
            #expect(try await sharedRun(sim).receipt.workerSharing == .sharedUpTo(limit: 4), "\(name)")
        }
        // Fewer people at the release than the receipt itself counts, and a worker whose attestation names no machine.
        let fewer = sharedSim()
        fewer.receiptTenants = 3
        fewer.poolAddendum = { try Self.addendum(fewer, for: $0, now: 2, people: 4) }
        #expect(try await sharedRun(fewer).receipt.workerSharing == .sharedUpTo(limit: 4))
        let unnamed = sharedSim()
        unnamed.workerInstanceID = nil
        unnamed.poolAddendum = { try Self.addendum(unnamed, for: $0) }
        #expect(try await sharedRun(unnamed).receipt.workerSharing == .sharedUpTo(limit: 4))
    }

    @Test func aBuildThatRanAloneSaysSo() async throws {
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        let receipt = try await run(sim, try makeClient(sim, store: store), store: store).receipt
        #expect(receipt.workerSharing == .alone)
        #expect(receipt.isVerifiedSingleTenant)
    }

    // MARK: The worker image must be approved for several people whenever the worker is shared

    /// A release opted in to sharing, whose list of worker images for several people is `digests`.
    private func sharedRelease(_ sim: BrokerSim, version: Int64 = 1, digests: [String]) throws -> (SignedBrokerReleaseEnvelope, RekorInclusionBundle) {
        var obj = try StrictJSONParser.parseObject(sim.h.releasePayload(version: version, cobatch: "opt_in_shared_tee_v1"))
        obj["multi_tenant_worker_digests"] = .array(digests.map { .string($0) })
        let payload = CanonicalJSON.encode(.object(obj))
        return (try sim.h.sign(sim.trust, payload), try sim.h.rekorBundle(sim.trust, subjectHex: TEEProtocolConstants.sha256Hex(payload)))
    }

    @Test(arguments: [1, 2])
    func aSharedWorkerWhoseImageIsNotApprovedForSeveralPeopleIsRefusedHoweverManyWereReleasedTogether(people: Int64) async throws {
        let h = BrokerClientTests()
        var c = try await h.makeReleaseCase(mutateReceipt: {
            $0["n_jobs"] = .int(people); $0["n_tenants"] = .int(people); $0["isolation_profile"] = .string(sharedProfile)
        }, shared: true, grantMaxTenants: 4)
        #expect(try await h.verifyRelease(c).nTenants == Int(people))
        let trust = h.makeTrust()
        var obj = try StrictJSONParser.parseObject(h.releasePayload(cobatch: "opt_in_shared_tee_v1"))
        obj["multi_tenant_worker_digests"] = .array([.string("sha256:" + String(repeating: "dd", count: 32))])
        c.rel = try h.verifiedRelease(trust: trust, payload: CanonicalJSON.encode(.object(obj)))
        await #expect(throws: ParkGrantSealerError.releaseReceiptInvalid("worker image not approved for multi-tenant batches")) {
            _ = try await h.verifyRelease(c)
        }
    }

    /// The build ran on an image that was approved when it was sent. A later release with the same policy drops that image;
    /// the app resumes with the newer pair and must still open the build.
    @Test(arguments: [1, 2])
    func aFinishedSharedBuildSurvivesATrustUpdateThatDroppedItsWorkerImage(people: Int64) async throws {
        defer { MockBrokerURLProtocol.setHandler(nil) }
        let sim = BrokerSim(mode: .lostParkReply); let store = InMemoryTEEKeyStore()
        sim.sharedBroker = true
        sim.isolationProfile = sharedProfile
        sim.receiptTenants = people
        let client = try makeClient(sim, store: store, consent: true)
        await #expect(throws: (any Error).self) {
            _ = try await self.run(sim, client, store: store, release: try self.sharedRelease(sim, digests: [sim.h.workerImage]))
        }
        let pending = try #require(try client.pendingJob())
        let (p, pr) = try sim.signedPolicy()
        let (r, rr) = try sharedRelease(sim, version: 2, digests: ["sha256:" + String(repeating: "dd", count: 32)])
        let newer = BrokeredTrustCandidate(signedPolicy: p, policyRekorBundle: pr, brokerRelease: r, brokerReleaseRekorBundle: rr, origin: .manifest)
        sim.statusScript = ["queued", "parked", "completed"]   // still parked: the app follows it with the newer pair
        let result = try await client.resumePending(
            clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: p, policyRekorBundle: pr, brokerRelease: r, brokerReleaseRekorBundle: rr, commitSeqOnSuccess: true, trustCandidates: [newer])
        #expect(result.grantID == pending.grantID)
        #expect(result.receipt.nTenants == Int(people))
        #expect(result.verifiedBrokerRelease.releaseVersion == 1, "judged by the release it was sent under")
    }
}
