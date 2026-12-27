// CLITests.swift — `tl-tcb-cli` from its arguments to the files it leaves, against the test broker over URLSession.
import CryptoKit
import Foundation
import Testing

@testable import ThreadlineTCBClient
@testable import tl_tcb_cli

/// Answers every request of a session made by `Rig`. One test runs at a time, so one handler is enough.
private final class StubbedBroker: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var answer: (URLRequest, Data) throws -> (Int, Data) = { _, _ in (500, Data()) }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        var body = Data()
        if let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while case let count = stream.read(&buffer, maxLength: buffer.count), count > 0 { body += buffer.prefix(count) }
        }
        guard let (status, answer) = try? Self.answer(request, body) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: answer)
        client?.urlProtocolDidFinishLoading(self)
    }
}

/// A folder with everything the command is given, and the broker it talks to.
private final class Rig {
    let folder: URL
    let world: TestWorld
    let broker: TestBroker
    let session: URLSession
    var clock = now
    var jobID = "job-1"
    var parkBody = Data()
    /// How many requests of any kind reached the broker.
    var asked = 0
    /// Runs when a `/park` request arrives, before the answer.
    var onPark: () throws -> Void = {}
    /// What the broker says to `/park` instead of its own acknowledgement.
    var spoilAck: (Data) -> Data = { $0 }

    init() throws {
        folder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("tl-cli-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        world = try TestWorld()
        broker = TestBroker(world: world)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubbedBroker.self]
        session = URLSession(configuration: configuration)
        let documents = try world.documents()
        for (name, data) in [
            ("roots", documents.roots), ("policy", documents.policy), ("policy.rekor", documents.policyRekor),
            ("release", documents.brokerRelease), ("release.rekor", documents.brokerRekor), ("relay", Data("relay-1\n".utf8)),
        ] { try data.write(to: file(name)) }
        StubbedBroker.answer = { [unowned self] in try answer($0, $1) }
    }

    deinit { try? FileManager.default.removeItem(at: folder) }

    func file(_ name: String) -> URL { folder.appendingPathComponent(name) }
    func path(_ name: String) -> String { file(name).path }

    private func answer(_ request: URLRequest, _ body: Data) throws -> (Int, Data) {
        asked += 1
        guard request.value(forHTTPHeaderField: "x-broker-relay-token") == "relay-1" else { return (401, Data()) }
        let url = request.url!
        if request.httpMethod == "GET", url.path == "/attest", let query = url.query, query.hasPrefix("nonce=") {
            return (200, try broker.evidence(for: TLNonce(id: 0, nonceHex: String(query.dropFirst(6)))))
        }
        guard request.httpMethod == "POST", url.path == "/park" else { return (404, Data()) }
        parkBody = body
        try onPark()
        // The broker reads the grant's digest from the grant itself.
        let park = try WireReader(body)
        var fields = park
        let (challenge, grantID, sealed) = (fields.text(), fields.text(), fields.bytes())
        let raw = try hpkeOpen(
            sealed, broker.challengeKey, info("hpke-park"), aad("tl.park-aad/v4", bootID, world.policySHA256, challenge, grantID))
        let ack = aad("tl.park-ack/v4", bootID, grantID, jobID, hex(sha256(raw)), "\(now + 3600)")
        return (200, spoilAck(try broker.sign("tl.park-ack/v4", ack)))
    }

    var trust: [String] {
        [
            "--roots", path("roots"), "--roots-sha256", world.rootsSHA256, "--policy", path("policy"), "--broker-release", path("release"),
            "--rekor-proof", path("policy.rekor"), "--rekor-proof", path("release.rekor"), "--key-dir", path("keys"),
        ]
    }

    func run(_ arguments: [String]) throws -> [String: Any] {
        let line = try CLI.run(arguments, Context(now: { [clock] in clock }, session: session))
        return try JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: Any]
    }

    func tenant() throws -> String { try run(["tenant", "--key-dir", path("keys")])["tenant_id"] as! String }

    func park(_ inputs: [Data], out: String = "out", more: [String] = []) throws -> [String: Any] {
        var arguments = ["park"] + trust + more
        for (index, input) in inputs.enumerated() {
            try input.write(to: file("input-\(index)"))
            arguments += ["--input", path("input-\(index)")]
        }
        return try run(
            arguments + [
                "--broker-url", "http://127.0.0.1:18443", "--relay-token-file", path("relay"), "--out-dir", path(out), "--tenant-id", tenant(),
                "--job-id", jobID, "--worker-image", workerImage, "--weights-hash", weights,
            ])
    }

    /// Plays the worker VM and the orchestrator. Returns what the worker read.
    func work(out: String = "out", members: [String: [Data]]) throws -> [String: Data] {
        let job = try JSONDecoder().decode(TLParkedJob.self, from: Data(contentsOf: file("\(out)/park_state.json")))
        var inputs: [String: Data] = [:]
        for name in try FileManager.default.contentsOfDirectory(atPath: path("\(out)/inputs")) where name != "manifest.bin" {
            inputs[String(name.dropLast(4))] = try Data(contentsOf: file("\(out)/inputs/\(name)"))
        }
        let done = try TestWorker(world: world, broker: broker)
            .run(TLSealedGrant(parkRequest: parkBody, job: job), inputs: inputs, members: members)
        try FileManager.default.createDirectory(at: file("results/members"), withIntermediateDirectories: true)
        for (name, data) in [
            ("receipt.bin", done.documents.receipt), ("worker.jwt", Data(done.documents.workerJWT.utf8)),
            ("manifest.bin", done.documents.manifest), ("wrapped_keys.bin", done.documents.wrappedArtifactKeys),
        ] { try data.write(to: file("results/\(name)")) }
        for (name, chunks) in done.ciphertexts { try chunks.reduce(Data(), +).write(to: file("results/members/\(name)")) }
        return done.opened
    }

    func collect(
        out: String = "out", results: String = "results", into folder: String = "plain", more: [String] = []
    ) throws -> [String: Any] {
        try run(
            ["collect"] + trust + more
                + ["--park-state", path("\(out)/park_state.json"), "--outputs-dir", path(results), "--decrypt-dir", path(folder)])
    }

    func mode(_ name: String) throws -> Int {
        try FileManager.default.attributesOfItem(atPath: path(name))[.posixPermissions] as! Int
    }

    func exists(_ name: String) -> Bool { FileManager.default.fileExists(atPath: path(name)) }

    /// Everything in the rig's folder that belongs to a collection into `folder`, also what is hidden.
    func traces(of folder: String) throws -> [String] { try names(in: ".").filter { $0.contains(folder) } }

    func names(in folder: String) throws -> [String] { try FileManager.default.contentsOfDirectory(atPath: path(folder)).sorted() }
}

extension TCBClientTests { @Suite struct CLITests {
    private let secret = "a message that must not be printed"

    @Test func aJobIsParkedAndItsResultOpenedWithoutPrintingAnyOfIt() throws {
        let rig = try Rig()
        // One that ends exactly at a chunk, one that is short, and one that is empty.
        let inputs = [Data(repeating: 7, count: tlChunkBytes), Data(secret.utf8), Data()]
        let parked = try rig.park(inputs)
        #expect(parked["parked"] as? Bool == true && parked["seq"] as? Int == 1)
        #expect(parked["bundles"] as? [String] == ["upload-000", "upload-001", "upload-002"])
        #expect(parked["sealed_bytes"] as? Int == tlChunkBytes + secret.utf8.count + 4 * 16)
        #expect(try rig.names(in: "out") == ["inputs", "park_state.json"])
        #expect(try rig.names(in: "out/inputs") == ["manifest.bin", "upload-000.bin", "upload-001.bin", "upload-002.bin"])

        let graph = [Data(repeating: 9, count: tlChunkBytes), Data(secret.utf8)]
        let read = try rig.work(members: ["graph.db": graph, "answers.bin": [Data()]])
        #expect(read == ["upload-000": inputs[0], "upload-001": inputs[1], "upload-002": inputs[2]])

        let collected = try rig.collect()
        #expect(collected["verified"] as? Bool == true && collected["image_digest"] as? String == workerImage)
        #expect(collected["weights_hash"] as? String == weights)
        let members = try #require(collected["members"] as? [[String: Any]])
        #expect(members.map { $0["name"] as? String } == ["answers.bin", "graph.db"])
        #expect(members.map { $0["bytes"] as? Int } == [0, tlChunkBytes + secret.utf8.count])
        #expect(members.map { $0["chunks"] as? Int } == [1, 2])
        #expect(try Data(contentsOf: rig.file("plain/graph.db")) == graph.reduce(Data(), +))
        #expect(try rig.names(in: "plain") == ["answers.bin", "graph.db"])

        // Nothing in plain text outside the two places where it belongs, and nobody else can read any of it.
        for folder in ["keys", "out", "out/inputs", "plain"] { #expect(try rig.mode(folder) == 0o700) }
        for file in ["keys/tenant-seed", "out/park_state.json", "out/inputs/upload-001.bin", "plain/graph.db"] {
            #expect(try rig.mode(file) == 0o600)
        }
        for name in try FileManager.default.subpathsOfDirectory(atPath: rig.path("out")) {
            let data = (try? Data(contentsOf: rig.file("out/\(name)"))) ?? Data()
            #expect(data.range(of: Data(secret.utf8)) == nil)
        }
        for line in [parked, collected] {
            #expect(!"\(line)".contains(secret) && !"\(line)".contains(rig.folder.path))
        }

        // The next job continues this tenant's chain, and an old result can no longer be collected in its place.
        #expect(throws: CLIError("file_exists")) { try rig.collect() }
        try FileManager.default.moveItem(at: rig.file("results"), to: rig.file("results1"))
        let next = try rig.park([Data("more".utf8)], out: "out2")
        #expect(next["seq"] as? Int == 2)
        _ = try rig.work(out: "out2", members: ["graph.db": [Data("two".utf8)]])
        _ = try rig.collect(out: "out2", into: "plain2")
        #expect(throws: TLCoreError.trust) { try rig.collect(results: "results1", into: "plain3") }
        #expect(try rig.traces(of: "plain3").isEmpty)
    }

    @Test func aDamagedOrRevokedResultLeavesNoFile() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["answers.bin": [Data("a".utf8)], "graph.db": [Data("graph".utf8)]])
        let member = rig.file("results/members/graph.db")
        let good = try Data(contentsOf: member)
        try (good.dropLast() + [good.last! ^ 1]).write(to: member)
        #expect(throws: TLCoreError.crypto) { try rig.collect() }
        #expect(try rig.traces(of: "plain").isEmpty)
        // A folder that was there stays, and stays empty.
        try FileManager.default.createDirectory(at: rig.file("plain"), withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try FileManager.default.removeItem(at: member)
        #expect(throws: CLIError("member_missing")) { try rig.collect() }
        #expect(try rig.traces(of: "plain") == ["plain"] && rig.names(in: "plain").isEmpty)
        try good.write(to: member)
        #expect(throws: TLCoreError.revoked) { try rig.collect(more: ["--revoked-image", workerImage]) }
        // A revocation once seen is never forgotten.
        #expect(throws: TLCoreError.revoked) { try rig.collect() }
        #expect(!FileManager.default.fileExists(atPath: rig.path("plain/graph.db")))
    }

    /// #523, A-01: a failure after the chain had moved on left some files, and the next try refused to go on.
    @Test func aResultIsPublishedWholeOrNotAtAllAndCanBeCollectedAgain() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["answers.bin": [Data("a".utf8)], "graph.db": [Data("graph".utf8)]])
        let attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try FileManager.default.createDirectory(at: rig.file("plain"), withIntermediateDirectories: false, attributes: attributes)
        // An empty folder that cannot be replaced: everything goes well up to the very last step.
        #expect(chflags(rig.path("plain"), UInt32(UF_IMMUTABLE)) == 0)
        defer { chflags(rig.path("plain"), 0) }
        #expect(throws: CLIError("file_not_replaced")) { try rig.collect() }
        #expect(try rig.traces(of: "plain") == ["plain"] && rig.names(in: "plain").isEmpty)
        #expect(chflags(rig.path("plain"), 0) == 0)
        let tenant = try rig.tenant()
        let state = try MonotonicSeqStoreV3(directory: rig.file("keys/locks"), secrets: FolderStore(folder: rig.file("keys")))
        #expect(try state.state(for: tenant).chain.lastSeq == 1, "the result was recorded before the last step failed")

        // What a run that was killed left behind goes, and what one still at work uses stays.
        let (dead, live) = (rig.file(".plain.staging-dead"), try StagingFolder(for: rig.file("plain")))
        try FileManager.default.createDirectory(at: dead, withIntermediateDirectories: false, attributes: attributes)
        try Data(secret.utf8).write(to: dead.appendingPathComponent("graph.db"))
        #expect(try rig.collect()["verified"] as? Bool == true)
        #expect(try rig.names(in: "plain") == ["answers.bin", "graph.db"])
        #expect(try Data(contentsOf: rig.file("plain/graph.db")) == Data("graph".utf8))
        #expect(try rig.traces(of: "plain") == [live.url.lastPathComponent, "plain"])

        // Nothing is added to a folder with other files, and the result can still be had elsewhere.
        try FileManager.default.createDirectory(at: rig.file("full"), withIntermediateDirectories: false, attributes: attributes)
        try Data().write(to: rig.file("full/other"))
        #expect(throws: CLIError("file_exists")) { try rig.collect(into: "full") }
        #expect(try rig.names(in: "full") == ["other"])
        #expect(try rig.collect(into: "again")["verified"] as? Bool == true)
        #expect(throws: CLIError("file_exists")) { try live.publish() }
    }

    /// #523, CARB-07: the floor is lost between the park and the collection.
    @Test func nothingIsCollectedForATenantThatLostItsFloor() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        let item = rig.file("keys/threadline.tee.state-v3.\(try rig.tenant())")
        let stored = try Data(contentsOf: item)
        try FileManager.default.removeItem(at: item)
        for _ in 0..<2 {  // trying again does not store a floor either
            #expect(throws: MonotonicSeqV3Error.missingFloor) { try rig.collect() }
            #expect(!FileManager.default.fileExists(atPath: item.path))
        }
        #expect(try rig.traces(of: "plain").isEmpty)
        // Whoever says what is revoked can go on.
        #expect(throws: TLCoreError.revoked) { try rig.collect(more: ["--revoked-image", workerImage]) }
        try stored.write(to: item)
        #expect(try rig.collect(more: ["--revoked-image", digest("ee")])["verified"] as? Bool == true)
    }

    /// #523, CARB-05: `collect` takes the policy the job was parked under, not a newer one.
    @Test func aJobIsNotCollectedUnderAnotherPolicy() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        let old = (policy: try Data(contentsOf: rig.file("policy")), proof: try Data(contentsOf: rig.file("policy.rekor")))
        let other = try rig.world.documents(policy: rig.world.policy(version: 6))
        try other.policy.write(to: rig.file("policy"))
        try other.policyRekor.write(to: rig.file("policy.rekor"))
        #expect(throws: TLCoreError.trust) { try rig.collect() }
        #expect(try rig.traces(of: "plain").isEmpty)
        try old.policy.write(to: rig.file("policy"))
        try old.proof.write(to: rig.file("policy.rekor"))
        #expect(try rig.collect()["verified"] as? Bool == true)
    }

    @Test func nothingIsParkedUnlessBrokerAndAnswerAreVerified() throws {
        let rig = try Rig()
        let input = [Data("in".utf8)]
        let ack = CLIError("park_ack_not_verified")
        rig.spoilAck = { $0.dropLast() + [$0.last! ^ 1] }
        #expect(throws: ack) { try rig.park(input, out: "a") }
        rig.spoilAck = { _ in Data() }
        #expect(throws: ack) { try rig.park(input, out: "b") }
        // Properly signed, but about another grant.
        let other = aad("tl.park-ack/v4", bootID, "grant-job-1", "job-1", String(repeating: "0", count: 64), "\(now + 3600)")
        let signed = try rig.broker.sign("tl.park-ack/v4", other)
        rig.spoilAck = { _ in signed }
        #expect(throws: ack) { try rig.park(input, out: "c") }
        for out in ["a", "b", "c"] {
            #expect(!rig.exists("\(out)/park_state.json") && rig.exists("\(out)/park_state.json.pending"))
        }
        // The broker may hold the first one after all. Asked again, it says so.
        rig.spoilAck = { $0 }
        #expect(try rig.park(input, out: "a")["parked"] as? Bool == true)
        #expect(try rig.names(in: "a") == ["inputs", "park_state.json"])

        #expect(throws: TLCoreError.revoked) { try rig.park(input, out: "d", more: ["--revoked-image", brokerImage]) }
        try Data("wrong".utf8).write(to: rig.file("relay"))
        #expect(throws: CLIError("broker_refused_401")) { try rig.park(input, out: "e") }
        try Data(contentsOf: rig.file("release.rekor")).write(to: rig.file("policy.rekor"))
        #expect(throws: TLCoreError.trust) { try rig.park(input, out: "f") }
        // It stops before it reads an input.
        #expect(!FileManager.default.fileExists(atPath: rig.path("f")))
    }

    /// #523, A-02: the broker holds the keys, but its answer never came or could not be stored.
    @Test func aParkWhoseAnswerWasLostIsFinishedByTheSameCommand() throws {
        let rig = try Rig()
        let input = [Data("in".utf8), Data("more".utf8)]
        var recorded: PendingPark?
        rig.onPark = {
            recorded = try JSONDecoder().decode(PendingPark.self, from: Data(contentsOf: rig.file("out/park_state.json.pending")))
            throw FixtureError("the line goes dead")
        }
        #expect(throws: CLIError("broker_unreachable")) { try rig.park(input) }
        let sent = rig.parkBody
        #expect(recorded?.parkRequest == sent && !sent.isEmpty, "the record is on the disk before the request goes out")
        #expect(try rig.names(in: "out") == ["inputs", "park_state.json.pending"] && rig.mode("out/park_state.json.pending") == 0o600)
        let bundles = try rig.names(in: "out/inputs").map { try Data(contentsOf: rig.file("out/inputs/\($0)")) }

        // The record is for one job. Nothing else is sent in its place, and it stays.
        rig.onPark = {}
        rig.asked = 0
        let another = CLIError("pending_park_of_another_job")
        rig.jobID = "job-2"
        #expect(throws: another) { try rig.park(input) }
        rig.jobID = "job-1"
        #expect(throws: another) { try rig.park([input[0]]) }
        let manifest = rig.file("out/inputs/manifest.bin")
        let good = try Data(contentsOf: manifest)
        try (good + [0]).write(to: manifest)
        #expect(throws: another) { try rig.park(input) }
        try good.write(to: manifest)
        rig.clock = now + 3600
        #expect(throws: CLIError("pending_park_expired")) { try rig.park(input) }
        rig.clock = now + 60
        #expect(rig.asked == 0)
        #expect(try rig.names(in: "out") == ["inputs", "park_state.json.pending"])

        // The very same request again, with no new nonce and nothing sealed anew.
        let parked = try rig.park(input)
        #expect(rig.asked == 1 && rig.parkBody == sent)
        #expect(parked["bundles"] as? [String] == ["upload-000", "upload-001"] && parked["sealed_bytes"] as? Int == 6 + 2 * 16)
        #expect(parked["grant_digest"] as? String == recorded?.job.grantDigest)
        #expect(try rig.names(in: "out") == ["inputs", "park_state.json"])
        #expect(try rig.names(in: "out/inputs").map { try Data(contentsOf: rig.file("out/inputs/\($0)")) } == bundles)
        let state = try JSONDecoder().decode(TLParkedJob.self, from: Data(contentsOf: rig.file("out/park_state.json")))
        #expect(state == recorded?.job)
        #expect(try rig.work(members: ["graph.db": [Data("graph".utf8)]]) == ["upload-000": input[0], "upload-001": input[1]])
        #expect(try rig.collect()["verified"] as? Bool == true)
    }

    @Test func aPendingParkIsNotSentOnceItsImageIsRevoked() throws {
        let rig = try Rig()
        rig.onPark = { throw FixtureError("the line goes dead") }
        for (out, revoked) in [("a", ["--revoked-image", brokerImage]), ("b", ["--revoked-weights", String(weights.dropFirst(7))])] {
            #expect(throws: CLIError("broker_unreachable")) { try rig.park([Data("in".utf8)], out: out) }
            rig.asked = 0
            #expect(throws: TLCoreError.revoked) { try rig.park([Data("in".utf8)], out: out, more: revoked) }
            #expect(rig.asked == 0)
            try FileManager.default.removeItem(at: rig.file("keys"))  // a new tenant, with nothing revoked
        }
    }

    /// #523, A-02: what would stop it after the broker has the keys stops it before anything is sealed.
    @Test func aFolderWithAnotherJobInItIsRefusedBeforeTheBrokerIsAsked() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        let state = try Data(contentsOf: rig.file("out/park_state.json"))
        rig.asked = 0
        #expect(throws: CLIError("file_exists")) { try rig.park([Data("other".utf8)]) }
        // Sealed files of a run that ended before its request.
        try FileManager.default.moveItem(at: rig.file("out/park_state.json"), to: rig.file("kept"))
        #expect(throws: CLIError("file_exists")) { try rig.park([Data("other".utf8)]) }
        // A record that cannot be read is not replaced: it may stand for a job that the broker holds.
        try state.dropLast().write(to: rig.file("out/park_state.json.pending"))
        #expect(throws: CLIError("park_state_invalid")) { try rig.park([Data("in".utf8)]) }
        #expect(try rig.asked == 0 && Data(contentsOf: rig.file("out/park_state.json.pending")) == state.dropLast())
        #expect(try rig.names(in: "out/inputs") == ["manifest.bin", "upload-000.bin"])
    }

    /// #523, A-04 and A-05.
    @Test func aLifetimeOrJobIDThatNoGrantCanHaveIsRefusedBeforeAnythingIsSealed() throws {
        let rig = try Rig()
        let usage = CLIError("usage")
        for seconds in ["59", "86401", "-1", "\(Int64.max)", "9223372036854775808", "1.5", "an hour", " 60"] {
            #expect(throws: usage, "\(seconds)") { try rig.park([Data()], more: ["--grant-seconds", seconds]) }
        }
        rig.clock = .max - 3599
        #expect(throws: usage) { try rig.park([Data()]) }  // an hour from then does not exist
        rig.clock = now
        for id in [String(repeating: "j", count: 123), String(repeating: "é", count: 62)] {
            rig.jobID = id
            #expect(throws: usage) { try rig.park([Data()]) }
        }
        #expect(rig.asked == 0 && !rig.exists("out"))

        rig.jobID = String(repeating: "j", count: 122)
        #expect(try rig.park([Data()], more: ["--grant-seconds", "3600"])["job_id"] as? String == rig.jobID)
        rig.jobID = "job-1"
        // The bounds themselves pass: the short one parks, and only the signed policy refuses the long one.
        rig.onPark = { throw FixtureError("stop here") }
        #expect(throws: CLIError("broker_unreachable")) { try rig.park([Data()], out: "short", more: ["--grant-seconds", "60"]) }
        #expect(throws: TLCoreError.crypto) { try rig.park([Data()], out: "long", more: ["--grant-seconds", "86400"]) }
    }

    /// A tenant whose state was lost still has the older app's chain, but nobody knows what it had revoked.
    @Test func noJobIsParkedForATenantThatLostItsFloor() throws {
        let rig = try Rig()
        let tenant = try rig.tenant()
        let old = #"{"last_manifest_hash":"\#(String(repeating: "aa", count: 32))","last_seq":41}"#
        try Data(old.utf8).write(to: rig.file("keys/threadline.tee.seq.\(tenant)"))
        for out in ["a", "b"] {  // trying again does not store a floor either
            #expect(throws: MonotonicSeqV3Error.missingFloor) { try rig.park([Data("in".utf8)], out: out) }
            #expect(!FileManager.default.fileExists(atPath: rig.path(out)), "it stops before it reads an input")
        }
        #expect(CLI.code(of: MonotonicSeqV3Error.missingFloor) == "MonotonicSeqV3Error.missingFloor")
        let parked = try rig.park([Data("in".utf8)], out: "c", more: ["--revoked-image", digest("ee")])
        #expect(parked["seq"] as? Int == 42)
    }

    @Test func aBrokerImageRevokedAfterTheParkStopsCollection() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        #expect(throws: TLCoreError.revoked) { try rig.collect(more: ["--revoked-image", brokerImage]) }
        #expect(!FileManager.default.fileExists(atPath: rig.path("plain")))
    }

    @Test func argumentsFilesAndFoldersMustBeExactlyRight() throws {
        let rig = try Rig()
        let usage = CLIError("usage")
        for arguments in [[], ["seal"], ["tenant"], ["tenant", "--key-dir"], ["tenant", "--key-dir", ""], ["tenant", "--other", "x"]] {
            #expect(throws: usage) { try rig.run(arguments) }
        }
        let twice = ["tenant", "--key-dir", rig.path("keys"), "--key-dir", rig.path("keys")]
        #expect(throws: usage) { try rig.run(twice) }
        #expect(throws: usage) { try rig.park([]) }
        #expect(throws: usage) { try rig.park([Data()], more: ["--grant-seconds", "0"]) }
        #expect(throws: CLIError("not_this_folders_tenant")) {
            try rig.run(["park", "--key-dir", rig.path("keys"), "--tenant-id", String(repeating: "0", count: 64)])
        }
        // The same keys every time, and only from a folder that is closed to others.
        #expect(try rig.tenant() == rig.tenant())
        chmod(rig.path("keys"), 0o755)
        #expect(throws: CLIError("folder_not_private")) { try rig.tenant() }
        chmod(rig.path("keys"), 0o700)
        try FileManager.default.createSymbolicLink(at: rig.file("link"), withDestinationURL: rig.file("keys"))
        #expect(throws: CLIError("folder_not_private")) { try rig.run(["tenant", "--key-dir", rig.path("link")]) }
    }

    @Test func anErrorIsNamedWithoutItsText() {
        #expect(CLI.code(of: CLIError("member_missing")) == "member_missing")
        #expect(CLI.code(of: TLCoreError.revoked) == "TLCoreError.revoked")
        #expect(CLI.code(of: MonotonicSeqV3Error.floorLowered) == "MonotonicSeqV3Error.floorLowered")
        #expect(CLI.code(of: CocoaError(.fileNoSuchFile, userInfo: [NSFilePathErrorKey: secret])) == "NSError")
    }
} }
