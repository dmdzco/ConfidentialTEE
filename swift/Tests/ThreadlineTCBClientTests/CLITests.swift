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
    let context: Context
    var parkBody = Data()
    /// What the broker says to `/park` instead of its own acknowledgement.
    var spoilAck: (Data) -> Data = { $0 }

    init() throws {
        folder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("tl-cli-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        world = try TestWorld()
        broker = TestBroker(world: world)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubbedBroker.self]
        context = Context(now: { now }, session: URLSession(configuration: configuration))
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
        guard request.value(forHTTPHeaderField: "x-broker-relay-token") == "relay-1" else { return (401, Data()) }
        let url = request.url!
        if request.httpMethod == "GET", url.path == "/attest", let query = url.query, query.hasPrefix("nonce=") {
            return (200, try broker.evidence(for: TLNonce(id: 0, nonceHex: String(query.dropFirst(6)))))
        }
        guard request.httpMethod == "POST", url.path == "/park" else { return (404, Data()) }
        parkBody = body
        // The broker reads the grant's digest from the grant itself.
        let park = try WireReader(body)
        var fields = park
        let (challenge, grantID, sealed) = (fields.text(), fields.text(), fields.bytes())
        let raw = try hpkeOpen(
            sealed, broker.challengeKey, info("hpke-park"), aad("tl.park-aad/v4", bootID, world.policySHA256, challenge, grantID))
        let ack = aad("tl.park-ack/v4", bootID, grantID, "job-1", hex(sha256(raw)), "\(now + 3600)")
        return (200, spoilAck(try broker.sign("tl.park-ack/v4", ack)))
    }

    var trust: [String] {
        [
            "--roots", path("roots"), "--roots-sha256", world.rootsSHA256, "--policy", path("policy"), "--broker-release", path("release"),
            "--rekor-proof", path("policy.rekor"), "--rekor-proof", path("release.rekor"), "--key-dir", path("keys"),
        ]
    }

    func run(_ arguments: [String]) throws -> [String: Any] {
        let line = try CLI.run(arguments, context)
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
                "--job-id", "job-1", "--worker-image", workerImage, "--weights-hash", weights,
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
        #expect(try rig.names(in: "plain3").isEmpty)
    }

    @Test func aDamagedOrRevokedResultLeavesNoFile() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["answers.bin": [Data("a".utf8)], "graph.db": [Data("graph".utf8)]])
        let member = rig.file("results/members/graph.db")
        let good = try Data(contentsOf: member)
        try (good.dropLast() + [good.last! ^ 1]).write(to: member)
        #expect(throws: TLCoreError.crypto) { try rig.collect() }
        #expect(try rig.names(in: "plain").isEmpty)
        try FileManager.default.removeItem(at: member)
        #expect(throws: CLIError("member_missing")) { try rig.collect() }
        #expect(try rig.names(in: "plain").isEmpty)
        try good.write(to: member)
        #expect(throws: TLCoreError.revoked) { try rig.collect(more: ["--revoked-image", workerImage]) }
        // A revocation once seen is never forgotten.
        #expect(throws: TLCoreError.revoked) { try rig.collect() }
        #expect(!FileManager.default.fileExists(atPath: rig.path("plain/graph.db")))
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
        for out in ["a", "b", "c"] { #expect(!FileManager.default.fileExists(atPath: rig.path("\(out)/park_state.json"))) }

        #expect(throws: TLCoreError.revoked) { try rig.park(input, out: "d", more: ["--revoked-image", brokerImage]) }
        try Data("wrong".utf8).write(to: rig.file("relay"))
        #expect(throws: CLIError("broker_refused_401")) { try rig.park(input, out: "e") }
        try Data(contentsOf: rig.file("release.rekor")).write(to: rig.file("policy.rekor"))
        #expect(throws: TLCoreError.trust) { try rig.park(input, out: "f") }
        // It stops before it reads an input.
        #expect(!FileManager.default.fileExists(atPath: rig.path("f")))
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
