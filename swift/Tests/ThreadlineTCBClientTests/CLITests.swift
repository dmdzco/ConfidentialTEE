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

/// A server on a real socket of this Mac, which says to each caller what `play` writes and then hangs up.
private final class LoopbackServer: @unchecked Sendable {
    let port: UInt16
    private let (lock, ended) = (NSLock(), DispatchSemaphore(value: 0))
    private var isStopped = false

    init(_ play: @escaping @Sendable (Int32) -> Void) throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        (address.sin_family, address.sin_addr.s_addr) = (sa_family_t(AF_INET), inet_addr("127.0.0.1"))
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let isOpen = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, size) == 0 && listen(listener, 8) == 0 && getsockname(listener, $0, &size) == 0
            }
        }
        guard isOpen else { throw FixtureError("no socket") }
        port = UInt16(bigEndian: address.sin_port)
        Thread.detachNewThread { [self] in
            while !lock.withLock({ isStopped }) {
                var ready = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
                guard poll(&ready, 1, 20) == 1, case let caller = accept(listener, nil, nil), caller >= 0 else { continue }
                var yes: Int32 = 1
                setsockopt(caller, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
                var request = Data()
                while request.range(of: Data("\r\n\r\n".utf8)) == nil, let part = Self.receive(caller) { request += part }
                play(caller)
                close(caller)
            }
            close(listener)
            ended.signal()
        }
    }

    /// Returns once the last caller has gone.
    func stop() -> Bool {
        lock.withLock { isStopped = true }
        return ended.wait(timeout: .now() + 10) == .success
    }

    /// Nil once the caller has hung up.
    static func receive(_ caller: Int32) -> Data? {
        var buffer = [UInt8](repeating: 0, count: 4096)
        let count = recv(caller, &buffer, buffer.count, 0)
        return count > 0 ? Data(buffer.prefix(count)) : nil
    }

    /// False once the caller has hung up.
    @discardableResult
    static func send(_ caller: Int32, _ data: Data) -> Bool {
        var rest = data
        while !rest.isEmpty {
            let count = rest.withUnsafeBytes { Darwin.send(caller, $0.baseAddress, $0.count, 0) }
            guard count > 0 else { return false }
            rest = rest.dropFirst(count)
        }
        return true
    }
}

/// A folder with everything the command is given, and the broker it talks to.
private final class Rig {
    let folder: URL
    let world: TestWorld
    let broker: TestBroker
    let configuration = URLSessionConfiguration.ephemeral
    var limits = BrokerLimits()
    var clock = now
    var jobID = "job-1"
    var parkBody = Data()
    /// How many requests of any kind reached the broker.
    var asked = 0
    /// Runs when an `/attest` request arrives, before the answer.
    var onAttest: () throws -> Void = {}
    /// Runs when a `/park` request arrives, before the answer.
    var onPark: () throws -> Void = {}
    /// What the broker says to `/park` instead of its own acknowledgement.
    var spoilAck: (Data) -> Data = { $0 }

    init() throws {
        folder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("tl-cli-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        world = try TestWorld()
        broker = TestBroker(world: world)
        configuration.protocolClasses = [StubbedBroker.self]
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
            try onAttest()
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
        let line = try CLI.run(arguments, Context(now: { [clock] in clock }, configuration: configuration, limits: limits))
        return try JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: Any]
    }

    func tenant() throws -> String { try run(["tenant", "--key-dir", path("keys")])["tenant_id"] as! String }

    /// What another process of this user would open.
    func state() throws -> MonotonicSeqStoreV3 {
        try MonotonicSeqStoreV3(directory: file("keys/locks"), secrets: FolderStore(folder: file("keys")))
    }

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

    /// What a run that was killed leaves in `parent`: its files, and an `owner` file that nobody holds.
    @discardableResult
    func killedRun(in parent: String, holding files: [String: Data], owner: Data? = nil) throws -> String {
        let name = UUID().uuidString
        let run = "\(parent)/\(StagingFolder.parentName)/\(name)"
        try FileManager.default.createDirectory(
            at: file("\(run)/files/inputs"), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        for (name, data) in files { try data.write(to: file("\(run)/files/\(name)")) }
        try (owner ?? StagingFolder.owner(of: name)).write(to: file("\(run)/owner"))
        return run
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
        #expect(try rig.names(in: "plain") == [neverIndexName, "answers.bin", "graph.db"])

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
        #expect(try rig.state().state(for: tenant).chain.lastSeq == 1, "the result was recorded before the last step failed")

        // What a run that was killed left behind goes, and what one still at work uses stays.
        let live = try StagingFolder(for: rig.file("plain"))
        let dead = try rig.killedRun(in: ".", holding: ["graph.db": Data(secret.utf8)])
        #expect(try rig.collect()["verified"] as? Bool == true)
        #expect(try rig.names(in: "plain") == [neverIndexName, "answers.bin", "graph.db"])
        #expect(try Data(contentsOf: rig.file("plain/graph.db")) == Data("graph".utf8))
        #expect(!rig.exists(dead) && isEmptyFolder(live.url))

        // Nothing is added to a folder with other files, and the result can still be had elsewhere.
        try FileManager.default.createDirectory(at: rig.file("full"), withIntermediateDirectories: false, attributes: attributes)
        try Data().write(to: rig.file("full/other"))
        #expect(throws: CLIError("file_exists")) { try rig.collect(into: "full") }
        #expect(try rig.names(in: "full") == ["other"])
        #expect(try rig.collect(into: "again")["verified"] as? Bool == true)
        #expect(throws: CLIError("file_exists")) { try live.publish() }
    }

    private func isEmptyFolder(_ folder: URL) -> Bool { (try? isEmpty(folder)) == true }

    /// H8: every folder next to the target with the right beginning of a name was taken for a dead run and removed.
    @Test func onlyWhatThisToolLeftBehindIsRemoved() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        let attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        var foreign = [".plain.staging-foreign", ".plain.staging-backup", ".plain.staging-\(UUID().uuidString)"]
        // Nor is a place in the staging folder enough, nor a name, nor an `owner` file that is not this run's own.
        let staging = StagingFolder.parentName
        foreign += ["\(staging)/backup", "\(staging)/\(UUID().uuidString)", "\(staging)/\(UUID().uuidString.lowercased())"]
        for folder in foreign {
            try FileManager.default.createDirectory(at: rig.file("\(folder)/files"), withIntermediateDirectories: true, attributes: attributes)
        }
        try StagingFolder.owner(of: "backup").write(to: rig.file("\(staging)/backup/owner"))
        for owner in [Data(), StagingFolder.owner(of: UUID().uuidString), Data("tl-tcb-cli".utf8)] {
            foreign.append(try rig.killedRun(in: ".", holding: [:], owner: owner))
        }
        let linked = try rig.killedRun(in: ".", holding: [:])
        try FileManager.default.moveItem(at: rig.file("\(linked)/owner"), to: rig.file("elsewhere"))
        try FileManager.default.createSymbolicLink(at: rig.file("\(linked)/owner"), withDestinationURL: rig.file("elsewhere"))
        let open = try rig.killedRun(in: ".", holding: [:])
        chmod(rig.path(open), 0o755)
        foreign += [linked, open]
        // Where a run of this tool has its files, so that it would go with them.
        for folder in foreign { try Data("precious".utf8).write(to: rig.file("\(folder)/files/letter")) }

        // One whose removal was itself cut short has no files any more.
        let dead = [
            try rig.killedRun(in: ".", holding: ["graph.db": Data(secret.utf8)]), try rig.killedRun(in: ".", holding: ["other": Data(secret.utf8)]),
        ]
        try FileManager.default.removeItem(at: rig.file("\(dead[1])/files"))
        #expect(try rig.collect()["verified"] as? Bool == true)
        for folder in foreign {
            #expect((try? Data(contentsOf: rig.file("\(folder)/files/letter"))) == Data("precious".utf8), "\(folder)")
        }
        for run in dead { #expect(!rig.exists(run)) }
        #expect(try rig.names(in: "plain") == [neverIndexName, "graph.db"], "the owner file does not come along")
    }

    /// H8: between its making and its locking a new folder looked like a dead one to everybody else.
    @Test func runsAtTheSameTimeDoNotRemoveEachOther() throws {
        let rig = try Rig()
        let (folder, failures) = (rig.folder, Failures())
        DispatchQueue.concurrentPerform(iterations: 64) { index in
            do {
                let target = folder.appendingPathComponent("plain-\(index)")
                let staging = try StagingFolder(for: target)
                try write(Data("\(index)".utf8), to: staging.url.appendingPathComponent("graph.db"))
                if index % 4 != 0 { try staging.publish() }
            } catch { failures.add(error) }
        }
        #expect(failures.all.isEmpty)
        for index in 0..<64 {
            #expect((try? Data(contentsOf: rig.file("plain-\(index)/graph.db"))) == (index % 4 != 0 ? Data("\(index)".utf8) : nil))
        }
        #expect(!rig.exists(StagingFolder.parentName), "the last one takes the folder along")
    }

    @Test func aStagingFolderThatOthersCouldChangeIsRefused() throws {
        let rig = try Rig()
        let staging = rig.file(StagingFolder.parentName)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: false)
        chmod(staging.path, 0o777)
        #expect(throws: CLIError("folder_not_private")) { _ = try StagingFolder(for: rig.file("plain")) }
        try FileManager.default.moveItem(at: staging, to: rig.file("elsewhere"))
        chmod(rig.path("elsewhere"), 0o700)
        try FileManager.default.createSymbolicLink(at: staging, withDestinationURL: rig.file("elsewhere"))
        #expect(throws: CLIError("folder_not_private")) { _ = try StagingFolder(for: rig.file("plain")) }
        #expect(try rig.names(in: "elsewhere").isEmpty)
    }

    /// Errors from several threads.
    private final class Failures: @unchecked Sendable {
        private let lock = NSLock()
        private var errors: [String] = []
        var all: [String] { lock.withLock { errors } }
        func add(_ error: any Error) { lock.withLock { errors.append("\(error)") } }
    }

    // MARK: Keys

    /// M12: the file had its final name before anything was in it, so a second caller could read an empty or half a key.
    @Test func aKeyIsStoredWholeAndOnlyOnce() throws {
        let rig = try Rig()
        let store = FolderStore(folder: try privateFolder(rig.file("keys")))
        let (bytes, failures) = (1 << 18, Failures())
        for round in 0..<8 {
            let (lock, account) = (NSLock(), "key-\(round)")
            nonisolated(unsafe) var seen = Set<Data>()
            DispatchQueue.concurrentPerform(iterations: 16) { index in
                do {
                    let mine = SecretBytes(copying: Data(repeating: UInt8(index + 1), count: bytes))
                    let early = try store.load(account: account)
                    let stored = try store.create(account: account, item: mine)
                    for item in [early, stored].compactMap({ $0 }) {
                        let data = item.withUnsafeBytes { Data($0) }
                        lock.withLock { _ = seen.insert(data) }
                    }
                } catch { failures.add(error) }
            }
            #expect(seen.count == 1 && seen.first?.count == bytes && Set(seen.first ?? Data()).count == 1)
            #expect(try rig.mode("keys/\(account)") == 0o600)
        }
        #expect(failures.all.isEmpty)
        #expect(try rig.names(in: "keys") == (0..<8).map { "key-\($0)" }, "nothing else stays behind")
    }

    @Test func commandsThatStartTogetherMakeOneTenant() throws {
        let rig = try Rig()
        let (folder, lock, failures) = (rig.file("keys"), NSLock(), Failures())
        nonisolated(unsafe) var seen = Set<[String]>()
        DispatchQueue.concurrentPerform(iterations: 16) { _ in
            do {
                let keys = try TestKeys(loadingOrCreatingIn: folder)
                lock.withLock { _ = seen.insert([keys.tenantID, hex(keys.client.publicKey)]) }
            } catch { failures.add(error) }
        }
        #expect(failures.all.isEmpty && seen.count == 1)
        #expect(try rig.names(in: "keys") == ["locks", "tenant-seed", "threadline.tee.client-export-key"])
    }

    /// M12: `collect` made new keys in the place of those that the result was sealed to.
    @Test func collectingMakesNoKeys() throws {
        let rig = try Rig()
        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        let missing = CLIError("keys_missing")
        try FileManager.default.moveItem(at: rig.file("keys"), to: rig.file("kept"))
        #expect(throws: missing) { try rig.collect() }
        #expect(!rig.exists("keys"))
        _ = try privateFolder(rig.file("keys"))
        #expect(throws: missing) { try rig.collect() }
        #expect(try rig.names(in: "keys").isEmpty)
        try FileManager.default.removeItem(at: rig.file("keys"))
        try FileManager.default.moveItem(at: rig.file("kept"), to: rig.file("keys"))

        let damaged: [(String, any Error)] = [
            ("tenant-seed", CLIError("tenant_key_invalid")), ("threadline.tee.client-export-key", TEEKeyStoreV3Error.invalidStoredKey),
        ]
        for (name, error) in damaged {
            let item = rig.file("keys/\(name)")
            let good = try Data(contentsOf: item)
            try FileManager.default.removeItem(at: item)
            #expect(throws: missing) { try rig.collect() }
            #expect(!rig.exists("keys/\(name)"))
            // What an older version left when it was killed as it made the key. It is named, and never replaced.
            for part in [Data(), good.dropLast()] {
                try part.write(to: item)
                let thrown = #expect(throws: (any Error).self) { try rig.collect() }
                #expect(thrown.map(CLI.code) == CLI.code(of: error))
                #expect(try Data(contentsOf: item) == part)
            }
            try good.write(to: item)
        }
        #expect(try rig.traces(of: "plain").isEmpty)
        chmod(rig.path("keys"), 0o755)
        #expect(throws: CLIError("folder_not_private")) { try rig.collect() }
        chmod(rig.path("keys"), 0o700)
        #expect(try rig.collect()["verified"] as? Bool == true)
    }

    // MARK: Interrupted parks

    /// M8: whatever stopped `park` before its request went out left sealed files, and every later try was `file_exists`.
    @Test func aParkThatStoppedWhileItSealedCanBeGivenAgain() throws {
        let rig = try Rig()
        let input = [Data("in".utf8), Data("more".utf8)]
        // The second input cannot be read, when the first one is sealed already.
        #expect(throws: CLIError("input_unreadable")) { try rig.park([input[0]], more: ["--input", rig.path("input-0"), "--input", rig.path("none")]) }
        #expect(!rig.exists("out") && !rig.exists(StagingFolder.parentName))
        rig.onAttest = { throw FixtureError("nobody is there") }
        #expect(throws: CLIError("broker_unreachable")) { try rig.park(input) }
        #expect(!rig.exists("out") && !rig.exists(StagingFolder.parentName))

        // Killed in the middle of a file, and killed right before the last step.
        let killed = [
            try rig.killedRun(in: ".", holding: ["inputs/upload-000.bin": Data([1, 2, 3])]),
            try rig.killedRun(in: ".", holding: ["inputs/manifest.bin": Data([1]), "park_state.json.pending": Data("{".utf8)]),
        ]
        _ = try privateFolder(rig.file("out"))  // one that is empty is as good as none
        rig.onAttest = { () throws in
            #expect(try rig.names(in: "out").isEmpty, "there is nothing in it until all of it is")
        }
        rig.onPark = { () throws in
            #expect(try rig.names(in: "out") == ["inputs", "park_state.json.pending"])
            #expect(try rig.names(in: "out/inputs") == ["manifest.bin", "upload-000.bin", "upload-001.bin"])
        }
        #expect(try rig.park(input)["bundles"] as? [String] == ["upload-000", "upload-001"])
        for run in killed { #expect(!rig.exists(run)) }
        #expect(try rig.names(in: "out") == ["inputs", "park_state.json"] && !rig.exists(StagingFolder.parentName))
        #expect(try rig.work(members: ["graph.db": [Data("graph".utf8)]]) == ["upload-000": input[0], "upload-001": input[1]])
        #expect(try rig.collect()["verified"] as? Bool == true)
    }

    /// M8: the job was confirmed, but the command was killed before it said so.
    @Test func aConfirmedParkIsReportedAgainWithoutAskingTheBroker() throws {
        let rig = try Rig()
        let input = [Data("in".utf8), Data("more".utf8)]
        let first = try rig.park(input)
        let state = try Data(contentsOf: rig.file("out/park_state.json"))
        rig.asked = 0
        #expect(try NSDictionary(dictionary: rig.park(input)) == NSDictionary(dictionary: first))
        let taken = CLIError("file_exists")
        #expect(throws: taken) { try rig.park([input[0]]) }
        #expect(throws: taken) { try rig.park([input[0], Data("longer".utf8)]) }
        rig.jobID = "job-2"
        #expect(throws: taken) { try rig.park(input) }
        rig.jobID = "job-1"
        #expect(throws: TLCoreError.revoked) { try rig.park(input, more: ["--revoked-image", workerImage]) }
        #expect(try rig.asked == 0 && Data(contentsOf: rig.file("out/park_state.json")) == state)
    }

    /// M8: the grant fits only what was sealed, so a pending job is not sent when that has changed on the disk.
    @Test func aPendingParkIsNotSentWithDamagedFiles() throws {
        let rig = try Rig()
        let input = [Data("in".utf8), Data("more".utf8)]
        rig.onPark = { throw FixtureError("the line goes dead") }
        #expect(throws: CLIError("broker_unreachable")) { try rig.park(input) }
        rig.onPark = {}
        rig.asked = 0
        let bundle = rig.file("out/inputs/upload-001.bin")
        let good = try Data(contentsOf: bundle)
        for bad in [Data(), good.dropLast(), good.dropLast() + [good.last! ^ 1]] {
            try bad.write(to: bundle)
            #expect(throws: CLIError("sealed_file_damaged")) { try rig.park(input) }
        }
        try FileManager.default.moveItem(at: bundle, to: rig.file("out/inputs/upload-002.bin"))
        #expect(throws: CLIError("pending_park_of_another_job")) { try rig.park(input) }
        try FileManager.default.removeItem(at: rig.file("out/inputs/upload-002.bin"))
        try good.write(to: bundle)
        #expect(rig.asked == 0)
        #expect(try rig.park(input)["parked"] as? Bool == true)
    }

    @Test func aFolderWithAnythingElseInItIsNotParkedInto() throws {
        let rig = try Rig()
        _ = try privateFolder(rig.file("out"))
        try Data("mine".utf8).write(to: rig.file("out/letter"))
        #expect(throws: CLIError("file_exists")) { try rig.park([Data("in".utf8)]) }
        #expect(try rig.names(in: "out") == ["letter"] && rig.asked == 0)
        // Nor if it comes in while the broker is asked: then the keys do not go out.
        rig.onAttest = {
            _ = try privateFolder(rig.file("late"))
            try Data("mine".utf8).write(to: rig.file("late/letter"))
        }
        #expect(throws: CLIError("file_exists")) { try rig.park([Data("in".utf8)], out: "late") }
        #expect(try rig.names(in: "late") == ["letter"] && rig.parkBody.isEmpty)
        chmod(rig.path("out"), 0o755)
        #expect(throws: CLIError("folder_not_private")) { try rig.park([Data("in".utf8)]) }
    }

    // MARK: The broker's answers

    /// Asks a real server once. Also returns how long it took, and whether the server got rid of its caller.
    private func ask(
        _ limits: BrokerLimits, _ play: @escaping @Sendable (Int32) -> Void
    ) throws -> (answer: Result<Data, any Error>, seconds: TimeInterval, ended: Bool) {
        let server = try LoopbackServer(play)
        let options = try Options(["--broker-url", "http://127.0.0.1:\(server.port)"], ["--broker-url", "--relay-token-file"])
        let broker = try Broker(options, Context(now: { now }, configuration: .ephemeral, limits: limits))
        let start = ContinuousClock.now
        let answer = Result { try broker.ask("GET", "attest?nonce=00") }
        let seconds = (ContinuousClock.now - start) / .seconds(1)
        return (answer, seconds, server.stop())
    }

    /// M9: the whole answer was kept in memory, however long it was.
    @Test func anAnswerThatIsTooLongIsCutOff() throws {
        let limits = BrokerLimits(idleSeconds: 20, totalSeconds: 20, answerBytes: 100_000)
        let (tooLong, ok) = (CLIError("broker_answer_too_large"), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n")
        func answer(_ head: String, _ body: Data) throws -> Result<Data, any Error> {
            try ask(limits) { LoopbackServer.send($0, Data("\(head)\r\n".utf8) + body) }.answer
        }
        let most = Data(repeating: 7, count: limits.answerBytes)
        #expect(try answer(ok + "Content-Length: 100000\r\n", most).get() == most)
        #expect(try answer(ok, most).get() == most)
        #expect(throws: tooLong) { try answer(ok, most + [7]).get() }

        // One that only says so is refused at the first byte (before that the session says nothing), and one that never ends is refused while it comes.
        let announced = try ask(limits) {
            LoopbackServer.send($0, Data("\(ok)Content-Length: 100001\r\n\r\n7".utf8))
            while LoopbackServer.receive($0) != nil {}
        }
        #expect(throws: tooLong) { try announced.answer.get() }
        let endless = try ask(limits) {
            LoopbackServer.send($0, Data("\(ok)\r\n".utf8))
            while LoopbackServer.send($0, Data(repeating: 7, count: 65_536)) {}
        }
        #expect(throws: tooLong) { try endless.answer.get() }
        // A few bytes on the line that are many once they are unpacked.
        let zipped = try gzip(Data(count: 2 * limits.answerBytes))
        #expect(zipped.count < 2000)
        #expect(throws: tooLong) { try answer(ok + "Content-Encoding: gzip\r\nContent-Length: \(zipped.count)\r\n", zipped).get() }
        // A refusal is known by its status, whatever comes after it.
        let refusal = try ask(limits) {
            LoopbackServer.send($0, Data("HTTP/1.1 503 No\r\nContent-Length: 9999999999\r\n\r\n".utf8))
            while LoopbackServer.send($0, Data(repeating: 7, count: 65_536)) {}
        }
        #expect(throws: CLIError("broker_refused_503")) { try refusal.answer.get() }
        for one in [announced, endless, refusal] { #expect(one.ended && one.seconds < 10) }
        // Nor is half an answer taken for a whole one.
        #expect(throws: CLIError("broker_unreachable")) { try answer(ok + "Content-Length: 100\r\n", Data(count: 10)).get() }
    }

    /// M9: the wait for the answer had no end.
    @Test func aBrokerThatStallsIsGivenUp() throws {
        let hangs: @Sendable (Int32) -> Void = { while LoopbackServer.receive($0) != nil {} }
        let drips: @Sendable (Int32) -> Void = {
            LoopbackServer.send($0, Data("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".utf8))
            while LoopbackServer.send($0, Data([7])) { usleep(20_000) }
        }
        for (what, limits, play) in [
            ("no answer at all", BrokerLimits(idleSeconds: 0.5, totalSeconds: 30), hangs),
            ("no answer, and the session does not notice", BrokerLimits(idleSeconds: 30, totalSeconds: 0.5), hangs),
            ("never idle, never done", BrokerLimits(idleSeconds: 30, totalSeconds: 0.5), drips),
        ] {
            let (answer, seconds, ended) = try ask(limits, play)
            #expect(throws: CLIError("broker_timeout"), "\(what)") { try answer.get() }
            #expect(seconds < 15 && ended, "\(what)")
        }
        let defaults = BrokerLimits()
        #expect(defaults.idleSeconds <= 30 && defaults.totalSeconds <= 60 && defaults.answerBytes <= 1 << 20)
    }

    /// The same, seen from the command: the job is not parked, and can be once the broker behaves.
    @Test func aParkSurvivesABrokerThatSaysTooMuch() throws {
        let rig = try Rig()
        let input = [Data("in".utf8)]
        rig.limits.answerBytes = 100
        #expect(throws: CLIError("broker_answer_too_large")) { try rig.park(input) }
        #expect(rig.parkBody.isEmpty && !rig.exists("out"))
        rig.limits = BrokerLimits()
        rig.spoilAck = { $0 + Data(count: rig.limits.answerBytes) }
        #expect(throws: CLIError("broker_answer_too_large")) { try rig.park(input) }
        #expect(rig.exists("out/park_state.json.pending") && !rig.exists("out/park_state.json"))
        rig.spoilAck = { $0 }
        #expect(try rig.park(input)["parked"] as? Bool == true)
    }

    private func gzip(_ data: Data) throws -> Data {
        var crc = ~UInt32(0)
        for byte in data {
            crc ^= UInt32(byte)
            for _ in 0..<8 { crc = crc & 1 == 1 ? crc >> 1 ^ 0xEDB8_8320 : crc >> 1 }
        }
        let tail = [~crc, UInt32(data.count)].flatMap { word in (0..<4).map { UInt8(truncatingIfNeeded: word >> (8 * $0)) } }
        return try Data([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]) + (data as NSData).compressed(using: .zlib) + tail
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
        // Sealed files without the job they belong to: this tool puts both there in one step, so it did not leave them.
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

    /// MAC-02: with the state gone `park` stored an empty floor by itself, and the chain began again at 1.
    @Test func aTenantWhoseStateIsGoneStartsAgainOnlyWhenToldTo() throws {
        let rig = try Rig()
        let input = [Data("in".utf8)]
        let tenant = try rig.tenant()
        let item = rig.file("keys/threadline.tee.state-v3.\(tenant)")
        #expect(rig.exists("keys/\(item.lastPathComponent)"), "a tenant that was just made has lost nothing")
        #expect(try !rig.state().state(for: tenant).isMissingFloor)
        _ = try rig.park(input)
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        _ = try rig.collect()
        try FileManager.default.removeItem(at: item)
        for out in ["a", "b"] {  // `tenant`, which runs each time, does not store one for a tenant that is not new
            #expect(throws: MonotonicSeqV3Error.missingFloor) { try rig.park(input, out: out) }
            #expect(!rig.exists(out) && !FileManager.default.fileExists(atPath: item.path))
        }
        #expect(throws: CLIError("usage")) { try rig.collect(into: "again", more: ["--allow-init-floor"]) }
        #expect(throws: CLIError("usage")) { try rig.park(input, out: "c", more: ["--allow-init-floor", "--allow-init-floor"]) }
        #expect(throws: CLIError("usage")) { try rig.park(input, out: "c", more: ["--allow-init-floor", "yes"]) }
        #expect(try rig.park(input, out: "c", more: ["--allow-init-floor"])["seq"] as? Int == 1)
        // Where there is a floor the switch changes nothing.
        let state = try rig.state().raiseFloor(tenantID: tenant, to: TLTrustFloor(revokedImageDigests: [digest("ee")]))
        rig.jobID = "job-2"
        _ = try rig.park(input, out: "d", more: ["--allow-init-floor"])
        #expect(try rig.state().state(for: tenant) == state)
    }

    /// MAC-01: the floor was read before the broker was asked, and the keys went out under it whatever came in since.
    @Test func whatWasRevokedOrRecordedWhileTheBrokerAnsweredStopsThePark() throws {
        let rig = try Rig()
        let input = [Data("in".utf8)]
        let free = try freeNonces()
        for (out, revoked) in [
            ("a", TLTrustFloor(revokedImageDigests: [workerImage])), ("b", TLTrustFloor(revokedImageDigests: [brokerImage])),
            ("c", TLTrustFloor(revokedWeightsHashes: [weights])),
        ] {
            let tenant = try rig.tenant()
            rig.onAttest = { try rig.state().raiseFloor(tenantID: tenant, to: revoked) }
            #expect(throws: TLCoreError.revoked) { try rig.park(input, out: out) }
            #expect(rig.parkBody.isEmpty && !rig.exists("\(out)/park_state.json.pending"))
            try FileManager.default.removeItem(at: rig.file("keys"))  // a new tenant, with nothing revoked
        }
        let tenant = try rig.tenant()
        let hash = String(repeating: "aa", count: 32)
        rig.onAttest = { try rig.state().advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: hash) }
        #expect(throws: CLIError("chain_moved_on")) { try rig.park(input, out: "d") }
        rig.onAttest = { try FileManager.default.removeItem(at: rig.file("keys/threadline.tee.state-v3.\(tenant)")) }
        #expect(throws: MonotonicSeqV3Error.missingFloor) { try rig.park(input, out: "e") }
        #expect(rig.parkBody.isEmpty)
        // FFI-03: nor does any of these, or a broker that is away, leave its nonce behind.
        rig.onAttest = { throw FixtureError("nobody is there") }
        try rig.state().raiseFloor(tenantID: tenant, to: TLTrustFloor())
        #expect(throws: CLIError("broker_unreachable")) { try rig.park(input, out: "f") }
        #expect(try freeNonces() == free)
    }

    /// How many more nonces the core has room for.
    private func freeNonces() throws -> Int {
        var taken: [TLNonce] = []
        #expect(throws: TLCoreError.capacity) { while true { taken.append(try TLCoreBridge.beginNonce(now: now)) } }
        for nonce in taken { try TLCoreBridge.dropNonce(nonce) }
        return taken.count
    }

    /// MAC-04. This proves the marks and nothing about Spotlight, which does not heed the marker file in a plain folder.
    @Test func openedFilesAreMarkedAsNotForIndexesAndBackups() throws {
        let rig = try Rig()
        func isKeptToItself(_ folder: URL) throws -> Bool {
            var fresh = URL(fileURLWithPath: folder.path)
            fresh.removeAllCachedResourceValues()
            let excluded = try fresh.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
            return exists(folder.appendingPathComponent(".metadata_never_index")) && excluded == true
        }
        // The folder where they are opened is marked from the start, when nothing is in it yet.
        let staging = try StagingFolder(for: rig.file("other"))
        #expect(try isKeptToItself(staging.url) && isEmpty(staging.url))
        #expect(try FileManager.default.contentsOfDirectory(atPath: staging.url.path) == [".metadata_never_index"])

        _ = try rig.park([Data("in".utf8)])
        _ = try rig.work(members: ["graph.db": [Data("graph".utf8)]])
        _ = try rig.collect()
        #expect(try isKeptToItself(rig.file("plain")))
        #expect(try rig.mode("plain/.metadata_never_index") == 0o600)
        // A folder that was there, empty or marked by its owner, ends up marked as well.
        for (folder, isMarked) in [("empty", false), ("marked", true)] {
            _ = try privateFolder(rig.file(folder))
            if isMarked { try Data().write(to: rig.file("\(folder)/.metadata_never_index")) }
            _ = try rig.collect(into: folder)
            #expect(try isKeptToItself(rig.file(folder)))
            #expect(try rig.names(in: folder) == [".metadata_never_index", "graph.db"])
        }
        #expect(throws: CLIError("file_exists")) { try rig.collect(into: "marked") }
    }

    /// MAC-05: a core dump holds every key and every opened file.
    @Test func theCommandLeavesNoCoreDump() {
        CLI.forbidCoreDumps()
        var limit = rlimit(rlim_cur: 1, rlim_max: 1)
        #expect(getrlimit(RLIMIT_CORE, &limit) == 0 && limit.rlim_cur == 0 && limit.rlim_max == 0)
    }

    /// A tenant whose state was lost still has the older app's chain, but nobody knows what it had revoked.
    @Test func noJobIsParkedForATenantThatLostItsFloor() throws {
        let rig = try Rig()
        let tenant = try rig.tenant()
        try FileManager.default.removeItem(at: rig.file("keys/threadline.tee.state-v3.\(tenant)"))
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
