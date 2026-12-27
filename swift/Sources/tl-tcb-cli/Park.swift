// Park.swift — seals a job's input and keys, and parks them with a broker that proved itself.
import CryptoKit
import Foundation
import ThreadlineTCBClient

let trustFlags = [
    "--roots", "--roots-sha256", "--policy", "--broker-release", "--rekor-proof", "--key-dir", "--revoked-image", "--revoked-weights",
]
let parkFlags = [
    "--broker-url", "--relay-token-file", "--input", "--out-dir", "--tenant-id", "--job-id", "--worker-image", "--weights-hash",
    "--grant-seconds",
]
let allowInitFloor = "--allow-init-floor"

/// What `collect` needs of a parked job, as a file. It holds no secret.
let parkStateName = "park_state.json"
/// The same before the broker has confirmed the job. From then on the broker may hold the keys, whatever becomes of its answer.
let pendingParkName = parkStateName + ".pending"
/// The longest id that Rust takes.
private let maxIDBytes = 128
/// As many as one frame of the kernel's control channel can carry, and fewer than need a fourth digit.
private let maxInputs = 128
private let manifestName = "manifest.bin"
/// The sealed files in the folder that `park` writes.
private let sealedName = "inputs"

extension Options {
    func bridge() throws -> TLCoreBridge {
        let proofs = all("--rekor-proof")
        guard proofs.count == 2 else { throw CLIError("usage") }
        let documents: TLTrustDocuments = (
            roots: try read(file("--roots")), policy: try read(file("--policy")), policyRekor: try read(URL(fileURLWithPath: proofs[0])),
            brokerRelease: try read(file("--broker-release")), brokerRekor: try read(URL(fileURLWithPath: proofs[1]))
        )
        return try TLCoreBridge(expectedRootsSHA256: one("--roots-sha256"), documents: documents)
    }

    /// The tenant's stored floor, with the revocations given here added to it for good. `tenant` stores the first one
    /// when it makes the keys. If there is none it was lost, and what was revoked is not known: only revocations given
    /// here start a new one, or the switch that says to.
    func floor(_ keys: TestKeys) throws -> TLTrustFloor {
        let state = try keys.state.state(for: keys.tenantID)
        var floor = state.floor
        floor.revokedImageDigests.formUnion(all("--revoked-image"))
        floor.revokedWeightsHashes.formUnion(all("--revoked-weights"))
        guard floor != state.floor || has(allowInitFloor) else { return floor }
        return try keys.state.raiseFloor(tenantID: keys.tenantID, to: floor).floor
    }

    /// The floor for a job that is already parked. There is no switch for it: such a tenant is certainly not new.
    func floorForCollect(_ keys: TestKeys) throws -> TLTrustFloor {
        if !all("--revoked-image").isEmpty || !all("--revoked-weights").isEmpty { _ = try floor(keys) }
        return try keys.state.floorForCollect(tenantID: keys.tenantID)
    }
}

/// A sealed job on its way to the broker. As JSON it is the job itself with two more fields, which `collect` does not
/// read, so the file becomes `park_state.json` by its name alone.
struct PendingPark: Codable {
    let job: TLParkedJob
    let parkRequest: Data
    /// The SHA-256 of every sealed file, by its name.
    let sealedSha256: [String: String]

    private enum Key: CodingKey { case parkRequest, sealedSha256 }

    init(_ grant: TLSealedGrant, _ bundles: [String: TLMemberMeta]) {
        (job, parkRequest) = (grant.job, grant.parkRequest)
        sealedSha256 = Dictionary(uniqueKeysWithValues: bundles.map { (sealedFile($0), $1.ciphertextSha256) })
    }

    init(from decoder: any Decoder) throws {
        job = try TLParkedJob(from: decoder)
        let fields = try decoder.container(keyedBy: Key.self)
        parkRequest = try fields.decode(Data.self, forKey: .parkRequest)
        sealedSha256 = try fields.decode([String: String].self, forKey: .sealedSha256)
    }

    func encode(to encoder: any Encoder) throws {
        try job.encode(to: encoder)
        var fields = encoder.container(keyedBy: Key.self)
        try fields.encode(parkRequest, forKey: .parkRequest)
        try fields.encode(sealedSha256, forKey: .sealedSha256)
    }
}

private func sealedFile(_ bundle: String) -> String { "\(bundle).bin" }

extension CLI {
    static func tenant(_ options: Options) throws -> String {
        let keys = try TestKeys(loadingOrCreatingIn: options.file("--key-dir"))
        // Only of keys made just now is it certain that nothing was lost.
        if keys.isNew { try keys.state.raiseFloor(tenantID: keys.tenantID, to: TLTrustFloor()) }
        return try line(["tenant_id": keys.tenantID])
    }

    /// Puts the sealed files and the exact request in the folder in one step, and only then sends the request. After a
    /// failure or a crash at any point the same command can be given again.
    static func park(_ options: Options, _ context: Context) throws -> String {
        guard let lifetime = Int64(try options.optional("--grant-seconds") ?? "3600"), (60...86_400).contains(lifetime) else {
            throw CLIError("usage")
        }
        _ = try end(of: lifetime, from: context.now())
        let keys = try TestKeys(loadingOrCreatingIn: options.file("--key-dir"))
        guard try options.one("--tenant-id") == keys.tenantID else { throw CLIError("not_this_folders_tenant") }
        let inputs = options.all("--input").map { URL(fileURLWithPath: $0) }
        guard (1...maxInputs).contains(inputs.count) else { throw CLIError("usage") }
        let jobID = try options.one("--job-id")
        let grantID = "grant-\(jobID)"
        // Rust would refuse them too, but the grant's only after everything was sealed.
        guard jobID.utf8.count <= maxIDBytes, grantID.utf8.count <= maxIDBytes else { throw CLIError("usage") }
        let broker = try Broker(options, context)
        let bridge = try options.bridge()
        let floor = try options.floor(keys)
        let before = try keys.state.stateForNextJob(tenantID: keys.tenantID)
        // Before any input is read. `sealGrant` checks the documents again, and the broker under them.
        let trust = try bridge.verifyTrustBundle(floor: floor, now: context.now())

        let out = try options.file("--out-dir").standardizedFileURL
        if exists(out) {
            let out = try existingPrivateFolder(out)
            let (state, pending) = (out.appendingPathComponent(parkStateName), out.appendingPathComponent(pendingParkName))
            if exists(state) {
                // Perhaps only the answer of this command was lost. Any other job needs another folder.
                guard let park = try? JSONDecoder().decode(PendingPark.self, from: read(state)) else { throw CLIError("file_exists") }
                do {
                    try check(park, options, trust, before.chain, floor, out, inputs.count, now: context.now())
                    guard try sealedBytes(park, in: out) == sealedBytes(of: inputs) else { throw CLIError("file_exists") }
                } catch is CLIError { throw CLIError("file_exists") }
                return try summary(park, trust, in: out)
            }
            if exists(pending) {
                guard let park = try? JSONDecoder().decode(PendingPark.self, from: read(pending)) else { throw CLIError("park_state_invalid") }
                try check(park, options, trust, before.chain, floor, out, inputs.count, now: context.now())
                return try finish(park, broker, trust, in: out)
            }
            // What could stop it at the end, or replace another job's files, stops it now.
            guard try isEmpty(out) else { throw CLIError("file_exists") }
        }
        // Until everything is there, nothing is in `out`. What is left of a run that was killed goes here.
        let staging = try StagingFolder(for: out, holdsPlainText: false)
        let sealed = try privateFolder(staging.url.appendingPathComponent(sealedName))
        var (metas, bundleKeys) = ([String: TLMemberMeta](), [String: SecretBytes]())
        for (index, input) in inputs.enumerated() {
            let name = String(format: "upload-%03d", index)
            let bundle = try seal(input, to: sealed.appendingPathComponent(sealedFile(name)), jobID, keys.tenantID, name)
            (metas[name], bundleKeys[name]) = (bundle.meta, bundle.memberKey)
        }
        let (manifest, manifestSHA256) = try TLSealedBundle.inputManifest(metas)
        try write(manifest, to: sealed.appendingPathComponent(manifestName))

        let nonce = try TLCoreBridge.beginNonce(now: context.now())
        // Whatever stops it from here on, the nonce does not stay behind. After the grant it is spent anyway.
        defer { try? TLCoreBridge.dropNonce(nonce) }
        let evidence = try broker.ask("GET", "attest?nonce=\(nonce.nonceHex)")
        // The broker took its time. What was revoked meanwhile gets no keys, and a result recorded meanwhile has the
        // place that this job was to take.
        let current = try keys.state.stateForNextJob(tenantID: keys.tenantID)
        guard current.chain == before.chain else { throw CLIError("chain_moved_on") }
        let (chain, now) = (current.chain, context.now())
        let terms = TLJobTerms(
            jobID: jobID, grantID: grantID, tenantID: keys.tenantID, seq: chain.lastSeq + 1,
            prevManifestHash: chain.lastManifestHash, inputManifestSha256: manifestSHA256,
            allowedImageDigests: [try options.one("--worker-image")], allowedWeightsHashes: [try options.one("--weights-hash")],
            notAfter: try end(of: lifetime, from: now))
        let grant = try bridge.sealGrant(
            terms, inputManifest: manifest, to: evidence, nonce: nonce, tenantSeed: keys.tenantSeed, bundleKeys: bundleKeys,
            clientExportPublicKey: keys.client.publicKey, floor: current.floor, now: now)
        let park = PendingPark(grant, metas)
        try write(JSONEncoder().encode(park), to: staging.url.appendingPathComponent(pendingParkName))
        sync(sealed)
        try staging.publish()
        return try finish(park, broker, trust, in: out)
    }

    /// Sends the request. Sending the same one again is harmless: the broker gives the same answer.
    private static func finish(_ park: PendingPark, _ broker: Broker, _ trust: TLVerifiedTrust, in out: URL) throws -> String {
        let ack = try broker.ask("POST", "park", park.parkRequest)
        // The broker that proved itself says, under its signature, that it holds exactly this grant.
        do { try TLCoreBridge.verifyParkAck(ack, for: park.job) } catch { throw CLIError("park_ack_not_verified") }
        try move(out.appendingPathComponent(pendingParkName), to: out.appendingPathComponent(parkStateName))
        return try summary(park, trust, in: out)
    }

    private static func summary(_ park: PendingPark, _ trust: TLVerifiedTrust, in out: URL) throws -> String {
        let terms = park.job.terms
        return try line([
            "parked": true, "job_id": terms.jobID, "seq": terms.seq, "not_after": terms.notAfter,
            "bundles": park.sealedSha256.keys.sorted().map { String($0.dropLast(".bin".count)) },
            "sealed_bytes": try sealedBytes(park, in: out),
            "policy_version": trust.policyVersion, "broker_release_version": trust.brokerReleaseVersion,
            "grant_digest": park.job.grantDigest,
        ])
    }

    private static func bytes(_ file: URL) throws -> Int {
        var info = stat()
        guard stat(file.path, &info) == 0 else { throw CLIError("file_unreadable") }
        return Int(info.st_size)
    }

    private static func sealedBytes(_ park: PendingPark, in out: URL) throws -> Int {
        try park.sealedSha256.keys.reduce(0) { try $0 + bytes(out.appendingPathComponent(sealedName).appendingPathComponent($1)) }
    }

    /// How long these files are once `seal` is done with them.
    private static func sealedBytes(of inputs: [URL]) throws -> Int {
        try inputs.reduce(0) { sum, input in
            let plain = try bytes(input)
            return sum + plain + 16 * (plain / tlChunkBytes + 1)
        }
    }

    /// Whether a job that was sealed earlier is the one asked for now, and may still go out. Its keys went into the
    /// request, so another job needs another folder. What it sealed must be there as it was: the grant fits nothing else.
    private static func check(
        _ park: PendingPark, _ options: Options, _ trust: TLVerifiedTrust, _ chain: TLChainState, _ floor: TLTrustFloor,
        _ out: URL, _ inputs: Int, now: Int64
    ) throws {
        let (job, terms, sealed) = (park.job, park.job.terms, out.appendingPathComponent(sealedName))
        let manifest = try read(sealed.appendingPathComponent(manifestName))
        let isSame = try terms.jobID == options.one("--job-id") && terms.tenantID == options.one("--tenant-id")
            && terms.allowedImageDigests == [options.one("--worker-image")] && terms.allowedWeightsHashes == [options.one("--weights-hash")]
            && terms.seq == chain.lastSeq + 1 && terms.prevManifestHash == chain.lastManifestHash
            && job.approvedWorkerPolicySha256 == trust.policySha256 && terms.inputManifestSha256 == hex(SHA256.hash(data: manifest))
            && park.sealedSha256.count == inputs && Set(names(in: sealed)) == Set(park.sealedSha256.keys).union([manifestName])
        guard isSame else { throw CLIError("pending_park_of_another_job") }
        guard now < terms.notAfter else { throw CLIError("pending_park_expired") }
        let images = terms.allowedImageDigests + [job.brokerImageDigest]
        guard !floor.revokes(images: images, weights: terms.allowedWeightsHashes) else { throw TLCoreError.revoked }
        for (name, expected) in park.sealedSha256 {
            guard try sha256(sealed.appendingPathComponent(name)) == expected else { throw CLIError("sealed_file_damaged") }
        }
    }

    private static func sha256(_ file: URL) throws -> String {
        guard let source = try? FileHandle(forReadingFrom: file) else { throw CLIError("file_unreadable") }
        var hash = SHA256()
        while case let part = try next(tlChunkBytes, of: source), !part.isEmpty { hash.update(data: part) }
        return hex(hash.finalize())
    }

    private static func end(of lifetime: Int64, from now: Int64) throws -> Int64 {
        let (end, overflow) = now.addingReportingOverflow(lifetime)
        guard !overflow else { throw CLIError("usage") }
        return end
    }

    /// Encrypts one file chunk by chunk. Nothing looks at what is in it.
    private static func seal(_ input: URL, to output: URL, _ job: String, _ tenant: String, _ name: String) throws -> TLSealedBundle {
        guard let source = try? FileHandle(forReadingFrom: input) else { throw CLIError("input_unreadable") }
        let (sealer, target) = (try TLSealer(jobID: job, tenantID: tenant, bundleID: name), try newFile(output))
        defer { sealer.close() }
        var isFinal = false
        while !isFinal {
            // Every chunk but the last is full. A file that ends with a full one gets an empty last chunk.
            let chunk = try next(tlChunkBytes, of: source)
            isFinal = chunk.count < tlChunkBytes
            try target.write(contentsOf: sealer.sealChunk(chunk, isFinal: isFinal))
        }
        try target.synchronize()
        try target.close()
        return try sealer.finish()
    }
}

/// What one request to the broker may take. An answer is a few kilobytes: evidence with one token, or a signed line.
struct BrokerLimits {
    /// Without a byte from the broker.
    var idleSeconds: TimeInterval = 30
    /// In all, however busy the line is.
    var totalSeconds: TimeInterval = 60
    var answerBytes = 1 << 20
}

/// The broker's routes over plain HTTP: what passes is sealed or signed, and the client trusts no answer before it checked it.
struct Broker {
    private let base: URL
    private let relayToken: String?
    private let configuration: URLSessionConfiguration
    private let limits: BrokerLimits

    init(_ options: Options, _ context: Context) throws {
        guard let base = URL(string: try options.one("--broker-url")), ["http", "https"].contains(base.scheme), base.host != nil
        else { throw CLIError("usage") }
        (self.base, limits) = (base, context.limits)
        configuration = context.configuration.copy() as! URLSessionConfiguration
        configuration.timeoutIntervalForRequest = limits.idleSeconds
        configuration.timeoutIntervalForResource = limits.totalSeconds
        configuration.urlCache = nil
        relayToken = try options.optional("--relay-token-file").map {
            let text = String(decoding: try read(URL(fileURLWithPath: $0)), as: UTF8.self)
            return text.trimmingCharacters(in: .newlines)
        }
    }

    /// One request. Its failures name the status only, or say that there was no answer, not all of it in time, or too much.
    func ask(_ method: String, _ path: String, _ body: Data? = nil) throws -> Data {
        guard let url = URL(string: path, relativeTo: base.appendingPathComponent("")) else { throw CLIError("usage") }
        var request = URLRequest(url: url, timeoutInterval: limits.idleSeconds)
        (request.httpMethod, request.httpBody) = (method, body)
        if let relayToken { request.setValue(relayToken, forHTTPHeaderField: "x-broker-relay-token") }
        let answer = Answer(maxBytes: limits.answerBytes)
        let session = URLSession(configuration: configuration, delegate: answer, delegateQueue: nil)
        // Whatever still runs after a refusal here or a timeout ends with the session.
        defer { session.invalidateAndCancel() }
        session.dataTask(with: request).resume()
        return try answer.wait(limits.totalSeconds)
    }

    /// Takes the answer in piece by piece and stops at the first thing wrong with it. Only the first outcome counts.
    private final class Answer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let maxBytes: Int
        private let (lock, done) = (NSLock(), DispatchSemaphore(value: 0))
        private var body = Data()
        private var outcome: Result<Data, CLIError>?

        init(maxBytes: Int) { self.maxBytes = maxBytes }

        /// Does not rely on the session to keep its time.
        func wait(_ seconds: TimeInterval) throws -> Data {
            if done.wait(timeout: .now() + seconds) == .timedOut { fail("broker_timeout") }
            return try lock.withLock { outcome! }.get()
        }

        private func fail(_ code: String) { end { _ in .failure(CLIError(code)) } }

        private func end(_ result: (Data) -> Result<Data, CLIError>) {
            lock.withLock {
                guard outcome == nil else { return }
                outcome = result(body)
                done.signal()
            }
        }

        /// False if the piece is not wanted any more, or is one too many.
        private func add(_ part: Data) -> Bool {
            lock.withLock {
                guard outcome == nil, part.count <= maxBytes - body.count else { return false }
                body += part
                return true
            }
        }

        func urlSession(
            _: URLSession, dataTask _: URLSessionDataTask, didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            let status = (response as? HTTPURLResponse)?.statusCode
            if status != 200 {
                fail(status.map { "broker_refused_\($0)" } ?? "broker_unreachable")
            } else if response.expectedContentLength > Int64(maxBytes) {
                fail("broker_answer_too_large")
            } else {
                return completionHandler(.allow)
            }
            completionHandler(.cancel)
        }

        /// Also counts what the length in the header did not say, and what compression hid.
        func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive part: Data) {
            guard !add(part) else { return }
            fail("broker_answer_too_large")
            dataTask.cancel()
        }

        func urlSession(_: URLSession, task _: URLSessionTask, didCompleteWithError error: (any Error)?) {
            guard let error else { return end { .success($0) } }
            fail((error as? URLError)?.code == .timedOut ? "broker_timeout" : "broker_unreachable")
        }
    }
}
