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

/// What `collect` needs of a parked job, as a file. It holds no secret.
let parkStateName = "park_state.json"
/// The same before the broker has confirmed the job. From then on the broker may hold the keys, whatever becomes of its answer.
let pendingParkName = parkStateName + ".pending"
/// The longest id that Rust takes.
private let maxIDBytes = 128
/// As many as one frame of the kernel's control channel can carry, and fewer than need a fourth digit.
private let maxInputs = 128
private let manifestName = "manifest.bin"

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

    /// The tenant's stored floor, with the revocations given here added to it for good. A tenant without results
    /// gets the lowest floor. One that has some and no floor lost it, and only revocations given here start a new one.
    func floor(_ keys: TestKeys) throws -> TLTrustFloor {
        let state = try keys.state.state(for: keys.tenantID)
        var floor = state.floor
        floor.revokedImageDigests.formUnion(all("--revoked-image"))
        floor.revokedWeightsHashes.formUnion(all("--revoked-weights"))
        guard floor != state.floor || state.chain.lastSeq == 0 else { return floor }
        return try keys.state.raiseFloor(tenantID: keys.tenantID, to: floor).floor
    }

    /// As above, but a tenant with a parked job and no floor lost it, results or not: `park` always stores one.
    func floorForCollect(_ keys: TestKeys) throws -> TLTrustFloor {
        if !all("--revoked-image").isEmpty || !all("--revoked-weights").isEmpty { _ = try floor(keys) }
        return try keys.state.floorForCollect(tenantID: keys.tenantID)
    }
}

/// A sealed job on its way to the broker. As JSON it is the job itself with one more field, which `collect` does not
/// read, so the file becomes `park_state.json` by its name alone.
struct PendingPark: Codable {
    let job: TLParkedJob
    let parkRequest: Data

    private enum Key: CodingKey { case parkRequest }

    init(_ grant: TLSealedGrant) { (job, parkRequest) = (grant.job, grant.parkRequest) }

    init(from decoder: any Decoder) throws {
        job = try TLParkedJob(from: decoder)
        parkRequest = try decoder.container(keyedBy: Key.self).decode(Data.self, forKey: .parkRequest)
    }

    func encode(to encoder: any Encoder) throws {
        try job.encode(to: encoder)
        var fields = encoder.container(keyedBy: Key.self)
        try fields.encode(parkRequest, forKey: .parkRequest)
    }
}

extension CLI {
    static func tenant(_ options: Options) throws -> String {
        try line(["tenant_id": TestKeys(options.file("--key-dir")).tenantID])
    }

    static func park(_ options: Options, _ context: Context) throws -> String {
        guard let lifetime = Int64(try options.optional("--grant-seconds") ?? "3600"), (60...86_400).contains(lifetime) else {
            throw CLIError("usage")
        }
        _ = try end(of: lifetime, from: context.now())
        let keys = try TestKeys(options.file("--key-dir"))
        guard try options.one("--tenant-id") == keys.tenantID else { throw CLIError("not_this_folders_tenant") }
        let inputs = options.all("--input").map { URL(fileURLWithPath: $0) }
        guard (1...maxInputs).contains(inputs.count) else { throw CLIError("usage") }
        let jobID = try options.one("--job-id")
        let grantID = "grant-\(jobID)"
        // Rust would refuse them too, but the grant's only after everything was sealed.
        guard jobID.utf8.count <= maxIDBytes, grantID.utf8.count <= maxIDBytes else { throw CLIError("usage") }
        let broker = try Broker(options, context.session)
        let bridge = try options.bridge()
        let floor = try options.floor(keys)
        let before = try keys.state.stateForNextJob(tenantID: keys.tenantID)
        // Before any input is read. `sealGrant` checks the documents again, and the broker under them.
        let trust = try bridge.verifyTrustBundle(floor: floor, now: context.now())

        let out = try privateFolder(options.file("--out-dir"))
        // What could stop it at the end, or replace another job's files, stops it now.
        guard !exists(out.appendingPathComponent(parkStateName)) else { throw CLIError("file_exists") }
        let (sealed, pending) = (try privateFolder(out.appendingPathComponent("inputs")), out.appendingPathComponent(pendingParkName))
        if exists(pending) {
            guard let park = try? JSONDecoder().decode(PendingPark.self, from: read(pending)) else { throw CLIError("park_state_invalid") }
            try check(park, options, trust, before.chain, floor, sealed, inputs.count, now: context.now())
            return try finish(park, broker, trust, in: out)
        }
        guard try names(in: sealed).isEmpty else { throw CLIError("file_exists") }
        var (metas, bundleKeys) = ([String: TLMemberMeta](), [String: SecretBytes]())
        for (index, input) in inputs.enumerated() {
            let name = String(format: "upload-%03d", index)
            let bundle = try seal(input, to: sealed.appendingPathComponent("\(name).bin"), jobID, keys.tenantID, name)
            (metas[name], bundleKeys[name]) = (bundle.meta, bundle.memberKey)
        }
        let (manifest, manifestSHA256) = try TLSealedBundle.inputManifest(metas)
        try write(manifest, to: sealed.appendingPathComponent(manifestName))

        let chain = try keys.state.stateForNextJob(tenantID: keys.tenantID).chain
        let nonce = try TLCoreBridge.beginNonce(now: context.now())
        let evidence = try broker.ask("GET", "attest?nonce=\(nonce.nonceHex)")
        let now = context.now()
        let terms = TLJobTerms(
            jobID: jobID, grantID: grantID, tenantID: keys.tenantID, seq: chain.lastSeq + 1,
            prevManifestHash: chain.lastManifestHash, inputManifestSha256: manifestSHA256,
            allowedImageDigests: [try options.one("--worker-image")], allowedWeightsHashes: [try options.one("--weights-hash")],
            notAfter: try end(of: lifetime, from: now))
        let grant = try bridge.sealGrant(
            terms, inputManifest: manifest, to: evidence, nonce: nonce, tenantSeed: keys.tenantSeed, bundleKeys: bundleKeys,
            clientExportPublicKey: keys.client.publicKey, floor: floor, now: now)
        let park = PendingPark(grant)
        try write(JSONEncoder().encode(park), to: pending)
        return try finish(park, broker, trust, in: out)
    }

    /// Sends the request. Sending the same one again is harmless: the broker gives the same answer.
    private static func finish(_ park: PendingPark, _ broker: Broker, _ trust: TLVerifiedTrust, in out: URL) throws -> String {
        let ack = try broker.ask("POST", "park", park.parkRequest)
        // The broker that proved itself says, under its signature, that it holds exactly this grant.
        do { try TLCoreBridge.verifyParkAck(ack, for: park.job) } catch { throw CLIError("park_ack_not_verified") }
        try move(out.appendingPathComponent(pendingParkName), to: out.appendingPathComponent(parkStateName))

        let sealed = out.appendingPathComponent("inputs")
        let bundles = try names(in: sealed).filter { $0 != manifestName }.sorted()
        let sizes = try bundles.map { try FileManager.default.attributesOfItem(atPath: sealed.appendingPathComponent($0).path)[.size] as? Int ?? 0 }
        let terms = park.job.terms
        return try line([
            "parked": true, "job_id": terms.jobID, "seq": terms.seq, "not_after": terms.notAfter,
            "bundles": bundles.map { String($0.dropLast(".bin".count)) }, "sealed_bytes": sizes.reduce(0, +),
            "policy_version": trust.policyVersion, "broker_release_version": trust.brokerReleaseVersion,
            "grant_digest": park.job.grantDigest,
        ])
    }

    /// Whether a job that was sealed earlier is the one asked for now, and may still go out. Its keys went into the
    /// request, so another job needs another folder.
    private static func check(
        _ park: PendingPark, _ options: Options, _ trust: TLVerifiedTrust, _ chain: TLChainState, _ floor: TLTrustFloor,
        _ sealed: URL, _ inputs: Int, now: Int64
    ) throws {
        let (job, terms) = (park.job, park.job.terms)
        let manifest = try read(sealed.appendingPathComponent(manifestName))
        let isSame = try terms.jobID == options.one("--job-id") && terms.tenantID == options.one("--tenant-id")
            && terms.allowedImageDigests == [options.one("--worker-image")] && terms.allowedWeightsHashes == [options.one("--weights-hash")]
            && terms.seq == chain.lastSeq + 1 && terms.prevManifestHash == chain.lastManifestHash
            && job.approvedWorkerPolicySha256 == trust.policySha256 && terms.inputManifestSha256 == hex(SHA256.hash(data: manifest))
            && names(in: sealed).count == inputs + 1
        guard isSame else { throw CLIError("pending_park_of_another_job") }
        guard now < terms.notAfter else { throw CLIError("pending_park_expired") }
        let bare = { (digest: String) in digest.hasPrefix("sha256:") ? String(digest.dropFirst(7)) : digest }
        guard floor.revokedImageDigests.isDisjoint(with: terms.allowedImageDigests + [job.brokerImageDigest]),
            Set(floor.revokedWeightsHashes.map(bare)).isDisjoint(with: terms.allowedWeightsHashes.map(bare))
        else { throw TLCoreError.revoked }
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

/// The broker's routes over plain HTTP: what passes is sealed or signed, and the client trusts no answer before it checked it.
struct Broker {
    private let base: URL
    private let relayToken: String?
    private let session: URLSession

    init(_ options: Options, _ session: URLSession) throws {
        guard let base = URL(string: try options.one("--broker-url")), ["http", "https"].contains(base.scheme), base.host != nil
        else { throw CLIError("usage") }
        (self.base, self.session) = (base, session)
        relayToken = try options.optional("--relay-token-file").map {
            let text = String(decoding: try read(URL(fileURLWithPath: $0)), as: UTF8.self)
            return text.trimmingCharacters(in: .newlines)
        }
    }

    /// One request. Its failures name the status only.
    func ask(_ method: String, _ path: String, _ body: Data? = nil) throws -> Data {
        guard let url = URL(string: path, relativeTo: base.appendingPathComponent("")) else { throw CLIError("usage") }
        var request = URLRequest(url: url, timeoutInterval: 30)
        (request.httpMethod, request.httpBody) = (method, body)
        if let relayToken { request.setValue(relayToken, forHTTPHeaderField: "x-broker-relay-token") }
        let (done, answer) = (DispatchSemaphore(value: 0), Answer())
        session.dataTask(with: request) { data, response, _ in
            answer.set((response as? HTTPURLResponse)?.statusCode, data)
            done.signal()
        }.resume()
        done.wait()
        guard let status = answer.status else { throw CLIError("broker_unreachable") }
        guard status == 200, let data = answer.data else { throw CLIError("broker_refused_\(status)") }
        return data
    }

    /// Written once, before the semaphore lets the reader go on.
    private final class Answer: @unchecked Sendable {
        private(set) var status: Int?
        private(set) var data: Data?
        func set(_ status: Int?, _ data: Data?) { (self.status, self.data) = (status, data) }
    }
}
