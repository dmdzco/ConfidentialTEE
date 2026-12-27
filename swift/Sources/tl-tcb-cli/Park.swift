// Park.swift — seals a job's input and keys, and parks them with a broker that proved itself.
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
/// As many as one frame of the kernel's control channel can carry, and fewer than need a fourth digit.
private let maxInputs = 128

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
}

extension CLI {
    static func tenant(_ options: Options) throws -> String {
        try line(["tenant_id": TestKeys(options.file("--key-dir")).tenantID])
    }

    static func park(_ options: Options, _ context: Context) throws -> String {
        let keys = try TestKeys(options.file("--key-dir"))
        guard try options.one("--tenant-id") == keys.tenantID else { throw CLIError("not_this_folders_tenant") }
        let inputs = options.all("--input").map { URL(fileURLWithPath: $0) }
        let grantSeconds = try options.optional("--grant-seconds") ?? "3600"
        guard (1...maxInputs).contains(inputs.count), let lifetime = Int64(grantSeconds), lifetime > 0 else { throw CLIError("usage") }
        let broker = try Broker(options, context.session)
        let (bridge, jobID) = (try options.bridge(), try options.one("--job-id"))
        let floor = try options.floor(keys)
        _ = try keys.state.stateForNextJob(tenantID: keys.tenantID)
        // Before any input is read. `sealGrant` checks the documents again, and the broker under them.
        let trust = try bridge.verifyTrustBundle(floor: floor, now: context.now())

        let out = try privateFolder(options.file("--out-dir"))
        let sealed = try privateFolder(out.appendingPathComponent("inputs"))
        var (metas, bundleKeys) = ([String: TLMemberMeta](), [String: SecretBytes]())
        for (index, input) in inputs.enumerated() {
            let name = String(format: "upload-%03d", index)
            let bundle = try seal(input, to: sealed.appendingPathComponent("\(name).bin"), jobID, keys.tenantID, name)
            (metas[name], bundleKeys[name]) = (bundle.meta, bundle.memberKey)
        }
        let (manifest, manifestSHA256) = try TLSealedBundle.inputManifest(metas)
        try write(manifest, to: sealed.appendingPathComponent("manifest.bin"))

        let chain = try keys.state.stateForNextJob(tenantID: keys.tenantID).chain
        let nonce = try TLCoreBridge.beginNonce(now: context.now())
        let evidence = try broker.ask("GET", "attest?nonce=\(nonce.nonceHex)")
        let now = context.now()
        let terms = TLJobTerms(
            jobID: jobID, grantID: "grant-\(jobID)", tenantID: keys.tenantID, seq: chain.lastSeq + 1,
            prevManifestHash: chain.lastManifestHash, inputManifestSha256: manifestSHA256,
            allowedImageDigests: [try options.one("--worker-image")], allowedWeightsHashes: [try options.one("--weights-hash")],
            notAfter: now + lifetime)
        let grant = try bridge.sealGrant(
            terms, inputManifest: manifest, to: evidence, nonce: nonce, tenantSeed: keys.tenantSeed, bundleKeys: bundleKeys,
            clientExportPublicKey: keys.client.publicKey, floor: floor, now: now)
        let ack = try broker.ask("POST", "park", grant.parkRequest)
        // The broker that proved itself says, under its signature, that it holds exactly this grant.
        do { try TLCoreBridge.verifyParkAck(ack, for: grant.job) } catch { throw CLIError("park_ack_not_verified") }

        try write(JSONEncoder().encode(grant.job), to: out.appendingPathComponent(parkStateName))
        return try line([
            "parked": true, "job_id": jobID, "seq": terms.seq, "not_after": terms.notAfter, "bundles": metas.keys.sorted(),
            "sealed_bytes": metas.values.reduce(0) { $0 + $1.totalCiphertextBytes }, "policy_version": trust.policyVersion,
            "broker_release_version": trust.brokerReleaseVersion, "grant_digest": grant.job.grantDigest,
        ])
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
