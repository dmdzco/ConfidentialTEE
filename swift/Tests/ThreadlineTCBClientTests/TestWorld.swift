// TestWorld.swift — everyone but the client, with real keys: the release signers, the Rekor log, the
// broker, and a worker that opens sealed input and seals results. The formats are written here a second
// time, from crates/tl-tee-core, so the tests do not check the library against itself.
import CryptoKit
import Foundation

@testable import ThreadlineTCBClient

let now: Int64 = 1_800_000_000
let instance = "1234567890"
let workerImage = digest("a2")
let brokerImage = digest("b1")
let weights = digest("c3")
let runtimeHash = String(repeating: "99", count: 32)
let bootID = String(repeating: "0b", count: 32)

func digest(_ byte: String) -> String { "sha256:" + String(repeating: byte, count: 32) }
func sha256(_ parts: Data...) -> Data { Data(SHA256.hash(data: parts.reduce(Data(), +))) }
func unhex(_ text: String) -> Data {
    Data(stride(from: 0, to: text.count, by: 2).map { UInt8(text.dropFirst($0).prefix(2), radix: 16)! })
}
func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
func signingInput(_ schema: String, _ body: Data) -> Data {
    Data("threadline/\(schema.dropFirst(3))\0".utf8) + body
}
func info(_ name: String) -> Data { Data("threadline/\(name)/v4\0".utf8) }

/// One throwaway release authority and Rekor log.
struct TestWorld {
    let pki: TestPKI
    let edRoot = Curve25519.Signing.PrivateKey()
    let p256Root = P256.Signing.PrivateKey()
    let rekor = P256.Signing.PrivateKey()
    let roots: Data
    private let origin = "rekor.sigstore.dev - 1193050959916656506"

    init() throws {
        pki = try TestPKI.shared.get()
        roots = J.obj([
            "schema_version": .int(1), "min_policy_version": .int(1), "min_broker_release_version": .int(1),
            "signature_threshold": .int(2),
            "root_keys": .list([
                .obj(["key_id": .str("root-ed25519"), "ed25519_pubkey_b64": .b64(edRoot.publicKey.rawRepresentation)]),
                .obj([
                    "key_id": .str("root-p256"), "algorithm": .str("ecdsa-p256-sha256"),
                    "pubkey_b64": .b64(p256Root.publicKey.x963Representation),
                ]),
            ]),
            "rekor_logs": .list([
                .obj([
                    "log_id_hex": .str(hex(sha256(rekor.publicKey.derRepresentation))), "origin": .str(origin),
                    "algorithm": .str("ecdsa-p256-sha256"), "pubkey_b64": .b64(rekor.publicKey.x963Representation),
                ])
            ]),
            "cs_root_certs_der_b64": .list([.b64(pki.rootDER)]),
        ]).data
    }

    var rootsSHA256: String { hex(sha256(roots)) }
    func bridge(_ documents: TLTrustDocuments, pin: String? = nil) throws -> TLCoreBridge {
        try TLCoreBridge(expectedRootsSHA256: pin ?? rootsSHA256, documents: documents)
    }

    func policy(version: Int64 = 5) -> J {
        workload("w").merging([
            "schema": .str("tl.worker-policy/v3"), "policy_version": .int(version),
            "allowed_zone_prefixes": .strs(["us-"]), "allowed_image_digests": .strs([workerImage, digest("a9")]),
            "allowed_weights_hashes": .strs([weights]),
        ])
    }

    var policySHA256: String { hex(sha256(policy().data)) }

    private var release: J {
        workload("b").merging([
            "schema": .str("tl.broker-release/v1"), "release_version": .int(2),
            "min_worker_policy_version": .int(5), "max_grant_ttl_seconds": .int(3600),
            "allowed_image_digests": .strs([brokerImage]),
        ])
    }

    private func workload(_ account: String) -> J {
        .obj([
            "issued_at": .int(now - 60), "expires_at": .int(now + 40 * 86_400), "min_swversion": .int(261_100),
            "project_id": .str("example-project"),
            "service_account": .str("\(account)@example.iam.gserviceaccount.com"),
        ])
    }

    /// Signed and logged like any release, also with another policy than the one the broker runs under.
    func documents(policy other: J? = nil) throws -> TLTrustDocuments {
        let (policy, policyLog) = try publish(other ?? policy(), "policy_sha256_hex")
        let (release, releaseLog) = try publish(release, "release_sha256_hex")
        return (roots, policy, policyLog, release, releaseLog)
    }

    /// Signs a release with both roots and logs it as the first of two leaves.
    private func publish(_ payload: J, _ shaField: String) throws -> (envelope: Data, rekor: Data) {
        let (body, sha) = (payload.data, hex(sha256(payload.data)))
        let message = signingInput(payload["schema"].string!, body)
        let signatures: [(String, Data)] = [
            ("root-ed25519", try edRoot.signature(for: message)),
            ("root-p256", try p256Root.signature(for: message).rawRepresentation),
        ]
        let envelope = J.obj([
            "canonical_payload_b64": .b64(body), shaField: .str(sha),
            "signatures": .list(signatures.map { .obj(["key_id": .str($0), "signature_b64": .b64($1)]) }),
        ])
        let key = J.obj(["content": .b64(Data(p256Root.publicKey.pemRepresentation.utf8))])
        let hash = J.obj(["algorithm": .str("sha256"), "value": .str(sha)])
        let logged = J.b64(try p256Root.signature(for: body).derRepresentation)
        let entry = J.obj([
            "apiVersion": .str("0.0.1"), "kind": .str("hashedrekord"),
            "spec": .obj([
                "data": .obj(["hash": hash]), "signature": .obj(["content": logged, "publicKey": key]),
            ]),
        ]).data
        let sibling = sha256(Data("sibling".utf8))
        let root = sha256(Data([1]), sha256(Data([0]), entry), sibling)
        let checkpoint = "\(origin)\n2\n\(root.base64EncodedString())\n"
        let proof = J.obj([
            "log_id_hex": .str(hex(sha256(rekor.publicKey.derRepresentation))), "log_index": .int(0),
            "tree_size": .int(2), "entry_bytes_b64": .b64(entry),
            "inclusion_proof_hashes_b64": .list([.b64(sibling)]), "checkpoint_body": .str(checkpoint),
            "checkpoint_signature_b64": .b64(try rekor.signature(for: Data(checkpoint.utf8)).derRepresentation),
        ])
        return (envelope.data, proof.data)
    }

    /// A Confidential Space token with the claims of the Rust testkit's own fixture.
    func token(worker: Bool, issued: Int64, nonces: [Data]) throws -> String {
        let testkit = URL(fileURLWithPath: #filePath).appendingPathComponent("../../../../crates/tl-tee-core/tests/testkit")
        let fixture = testkit.appendingPathComponent("cs_261100_h100_uptodate.json").standardizedFileURL
        var claims = try J(parsing: Data(contentsOf: fixture))
        let role = worker ? "tee-gen-worker" : "key-broker"
        claims["aud"] = .str("https://byblio.ai/threadline/attestation/\(role)/v4")
        claims["google_service_accounts"] = .strs(["\(worker ? "w" : "b")@example.iam.gserviceaccount.com"])
        claims["submods"]["container"]["image_digest"] = .str(worker ? workerImage : brokerImage)
        claims["submods"]["gce"]["instance_id"] = .str(worker ? instance : "5550001")
        claims["eat_nonce"] = .strs(nonces.map(hex))
        claims["iat"] = .int(issued)
        claims["nbf"] = .int(issued)
        claims["exp"] = .int(issued + 3600)
        if !worker { claims["submods"] = claims["submods"].removing("nvidia_gpu") }
        return try pki.jwt(claims)
    }
}

/// What the broker finds in a parked grant.
struct OpenedGrant {
    let bundleKeys: [String: Data]
    let clientExportKey: Data
    let inputManifestSha256: String
    let images, weights: [String]
    let maxInstances: Int64
}

/// The key broker: one challenge, and what it signs.
struct TestBroker {
    let world: TestWorld
    let signing = Curve25519.Signing.PrivateKey()
    let challengeKey = Curve25519.KeyAgreement.PrivateKey()

    /// The broker's answer to `/attest`.
    func evidence(for nonce: TLNonce) throws -> Data {
        let policy = world.policySHA256
        let publicKey = signing.publicKey.rawRepresentation
        let challenge = wire([
            .text("chal-1"), .raw(unhex(nonce.nonceHex)), .raw(challengeKey.publicKey.rawRepresentation),
            .text(bootID), .raw(publicKey), .text(policy), .int(5), .int(3600), .int(now), .int(now + 300),
        ])
        let nonces = [
            sha256(info("eat-broker-boot"), Data(bootID.utf8), publicKey),
            sha256(info("eat-broker-policy"), Data(bootID.utf8), Data(policy.utf8)),
        ]
        let jwt = try world.token(worker: false, issued: now - 5, nonces: nonces)
        return wire([.text(jwt), .bytes(try sign("tl.broker-challenge/v4", challenge))])
    }

    func sign(_ schema: String, _ body: Data) throws -> Data {
        body + (try signing.signature(for: signingInput(schema, body)))
    }

    /// The signed answer to `/park`.
    func parkAck(_ job: TLParkedJob) throws -> Data {
        let terms = job.terms
        return try sign(
            "tl.park-ack/v4",
            aad("tl.park-ack/v4", bootID, terms.grantID, terms.jobID, job.grantDigest, "\(terms.notAfter)"))
    }

    /// The signed answer to `/cancel`.
    func cancelAck(_ job: TLParkedJob, served: String = "1", of max: String = "2") throws -> Data {
        let terms = job.terms
        return try sign(
            "tl.cancel-ack/v4",
            aad("tl.cancel-ack/v4", bootID, terms.grantID, terms.jobID, job.grantDigest, served, max))
    }

    /// Opens a `/park` body as the real broker does, and checks the tenant's signature on it.
    func open(_ grant: TLSealedGrant) throws -> OpenedGrant {
        var park = try WireReader(grant.parkRequest)
        let (challenge, grantID, sealed) = (park.text(), park.text(), park.bytes())
        guard challenge == "chal-1", park.isAtEnd else { throw FixtureError("park request") }
        let aad = aad("tl.park-aad/v4", bootID, world.policySHA256, challenge, grantID)
        let raw = try hpkeOpen(sealed, challengeKey, info("hpke-park"), aad)
        guard hex(sha256(raw)) == grant.job.grantDigest else { throw FixtureError("grant digest") }

        let body = Data(raw.dropLast(64))
        var reader = try WireReader(body)
        for text in ["job-1", grantID, grant.job.terms.tenantID] {
            guard reader.text() == text else { throw FixtureError("grant ids") }
        }
        guard reader.int() == Int64(grant.job.terms.seq), reader.opt() == grant.job.terms.prevManifestHash else {
            throw FixtureError("grant chain")
        }
        let input = reader.text()
        guard reader.text() == bootID else { throw FixtureError("grant boot") }
        var keys: [String: Data] = [:]
        for _ in 0..<reader.count() { keys[reader.text()] = reader.raw(32) }
        let client = reader.raw(32)
        guard reader.text() == challenge, reader.text() == world.policySHA256 else { throw FixtureError("grant policy") }
        let (images, weights) = (reader.texts(), reader.texts())
        guard reader.int() == grant.job.terms.notAfter else { throw FixtureError("grant expiry") }
        let maxInstances = reader.int()
        let tenant = try Curve25519.Signing.PublicKey(rawRepresentation: reader.raw(32))
        guard reader.isAtEnd, tenant.isValidSignature(raw.suffix(64), for: signingInput("tl.park-grant/v4", body)) else {
            throw FixtureError("grant signature")
        }
        return OpenedGrant(
            bundleKeys: keys, clientExportKey: client, inputManifestSha256: input, images: images, weights: weights,
            maxInstances: maxInstances)
    }
}

private let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly

func hpkeOpen(_ sealed: Data, _ key: Curve25519.KeyAgreement.PrivateKey, _ info: Data, _ aad: Data) throws -> Data {
    var recipient = try HPKE.Recipient(
        privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: Data(sealed.prefix(32)))
    return try recipient.open(Data(sealed.dropFirst(32)), authenticating: aad)
}

func hpkeSeal(_ plaintext: Data, to key: Data, _ info: Data, _ aad: Data) throws -> Data {
    let key = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: key)
    var sender = try HPKE.Sender(recipientKey: key, ciphersuite: suite, info: info)
    let ciphertext = try sender.seal(plaintext, authenticating: aad)
    return sender.encapsulatedKey + ciphertext
}

/// The chunk format of tl-tee-core/src/stream.rs over CryptoKit.
struct ChunkCipher {
    let key: Data
    let name: String
    let scope: Data

    private func parameters(_ index: Int, _ isFinal: Bool) throws -> (ChaChaPoly.Nonce, Data) {
        let position = withUnsafeBytes(of: UInt64(index).bigEndian) { Data($0) }
        let hash = sha256(Data("tl-chunk-nonce-v4\0".utf8), key, Data(name.utf8), Data([0]), position)
        return (try ChaChaPoly.Nonce(data: hash.prefix(12)), scope + position + Data([isFinal ? 1 : 0]))
    }

    func seal(_ parts: [Data]) throws -> [Data] {
        try parts.enumerated().map { index, part in
            let (nonce, aad) = try parameters(index, index == parts.count - 1)
            let box = try ChaChaPoly.seal(part, using: SymmetricKey(data: key), nonce: nonce, authenticating: aad)
            return Data(box.combined.dropFirst(12))  // a fresh copy, without the nonce
        }
    }

    func open(_ parts: [Data]) throws -> [Data] {
        try parts.enumerated().map { index, part in
            let (nonce, aad) = try parameters(index, index == parts.count - 1)
            let box = try ChaChaPoly.SealedBox(
                nonce: nonce, ciphertext: Data(part.dropLast(16)), tag: Data(part.suffix(16)))
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad)
        }
    }
}

func split(_ data: Data, every size: Int) -> [Data] {
    stride(from: 0, to: data.count, by: size).map { Data(data[$0..<min($0 + size, data.count)]) }
}

/// A client's whole job, from sealing its input to the documents that come back.
struct TestJob {
    static let member = "graph.db"
    let world: TestWorld
    let broker: TestBroker
    let documents: TLTrustDocuments
    let clientKey: TEEClientKeyV3
    let tenantSeed: Data
    let input: Data
    let inputCiphertext: Data
    let bundle: TLSealedBundle
    let inputManifest: Data
    let terms: TLJobTerms

    var tenantID: String { terms.tenantID }

    static func randomKey() -> Data { Data((0..<32).map { _ in UInt8.random(in: 0...255) }) }

    init(
        input: Data = Data("hello".utf8), seq: UInt64 = 1, prev: String? = nil, client: TEEClientKeyV3? = nil,
        tenantSeed: Data = randomKey()
    ) throws {
        self.tenantSeed = tenantSeed
        world = try TestWorld()
        broker = TestBroker(world: world)
        documents = try world.documents()
        clientKey = try client ?? TEEKeyStoreV3(store: MemoryStore(), wrapper: nil).loadOrCreateClientKey()
        self.input = input
        let tenant = try Curve25519.Signing.PrivateKey(rawRepresentation: tenantSeed)
        let tenantID = hex(sha256(tenant.publicKey.rawRepresentation))
        let sealer = try TLSealer(jobID: "job-1", tenantID: tenantID, bundleID: "bundle-1")
        inputCiphertext = try sealer.seal(input)
        bundle = try sealer.finish()
        let (manifest, manifestSHA256) = try TLSealedBundle.inputManifest(["bundle-1": bundle.meta])
        inputManifest = manifest
        terms = TLJobTerms(
            jobID: "job-1", grantID: "grant-1", tenantID: tenantID, seq: seq, prevManifestHash: prev,
            inputManifestSha256: manifestSHA256,
            allowedImageDigests: [workerImage], allowedWeightsHashes: [weights], notAfter: now + 3600)
    }

    func seal(
        nonce: TLNonce, evidence: Data, terms: TLJobTerms? = nil, manifest: Data? = nil,
        bundleKeys: [String: SecretBytes]? = nil, floor: TLTrustFloor = TLTrustFloor()
    ) throws -> TLSealedGrant {
        try world.bridge(documents).sealGrant(
            terms ?? self.terms, inputManifest: manifest ?? inputManifest, to: evidence, nonce: nonce,
            tenantSeed: SecretBytes(copying: tenantSeed),
            bundleKeys: bundleKeys ?? ["bundle-1": bundle.memberKey], clientExportPublicKey: clientKey.publicKey,
            maxInstances: 2, floor: floor, now: now)
    }

    func park(floor: TLTrustFloor = TLTrustFloor()) throws -> TLSealedGrant {
        let nonce = try TLCoreBridge.beginNonce(now: now)
        return try seal(nonce: nonce, evidence: broker.evidence(for: nonce), floor: floor)
    }

    func run(
        _ grant: TLSealedGrant, output: [Data], pad: Bool = true
    ) throws -> (documents: TLResultDocuments, ciphertext: [Data]) {
        let (documents, ciphertexts) = try run(grant, members: [Self.member: output], pad: pad)
        return (documents, ciphertexts[Self.member]!)
    }

    func run(
        _ grant: TLSealedGrant, members: [String: [Data]], pad: Bool = true
    ) throws -> (documents: TLResultDocuments, ciphertexts: [String: [Data]]) {
        let done = try TestWorker(world: world, broker: broker).run(
            grant, inputs: ["bundle-1": inputCiphertext], members: members, pad: pad)
        guard done.opened == ["bundle-1": input] else { throw FixtureError("the worker read other input") }
        return (done.documents, done.ciphertexts)
    }

    func collect(
        _ results: TLResultDocuments, _ parked: TLParkedJob, floor: TLTrustFloor = TLTrustFloor(),
        under trust: TLTrustDocuments? = nil, chain: TLChainState? = nil, at time: Int64 = now + 10 * 86_400
    ) throws -> TLVerifiedResult {
        try world.bridge(trust ?? documents).verifyReceiptAndManifest(
            results, for: parked, clientExportKey: clientKey.secret(), floor: floor, chain: chain, now: time)
    }
}

/// The worker VM that a grant is released to.
struct TestWorker {
    let world: TestWorld
    let broker: TestBroker

    /// Opens the inputs with the granted keys, then seals `members` as the results.
    func run(
        _ grant: TLSealedGrant, inputs: [String: Data], members: [String: [Data]], pad: Bool = true
    ) throws -> (opened: [String: Data], documents: TLResultDocuments, ciphertexts: [String: [Data]]) {
        let granted = try broker.open(grant)
        let (terms, tenantID) = (grant.job.terms, grant.job.terms.tenantID)
        guard granted.bundleKeys.keys.sorted() == inputs.keys.sorted() else { throw FixtureError("granted bundles") }
        var opened: [String: Data] = [:]
        for (name, ciphertext) in inputs {
            let scope = aad("tl.input-chunk/v4", "job-1", tenantID, name)
            let cipher = ChunkCipher(key: granted.bundleKeys[name]!, name: name, scope: scope)
            opened[name] = try cipher.open(split(ciphertext, every: tlChunkBytes + 16)).reduce(Data(), +)
        }

        var (keys, metas, ciphertexts) = ([String: [W]](), [String: [W]](), [String: [Data]]())
        for (name, output) in members {
            let key = TestJob.randomKey()
            let scope = aad(
                "tl.member-chunk/v4", workerImage, weights, "job-1", tenantID, "\(terms.seq)",
                terms.prevManifestHash ?? "none", name)
            let parts: [Data]
            if pad {
                let raw = output.reduce(Data(), +)
                var padded = Data("TLPAD\0\u{04}\0".utf8)
                var lenBE = UInt64(raw.count).bigEndian
                withUnsafeBytes(of: &lenBE) { padded.append(contentsOf: $0) }
                padded.append(raw)
                var target: Int = 64 * 1024
                while target < padded.count { target *= 2 }
                padded.append(Data(repeating: 0, count: target - padded.count))
                parts = split(padded, every: tlChunkBytes)
            } else {
                parts = output
            }
            let ciphertext = try ChunkCipher(key: key, name: name, scope: scope).seal(parts)
            let whole = ciphertext.reduce(Data(), +)
            keys[name] = [.raw(key)]
            metas[name] = [
                .text(hex(sha256(whole))), .text(hex(sha256(key))), .int(Int64(parts.count)),
                .int(Int64(whole.count)),
            ]
            ciphertexts[name] = ciphertext
        }

        let worker = Curve25519.Signing.PrivateKey()
        let workerX = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let workerPublic = worker.publicKey.rawRepresentation
        let brokerNonce = Data(repeating: 55, count: 32)
        let jwt = try world.token(
            worker: true, issued: now + 55,
            nonces: [
                sha256(info("eat-worker-keys"), brokerNonce, workerX, workerPublic),
                sha256(aad("threadline/eat-worker-bind/v4", bootID, "job-1", runtimeHash, weights)),
            ])
        let binding: [W] = [
            .text(terms.jobID), .text(terms.grantID), .text(tenantID), .int(Int64(terms.seq)),
            .opt(terms.prevManifestHash), .text(terms.inputManifestSha256), .text(bootID),
        ]
        let receipt = wire(binding + [
            .text(grant.job.grantDigest), .text(instance), .text(workerImage), .raw(workerX), .raw(workerPublic),
            .text(weights), .text(runtimeHash), .text(hex(sha256(Data(jwt.utf8)))), .raw(brokerNonce), .int(now + 60),
        ])
        let body = wire(binding + [.text(workerImage), .text(weights), .text(runtimeHash), .map(metas)])
        let manifest = body + (try worker.signature(for: signingInput("tl.result-manifest/v4", body)))
        let wrapped = try hpkeSeal(
            wire([.map(keys)]), to: granted.clientExportKey, info("hpke-result"), Data(hex(sha256(manifest)).utf8))
        let documents: TLResultDocuments = (
            receipt: try broker.sign("tl.release-receipt/v4", receipt), workerJWT: jwt, manifest: manifest,
            wrappedArtifactKeys: wrapped)
        return (opened, documents, ciphertexts)
    }
}

/// An in-memory `TEESecretStore`, so tests never meet the Keychain. It keeps and gives copies of its own.
final class MemoryStore: TEESecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    var failsToSave = false

    subscript(account: String) -> Data? {
        get { lock.withLock { items[account] } }
        set { lock.withLock { items[account] = newValue } }
    }

    func load(account: String) throws -> SecretBytes? { self[account].map { SecretBytes(copying: $0) } }
    func save(account: String, data: Data) throws {
        if failsToSave { throw TEEKeyStoreV3Error.keychain(errSecIO) }
        self[account] = data
    }
    func create(account: String, item: SecretBytes) throws -> SecretBytes {
        lock.withLock {
            let stored = items[account] ?? item.withUnsafeBytes { Data($0) }
            items[account] = stored
            return SecretBytes(copying: stored)
        }
    }
}
