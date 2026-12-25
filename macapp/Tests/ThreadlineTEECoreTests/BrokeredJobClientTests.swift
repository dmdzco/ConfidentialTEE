// BrokeredJobClientTests.swift — End-to-end "Drop off & close lid" protocol tests against an in-process
// simulated scheduler + Key Broker (mock URLProtocol; zero network, synthetic data only).
import CryptoKit
import Foundation
import Security
import Testing
@testable import ThreadlineTEECore

final class MockBrokerURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var _handler: ((URLRequest) throws -> (Int, Data))?
    static func setHandler(_ h: ((URLRequest) throws -> (Int, Data))?) { lock.lock(); _handler = h; lock.unlock() }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock(); let h = Self._handler; Self.lock.unlock()
        guard let h else { client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost)); return }
        var req = request
        if req.httpBody == nil, let stream = req.httpBodyStream {
            stream.open(); var data = Data(); let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 4096)
            defer { buf.deallocate(); stream.close() }
            while stream.hasBytesAvailable { let n = stream.read(buf, maxLength: 4096); if n > 0 { data.append(buf, count: n) } else { break } }
            req.httpBody = data
        }
        do {
            let (code, body) = try h(req)
            let resp = HTTPURLResponse(url: req.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}

/// Simulated scheduler + Key Broker + worker.
final class BrokerSim: @unchecked Sendable {
    enum Mode { case replayThenTimeout, unknownThenCompleted, lostReplyFailed, lostReplyCompleted, lostReplyTamperedResult, tamperedReplay, expiredParkReboot, slowPark, lostParkReply, normal, epoch409OnStatus, transient503ThenCompleted, rebootOnReattest, tamperedJWTHash, cobatchRelease, chunkedResult, tamperedChunkedResult, entitlement402OnCreate, entitlement403ExpiredOnCreate }
    var entitlementHeadersByRoute: [String: String?] = [:]
    let h = BrokerClientTests()
    let lock = NSLock()
    let mode: Mode
    let trust: BrokerClientTests.Trust
    let keys = BrokerClientTests.BrokerKeys()
    let brokerSign = Curve25519.Signing.PrivateKey()
    let workerEd = Curve25519.Signing.PrivateKey()
    let workerX = Curve25519.KeyAgreement.PrivateKey()
    var policyPayload = Data()
    var policySHA = ""
    var attestCalls = 0
    var statusCalls = 0
    var parkedGrantDoc: [String: StrictJSONValue]?
    var parkedGrantDigest = ""
    var uploaded: [String: Data] = [:]
    var resultPartsData: [String: [Data]] = [:]
    /// Every result part is refused as expired, as when the result expires after `/result` was answered.
    var resultPartsExpired = false
    var resultPartCalls = 0
    var parkBody: [String: StrictJSONValue] = [:]
    var firstParkBody: [String: StrictJSONValue]?
    var parkCalls = 0
    let enteredPark = DispatchSemaphore(value: 0)
    let releasePark = DispatchSemaphore(value: 0)
    let jobID = "job-b1"

    // Scripted answers for the stuck-build tests (`StuckBuildTests.swift`). All are off unless a test sets them.
    /// Answers `/status` with these in order instead of the mode's own sequence; the last one repeats.
    var statusScript: [String] = []
    /// `/status` is "queued" until the broker has accepted a grant for the job, then "completed".
    var statusFollowsGrant = false
    /// The relay answers every park with this detail and nothing signed, although the broker accepted the grant.
    var parkRefusal: String?
    var parkRefusalStatus = 409
    /// An earlier job of this account that still counts as active: while set, `POST /jobs` is refused as the real scheduler
    /// refuses it, and `/status` reports this.
    var activeJobStatus: String?
    /// The next N new grants arrive after their challenge expired; the broker signs the proof, again on every replay.
    var expireNextGrants = 0
    private(set) var expiredGrants: Set<String> = []
    /// Fails the Nth attestation request (1-based) with this error.
    var failAttestation: (call: Int, error: any Error)?
    /// Restarts the broker just before the next park reaches it: a new boot id, active policy or image. The broker then
    /// refuses a grant sealed to what it was before, as the real one does.
    var restartOnPark: (bootID: String?, policySHA: String?, image: String?)?
    private(set) var restarted: (bootID: String?, policySHA: String?, image: String?)?
    /// The release receipt's profile and people count, the worker's GCE instance, and the pool document beside it.
    var isolationProfile = "single_tenant_3phase_v1"
    var receiptTenants: Int64 = 1
    var workerInstanceID: String?
    var poolAddendum: ((_ receipt: [String: StrictJSONValue]) throws -> StrictJSONValue?)?

    // Background updates (`BrokeredUpdatesTests.swift`).
    /// The reply to `GET /updates`; nil is a scheduler from before updates, which answers 404.
    var updatesReply: [String: StrictJSONValue]?
    /// An update that was parked waits until then, until it is started. Nil never holds one.
    var holdUntil: Int64?
    /// The detail of a refused create, start or cancel (409).
    var refuseCreate: [String: StrictJSONValue]?
    var refuseStart: String?
    var refuseCancel: (code: Int, detail: String)?
    /// Fails uploads as a lost connection does.
    var failUploads = false
    /// What the finished build carries besides its graph and state.
    var answers: Data?
    private(set) var createBody: [String: StrictJSONValue] = [:]
    private(set) var calls: [String] = []

    init(mode: Mode = .normal) {
        self.mode = mode
        self.trust = h.makeTrust()
    }

    func signedPolicy() throws -> (SignedReleasePolicyEnvelope, RekorInclusionBundle) {
        let nowSec = BrokerClientTests.nowEpoch
        policyPayload = CanonicalJSON.encode(.object([
            "allowed_image_digests": .array([.string(h.workerImage)]), "allowed_weights_hashes": .array([.string(h.weights)]),
            "allowed_zone_prefixes": .array([.string("us-")]), "expires_at": .int(nowSec + 86_400), "issued_at": .int(nowSec - 60),
            "min_swversion": .int(260400), "policy_version": .int(7), "project_id": .string(h.project), "service_account": .string(h.workerSA),
        ]))
        policySHA = TEEProtocolConstants.sha256Hex(policyPayload)
        let env = SignedReleasePolicyEnvelope(canonicalPayload: policyPayload, signatures: [.init(keyID: "root-1", signature: try trust.rootPriv.signature(for: policyPayload))])
        return (env, try h.rekorBundle(trust, subjectHex: policySHA))
    }

    func brokerRelease(cobatch: String = "single_tenant") throws -> (SignedBrokerReleaseEnvelope, RekorInclusionBundle) {
        let p = h.releasePayload(cobatch: cobatch)
        return (try h.sign(trust, p), try h.rekorBundle(trust, subjectHex: TEEProtocolConstants.sha256Hex(p)))
    }

    /// Lets a mode that is not `.cobatchRelease` (for example `.lostParkReply`) run against an opted-in shared broker.
    var sharedBroker = false
    var modeCobatch: String { (mode == .cobatchRelease || sharedBroker) ? "opt_in_shared_tee_v1" : "single_tenant" }

    func identity(boot: String? = nil) -> [String: StrictJSONValue] {
        var d = h.identityDoc(keys, policySHA: restarted?.policySHA ?? policySHA, policyVersion: 7, boot: boot ?? restarted?.bootID, cobatch: modeCobatch)
        d["sign_pub_b64"] = .string(brokerSign.publicKey.rawRepresentation.base64EncodedString())
        return d
    }

    func json(_ o: [String: StrictJSONValue]) -> Data { CanonicalJSON.encode(.object(o)) }

    /// Applies `restartOnPark` now instead of at the next park.
    func settleRestart() { lock.withLock { restarted = restartOnPark; restartOnPark = nil } }

    /// The broker's signed statement that `grantID` arrived after its challenge expired and was never accepted.
    private func expiredProofReply(grantID: String, challengeID: String) throws -> (Int, Data) {
        let payload = CanonicalJSON.encode(.object([
            "broker_boot_id": .string(restarted?.bootID ?? keys.bootID), "challenge_id": .string(challengeID),
            "expired_at_unix": .int(BrokerClientTests.nowEpoch), "grant_id": .string(grantID), "job_id": .string(jobID),
            "schema": .string(BrokerProtocol.challengeExpiredSchema),
        ]))
        let sig = try brokerSign.signature(for: BrokerProtocol.sigDomainChallengeExpired + payload)
        return (409, json(["detail": .string("challenge_expired"), "expired_challenge_proof": .object([
            "payload_b64": .string(payload.base64EncodedString()), "signature_b64": .string(sig.base64EncodedString()),
        ])]))
    }

    func handle(_ req: URLRequest) throws -> (Int, Data) {
        lock.lock(); defer { lock.unlock() }
        let url = req.url!
        let path = url.path.replacingOccurrences(of: "/v1/teegen/", with: "")
        let routeKey = "\(req.httpMethod ?? "GET") \(path)"
        entitlementHeadersByRoute[routeKey] = req.value(forHTTPHeaderField: "X-Threadline-Entitlement")
        let body = req.httpBody ?? Data()
        calls.append(routeKey)
        switch (req.httpMethod ?? "GET", path) {
        case ("GET", "updates"):
            guard let updatesReply else { return (404, Data("{\"detail\":\"Not Found\"}".utf8)) }
            return (200, json(updatesReply))
        case ("POST", "jobs/\(jobID)/start"):
            if let refuseStart { return (409, json(["detail": .string(refuseStart)])) }
            holdUntil = nil
            return (200, json(["job_id": .string(jobID), "status": .string("parked")]))
        case ("POST", "jobs/\(jobID)/cancel"):
            if let refuseCancel { return (refuseCancel.code, json(["detail": .string(refuseCancel.detail)])) }
            return (200, json(["job_id": .string(jobID), "status": .string("cancelled")]))
        case ("GET", "broker/attestation"):
            attestCalls += 1
            if let failAttestation, failAttestation.call == attestCalls { throw failAttestation.error }
            let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)!
            let nonceB64 = comps.queryItems!.first { $0.name == "client_nonce_b64" }!.value!
            let nonce = Data(base64Encoded: nonceB64)!   // must round-trip: '+' must have been %2B-encoded
            let boot = ((mode == .rebootOnReattest || mode == .expiredParkReboot) && attestCalls >= 2) ? String(repeating: "0e", count: 32) : nil
            let doc = identity(boot: boot)
            let jwt = try h.brokerJWT(doc: doc, nonce: nonce, image: restarted?.image)
            return (200, json(["challenge_id": .string("ch-\(attestCalls)"), "identity_doc": .object(doc), "oidc_jwt": .string(jwt),
                               "broker_epoch_id": .string((boot ?? restarted?.bootID ?? keys.bootID))]))
        case ("POST", "jobs"):
            if mode == .entitlement402OnCreate {
                return (402, Data("{\"detail\":\"dedicated_entitlement_required\"}".utf8))
            }
            if mode == .entitlement403ExpiredOnCreate {
                return (403, Data("{\"detail\":\"dedicated_entitlement_expired\"}".utf8))
            }
            createBody = try StrictJSONParser.parseObject(body)
            if let refuseCreate { return (409, json(refuseCreate)) }
            if activeJobStatus != nil { return (409, json(["detail": .string("active_job_limit_reached"), "active_job_id": .string(jobID)])) }
            if statusFollowsGrant { parkedGrantDoc = nil }   // a new job has no grant yet
            return (201, json(["job_id": .string(jobID), "status": .string("queued"), "key_release_timeout_seconds": .int(900)]))
        case ("PUT", _) where path.hasPrefix("jobs/\(jobID)/bundles/"):
            if failUploads { throw URLError(.networkConnectionLost) }
            let bid = String(path.split(separator: "/").last!)
            uploaded[bid] = body
            return (200, json(["bundle_id": .string(bid), "sha256": .string(TEEProtocolConstants.sha256Hex(body)), "bytes": .int(Int64(body.count))]))
        case ("POST", "jobs/\(jobID)/broker-park"):
            parkCalls += 1
            if mode == .slowPark { enteredPark.signal(); releasePark.wait() }
            if mode == .unknownThenCompleted && parkCalls > 1 { return (409, Data("{\"detail\":\"challenge_unknown_or_used\"}".utf8)) }
            if mode == .expiredParkReboot { return (409, Data("{\"detail\":\"challenge_expired\"}".utf8)) }
            let b = try StrictJSONParser.parseObject(body)
            if let restartOnPark { restarted = restartOnPark; self.restartOnPark = nil }
            if let restarted {
                let sealedTo = try StrictJSONParser.parseObject(Data(b["aad_json"]!.stringValue!.utf8))
                if sealedTo["broker_boot_id"]?.stringValue != restarted.bootID ?? keys.bootID { return (409, json(["detail": .string("broker_epoch_mismatch")])) }
                if sealedTo["approved_worker_policy_sha256"]?.stringValue != restarted.policySHA ?? policySHA { return (409, json(["detail": .string("policy_mismatch")])) }
            }
            if firstParkBody == nil { firstParkBody = b }
            parkBody = b
            let grantID = b["grant_id"]!.stringValue!
            if expireNextGrants > 0, !expiredGrants.contains(grantID) { expireNextGrants -= 1; expiredGrants.insert(grantID) }
            if expiredGrants.contains(grantID) { return try expiredProofReply(grantID: grantID, challengeID: b["challenge_id"]!.stringValue!) }
            let sealed = Data(base64Encoded: b["sealed_grant_b64"]!.stringValue!)!
            let aad = b["aad_json"]!.stringValue!.data(using: .utf8)!
            let opened = try ParkGrantSealer.openSealedGrant(sealed: sealed, aad: aad, brokerHPKEPrivateKey: keys.hpke,
                                                             brokerIdentitySHA256Hex: BrokerProtocol.identitySHA256Hex(CanonicalJSON.encode(.object(identity()))))
            parkedGrantDoc = opened.doc
            parkedGrantDigest = opened.grantDigestHex
            if let parkRefusal { return (parkRefusalStatus, json(["detail": .string(parkRefusal)])) }
            let g = opened.doc
            let ack: [String: StrictJSONValue] = [
                "approved_worker_policy_sha256": g["approved_worker_policy_sha256"]!, "broker_boot_id": g["broker_boot_id"]!,
                "broker_ed25519_pub_b64": .string(brokerSign.publicKey.rawRepresentation.base64EncodedString()),
                "broker_identity_sha256": g["broker_identity_sha256"]!, "cobatch": g["cobatch"]!, "expires_in_seconds": g["ttl_seconds"]!,
                "grant_digest": .string(opened.grantDigestHex), "grant_id": g["grant_id"]!, "input_manifest_sha256": g["input_manifest_sha256"]!,
                "job_id": g["job_id"]!, "max_attempts": .int(1), "prev_manifest_hash": g["prev_manifest_hash"]!, "seq": g["seq"]!, "tenant_id": g["tenant_id"]!,
            ]
            let sig = try brokerSign.signature(for: BrokerProtocol.sigDomainParkAck + CanonicalJSON.encode(.object(ack)))
            if ([.lostParkReply, .replayThenTimeout, .unknownThenCompleted, .tamperedReplay, .lostReplyFailed, .lostReplyCompleted, .lostReplyTamperedResult].contains(mode)) && parkCalls == 1 { throw URLError(.networkConnectionLost) }
            let ackSignature = mode == .tamperedReplay ? Data(repeating: 0, count: 64) : sig
            var reply: [String: StrictJSONValue] = [
                "job_id": .string(jobID), "status": .string("parked"), "batch_id": .null,
                "park_ack": .object(["ack": .object(ack), "signature_b64": .string(ackSignature.base64EncodedString())]),
            ]
            if let holdUntil { reply["held_until"] = .int(holdUntil) }
            return (200, json(reply))
        case ("GET", "jobs/\(jobID)/status"):
            statusCalls += 1
            if let activeJobStatus { return (200, json(["status": .string(activeJobStatus)])) }
            if let holdUntil { return (200, json(["status": .string("parked"), "held_until": .int(holdUntil)])) }
            if let next = statusScript.first {
                if statusScript.count > 1 { statusScript.removeFirst() }
                return (200, json(["status": .string(next)]))
            }
            if statusFollowsGrant { return (200, json(["status": .string(parkedGrantDoc == nil ? "queued" : "completed")])) }
            if mode == .replayThenTimeout { return (200, json(["status": .string("parked")])) }
            if mode == .unknownThenCompleted { return (200, json(["status": .string(statusCalls >= 3 ? "completed" : "queued")])) }
            if mode == .lostReplyFailed { return (200, json(["status": .string("failed")])) }
            if mode == .lostReplyCompleted || mode == .lostReplyTamperedResult { return (200, json(["status": .string("completed")])) }
            if mode == .epoch409OnStatus { return (409, Data("{\"detail\":\"broker_epoch_mismatch\"}".utf8)) }
            if mode == .transient503ThenCompleted {
                if statusCalls == 1 { return (503, Data("{\"detail\":\"transient\"}".utf8)) }
                return (200, json(["status": .string(statusCalls >= 3 ? "completed" : "parked")]))
            }
            if mode == .rebootOnReattest { return (200, json(["status": .string("parked")])) }
            return (200, json(["status": .string(statusCalls >= 2 ? "completed" : "parked")]))
        case ("GET", "jobs/\(jobID)/result"):
            return (200, try resultDoc())
        case ("GET", _) where path.hasPrefix("jobs/\(jobID)/result-parts/"):
            resultPartCalls += 1
            if resultPartsExpired { return (410, json(["detail": .string("result_expired")])) }
            let tail = path.replacingOccurrences(of: "jobs/\(jobID)/result-parts/", with: "")
            let comps = tail.split(separator: "/")
            guard comps.count == 2,
                  let parts = resultPartsData[String(comps[0])],
                  let idx = Int(comps[1]),
                  parts.indices.contains(idx) else {
                return (404, Data("{}".utf8))
            }
            return (200, parts[idx])
        default:
            return (404, Data("{}".utf8))
        }
    }

    func resultDoc() throws -> Data {
        let g = parkedGrantDoc!
        let tenantID = g["tenant_id"]!.stringValue!
        let seq = g["seq"]!.safeUnsignedInt!
        let clientExportPub = Data(base64Encoded: g["client_export_pubkey"]!.stringValue!)!
        let brokerNonce = Data(repeating: 0x42, count: 32)
        let workerEdPub = workerEd.publicKey.rawRepresentation, workerXPub = workerX.publicKey.rawRepresentation
        let batchID = "batch-1", attemptID = "attempt-1"
        let commitment = String(repeating: "c1", count: 32), runtime = String(repeating: "e5", count: 32)
        let bootID = g["broker_boot_id"]!.stringValue!
        let nonces = try BrokerProtocol.batchWorkerEatNonces(
            brokerNonce: brokerNonce, brokerBootID: bootID, workerX25519Pub: workerXPub, workerEd25519Pub: workerEdPub,
            batchID: batchID, attemptID: attemptID, batchCommitmentHex: commitment, runtimeManifestHashHex: runtime)
        let jwt = try h.makeJWT(audience: TEEProtocolConstants.batchWorkerAudience, nonces: nonces, image: h.workerImage, sa: h.workerSA, gpu: true, instanceID: workerInstanceID)

        // Sealed artifact.
        let kGraph = Data((0..<32).map { UInt8($0) }), sNext = Data((0..<32).map { UInt8(100 + $0) })
        let graphBytes = Data("synthetic-graph-db".utf8), stateBytes = Data("{\"state\":1}".utf8)
        let wrapped = try DirectJobKeyRelease.wrapArtifactKeys(kGraph: kGraph, sNext: sNext, clientExportPubKey: clientExportPub, jobID: jobID)
        func seal(_ name: String, _ pt: Data, _ key: Data) throws -> Data {
            let aad = DirectJobKeyRelease.memberAAD(imageDigest: h.workerImage, jobID: jobID, member: name, prevManifestHash: nil, seq: seq, tenantID: tenantID, weightsHash: h.weights)
            return try ChaChaPoly.seal(pt, using: SymmetricKey(data: key), authenticating: aad).combined
        }
        let manifest = CanonicalJSON.encode(.object([
            "format_version": .string("threadline-artifact-bundle/v2"), "image_digest": .string(h.workerImage), "job_id": .string(jobID),
            "members": .object([
                "graph.db": .object(["key_role": .string("graph"), "sha256": .string(TEEProtocolConstants.sha256Hex(graphBytes))]),
                "graph-state.json": .object(["key_role": .string("state"), "sha256": .string(TEEProtocolConstants.sha256Hex(stateBytes))]),
            ].merging(answers.map { ["answers.bin": .object(["key_role": .string("graph"), "sha256": .string(TEEProtocolConstants.sha256Hex($0))])] } ?? [:]) { a, _ in a }),
            "prev_manifest_hash": .null, "seq": .int(Int64(seq)), "tenant_id": .string(tenantID), "weights_hash": .string(h.weights),
        ]))
        let manifestSig = try workerEd.signature(for: manifest)

        // Receipt (single leaf-pair tree).
        let envHash = String(repeating: "f6", count: 32)
        let leaf: StrictJSONValue = .object([
            "grant_digest": .string(parkedGrantDigest), "grant_id": g["grant_id"]!, "job_id": .string(jobID),
            "released_envelope_sha256": .string(envHash), "tenant_id": .string(tenantID),
        ])
        let sibling = TEEProtocolConstants.sha256Data(Data("other".utf8))
        let root = BrokerProtocol.batchNodeHash(left: BrokerProtocol.batchLeafHash(leafDoc: leaf), right: sibling)
        let shared = mode == .cobatchRelease || sharedBroker
        var receipt: [String: StrictJSONValue] = [
            "schema": .string("tl.broker-release-receipt/v2"), "attempt_id": .string(attemptID), "batch_commitment": .string(commitment),
            "batch_id": .string(batchID),
            "batch_merkle_proof": .array([.object(["hash_hex": .string(TEEProtocolConstants.hexEncode(sibling)), "side": .string("right")])]),
            "batch_merkle_root": .string(TEEProtocolConstants.hexEncode(root)), "broker_boot_id": .string(bootID),
            "broker_ed25519_pub_b64": .string(brokerSign.publicKey.rawRepresentation.base64EncodedString()),
            "broker_nonce_b64": .string(brokerNonce.base64EncodedString()), "grant_digest": .string(parkedGrantDigest), "grant_id": g["grant_id"]!,
            "input_manifest_sha256": g["input_manifest_sha256"]!, "isolation_profile": .string(isolationProfile),
            "job_id": .string(jobID), "n_jobs": .int(receiptTenants), "n_tenants": .int(receiptTenants), "policy_sha256_hex": .string(policySHA),
            "prev_manifest_hash": .null, "released_envelope_sha256": .string(envHash), "runtime_manifest_hash": .string(runtime),
            "seq": .int(Int64(seq)), "tenant_id": .string(tenantID), "verified_at_unix": .int(BrokerClientTests.nowEpoch),
            "worker_eat_nonces": .array(nonces.map { .string($0) }), "worker_ed25519_pub_b64": .string(workerEdPub.base64EncodedString()),
            "worker_image_digest": .string(h.workerImage), "worker_jwt_sha256": .string(TEEProtocolConstants.sha256Hex(Data(jwt.utf8))),
            "worker_weights_hash": .string(h.weights), "worker_x25519_pub_b64": .string(workerXPub.base64EncodedString()),
        ]
        if (mode == .tamperedJWTHash || mode == .lostReplyTamperedResult) { receipt["worker_jwt_sha256"] = .string(String(repeating: "ab", count: 32)) }
        let rsig = try brokerSign.signature(for: BrokerProtocol.sigDomainBatchReleaseV2 + CanonicalJSON.encode(.object(receipt)))
        let sealedGraph = try seal("graph.db", graphBytes, kGraph)
        let sealedState = try seal("graph-state.json", stateBytes, sNext)
        var doc: [String: StrictJSONValue] = [
            "attempt_id": .string(attemptID), "seq": .int(Int64(seq)), "prev_manifest_hash": .null,
            "wrapped_artifact_keys_b64": .string(wrapped.base64EncodedString()),
            "manifest_json_b64": .string(manifest.base64EncodedString()), "manifest_signature_b64": .string(manifestSig.base64EncodedString()),
            "release_receipt": .object(["receipt": .object(receipt), "signature_b64": .string(rsig.base64EncodedString())]),
            "worker_attestation": .object([
                "oidc_jwt": .string(jwt), "worker_x25519_pub_b64": .string(workerXPub.base64EncodedString()),
                "worker_ed25519_pub_b64": .string(workerEdPub.base64EncodedString()), "runtime_manifest_hash_hex": .string(runtime),
            ]),
        ]
        if let poolAddendum { doc["pool_addendum"] = try poolAddendum(receipt) }
        if mode == .chunkedResult || mode == .tamperedChunkedResult {
            let split = sealedGraph.count / 2
            var p0 = Data(sealedGraph.prefix(split))
            let p1 = Data(sealedGraph.dropFirst(split))
            if mode == .tamperedChunkedResult && !p0.isEmpty {
                p0[0] ^= 0xff
            }
            resultPartsData["graph.db"] = [p0, p1]
            doc["sealed_members"] = .object(["graph-state.json": .string(sealedState.base64EncodedString())])
            doc["result_parts"] = .object([
                "graph.db": .object([
                    "part_count": .int(2),
                    "bytes": .int(Int64(sealedGraph.count)),
                    "sha256": .string(TEEProtocolConstants.sha256Hex(sealedGraph)),
                ]),
            ])
        } else {
            doc["sealed_members"] = .object([
                "graph.db": .string(sealedGraph.base64EncodedString()),
                "graph-state.json": .string(sealedState.base64EncodedString()),
            ].merging(try answers.map { ["answers.bin": .string(try seal("answers.bin", $0, kGraph).base64EncodedString())] } ?? [:]) { a, _ in a })
        }
        return json(doc)
    }
}

final class FailingPendingStore: TEEKeyStore, @unchecked Sendable {
    let wrapped = InMemoryTEEKeyStore()
    func load(account: String) throws -> Data? { try wrapped.load(account: account) }
    func create(account: String, data: Data) throws -> Data { try wrapped.create(account: account, data: data) }
    func save(account: String, data: Data) throws {
        if account.hasPrefix(BrokeredJobClient.pendingAccountPrefix) { throw TEEKeyStoreError.invalidEnvelope }
        try wrapped.save(account: account, data: data)
    }
    func delete(account: String) throws { try wrapped.delete(account: account) }
}

@Suite(.serialized)
struct BrokeredJobClientTests {
    let base = URL(string: "https://teegen.test")!

    func makeClient(_ sim: BrokerSim, store: TEEKeyStore, consent: Bool = false, entitlementToken: String? = nil, reattest: Int = 6, requireRekor: Bool = true) throws -> BrokeredJobClient {
        MockBrokerURLProtocol.setHandler { try sim.handle($0) }
        // Nonce generator: first byte differs per call so '+' '/' '=' characters occur in base64 across calls.
        let counter = NSLock(); nonisolated(unsafe) var n: UInt8 = 0xfb
        return try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: base, bearerToken: "tok-secret", requireRekorInclusion: requireRekor, cobatchConsent: consent,
                                                   entitlementToken: entitlementToken, statusPollInterval: 0, statusMaxPolls: 6, reattestEveryPolls: reattest),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            nonceGenerator: { counter.lock(); defer { counter.unlock() }; n &+= 1; return Data(repeating: n, count: 32) },
            now: BrokerClientTests.clock, sleeper: { _ in }
        )
    }

    func bundles() throws -> [EncryptedInputBundle] {
        [try EncryptedInputBundle.sealPlaintext(bundleID: "chunk-0", plaintext: Data("synthetic messages A".utf8)),
         try EncryptedInputBundle.sealPlaintext(bundleID: "chunk-1", plaintext: Data("synthetic messages B".utf8))]
    }

    func run(_ sim: BrokerSim, _ client: BrokeredJobClient, store: TEEKeyStore, release: (SignedBrokerReleaseEnvelope, RekorInclusionBundle)? = nil,
             withPolicyRekor: Bool = true, stages: StageLog = StageLog()) async throws -> BrokeredJobRunResult {
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try release ?? sim.brokerRelease()
        return try await client.run(
            bundles: try bundles(), priorStateKey: nil, clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: withPolicyRekor ? rekor : nil,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true, onStageChange: { stages.add($0) }
        )
    }

    final class StageLog: @unchecked Sendable {
        private let l = NSLock(); private var s: [BrokeredStage] = []
        func add(_ x: BrokeredStage) { l.lock(); s.append(x); l.unlock() }
        var all: [BrokeredStage] { l.lock(); defer { l.unlock() }; return s }
    }

    @Test func fullBrokeredRunVerifiesEverythingAndDecryptsLocally() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        let stages = StageLog()
        let r = try await run(sim, client, store: store, stages: stages)
        #expect(r.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(r.openedArtifact.seq == 1)
        #expect(try MonotonicSeqStore(keyStore: store).state(for: client.tenantID()).lastSeq == 1)
        #expect(try client.pendingJob() == nil)
        #expect(try client.parkGrantSealer.record(grantID: r.grantID)?.state == .released)
        // Default consent is OFF: grant carries cobatch none; ciphertext only was uploaded (never plaintext).
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "none")
        #expect(sim.uploaded.count == 2)
        #expect(sim.uploaded.values.allSatisfy { !String(decoding: $0, as: UTF8.self).contains("synthetic messages") })
        #expect(sim.parkedGrantDoc?["tenant_id"]?.stringValue == (try client.tenantID()))
        let s = stages.all
        #expect(s.contains(.verifyingTrust) && s.contains(.attestingBroker) && s.contains(.parkingGrant))
        #expect(s.contains { if case .parked = $0 { return true }; return false })
        #expect(s.last == .completed)
    }

    @Test func lostParkReplyRetainsRecoverableJobAndBlocksDuplicateRun() async throws {
        let sim = BrokerSim(mode: .lostParkReply)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        let pending = try #require(try client.pendingJob())
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID) != nil)
        await #expect(throws: BrokeredJobClientError.pendingJobExists) { _ = try await self.run(sim, client, store: store) }
        #expect(sim.parkCalls == 1)
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()
        let result = try await client.resumePending(
            clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
        #expect(result.jobID == pending.jobID)
        #expect(sim.parkCalls == 2)
        #expect(sim.parkBody == sim.firstParkBody)
    }

    @Test func verifiedReplayIsNotResentOnLaterResume() async throws {
        let sim = BrokerSim(mode: .replayThenTimeout); let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        let (policy, rekor) = try sim.signedPolicy(); let (rel, relRekor) = try sim.brokerRelease()
        for _ in 0..<2 {
            await #expect(throws: BrokeredJobClientError.resultTimedOut) {
                _ = try await client.resumePending(clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
            }
            #expect(try client.pendingJob()?.pendingPark == nil)
        }
        #expect(sim.parkCalls == 2)
    }

    @Test func unknownChallengeKeepsPendingUntilCompletedResultIsVerified() async throws {
        let sim = BrokerSim(mode: .unknownThenCompleted); let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        let (policy, rekor) = try sim.signedPolicy(); let (rel, relRekor) = try sim.brokerRelease()
        await #expect(throws: BrokeredJobClientError.challengeRetryable) {
            _ = try await client.resumePending(clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
        }
        #expect(try client.pendingJob()?.pendingPark != nil)
        let result = try await client.resumePending(clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
        #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(sim.parkCalls == 2)
    }

    @Test func pendingWriteFailureNeverSendsPark() async throws {
        let sim = BrokerSim(); let store = FailingPendingStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        #expect(sim.parkCalls == 0)
    }

    @Test func replayTamperedAckFailsAndKeepsPending() async throws {
        let sim = BrokerSim(mode: .tamperedReplay); let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        let (policy, rekor) = try sim.signedPolicy(); let (rel, relRekor) = try sim.brokerRelease()
        await #expect(throws: (any Error).self) {
            _ = try await client.resumePending(clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
        }
        #expect(try client.pendingJob() != nil)
        #expect(sim.statusCalls == 1)
    }

    @Test func failedPendingJobAllowsExplicitRecovery() async throws {
        let sim = BrokerSim(mode: .lostReplyFailed); let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        let pending = try #require(try client.pendingJob())
        let (policy, rekor) = try sim.signedPolicy(); let (rel, relRekor) = try sim.brokerRelease()
        await #expect(throws: BrokeredJobClientError.grantLost(grantID: pending.grantID)) {
            _ = try await client.resumePending(clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
        }
        try client.discardLostPending()
        #expect(try client.pendingJob() == nil)
    }

    @Test func completedPendingStillVerifiesReleaseBeforeOpening() async throws {
        for mode in [BrokerSim.Mode.lostReplyCompleted, .lostReplyTamperedResult] {
            let sim = BrokerSim(mode: mode); let store = InMemoryTEEKeyStore()
            let client = try makeClient(sim, store: store)
            await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
            let (policy, rekor) = try sim.signedPolicy(); let (rel, relRekor) = try sim.brokerRelease()
            do {
                let result = try await client.resumePending(clientExportKey: TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store), signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
                #expect(mode == .lostReplyCompleted)
                #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
            } catch {
                #expect(mode == .lostReplyTamperedResult)
                #expect(try client.pendingJob() != nil)
            }
        }
    }

    @Test func expiredUndeliveredGrantCanBeDiscarded() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        sim.expireNextGrants = 3   // the first grant and both replacements, each with the broker's signed proof
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        #expect(sim.parkCalls == 3)
        let pending = try #require(try client.pendingJob())
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .lost)
        try client.discardLostPending()
        #expect(try client.pendingJob() == nil)
    }

    /// The expiry itself proves nothing here (no signature), but the broker attests as another one, so the keys are gone. The
    /// server is asked first, because the job may have finished under the old broker.
    @Test func unsignedExpiryEndsTheBuildOnlyBecauseTheBrokerIsAnotherOne() async throws {
        let sim = BrokerSim(mode: .expiredParkReboot); let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: BrokeredJobClientError.self) { _ = try await self.run(sim, client, store: store) }
        #expect(sim.statusCalls == 1 && sim.attestCalls == 2)
        let pending = try #require(try client.pendingJob())
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .lost)
        #expect(try client.discardLostPending())
    }

    @Test func concurrentClientsCannotSubmitTwoJobs() async throws {
        let sim = BrokerSim(); let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store); let other = try makeClient(sim, store: store)
        let gate = NSLock(); nonisolated(unsafe) var firstCreate = true
        MockBrokerURLProtocol.setHandler { req in
            if req.httpMethod == "POST", req.url?.path.hasSuffix("/jobs") == true {
                gate.lock(); let block = firstCreate; firstCreate = false; gate.unlock()
                if block { sim.enteredPark.signal(); sim.releasePark.wait() }
            }
            return try sim.handle(req)
        }
        let task = Task { try await self.run(sim, client, store: store) }
        await Task.detached { sim.enteredPark.wait() }.value
        let unblock = Task.detached { try? await Task.sleep(nanoseconds: 500_000_000); sim.releasePark.signal() }
        await #expect(throws: BrokeredJobClientError.pendingJobExists) { _ = try await self.run(sim, other, store: store) }
        _ = await unblock.value
        _ = try? await task.value
        #expect(sim.parkCalls == 1)
    }

    /// `409 broker_epoch_mismatch` on `/status` is the scheduler's word: it makes the app ask the broker, and only a broker that
    /// attests as another one marks the grant lost.
    @Test func brokerEpoch409OnStatusMarksGrantLostOnlyOnceTheBrokerAttestsItAndNeverReseals() async throws {
        let sim = BrokerSim(mode: .epoch409OnStatus)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: BrokeredJobClientError.resultTimedOut) { _ = try await self.run(sim, client, store: store) }
        #expect(sim.attestCalls == 2)   // asked while waiting, and still the same broker
        let g = try #require(try client.pendingJob()).grantID
        #expect(try client.parkGrantSealer.record(grantID: g)?.state == .parked)
        #expect(try client.discardLostPending() == false)

        sim.restartOnPark = (String(repeating: "0e", count: 32), nil, nil)
        sim.settleRestart()
        let stages = StageLog()
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()
        await #expect(throws: ParkGrantSealerError.brokerRebooted(grantID: g)) {
            _ = try await client.resumePending(
                clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store),
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true,
                onStageChange: { stages.add($0) })
        }
        #expect(try client.parkGrantSealer.record(grantID: g)?.state == .lost)
        #expect(stages.all.contains(.lost(grantID: g)))
        #expect(try client.pendingJob() != nil)
        #expect(sim.parkCalls == 1)
        let parkCount = sim.attestCalls
        // Resume must refuse: grant is lost, and nothing is re-sent (no new park).
        do {
            _ = try await client.resumePending(
                clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false), seqStore: MonotonicSeqStore(keyStore: store),
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor, commitSeqOnSuccess: true)
            Issue.record("expected grantLost")
        } catch let e as ParkGrantSealerError { if case .grantLost = e {} else { Issue.record("wrong \(e)") } }
        #expect(sim.attestCalls == parkCount)   // already marked lost locally; zero network calls on resume
        // Explicit user action clears the lost pending job so a NEW drop-off can start.
        try client.discardLostPending()
        #expect(try client.pendingJob() == nil)
    }

    @Test func rebootedBrokerDetectedByReattestationMarksLost() async throws {
        let sim = BrokerSim(mode: .rebootOnReattest)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store, reattest: 1)
        do { _ = try await run(sim, client, store: store); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError {
            guard case .brokerRebooted(let g) = e else { Issue.record("wrong \(e)"); return }
            #expect(try client.parkGrantSealer.record(grantID: g)?.state == .lost)
        }
    }

    @Test func tamperedWorkerJWTHashFailsClosedAndKeepsPendingForRetry() async throws {
        let sim = BrokerSim(mode: .tamperedJWTHash)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        await #expect(throws: (any Error).self) { _ = try await self.run(sim, client, store: store) }
        #expect(try MonotonicSeqStore(keyStore: store).state(for: client.tenantID()).lastSeq == 0)
        #expect(try client.pendingJob() != nil)
    }

    @Test func policyRekorRequiredAndInsecureURLRejected() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        do { _ = try await run(sim, client, store: store, withPolicyRekor: false); Issue.record("expected failure") }
        catch let e as BrokeredJobClientError { #expect(e == .rekorInclusionRequired) }
        #expect(sim.attestCalls == 0)   // trust verification fails BEFORE any network I/O
        #expect(throws: BrokeredJobClientError.insecureBaseURL) {
            _ = try BrokeredJobClient(config: BrokeredJobClientConfiguration(baseURL: URL(string: "http://example.com")!),
                                      trustAnchor: sim.trust.anchor, keyStore: store)
        }
    }

    @Test func cobatchConsentOnSingleTenantBrokerIsRefusedBeforeParking() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store, consent: true)
        do { _ = try await run(sim, client, store: store); Issue.record("expected failure") }
        catch let e as ParkGrantSealerError { #expect(e == .invalidInput("broker not opted in to shared_tee_v1")) }
        #expect(sim.parkBody.isEmpty)
    }

    @Test func consentedSharedBrokerParksSharedTeeGrant() async throws {
        let sim = BrokerSim(mode: .cobatchRelease)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store, consent: true)
        let rel = try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1")
        // Receipt in this sim is single-tenant, which is valid within a shared_tee_v1 grant (n_tenants <= max_tenants).
        let r = try await run(sim, client, store: store, release: rel)
        #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "shared_tee_v1")
        #expect(r.receipt.nTenants == 1)
    }

    @Test func chunkedResultPartsDownloadAndSHA256Verification() async throws {
        let sim = BrokerSim(mode: .chunkedResult)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        let r = try await run(sim, client, store: store)
        #expect(r.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        #expect(r.openedArtifact.members["graph-state.json"] == Data("{\"state\":1}".utf8))
        #expect(try client.pendingJob() == nil)
    }

    @Test func resultPartExpiredAfterResultEndsTheBuild() async throws {
        let sim = BrokerSim(mode: .chunkedResult)
        sim.resultPartsExpired = true
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        var thrown: (any Error)?
        do { _ = try await run(sim, client, store: store) } catch { thrown = error }
        let pending = try #require(try client.pendingJob())
        #expect(thrown as? BrokeredJobClientError == .grantLost(grantID: pending.grantID))
        #expect(sim.resultPartCalls == 1)
        #expect(pending.serverConfirmedTerminal == true)
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .lost)
        #expect(try client.discardLostPending())
    }

    @Test func tamperedChunkedResultPartRejectedAndKeepsPending() async throws {
        let sim = BrokerSim(mode: .tamperedChunkedResult)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        do {
            _ = try await run(sim, client, store: store)
            Issue.record("expected chunk SHA-256 mismatch error")
        } catch BrokeredJobClientError.invalidResponse(let step, let detail) {
            #expect(step == "result")
            #expect(detail == "result_parts.graph.db.sha256")
        }
        #expect(try MonotonicSeqStore(keyStore: store).state(for: client.tenantID()).lastSeq == 0)
        #expect(try client.pendingJob() != nil)
    }

    @Test func transient503OnStatusPollRetriesAndDeferredClearPendingWorks() async throws {
        let sim = BrokerSim(mode: .transient503ThenCompleted)
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        let (policy, pRek) = try sim.signedPolicy()
        let (rel, rRek) = try sim.brokerRelease()
        let exportKey = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "upload-000", plaintext: Data("hello".utf8))
        let res = try await client.run(
            bundles: [bundle],
            priorStateKey: nil,
            clientExportKey: exportKey,
            seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: policy,
            policyRekorBundle: pRek,
            brokerRelease: rel,
            brokerReleaseRekorBundle: rRek,
            commitSeqOnSuccess: true,
            clearPendingOnSuccess: false
        )
        #expect(sim.statusCalls == 3)
        #expect(try client.pendingJob() != nil)
        client.clearPendingJob(tenantID: try client.tenantID())
        #expect(try client.pendingJob() == nil)
        #expect(res.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
    }

    @Test func entitlementHeaderSentOnlyForDedicatedAndOmittedOnSharedTee() async throws {
        let simDedicated = BrokerSim()
        let storeDedicated = InMemoryTEEKeyStore()
        let dedicatedClient = try makeClient(simDedicated, store: storeDedicated, consent: false, entitlementToken: "  tl-pass-secret-123  ")
        let dedicatedRes = try await run(simDedicated, dedicatedClient, store: storeDedicated)
        #expect(dedicatedRes.receipt.isVerifiedSingleTenant == true)
        #expect(simDedicated.entitlementHeadersByRoute["POST jobs"] == "tl-pass-secret-123")
        #expect(simDedicated.entitlementHeadersByRoute["POST jobs/\(simDedicated.jobID)/broker-park"] == "tl-pass-secret-123")
        #expect(simDedicated.entitlementHeadersByRoute["GET jobs/\(simDedicated.jobID)/status"] == Optional<String>.none)

        let simShared = BrokerSim(mode: .cobatchRelease)
        let storeShared = InMemoryTEEKeyStore()
        let sharedClient = try makeClient(simShared, store: storeShared, consent: true, entitlementToken: "tl-pass-secret-123")
        let sharedRes = try await run(simShared, sharedClient, store: storeShared, release: try simShared.brokerRelease(cobatch: "opt_in_shared_tee_v1"))
        #expect(sharedRes.receipt.isVerifiedSingleTenant == false)
        #expect(simShared.entitlementHeadersByRoute["POST jobs"] == Optional<String>.none)
        #expect(simShared.entitlementHeadersByRoute["POST jobs/\(simShared.jobID)/broker-park"] == Optional<String>.none)
    }

    // MARK: - Collection, crash recovery, sign-in and discard

    @Test func historicalCollectionSucceedsAfterPolicyVersionBumpAndExpiry() async throws {
        // Park under policy vN -> advance clock past vN expiry AND update bundled policy to v(N+1) -> resumePending collects!
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let clockBox = NSLock()
        nonisolated(unsafe) var currentNow = Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch))
        let readNow: @Sendable () -> Date = { clockBox.withLock { currentNow } }
        let baseURL = URL(string: "https://sched.example.com")!
        let (v1Policy, v1Rekor) = try sim.signedPolicy()
        let (v1Rel, v1RelRekor) = try sim.brokerRelease()
        let originalPolicyVersion = try ReleaseTrustPolicyVerifier(trustAnchor: sim.trust.anchor, now: readNow).verify(v1Policy).policyVersion

        var jobCompleted = false
        MockBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            if path == "jobs/\(sim.jobID)/status" {
                return (200, sim.json(["status": .string(jobCompleted ? "completed" : "parked")]))
            }
            return try sim.handle(req)
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }

        let client1 = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 1),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self], now: readNow, sleeper: { _ in }
        )
        let exportKey = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        let seqStore = MonotonicSeqStore(keyStore: store)
        await #expect(throws: BrokeredJobClientError.resultTimedOut) {
            _ = try await client1.run(
                bundles: try self.bundles(), priorStateKey: nil, clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: v1Policy, policyRekorBundle: v1Rekor,
                brokerRelease: v1Rel, brokerReleaseRekorBundle: v1RelRekor,
                commitSeqOnSuccess: false, clearPendingOnSuccess: false
            )
        }

        // Advance clock by 2 days (past v1's expiry, well within 30d historical collection window),
        // and simulate app updating to next policy + broker release!
        jobCompleted = true
        clockBox.withLock { currentNow = Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch + 2 * 86_400)) }
        let nextPolicyVersion = originalPolicyVersion + 1
        let v2PolicyPayload = CanonicalJSON.encode(.object([
            "allowed_image_digests": .array([.string("sha256:" + String(repeating: "ff", count: 32))]),
            "allowed_weights_hashes": .array([.string("sha256:" + String(repeating: "ee", count: 32))]),
            "allowed_zone_prefixes": .array([.string("us-central1-")]),
            "expires_at": .int(Int64(BrokerClientTests.nowEpoch + 14 * 86_400)),
            "issued_at": .int(Int64(BrokerClientTests.nowEpoch)),
            "min_swversion": .int(250500),
            "policy_version": .int(Int64(nextPolicyVersion)),
            "project_id": .string(sim.h.project),
            "service_account": .string(sim.h.workerSA),
        ]))
        let v2Sig = try sim.trust.rootPriv.signature(for: v2PolicyPayload)
        let v2Policy = SignedReleasePolicyEnvelope(canonicalPayload: v2PolicyPayload, signatures: [.init(keyID: "root-1", signature: v2Sig)])
        let v2Rekor = try sim.h.rekorBundle(sim.trust, subjectHex: TEEProtocolConstants.sha256Hex(v2PolicyPayload))
        let v2RelPayload = sim.h.releasePayload(version: 2, minWorker: Int64(nextPolicyVersion))
        let v2Rel = try sim.h.sign(sim.trust, v2RelPayload)
        let v2RelRekor = try sim.h.rekorBundle(sim.trust, subjectHex: TEEProtocolConstants.sha256Hex(v2RelPayload))

        let client2 = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0, statusMaxPolls: 3),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self], now: readNow, sleeper: { _ in }
        )
        let res = try await client2.resumePending(
            clientExportKey: exportKey, seqStore: seqStore,
            signedPolicy: v2Policy, policyRekorBundle: v2Rekor,
            brokerRelease: v2Rel, brokerReleaseRekorBundle: v2RelRekor,
            commitSeqOnSuccess: true
        )
        #expect(res.verifiedPolicy.policyVersion == originalPolicyVersion)
        #expect(res.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
    }

    @Test func deferredSeqCommitAndCrashRecoveryIdempotentReplay() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let client = try makeClient(sim, store: store)
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()
        let exportKey = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        let seqStore = MonotonicSeqStore(keyStore: store)

        // 1. Run with commitSeqOnSuccess: false, clearPendingOnSuccess: false (simulates crash before local persist).
        let first = try await client.run(
            bundles: try bundles(), priorStateKey: nil, clientExportKey: exportKey, seqStore: seqStore,
            signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: false, clearPendingOnSuccess: false
        )
        #expect(try seqStore.state(for: client.tenantID()).lastSeq == 0)
        #expect(try client.pendingJob() != nil)

        // 2. Commit locally + save commitJournal, then simulate crash BEFORE clearPendingJob.
        try client.saveCommitJournal(
            BrokeredCommitJournal(
                jobID: first.jobID,
                seq: first.openedArtifact.seq,
                prevManifestHash: first.openedArtifact.prevManifestHash,
                manifestHash: first.openedArtifact.manifestHash
            ),
            tenantID: try client.tenantID()
        )
        try DirectJobKeyRelease.commitOpenedArtifact(first.openedArtifact, seqStore: seqStore, allowIdempotentReplay: false)
        #expect(try seqStore.state(for: client.tenantID()).lastSeq == 1)

        // 3. Resume succeeds idempotently when commitJournal matches (seq, manifestHash)!
        let resumed = try await client.resumePending(
            clientExportKey: exportKey, seqStore: seqStore,
            signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: true, clearPendingOnSuccess: true
        )
        #expect(resumed.openedArtifact.manifestHash == first.openedArtifact.manifestHash)
        #expect(try seqStore.state(for: client.tenantID()).lastSeq == 1)
        #expect(try client.pendingJob() == nil)
    }

    @Test func authRefreshDouble401NeedsSignInWrongAccountAndCancelOnDiscard() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let baseURL = URL(string: "https://sched.example.com")!
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()

        let lock = NSLock()
        nonisolated(unsafe) var refreshCount = 0
        nonisolated(unsafe) var statusMode = "parked"
        nonisolated(unsafe) var cancelCalls = 0
        nonisolated(unsafe) var lastCreateBody: [String: StrictJSONValue]? = nil

        MockBrokerURLProtocol.setHandler { req in
            let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
            if req.httpMethod == "POST" && path == "jobs" {
                lock.lock(); lastCreateBody = try? StrictJSONParser.parseObject(req.httpBody ?? Data()); lock.unlock()
            }
            if req.httpMethod == "POST" && path == "jobs/\(sim.jobID)/cancel" {
                lock.lock(); cancelCalls += 1; lock.unlock()
                return (200, Data("{\"status\":\"cancelled\"}".utf8))
            }
            if path == "jobs/\(sim.jobID)/status" {
                lock.lock(); let m = statusMode; lock.unlock()
                if m == "html404" {
                    return (404, Data("<html><body>Gateway 404</body></html>".utf8))
                }
                if m == "double401" {
                    return (401, Data("{\"detail\":\"unauthorized\"}".utf8))
                }
                if m == "wrongAccount" {
                    return (403, Data("{\"detail\":\"forbidden\"}".utf8))
                }
                if m == "cancelDisabled" {
                    return (403, Data("{\"detail\":\"cancel_disabled\"}".utf8))
                }
                return (200, sim.json(["status": .string(m)]))
            }
            return try sim.handle(req)
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }

        let client = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(
                baseURL: baseURL,
                bearerTokenProvider: { forceRefresh in
                    let c: Int = lock.withLock {
                        if forceRefresh { refreshCount += 1 }
                        return refreshCount
                    }
                    return "sched-jwt-\(c)"
                },
                statusPollInterval: 0,
                statusMaxPolls: 1
            ),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
            sleeper: { _ in }
        )
        let exportKey = try TEEClientExportKey(keyStore: store, allowSecureEnclave: false)
        let seqStore = MonotonicSeqStore(keyStore: store)
        let b = try bundles()
        await #expect(throws: BrokeredJobClientError.resultTimedOut) {
            _ = try await client.run(
                bundles: b, priorStateKey: nil, clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
        }
        // Verify the additive fields were sent on POST /jobs.
        // What is declared is what is uploaded, and nothing else.
        let expectedTotalBytes = b.reduce(0) { $0 + $1.ciphertext.count }
        #expect(lastCreateBody?["cobatch_mode"]?.stringValue == "none")
        #expect(lastCreateBody?["declared_total_bytes"]?.int64Value == Int64(expectedTotalBytes))

        // 1. HTML 404 (not JSON job_not_found) MUST NOT mark grant lost!
        lock.withLock { statusMode = "html404" }
        await #expect(throws: (any Error).self) {
            _ = try await client.resumePending(
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
        }
        let pending = try #require(try client.pendingJob())
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .parked)

        // 2. Double-401 refreshes once, enters .needsSignIn, and preserves pending job (NEVER lost)!
        lock.withLock { statusMode = "double401" }
        let stages = StageLog()
        await #expect(throws: BrokeredJobClientError.needsSignIn) {
            _ = try await client.resumePending(
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true, onStageChange: { stages.add($0) }
            )
        }
        #expect(refreshCount == 1)
        #expect(stages.all.contains(.needsSignIn))
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .parked)
        #expect(try client.pendingJob() != nil)

        // 3. 403 {"detail":"forbidden"} -> .wrongAccount (preserves pending, never lost)!
        lock.withLock { statusMode = "wrongAccount" }
        await #expect(throws: BrokeredJobClientError.wrongAccount(jobID: sim.jobID)) {
            _ = try await client.resumePending(
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
        }
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .parked)

        // 4. Active/parked pending job CANNOT be discarded locally and never invokes `/cancel`.
        let discardedWhileParked = try client.discardLostPending()
        #expect(discardedWhileParked == false)
        #expect(try client.pendingJob() != nil)
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .parked)
        #expect(cancelCalls == 0)

        // 5. 403 {"detail":"cancel_disabled"} maps to .cancelDisabled and preserves active pending (NEVER lost)!
        lock.withLock { statusMode = "cancelDisabled" }
        await #expect(throws: BrokeredJobClientError.cancelDisabled) {
            _ = try await client.resumePending(
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
        }
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .parked)
        #expect(try client.pendingJob() != nil)
        #expect(cancelCalls == 0)

        // 6. ONLY after the server confirms a terminal state (`failed`) does local clear succeed!
        lock.withLock { statusMode = "failed" }
        await #expect(throws: BrokeredJobClientError.grantLost(grantID: pending.grantID)) {
            _ = try await client.resumePending(
                clientExportKey: exportKey, seqStore: seqStore,
                signedPolicy: policy, policyRekorBundle: rekor, brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
        }
        #expect(try client.parkGrantSealer.record(grantID: pending.grantID)?.state == .lost)
        let discardedAfterTerminal = try client.discardLostPending()
        #expect(discardedAfterTerminal == true)
        #expect(try client.pendingJob() == nil)
        #expect(cancelCalls == 0)
    }

    @Test func rejectsOver64BundlesAndPreflightSendsAllocateChallengeFalse() async throws {
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let baseURL = URL(string: "https://sched.example.com")!
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()

        nonisolated(unsafe) var sawAllocateFalse = false
        MockBrokerURLProtocol.setHandler { req in
            if req.url?.path.hasSuffix("/broker/attestation") == true {
                let comps = URLComponents(url: req.url!, resolvingAgainstBaseURL: false)!
                let alloc = comps.queryItems?.first(where: { $0.name == "allocate_challenge" })?.value
                if alloc == "false" {
                    sawAllocateFalse = true
                    let nonceB64 = comps.queryItems!.first { $0.name == "client_nonce_b64" }!.value!
                    let nonce = Data(base64Encoded: nonceB64)!
                    let doc = sim.identity()
                    let jwt = try sim.h.brokerJWT(doc: doc, nonce: nonce)
                    return (200, sim.json([
                        "challenge_id": .null,
                        "identity_doc": .object(doc),
                        "oidc_jwt": .string(jwt),
                        "broker_epoch_id": .string(sim.keys.bootID),
                    ]))
                }
            }
            return try sim.handle(req)
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }

        let client = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(baseURL: baseURL, statusPollInterval: 0),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
            sleeper: { _ in }
        )
        let preflighted = try await client.preflightBroker(
            signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor
        )
        #expect(sawAllocateFalse)
        #expect(preflighted.bootID == sim.keys.bootID)

        let tooMany = try (0..<65).map { i in
            try EncryptedInputBundle.sealPlaintext(bundleID: "b-\(i)", plaintext: Data("x".utf8))
        }
        await #expect(throws: BrokeredJobClientError.bundleLimitExceeded(count: 65, limit: 64)) {
            _ = try await client.run(
                bundles: tooMany, priorStateKey: nil,
                clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                seqStore: MonotonicSeqStore(keyStore: store),
                signedPolicy: policy, policyRekorBundle: rekor,
                brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
        }
    }

    @Test func dedicatedEntitlement402And403ErrorsPropagateCleanly() async throws {
        let sim402 = BrokerSim(mode: .entitlement402OnCreate)
        let store402 = InMemoryTEEKeyStore()
        let client402 = try makeClient(sim402, store: store402, consent: false)
        do {
            _ = try await run(sim402, client402, store: store402)
            Issue.record("expected 402 error")
        } catch let BrokeredJobClientError.httpStatus(step, statusCode, bodyPreview) {
            #expect(step == "create_job")
            #expect(statusCode == 402)
            #expect(bodyPreview.contains("dedicated_entitlement_required"))
        }

        let sim403 = BrokerSim(mode: .entitlement403ExpiredOnCreate)
        let store403 = InMemoryTEEKeyStore()
        let client403 = try makeClient(sim403, store: store403, consent: false, entitlementToken: "expired-token")
        do {
            _ = try await run(sim403, client403, store: store403)
            Issue.record("expected 403 error")
        } catch let BrokeredJobClientError.httpStatus(step, statusCode, bodyPreview) {
            #expect(step == "create_job")
            #expect(statusCode == 403)
            #expect(bodyPreview.contains("dedicated_entitlement_expired"))
        }
    }

    @Test func nonEpoch409OnStatusAndTransientBearerProviderErrorsRetryCleanly() async throws {
        // A compare-and-swap 409 on GET /status and transient serviceUnavailable from
        // bearerTokenProvider during polling must retry cleanly instead of aborting!
        let sim = BrokerSim()
        let store = InMemoryTEEKeyStore()
        let baseURL = URL(string: "https://sched.example.com")!
        let (policy, rekor) = try sim.signedPolicy()
        let (rel, relRekor) = try sim.brokerRelease()
        final class InjectionState: @unchecked Sendable {
            let lock = NSLock()
            var status409Injected = false
            var bearerTransientInjected = false
            var sawStatusCalls = 0
        }
        let state = InjectionState()

        MockBrokerURLProtocol.setHandler { req in
            let path = req.url?.path ?? ""
            if req.httpMethod == "GET", path.hasSuffix("/status") {
                let inject409: Bool = state.lock.withLock {
                    state.sawStatusCalls += 1
                    if !state.status409Injected {
                        state.status409Injected = true
                        return true
                    }
                    return false
                }
                if inject409 {
                    return (409, Data(#"{"detail":"cas_conflict"}"#.utf8))
                }
            }
            return try sim.handle(req)
        }
        defer { MockBrokerURLProtocol.setHandler(nil) }

        let client = try BrokeredJobClient(
            config: BrokeredJobClientConfiguration(
                baseURL: baseURL,
                bearerTokenProvider: { _ in
                    let shouldThrow: Bool = state.lock.withLock {
                        if state.sawStatusCalls >= 1 && !state.bearerTransientInjected {
                            state.bearerTransientInjected = true
                            return true
                        }
                        return false
                    }
                    if shouldThrow {
                        throw BrokeredJobClientError.serviceUnavailable("transient_tee_token_503")
                    }
                    return "mock-sched-jwt"
                },
                statusPollInterval: 0
            ),
            trustAnchor: sim.trust.anchor, keyStore: store,
            jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
            protocolClasses: [MockBrokerURLProtocol.self],
            now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
            sleeper: { _ in }
        )
        let bundle = try EncryptedInputBundle.sealPlaintext(bundleID: "b-0", plaintext: Data("hi".utf8))
        let result = try await client.run(
            bundles: [bundle], priorStateKey: nil,
            clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
            seqStore: MonotonicSeqStore(keyStore: store),
            signedPolicy: policy, policyRekorBundle: rekor,
            brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
            commitSeqOnSuccess: true
        )
        #expect(result.openedArtifact.seq == 1)
        #expect(state.lock.withLock { state.status409Injected && state.bearerTransientInjected })
    }

    @Test func sharedModeDisabledAutomaticallyFallsBackToSoloOnce() async throws {
        // Case A: 403 {"detail":"shared_mode_disabled"} on POST /jobs -> retries ONCE in solo mode (`cobatch_mode="none"`, max_tenants=1).
        do {
            let sim = BrokerSim(mode: .cobatchRelease)
            let store = InMemoryTEEKeyStore()
            let (policy, rekor) = try sim.signedPolicy()
            let (rel, relRekor) = try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1")
            let lock = NSLock()
            nonisolated(unsafe) var createModes: [String] = []
            MockBrokerURLProtocol.setHandler { req in
                let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                if req.httpMethod == "POST" && path == "jobs" {
                    let body = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                    let mode = body["cobatch_mode"]?.stringValue ?? ""
                    lock.withLock { createModes.append(mode) }
                    if mode == "shared_tee_v1" {
                        return (403, Data(#"{"detail":"shared_mode_disabled"}"#.utf8))
                    }
                }
                return try sim.handle(req)
            }
            defer { MockBrokerURLProtocol.setHandler(nil) }

            let client = try BrokeredJobClient(
                config: BrokeredJobClientConfiguration(
                    baseURL: URL(string: "https://sched.example.com")!,
                    cobatchConsent: true,
                    cobatchMaxTenants: 4,
                    statusPollInterval: 0
                ),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self],
                now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
                sleeper: { _ in }
            )
            let result = try await client.run(
                bundles: try bundles(), priorStateKey: nil,
                clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                seqStore: MonotonicSeqStore(keyStore: store),
                signedPolicy: policy, policyRekorBundle: rekor,
                brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
            #expect(createModes == ["shared_tee_v1", "none"])
            #expect(result.receipt.cobatchMode == "none")
            #expect(result.receipt.isVerifiedSingleTenant)
            #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "none")
            #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["max_tenants"]?.int64Value == 1)
            #expect(result.openedArtifact.members["graph.db"] == Data("synthetic-graph-db".utf8))
        }

        // Case B1: 403 {"detail":"shared_mode_disabled"} on POST /broker-park + server confirms terminal (404 job_not_found)
        // -> clears un-parked pending & retries ONCE solo.
        do {
            let sim = BrokerSim(mode: .cobatchRelease)
            let store = InMemoryTEEKeyStore()
            let (policy, rekor) = try sim.signedPolicy()
            let (rel, relRekor) = try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1")
            let lock = NSLock()
            nonisolated(unsafe) var createModes: [String] = []
            nonisolated(unsafe) var rejectedFirstPark = false
            nonisolated(unsafe) var confirmedTerminalStatus = false
            MockBrokerURLProtocol.setHandler { req in
                let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                if req.httpMethod == "POST" && path == "jobs" {
                    let body = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                    let mode = body["cobatch_mode"]?.stringValue ?? ""
                    lock.withLock { createModes.append(mode) }
                }
                if req.httpMethod == "POST" && path.hasSuffix("/broker-park") {
                    let shouldReject: Bool = lock.withLock {
                        if !rejectedFirstPark {
                            rejectedFirstPark = true
                            return true
                        }
                        return false
                    }
                    if shouldReject {
                        return (403, Data(#"{"detail":"shared_mode_disabled"}"#.utf8))
                    }
                }
                if req.httpMethod == "GET" && path.hasSuffix("/status") {
                    let return404: Bool = lock.withLock {
                        if rejectedFirstPark && !confirmedTerminalStatus {
                            confirmedTerminalStatus = true
                            return true
                        }
                        return false
                    }
                    if return404 {
                        return (404, Data(#"{"detail":"job_not_found"}"#.utf8))
                    }
                }
                return try sim.handle(req)
            }
            defer { MockBrokerURLProtocol.setHandler(nil) }

            let client = try BrokeredJobClient(
                config: BrokeredJobClientConfiguration(
                    baseURL: URL(string: "https://sched.example.com")!,
                    cobatchConsent: true,
                    cobatchMaxTenants: 4,
                    statusPollInterval: 0
                ),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self],
                now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
                sleeper: { _ in }
            )
            let result = try await client.run(
                bundles: try bundles(), priorStateKey: nil,
                clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                seqStore: MonotonicSeqStore(keyStore: store),
                signedPolicy: policy, policyRekorBundle: rekor,
                brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                commitSeqOnSuccess: true
            )
            #expect(createModes == ["shared_tee_v1", "none"])
            #expect(rejectedFirstPark && confirmedTerminalStatus)
            #expect(result.receipt.cobatchMode == "none")
            #expect(result.receipt.isVerifiedSingleTenant)
            #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["mode"]?.stringValue == "none")
            #expect(sim.parkedGrantDoc?["cobatch"]?.objectValue?["max_tenants"]?.int64Value == 1)
            #expect(try client.pendingJob() == nil)
        }

        // Case B2: 403 {"detail":"shared_mode_disabled"} on POST /broker-park while server STILL reports job live (`queued`)
        // -> NEVER duplicates job or clears local pending!
        do {
            let sim = BrokerSim(mode: .cobatchRelease)
            let store = InMemoryTEEKeyStore()
            let (policy, rekor) = try sim.signedPolicy()
            let (rel, relRekor) = try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1")
            let lock = NSLock()
            nonisolated(unsafe) var createModes: [String] = []
            MockBrokerURLProtocol.setHandler { req in
                let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                if req.httpMethod == "POST" && path == "jobs" {
                    let body = try StrictJSONParser.parseObject(req.httpBody ?? Data())
                    let mode = body["cobatch_mode"]?.stringValue ?? ""
                    lock.withLock { createModes.append(mode) }
                }
                if req.httpMethod == "POST" && path.hasSuffix("/broker-park") {
                    return (403, Data(#"{"detail":"shared_mode_disabled"}"#.utf8))
                }
                if req.httpMethod == "GET" && path.hasSuffix("/status") {
                    return (200, sim.json(["status": .string("queued")]))
                }
                return try sim.handle(req)
            }
            defer { MockBrokerURLProtocol.setHandler(nil) }

            let client = try BrokeredJobClient(
                config: BrokeredJobClientConfiguration(
                    baseURL: URL(string: "https://sched.example.com")!,
                    cobatchConsent: true,
                    cobatchMaxTenants: 4,
                    statusPollInterval: 0
                ),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self],
                now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
                sleeper: { _ in }
            )
            await #expect(throws: BrokeredJobClientError.sharedModeDisabled) {
                _ = try await client.run(
                    bundles: try bundles(), priorStateKey: nil,
                    clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                    seqStore: MonotonicSeqStore(keyStore: store),
                    signedPolicy: policy, policyRekorBundle: rekor,
                    brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                    commitSeqOnSuccess: true
                )
            }
            #expect(createModes == ["shared_tee_v1"])
            let keptPending = try #require(try client.pendingJob())
            #expect(keptPending.serverConfirmedTerminal != true)
            // Even if the local grant record were marked `.lost` without server confirmation, discardLostPending MUST refuse!
            try client.parkGrantSealer.markLost(grantID: keptPending.grantID)
            #expect(try client.discardLostPending() == false)
            #expect(try client.pendingJob() != nil)
        }

        // Case C: persistent 403 shared_mode_disabled stops after ONE solo fallback (never loops) and solo-only never retries.
        do {
            let sim = BrokerSim(mode: .cobatchRelease)
            let store = InMemoryTEEKeyStore()
            let (policy, rekor) = try sim.signedPolicy()
            let (rel, relRekor) = try sim.brokerRelease(cobatch: "opt_in_shared_tee_v1")
            let lock = NSLock()
            nonisolated(unsafe) var createCount = 0
            MockBrokerURLProtocol.setHandler { req in
                let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                if req.httpMethod == "POST" && path == "jobs" {
                    lock.withLock { createCount += 1 }
                    return (403, Data(#"{"detail":"shared_mode_disabled"}"#.utf8))
                }
                return try sim.handle(req)
            }
            defer { MockBrokerURLProtocol.setHandler(nil) }

            let sharedClient = try BrokeredJobClient(
                config: BrokeredJobClientConfiguration(
                    baseURL: URL(string: "https://sched.example.com")!,
                    cobatchConsent: true, cobatchMaxTenants: 4, statusPollInterval: 0
                ),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self],
                now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
                sleeper: { _ in }
            )
            await #expect(throws: BrokeredJobClientError.sharedModeDisabled) {
                _ = try await sharedClient.run(
                    bundles: try bundles(), priorStateKey: nil,
                    clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                    seqStore: MonotonicSeqStore(keyStore: store),
                    signedPolicy: policy, policyRekorBundle: rekor,
                    brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                    commitSeqOnSuccess: true
                )
            }
            #expect(createCount == 2)

            lock.withLock { createCount = 0 }
            let soloClient = try BrokeredJobClient(
                config: BrokeredJobClientConfiguration(
                    baseURL: URL(string: "https://sched.example.com")!,
                    cobatchConsent: false, cobatchMaxTenants: 1, statusPollInterval: 0
                ),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self],
                now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
                sleeper: { _ in }
            )
            await #expect(throws: BrokeredJobClientError.sharedModeDisabled) {
                _ = try await soloClient.run(
                    bundles: try bundles(), priorStateKey: nil,
                    clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                    seqStore: MonotonicSeqStore(keyStore: store),
                    signedPolicy: policy, policyRekorBundle: rekor,
                    brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                    commitSeqOnSuccess: true
                )
            }
            #expect(createCount == 1)
        }
    }

    @Test func rateLimit429AndServiceUnavailable503ClassifyDistinctlyAndNeverMarkLost() async throws {
        let cases: [(Int, String, BrokeredJobClientError)] = [
            (429, #"{"detail":"daily_build_limit"}"#, .dailyLimitReached),
            (429, #"{"detail":"daily_job_limit_reached"}"#, .dailyLimitReached),
            (429, #"{"detail":"queue_full"}"#, .queueFull),
            (503, #"{"detail":"queue_full"}"#, .queueFull),
            (503, #"{"detail":"broker_restarting"}"#, .serviceUnavailable("broker_restarting")),
            (409, #"{"detail":"active_job_limit_reached","active_job_id":"job-active-7"}"#, .activeJobLimitReached(activeJobID: "job-active-7")),
            (403, #"{"detail":"cancel_disabled"}"#, .cancelDisabled),
        ]
        for (statusCode, body, expected) in cases {
            let sim = BrokerSim()
            let store = InMemoryTEEKeyStore()
            let (policy, rekor) = try sim.signedPolicy()
            let (rel, relRekor) = try sim.brokerRelease()
            MockBrokerURLProtocol.setHandler { req in
                let path = req.url!.path.replacingOccurrences(of: "/v1/teegen/", with: "")
                if req.httpMethod == "POST" && path == "jobs" {
                    return (statusCode, Data(body.utf8))
                }
                return try sim.handle(req)
            }
            defer { MockBrokerURLProtocol.setHandler(nil) }

            let client = try BrokeredJobClient(
                config: BrokeredJobClientConfiguration(baseURL: URL(string: "https://sched.example.com")!, statusPollInterval: 0),
                trustAnchor: sim.trust.anchor, keyStore: store,
                jwksProvider: ThreadlineTEECoreTests.StubJWKS(data: ThreadlineTEECoreTests.testRSAKeyPair.jwks),
                protocolClasses: [MockBrokerURLProtocol.self],
                now: { Date(timeIntervalSince1970: TimeInterval(BrokerClientTests.nowEpoch)) },
                sleeper: { _ in }
            )
            let stages = StageLog()
            await #expect(throws: expected) {
                _ = try await client.run(
                    bundles: try bundles(), priorStateKey: nil,
                    clientExportKey: try TEEClientExportKey(keyStore: store, allowSecureEnclave: false),
                    seqStore: MonotonicSeqStore(keyStore: store),
                    signedPolicy: policy, policyRekorBundle: rekor,
                    brokerRelease: rel, brokerReleaseRekorBundle: relRekor,
                    commitSeqOnSuccess: true,
                    onStageChange: { stages.add($0) }
                )
            }
            let sawLost = stages.all.contains { if case .lost = $0 { return true }; return false }
            #expect(!sawLost)
        }
    }
}
