// CoreBridgeTests.swift — every entrypoint and operation of tl_ffi.h, called for real in libtl_ffi.a.
import CThreadlineFFI
import CryptoKit
import Foundation
import Testing

@testable import ThreadlineTCBClient

/// Every suite of this package, one test at a time: the core's tables of nonces and streams belong to the process, and one
/// test here fills them.
@Suite(.serialized) enum TCBClientTests {}

extension TCBClientTests { @Suite struct CoreBridgeTests {
    let oneMiB = 1_048_576

    // MARK: Trust

    @Test func trustBundleVerifiesUnderThePinnedRootsOnly() throws {
        let world = try TestWorld()
        let documents = try world.documents()
        let trust = try world.bridge(documents).verifyTrustBundle(floor: TLTrustFloor(), now: now)
        #expect(trust.policyVersion == 5 && trust.brokerReleaseVersion == 2)
        #expect(trust.policySha256 == world.policySHA256)
        #expect(trust.policyRekorIndex == 0 && trust.brokerRekorIndex == 0)

        let wrongPin = try world.bridge(documents, pin: String(repeating: "00", count: 32))
        #expect(throws: TLCoreError.trust) {
            try wrongPin.verifyTrustBundle(floor: TLTrustFloor(), now: now)
        }
        for pin in ["", "00", world.rootsSHA256.uppercased(), world.rootsSHA256 + "0"] {
            #expect(throws: TLCoreError.invalidArgument) { try world.bridge(documents, pin: pin) }
        }
    }

    @Test func trustBundleRefusesOldReleasesExpiryAndProofsOfOtherDocuments() throws {
        let world = try TestWorld()
        let good = try world.documents()
        func refuse(_ documents: TLTrustDocuments, _ floor: TLTrustFloor = TLTrustFloor(), at time: Int64 = now) {
            #expect(throws: TLCoreError.trust) {
                try world.bridge(documents).verifyTrustBundle(floor: floor, now: time)
            }
        }
        refuse(good, TLTrustFloor(minPolicyVersion: 6))
        refuse(good, TLTrustFloor(minBrokerReleaseVersion: 3))
        refuse(good, at: now + 41 * 86_400)
        // Each proof is genuine, but for the other release.
        var swapped = good
        (swapped.policyRekor, swapped.brokerRekor) = (good.brokerRekor, good.policyRekor)
        refuse(swapped)
        // A proof from a log the roots do not name.
        var foreign = good
        foreign.policyRekor = try TestWorld().documents().policyRekor
        refuse(foreign)
        // A proof whose sibling hash was changed.
        var broken = good
        var proof = try J(parsing: good.policyRekor)
        proof["inclusion_proof_hashes_b64"] = .list([.b64(Data(repeating: 0, count: 32))])
        broken.policyRekor = proof.data
        refuse(broken)
    }

    // MARK: Nonce and grant

    @Test func grantSealsToTheAttestedBrokerAndSpendsTheNonce() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        #expect(isLowercaseHex64(nonce.nonceHex))
        let evidence = try job.broker.evidence(for: nonce)
        let grant = try job.seal(nonce: nonce, evidence: evidence)

        let opened = try job.broker.open(grant)
        #expect(opened.bundleKeys == ["bundle-1": job.bundle.memberKey.withUnsafeBytes { Data($0) }])
        #expect(opened.clientExportKey == job.clientKey.publicKey && opened.maxInstances == 2)
        #expect(opened.inputManifestSha256 == job.terms.inputManifestSha256)
        #expect(opened.images == [workerImage] && opened.weights == [weights])
        #expect(grant.job.brokerBootID == bootID)  // from the broker's own evidence: the caller names none
        #expect(grant.job.brokerSignPublicKey == job.broker.signing.publicKey.rawRepresentation)
        #expect(grant.job.brokerImageDigest == brokerImage)  // from its token
        #expect(grant.job.approvedWorkerPolicySha256 == job.world.policySHA256)  // from the verified documents
        #expect(grant.job.terms == job.terms && grant.job.parkedAt == now)
        let stored = try JSONEncoder().encode(grant.job)
        #expect(try JSONDecoder().decode(TLParkedJob.self, from: stored) == grant.job)

        #expect(throws: TLCoreError.nonce) { try job.seal(nonce: nonce, evidence: evidence) }
        // The broker answered the first nonce, so its evidence does not fit another.
        let other = try TLCoreBridge.beginNonce(now: now)
        #expect(throws: TLCoreError.attestation) { try job.seal(nonce: other, evidence: evidence) }
        #expect(throws: TLCoreError.nonce) { try TLCoreBridge.beginNonce(now: .max) }
    }

    /// S1: what this Mac knows to be revoked gets no keys, and the refusal costs nothing.
    @Test func aRevokedBrokerWorkerImageOrWeightsGetNoGrantAndLeaveTheNonce() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        let evidence = try job.broker.evidence(for: nonce)
        for floor in [
            TLTrustFloor(revokedImageDigests: [digest("ee"), brokerImage]),
            TLTrustFloor(revokedImageDigests: [workerImage]), TLTrustFloor(revokedWeightsHashes: [weights]),
            TLTrustFloor(revokedWeightsHashes: [String(weights.dropFirst("sha256:".count))]),
        ] {
            #expect(throws: TLCoreError.revoked) { try job.seal(nonce: nonce, evidence: evidence, floor: floor) }
        }
        let unrelated = TLTrustFloor(revokedImageDigests: [digest("ee")], revokedWeightsHashes: [digest("ee")])
        _ = try job.seal(nonce: nonce, evidence: evidence, floor: unrelated)  // the same nonce still works
    }

    /// Fields that a relay adds to the broker's answer must not become fields of the request.
    @Test func aMalformedAttestAnswerNeverReachesTheRequest() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        let good = try job.broker.evidence(for: nonce)
        let malformed = [
            Data(), Data([4]), Data([3]) + good.dropFirst(), good.dropLast(), good + Data([0]),
            good + W.bytes(Data(repeating: 9, count: 32)).data, Data([4, 0xff, 0xff, 0xff, 0xff]),
            wire([.bytes(Data([0xff, 0xfe])), .bytes(Data())]), Data("{}".utf8),
        ]
        for answer in malformed {
            #expect(throws: TLCoreError.malformedAnswer) { try job.seal(nonce: nonce, evidence: answer) }
        }
        _ = try job.seal(nonce: nonce, evidence: good)
    }

    @Test func aKeyOfTheWrongSizeIsRefusedBeforeTheNonceIsSpent() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        let evidence = try job.broker.evidence(for: nonce)
        for size in [0, 31, 33] {
            let keys = ["bundle-1": SecretBytes(zeroed: size)]
            #expect(throws: TLCoreError.invalidArgument) {
                try job.seal(nonce: nonce, evidence: evidence, bundleKeys: keys)
            }
        }
        _ = try job.seal(nonce: nonce, evidence: evidence)
    }

    /// The worker opens its input by this manifest with these keys. A mix-up must show before the job is parked.
    @Test func theInputManifestMustBeTheOneInTheTermsAndNameExactlyTheKeys() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        let evidence = try job.broker.evidence(for: nonce)
        let key = job.bundle.memberKey
        func refuse(
            _ what: String, terms: TLJobTerms? = nil, manifest: Data? = nil, keys: [String: SecretBytes]? = nil
        ) {
            #expect(throws: TLCoreError.invalidArgument, "\(what)") {
                try job.seal(nonce: nonce, evidence: evidence, terms: terms, manifest: manifest, bundleKeys: keys)
            }
        }
        /// Terms that commit to `manifest`, whatever it is.
        func terms(for manifest: Data) -> TLJobTerms {
            var terms = job.terms
            terms.inputManifestSha256 = hex(sha256(manifest))
            return terms
        }
        let (other, _) = try TLSealedBundle.inputManifest(["bundle-2": job.bundle.meta])
        refuse("another manifest than the terms name", manifest: other)
        refuse("another hash", terms: terms(for: other))
        refuse("another bundle", terms: terms(for: other), manifest: other)
        refuse("another name", keys: ["bundle-2": key])
        refuse("another key", keys: ["bundle-1": SecretBytes(copying: TestJob.randomKey())])
        refuse("one key too many", keys: ["bundle-1": key, "bundle-2": key])
        refuse("no key", keys: [:])
        let meta: [W] = [
            .text(job.bundle.meta.ciphertextSha256), .text(job.bundle.meta.keySha256),
            .int(Int64(job.bundle.meta.chunkCount)), .int(Int64(job.bundle.meta.totalCiphertextBytes)),
        ]
        #expect(job.inputManifest == wire([.map(["bundle-1": meta])]))
        let entry = W.text("bundle-1").data + W.join(meta)
        let twice = Data([4, 0, 0, 0, 2]) + entry + entry
        for manifest in [Data(), Data([4]), job.inputManifest.dropLast(), job.inputManifest + [0], twice] {
            refuse("malformed", terms: terms(for: manifest), manifest: manifest)
        }
        refuse("one bundle named twice", terms: terms(for: twice), manifest: twice, keys: ["bundle-1": key, "b": key])
        _ = try job.seal(nonce: nonce, evidence: evidence)  // the same nonce still works
    }

    /// FFI-05: Rust gets only the hash of this manifest here, so one that no worker can use was sealed and paid for.
    @Test func aManifestThatTheWorkerWouldRefuseIsRefusedBeforeAnythingIsSealed() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        let evidence = try job.broker.evidence(for: nonce)
        let key = job.bundle.memberKey
        let good = job.bundle.meta
        func seal(_ entries: [(String, TLMemberMeta)]) throws {
            let count = withUnsafeBytes(of: UInt32(entries.count).bigEndian) { Data($0) }
            let manifest = entries.reduce(Data([4]) + count) {
                $0 + W.join([
                    .text($1.0), .text($1.1.ciphertextSha256), .text($1.1.keySha256), .int(Int64(bitPattern: $1.1.chunkCount)),
                    .int(Int64(bitPattern: $1.1.totalCiphertextBytes)),
                ])
            }
            var terms = job.terms
            terms.inputManifestSha256 = hex(sha256(manifest))
            // The keys always fit, so it is the manifest that is refused.
            let keys = Dictionary(entries.map { ($0.0, key) }, uniquingKeysWith: { first, _ in first })
            _ = try job.seal(nonce: nonce, evidence: evidence, terms: terms, manifest: manifest, bundleKeys: keys)
        }
        func refuse(_ what: String, _ entries: [(String, TLMemberMeta)]) {
            #expect(throws: TLCoreError.invalidArgument, "\(what)") { try seal(entries) }
        }
        func meta(chunks: UInt64, bytes: UInt64, sha256: String? = nil) -> TLMemberMeta {
            TLMemberMeta(
                ciphertextSha256: sha256 ?? good.ciphertextSha256, keySha256: good.keySha256, chunkCount: chunks, totalCiphertextBytes: bytes)
        }
        let many = (0...128).map { (String(format: "b%03d", $0), good) }
        refuse("no bundle", [])
        refuse("129 bundles", many)
        refuse("not in order", [("b", good), ("a", good)])
        refuse("in the order of a dictionary that ignores case", [("a", good), ("B", good)])
        refuse("one bundle twice", [("a", good), ("a", good)])
        for name in ["", ".", "..", ".a", "../a", "a/b", "a b", "a\n", "a\0", "é", String(repeating: "a", count: 129)] {
            refuse("the name \(name.debugDescription)", [(name, good)])
        }
        refuse("no chunk", [("a", meta(chunks: 0, bytes: 16))])
        refuse("less than one tag", [("a", meta(chunks: 1, bytes: 15))])
        refuse("less than two tags", [("a", meta(chunks: 2, bytes: 31))])
        refuse("tags beyond any number", [("a", meta(chunks: 1 << 60, bytes: .max))])
        refuse("more chunks than any number", [("a", meta(chunks: .max, bytes: .max))])
        for hash in ["", String(repeating: "AA", count: 32), String(repeating: "a", count: 63)] {
            refuse("the hash \(hash)", [("a", meta(chunks: 1, bytes: 16, sha256: hash))])
        }

        // None of that spent the nonce. What is just within the bounds passes, as it does in Rust.
        let edge = [("-", meta(chunks: 2, bytes: 32)), ("A.b_c-9", good), (String(repeating: "z", count: 128), meta(chunks: 1, bytes: 16))]
        let written = try TLSealedBundle.inputManifest(Dictionary(uniqueKeysWithValues: edge)).manifest
        #expect(written.prefix(5) == Data([4, 0, 0, 0, 3]))
        try seal(edge)
        let next = try TLCoreBridge.beginNonce(now: now)
        let keys = Dictionary(uniqueKeysWithValues: many.dropLast().map { ($0.0, key) })
        let (manifest, hash) = try TLSealedBundle.inputManifest(Dictionary(uniqueKeysWithValues: Array(many.dropLast())))
        var terms = job.terms
        terms.inputManifestSha256 = hash
        _ = try job.seal(nonce: next, evidence: job.broker.evidence(for: next), terms: terms, manifest: manifest, bundleKeys: keys)
    }

    /// FFI-03: a broker that was away for 256 tries locked this Mac out of new jobs for a quarter of an hour.
    @Test func aNonceThatIsGivenBackTakesNoPlace() throws {
        for _ in 0..<300 { try TLCoreBridge.dropNonce(TLCoreBridge.beginNonce(now: now)) }
        let job = try TestJob()
        let (dropped, kept) = (try TLCoreBridge.beginNonce(now: now), try TLCoreBridge.beginNonce(now: now))
        let (first, second) = (try job.broker.evidence(for: dropped), try job.broker.evidence(for: kept))
        for _ in 0..<2 { try TLCoreBridge.dropNonce(dropped) }  // again is harmless
        #expect(throws: TLCoreError.nonce) { try job.seal(nonce: dropped, evidence: first) }
        _ = try job.seal(nonce: kept, evidence: second)
        try TLCoreBridge.dropNonce(kept)  // and so is one that is spent
    }

    /// FFI-02: the clock of this Mac is set back a little between park and collection.
    @Test func aResultCanBeCollectedAfterTheClockWentBackALittle() throws {
        let job = try TestJob()
        let grant = try job.park()
        let (documents, _) = try job.run(grant, output: [Data("x".utf8)])
        for back in [1, 60] as [Int64] { _ = try job.collect(documents, grant.job, at: now - back) }
        #expect(throws: TLCoreError.attestation) { try job.collect(documents, grant.job, at: now - 61) }
    }

    @Test func aGrantThatRustRefusesLeavesTheNonce() throws {
        let job = try TestJob()
        let nonce = try TLCoreBridge.beginNonce(now: now)
        let evidence = try job.broker.evidence(for: nonce)
        let changes: [(inout TLJobTerms) -> Void] = [
            { $0.allowedImageDigests = Array(repeating: workerImage, count: 65) },
            { $0.allowedWeightsHashes = Array(repeating: weights, count: 65) }, { $0.notAfter = now + 3601 },
        ]
        for change in changes {
            var terms = job.terms
            change(&terms)
            #expect(throws: TLCoreError.crypto) { try job.seal(nonce: nonce, evidence: evidence, terms: terms) }
        }
        _ = try job.seal(nonce: nonce, evidence: evidence)
        #expect(throws: TLCoreError.nonce) { try job.seal(nonce: nonce, evidence: evidence) }
    }

    // MARK: Cancel and acknowledgements

    @Test func aCancelIsSignedForThisGrantOnly() throws {
        let job = try TestJob()
        let grant = try job.park()
        let seed = SecretBytes(copying: job.tenantSeed)
        let tenant = try Curve25519.Signing.PrivateKey(rawRepresentation: job.tenantSeed).publicKey
        let signature = try TLCoreBridge.signCancel(for: grant.job, tenantSeed: seed)
        func message(_ digest: String) -> Data {
            signingInput("tl.cancel/v4", aad("tl.cancel/v4", "job-1", job.tenantID, bootID, digest))
        }
        #expect(signature.count == 64 && tenant.isValidSignature(signature, for: message(grant.job.grantDigest)))
        // The same job id parked again is another grant.
        let nonce = try TLCoreBridge.beginNonce(now: now)
        var terms = job.terms
        terms.notAfter -= 1
        let again = try job.seal(nonce: nonce, evidence: job.broker.evidence(for: nonce), terms: terms)
        #expect(again.job.grantDigest != grant.job.grantDigest)
        #expect(!tenant.isValidSignature(signature, for: message(again.job.grantDigest)))

        var body = try WireReader(try TLCoreBridge.cancelRequest(for: grant.job, tenantSeed: seed))
        #expect(body.text() == "job-1")
        #expect(tenant.isValidSignature(body.bytes(), for: message(grant.job.grantDigest)) && body.isAtEnd)

        #expect(throws: TLCoreError.crypto) {
            try TLCoreBridge.signCancel(for: grant.job, tenantSeed: SecretBytes(copying: TestJob.randomKey()))
        }
        #expect(throws: TLCoreError.invalidArgument) {
            try TLCoreBridge.signCancel(for: grant.job, tenantSeed: SecretBytes(zeroed: 31))
        }
    }

    @Test func aBrokersAnswerCountsOnlyForTheGrantItSigned() throws {
        let job = try TestJob()
        let parked = try job.park().job
        let (park, cancel) = (try job.broker.parkAck(parked), try job.broker.cancelAck(parked))
        let asParked = try TLCoreBridge.verifyParkAck(park, for: parked)
        #expect(asParked == TLBrokerAck(status: "parked", instancesServed: 0, maxInstances: 0))
        let asCancelled = try TLCoreBridge.verifyCancelAck(cancel, for: parked)
        #expect(asCancelled == TLBrokerAck(status: "cancelled", instancesServed: 1, maxInstances: 2))

        func refuse(_ park: Data, _ cancel: Data, _ job: TLParkedJob) {
            #expect(throws: TLCoreError.crypto) { try TLCoreBridge.verifyParkAck(park, for: job) }
            #expect(throws: TLCoreError.crypto) { try TLCoreBridge.verifyCancelAck(cancel, for: job) }
        }
        refuse(cancel, park, parked)  // each is not the other
        refuse(Data(), Data(), parked)
        refuse(park.dropLast(), cancel.dropLast(), parked)
        let changes: [(inout TLParkedJob) -> Void] = [
            { $0.grantDigest = String(repeating: "56", count: 32) }, { $0.brokerBootID = String(repeating: "0c", count: 32) },
            { $0.terms.jobID = "job-2" }, { $0.terms.grantID = "grant-2" },
            { $0.brokerSignPublicKey = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation },
        ]
        for change in changes {
            var other = parked
            change(&other)
            refuse(park, cancel, other)
        }
        // A changed count, and counts that the broker signed but that cannot be.
        var tampered = cancel
        tampered[cancel.count - 64 - 6] ^= 2
        refuse(park.dropLast(), tampered, parked)
        for (served, max) in [("3", "2"), ("0", "0"), ("01", "2"), ("", "2")] {
            refuse(Data(), try job.broker.cancelAck(parked, served: served, of: max), parked)
        }
    }

    @Test func grantMayNotExceedTheSignedPolicy() throws {
        let job = try TestJob()
        let changes: [(inout TLJobTerms) -> Void] = [
            { $0.notAfter = now + 3601 }, { $0.allowedImageDigests = [digest("ee")] },
            { $0.allowedWeightsHashes = [digest("ee")] },
            { $0.tenantID = String(repeating: "0c", count: 32) },
        ]
        for change in changes {
            var terms = job.terms
            change(&terms)
            let nonce = try TLCoreBridge.beginNonce(now: now)
            let evidence = try job.broker.evidence(for: nonce)
            #expect(throws: TLCoreError.crypto) {
                try job.seal(nonce: nonce, evidence: evidence, terms: terms)
            }
        }
    }

    // MARK: A whole job

    /// The C ABI's sealer writes input bundles and its opener reads results, under different AADs, so the
    /// round trip goes through the worker, which opens the one and seals the other.
    @Test(arguments: [[], [5], [1_048_576], [1_048_576, 7]] as [[Int]])
    func jobRoundTripsFromSealerToOpener(sizes: [Int]) throws {
        let input = sizes.reduce(into: Data()) { $0 += Data(repeating: UInt8($1 % 251), count: $1) }
        let job = try TestJob(input: input)
        #expect(job.bundle.meta.chunkCount == UInt64(input.count / oneMiB + 1))
        #expect(job.bundle.meta.totalCiphertextBytes == UInt64(job.inputCiphertext.count))
        #expect(job.bundle.meta.ciphertextSha256 == hex(sha256(job.inputCiphertext)))

        let grant = try job.park()
        let output = [Data(repeating: 1, count: oneMiB), Data(repeating: 2, count: oneMiB), input.suffix(9), Data()]
            .filter { !$0.isEmpty } + [Data()]
        let (documents, ciphertext) = try job.run(grant, output: output, pad: false)
        let result = try job.collect(documents, grant.job)
        #expect(result.imageDigest == workerImage && result.weightsHash == weights)
        #expect(result.runtimeManifestHash == runtimeHash && result.instanceId == instance && result.job == grant.job)
        #expect(result.manifestSha256Hex == hex(sha256(documents.manifest)))
        #expect(result.members.keys.sorted() == [TestJob.member] && result.memberKeys[TestJob.member]?.count == 32)

        // By hand, down to the empty last chunk, which is TL_OK with no bytes.
        let opener = try TLOpener(result, member: TestJob.member)
        for (sealed, plain) in zip(ciphertext, output) { #expect(try opener.openChunk(sealed) == plain) }
        try opener.finish()
        #expect(throws: TLCoreError.closed) { try opener.finish() }
    }

    @Test func openerReturnsAWholeMemberOnlyWhenAllOfItIsThere() throws {
        let job = try TestJob()
        let grant = try job.park()
        let output = [Data(repeating: 7, count: oneMiB), Data("the end".utf8)]
        let (documents, chunks) = try job.run(grant, output: output, pad: false)
        let result = try job.collect(documents, grant.job)
        func open(_ ciphertext: Data) throws -> Data {
            try TLOpener(result, member: TestJob.member).open(ciphertext)
        }
        #expect(try open(chunks[0] + chunks[1]) == output[0] + output[1])
        // #523, CARB-06: the room for all of it is taken at once, so no outgrown copy stays behind.
        #expect(TLOpener.plaintextBytes(of: chunks[0].count + chunks[1].count) == output[0].count + output[1].count)
        let sealed = oneMiB + 16
        for (bytes, plain) in [(0, 0), (3, 0), (16, 0), (17, 1), (sealed, oneMiB), (sealed + 16, oneMiB), (3 * sealed + 20, 3 * oneMiB + 4)] {
            #expect(TLOpener.plaintextBytes(of: bytes) == plain)
        }

        for at in [0, oneMiB + 15, oneMiB + 16, oneMiB + 16 + 22] {
            var tampered = chunks[0] + chunks[1]
            tampered[at] ^= 1
            #expect(throws: TLCoreError.crypto) { try open(tampered) }
        }
        #expect(throws: TLCoreError.crypto) { try open(chunks[0]) }  // truncated
        #expect(throws: TLCoreError.crypto) { try open(chunks[1] + chunks[0]) }
        #expect(throws: TLCoreError.invalidArgument) { try open(Data([1, 2, 3])) }
        #expect(throws: TLCoreError.crypto) { try open(chunks[0] + chunks[1] + chunks[1]) }
        #expect(throws: TLCoreError.crypto) { try open(job.inputCiphertext) }  // an input is not a result
        #expect(throws: TLCoreError.invalidArgument) {
            try TLOpener(result, member: "other.db")
        }
        let otherKey = result.replacing(keys: [TestJob.member: job.bundle.memberKey])
        #expect(throws: TLCoreError.crypto) { try TLOpener(otherKey, member: TestJob.member) }
        // The keys are bound to the job: with another one's terms nothing opens.
        var job2 = grant.job
        job2.terms.jobID = "job-2"
        let otherJob = result.replacing(job: job2)
        #expect(throws: TLCoreError.crypto) {
            try TLOpener(otherJob, member: TestJob.member).open(chunks[0] + chunks[1])
        }
    }

    /// S4: a JSON decoder that turned `a_b` into `aB` once renamed members and gave two of them one key.
    @Test func memberNamesArriveExactlyAsTheWorkerSignedThem() throws {
        let job = try TestJob()
        let grant = try job.park()
        let names = ["graph_updates.json", "graphUpdates.json", "a_b", "aB", "a_b_2"]
        let plain = Dictionary(uniqueKeysWithValues: names.map { ($0, [Data("this is \($0)".utf8)]) })
        let (documents, ciphertexts) = try job.run(grant, members: plain, pad: false)
        let result = try job.collect(documents, grant.job)
        #expect(Set(result.members.keys) == Set(names) && Set(result.memberKeys.keys) == Set(names))
        for name in names {
            #expect(try TLOpener(result, member: name).open(ciphertexts[name]![0]) == plain[name]![0])
        }
    }

    /// S11: a result that no bridge verified cannot be made, not even from a file.
    @Test func aVerifiedResultCannotBeDecoded() {
        #expect(!((TLVerifiedResult.self as Any.Type) is any Decodable.Type))
        #expect(!((SecretBytes.self as Any.Type) is any Decodable.Type))
    }

    // MARK: Collection

    @Test func revokedImageOrWeightsRefuseAResultThatWasOnceAllowed() throws {
        let job = try TestJob()
        let grant = try job.park()
        let (documents, _) = try job.run(grant, output: [Data("x".utf8)])
        for floor in [
            TLTrustFloor(revokedImageDigests: [digest("ee"), workerImage]),
            TLTrustFloor(revokedWeightsHashes: [weights]),
            TLTrustFloor(revokedWeightsHashes: [String(weights.dropFirst("sha256:".count))]),
            TLTrustFloor(revokedImageDigests: [brokerImage]),  // it held the keys too
        ] {
            #expect(throws: TLCoreError.revoked) { try job.collect(documents, grant.job, floor: floor) }
        }
        let unrelated = TLTrustFloor(revokedImageDigests: [digest("ee")], revokedWeightsHashes: [digest("ee")])
        _ = try job.collect(documents, grant.job, floor: unrelated)
        #expect(throws: TLCoreError.crypto) {
            try job.collect(documents, grant.job, floor: TLTrustFloor(revokedImageDigests: ["latest"]))
        }
        // Another job's receipt is a mismatch, even with its image revoked.
        var other = grant.job
        other.grantDigest = String(repeating: "56", count: 32)
        let revoked = TLTrustFloor(revokedImageDigests: [workerImage, brokerImage])
        #expect(throws: TLCoreError.crypto) { try job.collect(documents, other, floor: revoked) }
        // A record that does not say which broker held the keys cannot be checked.
        var unknown = grant.job
        unknown.brokerImageDigest = ""
        #expect(throws: TLCoreError.crypto) { try job.collect(documents, unknown) }
        var stored = try J(parsing: JSONEncoder().encode(grant.job))
        stored = stored.removing("brokerImageDigest")
        #expect(throws: DecodingError.self) { try JSONDecoder().decode(TLParkedJob.self, from: stored.data) }
    }

    /// #523, CARB-05 and A1-L2: whoever supplies the documents could choose a laxer policy for the worker's token.
    @Test func aResultIsCheckedUnderThePolicyOfItsGrantAndNoOther() throws {
        let job = try TestJob()
        let grant = try job.park()
        let (documents, _) = try job.run(grant, output: [Data("x".utf8)])
        let lax = job.world.policy().merging(["min_swversion": .int(1)])
        for policy in [lax, job.world.policy(version: 6)] {
            let other = try job.world.documents(policy: policy)
            // Nothing is wrong with it but that the grant was not sealed under it.
            let trust = try job.world.bridge(other).verifyTrustBundle(floor: TLTrustFloor(), now: now)
            #expect(trust.policySha256 == hex(sha256(policy.data)) && trust.policySha256 != job.world.policySHA256)
            #expect(throws: TLCoreError.trust) { try job.collect(documents, grant.job, under: other) }
        }
        // Signed and logged again, the same policy has other signatures and is still the same.
        _ = try job.collect(documents, grant.job, under: job.world.documents())

        var changed = grant.job
        changed.approvedWorkerPolicySha256 = String(repeating: "0", count: 64)
        #expect(throws: TLCoreError.trust) { try job.collect(documents, changed) }
        for pin in ["", "sha256:" + job.world.policySHA256, job.world.policySHA256.uppercased()] {
            changed.approvedWorkerPolicySha256 = pin
            #expect(throws: TLCoreError.crypto) { try job.collect(documents, changed) }
        }
        let stored = try J(parsing: JSONEncoder().encode(grant.job)).removing("approvedWorkerPolicySha256")
        #expect(throws: DecodingError.self) { try JSONDecoder().decode(TLParkedJob.self, from: stored.data) }
    }

    /// #523, A1-L3: a job parked twice under one number has two genuine results, and only one can count.
    @Test func withItsChainABridgeRefusesAResultThatDoesNotFollow() throws {
        let (a, b) = (String(repeating: "aa", count: 32), String(repeating: "bb", count: 32))
        let job = try TestJob(seq: 6, prev: a)
        let grant = try job.park()
        let (documents, _) = try job.run(grant, output: [Data("x".utf8)])
        let result = try job.collect(documents, grant.job, chain: TLChainState(lastSeq: 5, lastManifestHash: a))
        // The one already recorded can be opened again.
        let recorded = TLChainState(lastSeq: 6, lastManifestHash: result.manifestSha256Hex)
        #expect(try job.collect(documents, grant.job, chain: recorded).members == result.members)
        for chain in [
            TLChainState(), TLChainState(lastSeq: 5, lastManifestHash: b), TLChainState(lastSeq: 4, lastManifestHash: a),
            TLChainState(lastSeq: 6, lastManifestHash: b), TLChainState(lastSeq: 7, lastManifestHash: result.manifestSha256Hex),
        ] {
            #expect(throws: TLCoreError.trust, "\(chain)") { try job.collect(documents, grant.job, chain: chain) }
        }
        _ = try job.collect(documents, grant.job)  // a caller that names no chain checks it with `advance`
    }

    @Test func aFloorRaisedDuringAJobStopsNewJobsButNotItsCollection() throws {
        let job = try TestJob()
        let grant = try job.park(floor: TLTrustFloor(minPolicyVersion: 5, minBrokerReleaseVersion: 2))
        #expect(grant.job.minPolicyVersion == 5 && grant.job.minBrokerReleaseVersion == 2)
        let (documents, _) = try job.run(grant, output: [Data("x".utf8)])

        var today = TLTrustFloor(minPolicyVersion: 6, minBrokerReleaseVersion: 3, revokedImageDigests: [digest("ee")])
        #expect(throws: TLCoreError.trust) { try job.park(floor: today) }
        #expect(try job.collect(documents, grant.job, floor: today).job.terms == job.terms)
        today.revokedImageDigests.insert(workerImage)
        #expect(throws: TLCoreError.revoked) { try job.collect(documents, grant.job, floor: today) }
        today.revokedImageDigests = []
        today.revokedWeightsHashes = [weights]
        #expect(throws: TLCoreError.revoked) { try job.collect(documents, grant.job, floor: today) }

        // The versions recorded at park time are enforced, not just stored.
        for change in [{ $0.minPolicyVersion = 6 }, { $0.minBrokerReleaseVersion = 3 }] as [(inout TLParkedJob) -> Void] {
            var parked = grant.job
            change(&parked)
            #expect(throws: TLCoreError.trust) { try job.collect(documents, parked) }
        }
    }

    @Test func collectionRefusesChangedDocumentsOtherKeysAndLateTokens() throws {
        let job = try TestJob()
        let grant = try job.park()
        let (good, _) = try job.run(grant, output: [Data("x".utf8)])
        let changes: [(inout TLResultDocuments) -> Void] = [
            { $0.receipt[40] ^= 1 }, { $0.receipt[$0.receipt.count - 1] ^= 1 }, { $0.manifest[40] ^= 1 },
            { $0.manifest[$0.manifest.count - 1] ^= 1 }, { $0.wrappedArtifactKeys[40] ^= 1 },
        ]
        for change in changes {
            var changed = good
            change(&changed)
            #expect(throws: TLCoreError.crypto) { try job.collect(changed, grant.job) }
        }
        var token = good
        token.workerJWT = try job.world.token(worker: true, issued: now + 55, nonces: [Data(count: 32)])
        #expect(throws: TLCoreError.attestation) { try job.collect(token, grant.job) }
        #expect(throws: TLCoreError.attestation) { try job.collect(good, grant.job, at: now + 31 * 86_400) }

        let stranger = try TEEKeyStoreV3(store: MemoryStore(), wrapper: nil).loadOrCreateClientKey()
        #expect(throws: TLCoreError.crypto) {
            try job.world.bridge(job.documents).verifyReceiptAndManifest(
                good, for: grant.job, clientExportKey: stranger.secret(), floor: TLTrustFloor(), now: now + 100)
        }
        let wrongPin = try job.world.bridge(job.documents, pin: String(repeating: "00", count: 32))
        #expect(throws: TLCoreError.trust) {
            try wrongPin.verifyReceiptAndManifest(
                good, for: grant.job, clientExportKey: job.clientKey.secret(), floor: TLTrustFloor(), now: now + 100)
        }
    }

    // MARK: Streams and handles

    @Test func onlyTheLastChunkMayBeShortAndNoneMayBeLong() throws {
        let sealer = try newSealer()
        for size in [0, 1, oneMiB - 1, oneMiB + 1] {
            #expect(throws: TLCoreError.invalidArgument) {
                try sealer.sealChunk(Data(count: size), isFinal: false)
            }
        }
        #expect(throws: TLCoreError.invalidArgument) {
            try sealer.sealChunk(Data(count: oneMiB + 1), isFinal: true)
        }
        #expect(try sealer.sealChunk(Data(count: oneMiB), isFinal: false).count == oneMiB + 16)
        #expect(try sealer.sealChunk(Data(), isFinal: true).count == 16)
        #expect(throws: TLCoreError.crypto) { try sealer.sealChunk(Data(), isFinal: true) }
        // The refused chunks took no index.
        #expect(try sealer.finish().meta.chunkCount == 2)
        #expect(throws: TLCoreError.crypto) { try newSealer(bundle: "no/slash") }

        let unfinished = try newSealer()
        #expect(throws: TLCoreError.crypto) { try unfinished.finish() }
        #expect(throws: TLCoreError.closed) { try unfinished.finish() }
    }

    /// A second `seal` on the same stream would return a bundle without the chunks of the first.
    @Test func aFailedSealClosesTheSealer() throws {
        let sealer = try newSealer()
        let raw = try sealer.stream.withHandle { $0 }
        _ = try sealer.sealChunk(Data(), isFinal: true)
        #expect(throws: TLCoreError.crypto) { try sealer.seal(Data(count: oneMiB + 1)) }
        #expect(tl_stream_drop(raw) == TL_ERR_HANDLE_NOT_FOUND)
        #expect(throws: TLCoreError.closed) { try sealer.seal(Data("again".utf8)) }
        #expect(throws: TLCoreError.closed) { try sealer.finish() }
    }

    @Test func closedStreamsRefuseEveryCallAndLeaveNothingInTheCore() throws {
        var written = 0
        let sealer = try newSealer()
        let raw = try sealer.stream.withHandle { $0 }
        // A sealer does not open.
        #expect(tl_stream_chunk(raw, TL_CHUNK_OPEN, nil, 0, nil, 0, &written) == TL_ERR_HANDLE_NOT_FOUND)
        sealer.close()
        sealer.close()
        #expect(tl_stream_drop(raw) == TL_ERR_HANDLE_NOT_FOUND)
        #expect(throws: TLCoreError.closed) { try sealer.sealChunk(Data(), isFinal: true) }
        #expect(throws: TLCoreError.closed) { try sealer.finish() }

        // Going out of scope drops the stream too.
        var scoped: TLSealer? = try newSealer()
        let scopedRaw = try #require(try scoped?.stream.withHandle { $0 })
        scoped = nil
        #expect(tl_stream_drop(scopedRaw) == TL_ERR_HANDLE_NOT_FOUND)

        // So does the core losing the stream first: an error, not a crash.
        let orphan = try newSealer()
        #expect(tl_stream_drop(try orphan.stream.withHandle { $0 }) == TL_OK)
        #expect(throws: TLCoreError.handleNotFound) { try orphan.sealChunk(Data(), isFinal: true) }
    }

    @Test func fullTableIsCapacityAndDroppingMakesRoom() throws {
        var sealers: [TLSealer] = []
        #expect(throws: TLCoreError.capacity) {
            for _ in 0...128 { sealers.append(try newSealer()) }
        }
        #expect(sealers.count == 128)
        sealers.removeAll()
        _ = try newSealer()
    }

    @Test func oneSealerServesManyThreadsOneChunkAtATime() async throws {
        let sealer = try newSealer()
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<16 {
                group.addTask { _ = try sealer.sealChunk(Data(count: 1_048_576), isFinal: false) }
            }
            try await group.waitForAll()
        }
        _ = try sealer.sealChunk(Data(), isFinal: true)
        #expect(try sealer.finish().meta.chunkCount == 17)
    }

    @Test func anAnswerBufferThatIsTooSmallIsRefusedBeforeAnythingChanges() throws {
        let sealer = try newSealer()
        let raw = try sealer.stream.withHandle { $0 }
        _ = try sealer.sealChunk(Data("x".utf8), isFinal: true)
        let room = Int(TL_MAX_ANSWER_BYTES)
        var (small, written) = ([UInt8](repeating: 0, count: room - 1), 0)
        #expect(tl_stream_finish(raw, &small, small.count, &written) == TL_ERR_BUFFER_TOO_SMALL && written == room)
        // With no room for the answer no nonce is made either: 300 would fill the table of 256.
        let request = [UInt8](wire([.int(now)]))
        for _ in 0..<300 {
            let status = tl_call(TL_OP_NONCE_BEGIN, request, request.count, &small, small.count, &written)
            #expect(status == TL_ERR_BUFFER_TOO_SMALL && written == room)
        }
        #expect(tl_call(99, request, request.count, nil, 0, &written) == TL_ERR_BUFFER_TOO_SMALL)
        _ = try TLCoreBridge.beginNonce(now: now)
        #expect(small.allSatisfy { $0 == 0 })
        #expect(try sealer.finish().meta.chunkCount == 1)
    }

    // MARK: Chain, statuses and secrets

    @Test func chainOnlyMovesForwardByOne() throws {
        let (a, b) = (String(repeating: "aa", count: 32), String(repeating: "bb", count: 32))
        let one = try TLCoreBridge.advanceChain(TLChainState(), seq: 1, prevManifestHash: nil, manifestHash: a)
        #expect(one == TLChainState(lastSeq: 1, lastManifestHash: a))
        let two = try TLCoreBridge.advanceChain(one, seq: 2, prevManifestHash: a, manifestHash: b)
        #expect(two == TLChainState(lastSeq: 2, lastManifestHash: b))
        for (seq, prev) in [(1, nil), (2, a), (4, b), (3, a), (3, nil)] as [(UInt64, String?)] {
            #expect(throws: TLCoreError.trust, "\(seq)") {
                try TLCoreBridge.advanceChain(two, seq: seq, prevManifestHash: prev, manifestHash: b)
            }
        }
    }

    @Test func everyStatusInTheHeaderHasItsOwnError() {
        let expected: [Int32: TLCoreError] = [
            TL_ERR_INVALID_ARG: .invalidArgument, TL_ERR_CRYPTO: .crypto,
            TL_ERR_BUFFER_TOO_SMALL: .bufferTooSmall(needed: 21), TL_ERR_HANDLE_NOT_FOUND: .handleNotFound,
            TL_ERR_PANIC: .panic, TL_ERR_TRUST: .trust, TL_ERR_ATTEST: .attestation,
            TL_ERR_CAPACITY: .capacity, TL_ERR_NONCE: .nonce, TL_ERR_REVOKED: .revoked, -11: .unknownStatus(-11),
        ]
        #expect(expected.count == 11)
        for (status, error) in expected { #expect(TLCoreError(status: status, needed: 21) == error) }
        #expect(throws: TLCoreError.unknownStatus(1)) { try TLCoreError.check(1) }
    }

    @Test func requestsAreWrittenAsTheHeaderSaysAndGrowWithoutLosingAByte() throws {
        let key = SecretBytes(copying: Data(0..<32))
        let long = Data(repeating: 7, count: 100_000)
        var request = RequestWriter()
        request.time(-2)
        try request.optional(nil)
        try request.optional("x/\"\n")
        try request.texts(["é", ""])
        let first = request.buffer
        try request.bytes(long)
        try request.keys(["b.1": key, "b-2": key, "B": key])
        let fields: [W] = [.raw(key.withUnsafeBytes { Data($0) })]
        let expected = wire([
            .int(-2), .opt(nil), .opt("x/\"\n"), .texts(["é", ""]), .bytes(long),
            .map(["b.1": fields, "b-2": fields, "B": fields]),
        ])
        #expect(first !== request.buffer)  // it grew, and the outgrown buffer is wiped by its `deinit`
        #expect(request.buffer.withUnsafeBytes { Data($0.prefix(request.count)) } == expected)
        for size in [0, 31, 33] {
            #expect(throws: TLCoreError.invalidArgument) { try request.key(Data(count: size)) }
        }
        #expect(request.count == expected.count)

        zeroize(key.buffer)
        #expect(key.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        var data = Data(repeating: 7, count: 32)
        data.zeroize()
        #expect(data == Data(count: 32))
    }

    /// S5: the grant commits to these bytes, so only Rust writes them.
    @Test func theInputManifestIsTheOneThatTheWorkerExpects() throws {
        let hash = { (byte: String) in String(repeating: byte, count: 32) }
        let meta = TLMemberMeta(
            ciphertextSha256: hash("aa"), keySha256: hash("bb"), chunkCount: 1, totalCiphertextBytes: 16)
        let fields: [W] = [.text(hash("aa")), .text(hash("bb")), .int(1), .int(16)]
        let (manifest, digest) = try TLSealedBundle.inputManifest(["b2": meta, "b_10": meta, "b10": meta, "B": meta])
        #expect(manifest == wire([.map(["B": fields, "b10": fields, "b2": fields, "b_10": fields])]))
        #expect(digest == hex(sha256(manifest)))
        for bundles in [[:], [".hidden": meta], ["no/slash": meta]] {
            #expect(throws: TLCoreError.crypto) { try TLSealedBundle.inputManifest(bundles) }
        }
        let many = (0...128).reduce(into: [String: TLMemberMeta]()) { $0["b\($1)"] = meta }
        #expect(throws: TLCoreError.crypto) { try TLSealedBundle.inputManifest(many) }
    }

    private func newSealer(bundle: String = "bundle-1") throws -> TLSealer {
        try TLSealer(jobID: "job-1", tenantID: String(repeating: "ab", count: 32), bundleID: bundle)
    }

    @Test func resultPaddingRoundTripsAndRejectsMalformedFrames() throws {
        func frame(_ body: Data) throws -> Data {
            let total = try TLResultPadding.paddedLength(rawLength: UInt64(body.count))
            var out = Data()
            out.reserveCapacity(Int(total))
            out.append(TLResultPadding.magic)
            withUnsafeBytes(of: UInt64(body.count).bigEndian) { out.append(contentsOf: $0) }
            out.append(body)
            out.append(Data(count: Int(total) - out.count))
            return out
        }

        // Empty payload -> minimum 64 KiB bucket
        let emptyFrame = try frame(Data())
        #expect(emptyFrame.count == 64 * 1024)
        #expect(try TLResultPadding.unpad(emptyFrame) == Data())

        // Exact bucket boundary (raw + 16 == 64 KiB)
        let exact = Data((0..<(64 * 1024 - 16)).map { UInt8($0 & 0xFF) })
        let exactFrame = try frame(exact)
        #expect(exactFrame.count == 64 * 1024)
        #expect(try TLResultPadding.unpad(exactFrame) == exact)

        // Multi-chunk (> 1 MiB) rounds up to 2 MiB bucket
        let multi = Data((0..<(tlChunkBytes + 123)).map { UInt8(($0 * 31) & 0xFF) })
        let multiFrame = try frame(multi)
        #expect(multiFrame.count == 2 * 1024 * 1024)
        #expect(try TLResultPadding.unpad(multiFrame) == multi)

        // Malformed: too short, bad magic, wrong bucket size, non-zero tail pad, overflow length
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.unpad(Data(count: 16)) }
        var badMagic = emptyFrame
        badMagic[0] ^= 0x01
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.unpad(badMagic) }

        var badLen = emptyFrame
        withUnsafeBytes(of: UInt64(64 * 1024).bigEndian) { badLen.replaceSubrange(8..<16, with: $0) }
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.unpad(badLen) }

        var nonzeroTail = emptyFrame
        nonzeroTail[nonzeroTail.count - 1] = 0x01
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.unpad(nonzeroTail) }

        var overflowLen = emptyFrame
        withUnsafeBytes(of: UInt64.max.bigEndian) { overflowLen.replaceSubrange(8..<16, with: $0) }
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.unpad(overflowLen) }
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.paddedLength(rawLength: UInt64.max) }
        #expect(throws: TLCoreError.crypto) { try TLResultPadding.paddedLength(rawLength: UInt64(1) << 63) }
    }
} }

extension TLVerifiedResult {
    /// What no caller outside this package can do: a result with another key or job.
    fileprivate func replacing(job: TLParkedJob? = nil, keys: [String: SecretBytes]? = nil) -> TLVerifiedResult {
        TLVerifiedResult(
            job: job ?? self.job, manifestSha256Hex: manifestSha256Hex, imageDigest: imageDigest,
            weightsHash: weightsHash, runtimeManifestHash: runtimeManifestHash, instanceId: instanceId,
            members: members, memberKeys: keys ?? memberKeys)
    }
}
