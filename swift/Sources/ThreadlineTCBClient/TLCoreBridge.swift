// TLCoreBridge.swift — Swift over the C ABI in crates/tl-ffi/include/tl_ffi.h.
//
// Rust checks everything that comes from outside. This file moves bytes: it writes the v4 binary requests,
// reads the answers, owns the streams, and wipes the copies of keys that pass through. The one check it adds
// is on its own caller: `sealGrant` compares the keys with the input manifest, which Rust is not given there.
// The header lists every message field by field.
import CThreadlineFFI
import CryptoKit
import Foundation

// MARK: - Errors

public enum TLCoreError: Error, Equatable, Sendable {
    case invalidArgument
    /// Malformed input, a bad signature, a failed decryption or a mismatch.
    case crypto
    case bufferTooSmall(needed: Int)
    case handleNotFound
    case panic
    case trust
    case attestation
    case capacity
    case nonce
    /// An image or weights of this very job are on the revocation lists: the worker's, or the image of the
    /// broker that held its keys.
    case revoked
    /// A status this version of the header does not define. Never treated as success.
    case unknownStatus(Int32)
    /// The sealer or opener was already finished or closed.
    case closed
    case malformedAnswer

    init(status: Int32, needed: Int = 0) {
        switch status {
        case TL_ERR_INVALID_ARG: self = .invalidArgument
        case TL_ERR_CRYPTO: self = .crypto
        case TL_ERR_BUFFER_TOO_SMALL: self = .bufferTooSmall(needed: needed)
        case TL_ERR_HANDLE_NOT_FOUND: self = .handleNotFound
        case TL_ERR_PANIC: self = .panic
        case TL_ERR_TRUST: self = .trust
        case TL_ERR_ATTEST: self = .attestation
        case TL_ERR_CAPACITY: self = .capacity
        case TL_ERR_NONCE: self = .nonce
        case TL_ERR_REVOKED: self = .revoked
        default: self = .unknownStatus(status)
        }
    }

    static func check(_ status: Int32, needed: Int = 0) throws {
        guard status == TL_OK else { throw TLCoreError(status: status, needed: needed) }
    }
}

// MARK: - Documents

/// The roots, both signed releases and their Rekor proofs, all from an untrusted host.
public typealias TLTrustDocuments = (
    roots: Data, policy: Data, policyRekor: Data, brokerRelease: Data, brokerRekor: Data
)

/// What came back through the relay, all of it untrusted. The manifest ends in its own signature.
public typealias TLResultDocuments = (
    receipt: Data, workerJWT: String, manifest: Data, wrappedArtifactKeys: Data
)

/// The oldest releases this Mac still accepts, and everything it knows to be revoked.
public struct TLTrustFloor: Codable, Equatable, Sendable {
    public var minPolicyVersion: UInt64
    public var minBrokerReleaseVersion: UInt64
    public var revokedImageDigests: Set<String>
    public var revokedWeightsHashes: Set<String>

    public init(
        minPolicyVersion: UInt64 = 1, minBrokerReleaseVersion: UInt64 = 1,
        revokedImageDigests: Set<String> = [], revokedWeightsHashes: Set<String> = []
    ) {
        self.minPolicyVersion = minPolicyVersion
        self.minBrokerReleaseVersion = minBrokerReleaseVersion
        self.revokedImageDigests = revokedImageDigests
        self.revokedWeightsHashes = revokedWeightsHashes
    }
}

public struct TLVerifiedTrust: Equatable, Sendable {
    public let policyVersion, brokerReleaseVersion, policyRekorIndex, brokerRekorIndex: UInt64
    public let policySha256, brokerReleaseSha256: String
}

/// A single-use nonce. Rust keeps the original for 15 minutes. `sealGrant` says what spends it.
public struct TLNonce: Sendable {
    let id: UInt64
    public let nonceHex: String
}

/// One job: what ties its grant, receipt and results together, and what may run it. `inputManifestSha256`
/// comes from `TLSealedBundle.inputManifest`.
public struct TLJobTerms: Codable, Equatable, Sendable {
    public var jobID, grantID, tenantID: String
    public var seq: UInt64
    public var prevManifestHash: String?
    public var inputManifestSha256: String
    public var allowedImageDigests, allowedWeightsHashes: [String]
    public var notAfter: Int64

    public init(
        jobID: String, grantID: String, tenantID: String, seq: UInt64, prevManifestHash: String?,
        inputManifestSha256: String, allowedImageDigests: [String], allowedWeightsHashes: [String],
        notAfter: Int64
    ) {
        self.jobID = jobID
        self.grantID = grantID
        self.tenantID = tenantID
        self.seq = seq
        self.prevManifestHash = prevManifestHash
        self.inputManifestSha256 = inputManifestSha256
        self.allowedImageDigests = allowedImageDigests
        self.allowedWeightsHashes = allowedWeightsHashes
        self.notAfter = notAfter
    }
}

/// What to remember about a parked job until its result is collected. It holds no secret, but collection
/// trusts it, so keep it where only the app can write. `minPolicyVersion` and `minBrokerReleaseVersion` are
/// the floor the job was parked under. `brokerBootID` and `brokerImageDigest` are those that the broker proved.
/// A record stored before one of the fields existed does not decode.
public struct TLParkedJob: Codable, Equatable, Sendable {
    public var terms: TLJobTerms
    public var brokerBootID, grantDigest: String
    public var brokerSignPublicKey: Data
    /// Collection fails with `.revoked` once this image is revoked, as with the worker's.
    public var brokerImageDigest: String
    /// The worker policy the grant was sealed under. Collection under any other one is `.trust`.
    public var approvedWorkerPolicySha256: String
    public var parkedAt: Int64
    public var minPolicyVersion, minBrokerReleaseVersion: UInt64
}

/// `parkRequest` is the whole body of the broker's `/park`.
public struct TLSealedGrant: Sendable {
    public let parkRequest: Data
    public let job: TLParkedJob
}

/// What the broker said about one grant, under its signature.
public struct TLBrokerAck: Equatable, Sendable {
    /// "parked" or "cancelled".
    public let status: String
    /// How many worker VMs already had the keys when the job was cancelled, and how many could have got them.
    /// The answer to `/park` states neither, and both are 0.
    public let instancesServed, maxInstances: UInt64
}

/// What a finished chunk stream commits to.
public struct TLMemberMeta: Equatable, Sendable {
    public let ciphertextSha256, keySha256: String
    public let chunkCount, totalCiphertextBytes: UInt64
}

/// A result whose receipt, worker token and manifest all passed. Only `verifyReceiptAndManifest` makes one:
/// it is neither decodable nor constructible outside this package.
public struct TLVerifiedResult: Sendable {
    /// The job it was verified for.
    public let job: TLParkedJob
    public let manifestSha256Hex, imageDigest, weightsHash, runtimeManifestHash, instanceId: String
    public let members: [String: TLMemberMeta]
    let memberKeys: [String: SecretBytes]
}

/// The newest result accepted for a tenant.
public struct TLChainState: Codable, Equatable, Sendable {
    public var lastSeq: UInt64 = 0
    public var lastManifestHash: String?
}

// MARK: - Control plane

/// The client's operations under one pinned set of roots. It owns no Rust object, so it needs no closing.
public struct TLCoreBridge: Sendable {
    private let expectedRootsSHA256: String
    private let documents: TLTrustDocuments

    /// `expectedRootsSHA256` comes from the app itself. `documents` may come from anywhere: every call
    /// verifies them again under that pin.
    public init(expectedRootsSHA256: String, documents: TLTrustDocuments) throws {
        guard isLowercaseHex64(expectedRootsSHA256) else { throw TLCoreError.invalidArgument }
        self.expectedRootsSHA256 = expectedRootsSHA256
        self.documents = documents
    }

    public static func beginNonce(now: Int64) throws -> TLNonce {
        try call(TL_OP_NONCE_BEGIN) { $0.time(now) } reading: {
            TLNonce(id: try $0.int(), nonceHex: try $0.hex32())
        }
    }

    /// Gives back a nonce that no `sealGrant` will use, because the broker did not answer or the job is off. Rust
    /// keeps 256 at most, each for 15 minutes, and then every new job is `.capacity`. One that is spent or
    /// gone already is no error.
    public static func dropNonce(_ nonce: TLNonce) throws {
        let answer = try send(TL_OP_NONCE_DROP) { $0.int(nonce.id) }
        guard answer.count == 0 else { throw TLCoreError.malformedAnswer }
    }

    public func verifyTrustBundle(floor: TLTrustFloor, now: Int64) throws -> TLVerifiedTrust {
        try call(TL_OP_VERIFY_TRUST) {
            $0.time(now)
            try write(trustUnder: floor, to: &$0)
        } reading: {
            let (policy, policySha256, policyIndex) = (try $0.int(), try $0.text(), try $0.int())
            let (release, releaseSha256, releaseIndex) = (try $0.int(), try $0.text(), try $0.int())
            return TLVerifiedTrust(
                policyVersion: policy, brokerReleaseVersion: release, policyRekorIndex: policyIndex,
                brokerRekorIndex: releaseIndex, policySha256: policySha256, brokerReleaseSha256: releaseSha256)
        }
    }

    /// Checks the broker's evidence and seals the job's keys to it. `attestAnswer` is the body of the broker's
    /// answer to `/attest`, untrusted. `inputManifest` is what the worker will get: its hash must be the one in
    /// `terms`, and it must name exactly the bundles and keys of `bundleKeys`, or this is `.invalidArgument`.
    ///
    /// Two things spend `nonce`: a sealed grant, and a broker whose evidence does not verify (usually
    /// `.attestation`; `.crypto` for a malformed or wrongly signed challenge). All else leaves it unspent, and
    /// the same evidence can be used again:
    /// - arguments or an answer that do not parse or do not fit together
    /// - trust documents that do not verify
    /// - `.revoked`: `floor` lists an image or weights that `terms` allow, or the image the broker runs
    /// - `.nonce`: unknown, spent, expired, or from a clock far ahead of `now`
    /// - `.bufferTooSmall`
    /// - a grant that may not be sealed (`.crypto`): outside the signed policy or lifetime, for another tenant
    ///   than the seed's, or with more than 64 allowed images or weights
    public func sealGrant(
        _ terms: TLJobTerms, inputManifest: Data, to attestAnswer: Data, nonce: TLNonce, tenantSeed: SecretBytes,
        bundleKeys: [String: SecretBytes], clientExportPublicKey: Data, maxInstances: UInt64 = 1,
        floor: TLTrustFloor, now: Int64
    ) throws -> TLSealedGrant {
        guard Self.manifest(inputManifest, isOf: terms, with: bundleKeys) else { throw TLCoreError.invalidArgument }
        // Taken apart and written again: bytes from the relay must not reach into the fields that follow them.
        let (brokerJWT, challenge) = try read(SecretBytes(copying: attestAnswer), attestAnswer.count) {
            (try $0.text(), try $0.bytes())
        }
        return try call(TL_OP_SEAL_GRANT) {
            $0.time(now)
            try write(trustUnder: floor, to: &$0)
            try $0.revocations(floor)
            $0.int(nonce.id)
            try $0.text(brokerJWT)
            try $0.bytes(challenge)
            try $0.key(tenantSeed)
            try $0.terms(terms)
            try $0.keys(bundleKeys)
            try $0.key(clientExportPublicKey)
            try $0.texts(terms.allowedImageDigests)
            try $0.texts(terms.allowedWeightsHashes)
            $0.time(terms.notAfter)
            $0.int(maxInstances)
        } reading: {
            let (parkRequest, grantDigest, bootID) = (try $0.bytes(), try $0.text(), try $0.text())
            let job = TLParkedJob(
                terms: terms, brokerBootID: bootID, grantDigest: grantDigest,
                brokerSignPublicKey: try $0.data32(), brokerImageDigest: try $0.text(),
                approvedWorkerPolicySha256: try $0.text(), parkedAt: now,
                minPolicyVersion: floor.minPolicyVersion,
                minBrokerReleaseVersion: floor.minBrokerReleaseVersion)
            return TLSealedGrant(parkRequest: parkRequest, job: job)
        }
    }

    /// Whether the worker could open its input: with another manifest or key it would only find out after the
    /// job was parked, released and paid for.
    private static func manifest(
        _ manifest: Data, isOf terms: TLJobTerms, with bundleKeys: [String: SecretBytes]
    ) -> Bool {
        func sha256(_ bytes: some ContiguousBytes) -> String {
            bytes.withUnsafeBytes { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
        }
        guard sha256(manifest) == terms.inputManifestSha256 else { return false }
        let named = try? read(SecretBytes(copying: manifest), manifest.count) { reader in
            var (named, last, seenLower) = ([String: String](), "", Set<String>())
            let count = try reader.count()
            guard (1...maxBundles).contains(count) else { throw TLCoreError.malformedAnswer }
            for _ in 0..<count {
                let (name, meta) = (try reader.text(), try reader.meta())
                // No id is empty, so the first one ascends too.
                let ascends = last.utf8.lexicographicallyPrecedes(name.utf8)
                let lower = name.lowercased()
                guard ascends, isID(name), !reservedMemberNames.contains(lower), seenLower.insert(lower).inserted,
                      meta.isPossible
                else { throw TLCoreError.malformedAnswer }
                (named[name], last) = (meta.keySha256, name)
            }
            return named
        }
        return named == bundleKeys.mapValues(sha256)
    }

    /// The tenant's signature that cancels this one grant at the broker that holds it. It does nothing to a
    /// later grant, even for the same job id.
    public static func signCancel(for job: TLParkedJob, tenantSeed: SecretBytes) throws -> Data {
        try call(TL_OP_SIGN_CANCEL) {
            try $0.key(tenantSeed)
            for text in [job.terms.jobID, job.terms.tenantID, job.brokerBootID, job.grantDigest] { try $0.text(text) }
        } reading: {
            try $0.signature()
        }
    }

    /// The whole body of the broker's `/cancel`. Check the answer with `verifyCancelAck`.
    public static func cancelRequest(for job: TLParkedJob, tenantSeed: SecretBytes) throws -> Data {
        var request = RequestWriter()
        try request.text(job.terms.jobID)
        try request.bytes(signCancel(for: job, tenantSeed: tenantSeed))
        return request.buffer.withUnsafeBytes { Data($0.prefix(request.count)) }
    }

    /// Checks the broker's answer to `/park`: the broker that proved itself holds exactly this grant. Any other
    /// answer is `.crypto`.
    @discardableResult
    public static func verifyParkAck(_ ack: Data, for job: TLParkedJob) throws -> TLBrokerAck {
        try verify(ack, "tl.park-ack/v4", for: job)
    }

    /// Checks the broker's answer to `/cancel`. With `instancesServed` 0 no worker ever got the keys.
    public static func verifyCancelAck(_ ack: Data, for job: TLParkedJob) throws -> TLBrokerAck {
        try verify(ack, "tl.cancel-ack/v4", for: job)
    }

    private static func verify(_ ack: Data, _ schema: String, for job: TLParkedJob) throws -> TLBrokerAck {
        try call(TL_OP_VERIFY_ACK) {
            try $0.key(job.brokerSignPublicKey)
            try $0.text(schema)
            try $0.job(job)
            try $0.text(job.grantDigest)
            $0.time(job.terms.notAfter)
            try $0.bytes(ack)
        } reading: {
            TLBrokerAck(status: try $0.text(), instancesServed: try $0.int(), maxInstances: try $0.int())
        }
    }

    /// Checks a finished job against what was parked and against today's revocations: of the worker's image and
    /// weights, and of the image of the broker that held the keys. The releases must meet
    /// the versions of the job's own time: those in `floor` are not used, so raising them strands no job.
    /// This bridge needs the documents the job was parked under, since Rust checks them as of that time and
    /// takes no other policy than the one in `job`.
    ///
    /// Give `chain` the end of the tenant's stored chain. A result that neither directly follows it nor is the one
    /// recorded there is then `.trust`, so nothing of it can be opened. Without it only
    /// `MonotonicSeqStoreV3.advance` refuses such a result, and the caller must call that before using any of it.
    public func verifyReceiptAndManifest(
        _ results: TLResultDocuments, for job: TLParkedJob, clientExportKey: SecretBytes,
        floor: TLTrustFloor, chain: TLChainState? = nil, now: Int64
    ) throws -> TLVerifiedResult {
        let parkedFloor = TLTrustFloor(
            minPolicyVersion: job.minPolicyVersion, minBrokerReleaseVersion: job.minBrokerReleaseVersion)
        let result = try call(TL_OP_VERIFY_RESULT) {
            try write(trustUnder: parkedFloor, to: &$0)
            try $0.revocations(floor)
            try $0.key(job.brokerSignPublicKey)
            try $0.text(job.brokerImageDigest)
            try $0.text(job.approvedWorkerPolicySha256)
            try $0.job(job)
            try $0.text(job.grantDigest)
            $0.time(job.terms.notAfter)
            try $0.texts(job.terms.allowedImageDigests)
            try $0.texts(job.terms.allowedWeightsHashes)
            $0.time(job.parkedAt)
            $0.time(now)
            try $0.bytes(results.receipt)
            try $0.text(results.workerJWT)
            try $0.bytes(results.manifest)
            try $0.bytes(results.wrappedArtifactKeys)
            try $0.key(clientExportKey)
        } reading: {
            guard try $0.count() == 5 else { throw TLCoreError.malformedAnswer }
            let (manifest, image, weights) = (try $0.text(), try $0.text(), try $0.text())
            let (runtime, instance) = (try $0.text(), try $0.text())
            var (members, keys) = ([String: TLMemberMeta](), [String: SecretBytes]())
            for _ in 0..<(try $0.count()) {
                let name = try $0.text()
                members[name] = try $0.meta()
                keys[name] = try $0.key()
            }
            return TLVerifiedResult(
                job: job, manifestSha256Hex: manifest, imageDigest: image, weightsHash: weights,
                runtimeManifestHash: runtime, instanceId: instance, members: members, memberKeys: keys)
        }
        let end = TLChainState(lastSeq: job.terms.seq, lastManifestHash: result.manifestSha256Hex)
        if let chain, chain != end {
            _ = try Self.advanceChain(
                chain, seq: job.terms.seq, prevManifestHash: job.terms.prevManifestHash,
                manifestHash: result.manifestSha256Hex)
        }
        return result
    }

    /// The state after accepting `seq`. Anything but the direct successor of `state` is `.trust`.
    public static func advanceChain(
        _ state: TLChainState, seq: UInt64, prevManifestHash: String?, manifestHash: String
    ) throws -> TLChainState {
        try call(TL_OP_ADVANCE_CHAIN) {
            $0.int(state.lastSeq)
            try $0.optional(state.lastManifestHash)
            $0.int(seq)
            try $0.optional(prevManifestHash)
            try $0.text(manifestHash)
        } reading: {
            TLChainState(lastSeq: try $0.int(), lastManifestHash: try $0.optional())
        }
    }

    private func write(trustUnder floor: TLTrustFloor, to request: inout RequestWriter) throws {
        try request.text(expectedRootsSHA256)
        for document in [
            documents.roots, documents.policy, documents.policyRekor, documents.brokerRelease,
            documents.brokerRekor,
        ] { try request.bytes(document) }
        request.int(floor.minPolicyVersion)
        request.int(floor.minBrokerReleaseVersion)
    }
}

// MARK: - Chunk streams

/// Plaintext size of every chunk but the last.
public let tlChunkBytes = Int(TL_MEMBER_CHUNK_BYTES)
private let tagBytes = 16

/// One Rust stream. The lock gives it the serialized calls the header asks for, and `raw` is cleared the
/// moment Rust lets go of the stream, so no call can use a stream twice.
final class StreamHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var raw: UInt64?

    init(_ operation: UInt32, _ write: (inout RequestWriter) throws -> Void) throws {
        raw = try call(operation, write) { try $0.int() }
    }

    deinit { close() }

    func withHandle<T>(_ body: (UInt64) throws -> T) throws -> T {
        try lock.withLock {
            guard let raw else { throw TLCoreError.closed }
            return try body(raw)
        }
    }

    /// Consumes the stream, whether or not it was complete.
    func finish() throws -> CoreAnswer {
        try lock.withLock {
            guard let handle = raw else { throw TLCoreError.closed }
            raw = nil
            return try answer { tl_stream_finish(handle, $0, $1, $2) }
        }
    }

    func close() {
        lock.withLock {
            if let raw { tl_stream_drop(raw) }
            raw = nil
        }
    }

    /// Runs one chunk whose output is exactly `outputBytes` long.
    func chunk(_ mode: UInt32, _ input: Data, outputBytes: Int) throws -> Data {
        try withHandle { handle in
            var output = Data(count: outputBytes)
            var written = 0
            let status = output.withUnsafeMutableBytes { out in
                input.withUnsafeBytes { bytes in
                    tl_stream_chunk(
                        handle, mode, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
                        out.bindMemory(to: UInt8.self).baseAddress, out.count, &written)
                }
            }
            do {
                try TLCoreError.check(status, needed: written)
                guard written == outputBytes else { throw TLCoreError.malformedAnswer }
                return output
            } catch {
                output.zeroize()
                throw error
            }
        }
    }
}

/// An encrypted input bundle: the key for `sealGrant` and the entry for the input manifest.
public struct TLSealedBundle: Sendable {
    public let memberKey: SecretBytes
    public let meta: TLMemberMeta

    /// The manifest of a job's bundles, for the worker, and its hash for `TLJobTerms`. Rust writes both.
    public static func inputManifest(
        _ bundles: [String: TLMemberMeta]
    ) throws -> (manifest: Data, sha256: String) {
        try call(TL_OP_INPUT_MANIFEST) {
            try $0.count(bundles.count)
            for (name, meta) in bundles {
                try $0.text(name)
                try $0.meta(meta)
            }
        } reading: {
            (try $0.bytes(), try $0.text())
        }
    }
}

/// Encrypts one input bundle under a fresh key that Rust makes.
public final class TLSealer: Sendable {
    let stream: StreamHandle

    public init(jobID: String, tenantID: String, bundleID: String) throws {
        stream = try StreamHandle(TL_OP_SEALER_NEW) {
            for id in [jobID, tenantID, bundleID] { try $0.text(id) }
        }
    }

    /// Every chunk but the last holds exactly `tlChunkBytes`; the last holds 0 to `tlChunkBytes`.
    public func sealChunk(_ plaintext: Data, isFinal: Bool) throws -> Data {
        let mode = isFinal ? TL_CHUNK_SEAL_LAST : TL_CHUNK_SEAL
        return try stream.chunk(mode, plaintext, outputBytes: plaintext.count + tagBytes)
    }

    /// Seals a whole bundle, split the way the worker expects. Call `finish` next. An error closes the sealer,
    /// because a second try would leave out the chunks already sealed.
    public func seal(_ plaintext: Data) throws -> Data {
        var (rest, ciphertext) = (plaintext, Data())
        do {
            while rest.count >= tlChunkBytes {
                ciphertext += try sealChunk(rest.prefix(tlChunkBytes), isFinal: false)
                rest = rest.dropFirst(tlChunkBytes)
            }
            return try ciphertext + sealChunk(rest, isFinal: true)
        } catch {
            close()
            throw error
        }
    }

    public func finish() throws -> TLSealedBundle {
        let answer = try stream.finish()
        return try read(answer.buffer, answer.count) {
            TLSealedBundle(memberKey: try $0.key(), meta: try $0.meta())
        }
    }

    public func close() { stream.close() }
}

/// Power-of-2 `TLPAD\0\u{04}\0` framing applied to sealed result members.
public enum TLResultPadding {
    public static let magic = Data("TLPAD\0\u{04}\0".utf8)
    public static let headerBytes = 16
    public static let minBucket: UInt64 = 64 * 1024

    public static func paddedLength(rawLength: UInt64) throws -> UInt64 {
        let (needed, overflow) = rawLength.addingReportingOverflow(UInt64(headerBytes))
        guard !overflow else { throw TLCoreError.crypto }
        let target = max(needed, minBucket)
        var power = minBucket
        while power < target {
            let (next, wrap) = power.multipliedReportingOverflow(by: 2)
            guard !wrap else { throw TLCoreError.crypto }
            power = next
        }
        return power
    }

    public static func unpad(_ padded: Data) throws -> Data {
        guard padded.count >= Int(minBucket),
              padded.count >= headerBytes,
              padded.prefix(8) == magic
        else { throw TLCoreError.crypto }
        var rawLength: UInt64 = 0
        for byte in padded.dropFirst(8).prefix(8) { rawLength = (rawLength << 8) | UInt64(byte) }
        guard try paddedLength(rawLength: rawLength) == UInt64(padded.count),
              let rawCount = Int(exactly: rawLength)
        else { throw TLCoreError.crypto }
        let bodyStart = padded.index(padded.startIndex, offsetBy: headerBytes)
        let bodyEnd = padded.index(bodyStart, offsetBy: rawCount)
        guard padded[bodyEnd...].allSatisfy({ $0 == 0 }) else { throw TLCoreError.crypto }
        return Data(padded[bodyStart..<bodyEnd])
    }
}

/// Decrypts one member of a verified result.
public final class TLOpener: Sendable {
    let stream: StreamHandle

    public init(_ result: TLVerifiedResult, member: String) throws {
        guard let meta = result.members[member], let key = result.memberKeys[member] else {
            throw TLCoreError.invalidArgument
        }
        stream = try StreamHandle(TL_OP_OPENER_NEW) {
            try $0.job(result.job)
            for text in [result.imageDigest, result.weightsHash, member] { try $0.text(text) }
            try $0.meta(meta)
            try $0.key(key)
        }
    }

    /// The plaintext is provisional: do not act on it until `finish` returns, and delete it if that fails.
    public func openChunk(_ ciphertext: Data) throws -> Data {
        guard ciphertext.count >= tagBytes, ciphertext.count <= tlChunkBytes + tagBytes else {
            throw TLCoreError.invalidArgument
        }
        return try stream.chunk(TL_CHUNK_OPEN, ciphertext, outputBytes: ciphertext.count - tagBytes)
    }

    public func finish() throws { _ = try stream.finish() }

    /// Opens a whole member as raw decrypted member bytes and returns them only once `finish` has confirmed all of it.
    /// For `TLPAD\0\u{04}\0`-framed worker result members, prefer `openResult(_:)`.
    public func open(_ ciphertext: Data) throws -> Data {
        // All the room at once: a buffer that grows leaves its old bytes behind in memory that nobody wipes.
        var (rest, plaintext) = (ciphertext, Data())
        plaintext.reserveCapacity(Self.plaintextBytes(of: ciphertext.count))
        do {
            while !rest.isEmpty {
                var part = try openChunk(rest.prefix(tlChunkBytes + tagBytes))
                defer { part.zeroize() }
                plaintext += part
                rest = rest.dropFirst(tlChunkBytes + tagBytes)
            }
            try finish()
            return plaintext
        } catch {
            plaintext.zeroize()
            close()
            throw error
        }
    }

    /// Opens a `TLPAD\0\u{04}\0`-framed result member, verifies bucket size and zero trailing padding,
    /// zeroizes the padded buffer, and returns only the raw member bytes.
    public func openResult(_ ciphertext: Data) throws -> Data {
        var padded = try open(ciphertext)
        defer { padded.zeroize() }
        return try TLResultPadding.unpad(padded)
    }

    /// What `ciphertextBytes` hold without the tag of each chunk.
    static func plaintextBytes(of ciphertextBytes: Int) -> Int {
        let sealed = tlChunkBytes + tagBytes
        let (full, last) = ciphertextBytes.quotientAndRemainder(dividingBy: sealed)
        return full * tlChunkBytes + max(0, last - tagBytes)
    }

    public func close() { stream.close() }
}

// MARK: - Requests and answers

func isLowercaseHex64(_ text: String) -> Bool {
    text.utf8.count == 64
        && text.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
}

/// An id as `validate_id` in Rust takes it. It is a file name too, so it leads nowhere else and hides nothing.
private func isID(_ text: String) -> Bool {
    (1...128).contains(text.utf8.count) && text.utf8.first != UInt8(ascii: ".")
        && text.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || "-_.".utf8.contains($0)
        }
}

extension TLMemberMeta {
    /// There is a chunk, and room for the tag of each.
    fileprivate var isPossible: Bool {
        let (tags, overflow) = chunkCount.multipliedReportingOverflow(by: UInt64(tagBytes))
        return chunkCount > 0 && !overflow && totalCiphertextBytes >= tags
            && isLowercaseHex64(ciphertextSha256) && isLowercaseHex64(keySha256)
    }
}

private let wireVersion: UInt8 = 4
private let keyBytes = 32
private let reservedMemberNames: Set<String> = [
    "manifest", "manifest.bin", "wrapped_keys.bin", "receipt.bin", "worker.jwt", "job.json",
]

/// As many as Rust takes, in a grant and in a manifest.
private let maxBundles = 128

/// Writes one request. It can hold keys, so it lives in memory that is wiped, also when it grows.
struct RequestWriter {
    private(set) var buffer = SecretBytes(zeroed: 4096)
    private(set) var count = 0

    init() { raw([wireVersion]) }

    private mutating func raw(_ bytes: some ContiguousBytes) {
        bytes.withUnsafeBytes { bytes in
            if buffer.count - count < bytes.count {
                let grown = SecretBytes(zeroed: buffer.count * 2 + bytes.count)
                buffer.withUnsafeBytes { grown.buffer.copyMemory(from: $0) }
                buffer = grown
            }
            UnsafeMutableRawBufferPointer(rebasing: buffer.buffer[count...]).copyMemory(from: bytes)
            count += bytes.count
        }
    }

    mutating func int(_ value: UInt64) { withUnsafeBytes(of: value.bigEndian) { raw($0) } }
    mutating func time(_ value: Int64) { int(UInt64(bitPattern: value)) }

    /// The number of bytes or items that follow.
    mutating func count(_ value: Int) throws {
        guard let value = UInt32(exactly: value) else { throw TLCoreError.invalidArgument }
        withUnsafeBytes(of: value.bigEndian) { raw($0) }
    }

    mutating func bytes(_ value: some ContiguousBytes) throws {
        try count(value.withUnsafeBytes { $0.count })
        raw(value)
    }

    mutating func text(_ value: String) throws { try bytes(Data(value.utf8)) }

    /// A key has no length in front, so one of another size would shift every field after it.
    mutating func key(_ value: some ContiguousBytes) throws {
        guard value.withUnsafeBytes({ $0.count }) == keyBytes else { throw TLCoreError.invalidArgument }
        raw(value)
    }

    mutating func optional(_ value: String?) throws {
        raw([value == nil ? 0 : 1] as [UInt8])
        if let value { try text(value) }
    }

    mutating func texts(_ values: [String]) throws {
        try count(values.count)
        for value in values { try text(value) }
    }

    mutating func keys(_ values: [String: SecretBytes]) throws {
        try count(values.count)
        for (name, value) in values.sorted(by: { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }) {
            try text(name)
            try key(value)
        }
    }

    mutating func revocations(_ floor: TLTrustFloor) throws {
        try texts(floor.revokedImageDigests.sorted())
        try texts(floor.revokedWeightsHashes.sorted())
    }

    mutating func terms(_ terms: TLJobTerms) throws {
        for id in [terms.jobID, terms.grantID, terms.tenantID] { try text(id) }
        int(terms.seq)
        try optional(terms.prevManifestHash)
        try text(terms.inputManifestSha256)
    }

    mutating func job(_ job: TLParkedJob) throws {
        try terms(job.terms)
        try text(job.brokerBootID)
    }

    mutating func meta(_ meta: TLMemberMeta) throws {
        try text(meta.ciphertextSha256)
        try text(meta.keySha256)
        int(meta.chunkCount)
        int(meta.totalCiphertextBytes)
    }
}

/// Reads one message. A malformed one is an error and never a trap: the broker's passes through the relay.
struct AnswerReader {
    private let buffer: SecretBytes
    private var rest: Range<Int>

    init(_ buffer: SecretBytes, _ count: Int) throws {
        guard count <= buffer.count else { throw TLCoreError.malformedAnswer }
        (self.buffer, rest) = (buffer, 0..<count)
        guard try take(1).first == wireVersion else { throw TLCoreError.malformedAnswer }
    }

    /// Valid until this reader goes away.
    private mutating func take(_ count: Int) throws -> UnsafeRawBufferPointer {
        guard count <= rest.count else { throw TLCoreError.malformedAnswer }
        defer { rest = rest.dropFirst(count) }
        return UnsafeRawBufferPointer(rebasing: buffer.buffer[rest.prefix(count)])
    }

    mutating func int() throws -> UInt64 { try take(8).reduce(0) { $0 << 8 | UInt64($1) } }
    mutating func count() throws -> Int { try take(4).reduce(0) { $0 << 8 | Int($1) } }
    mutating func bytes() throws -> Data { Data(try take(count())) }
    mutating func data32() throws -> Data { Data(try take(keyBytes)) }
    mutating func key() throws -> SecretBytes { SecretBytes(copying: try take(keyBytes)) }
    mutating func signature() throws -> Data { Data(try take(64)) }
    mutating func hex32() throws -> String { try take(keyBytes).map { String(format: "%02x", $0) }.joined() }

    mutating func text() throws -> String {
        guard let text = String(bytes: try take(count()), encoding: .utf8) else {
            throw TLCoreError.malformedAnswer
        }
        return text
    }

    mutating func optional() throws -> String? {
        switch try take(1).first {
        case 0: nil
        case 1: try text()
        default: throw TLCoreError.malformedAnswer
        }
    }

    mutating func meta() throws -> TLMemberMeta {
        TLMemberMeta(
            ciphertextSha256: try text(), keySha256: try text(), chunkCount: try int(),
            totalCiphertextBytes: try int())
    }

    func finish() throws {
        guard rest.isEmpty else { throw TLCoreError.malformedAnswer }
    }
}

typealias CoreAnswer = (buffer: SecretBytes, count: Int)

/// Runs `entry` on a buffer with the room that every answer fits in, so Rust never does a thing whose
/// answer it cannot give. The buffer is wiped once it was read.
private func answer(
    _ entry: (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>) -> Int32
) throws -> CoreAnswer {
    let buffer = SecretBytes(zeroed: Int(TL_MAX_ANSWER_BYTES))
    var written = 0
    let status = entry(buffer.buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count, &written)
    try TLCoreError.check(status, needed: written)
    return (buffer, written)
}

/// Reads a whole message: this version, every field, nothing left over.
private func read<T>(
    _ buffer: SecretBytes, _ count: Int, _ body: (inout AnswerReader) throws -> T
) throws -> T {
    var reader = try AnswerReader(buffer, count)
    let value = try body(&reader)
    try reader.finish()
    return value
}

private func send(
    _ operation: UInt32, _ write: (inout RequestWriter) throws -> Void
) throws -> CoreAnswer {
    var request = RequestWriter()
    try write(&request)
    return try answer { out, capacity, written in
        request.buffer.withUnsafeBytes {
            tl_call(operation, $0.bindMemory(to: UInt8.self).baseAddress, request.count, out, capacity, written)
        }
    }
}

private func call<T>(
    _ operation: UInt32, _ write: (inout RequestWriter) throws -> Void,
    reading body: (inout AnswerReader) throws -> T
) throws -> T {
    let answer = try send(operation, write)
    return try read(answer.buffer, answer.count, body)
}
