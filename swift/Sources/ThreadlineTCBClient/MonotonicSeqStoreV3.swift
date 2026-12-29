// MonotonicSeqStoreV3.swift — remembers, per tenant, the newest result and the oldest acceptable releases.
//
// The whole state is one Keychain item, so it is replaced in one step and no file can stand in for it.
// The folder given to the store holds only locks.
import Foundation

public enum MonotonicSeqV3Error: Error, Equatable, Sendable {
    case invalidTenantID
    case corruptedState
    /// The result was not verified for this job.
    case resultMismatch
    /// A version is outside `1...Int64.max`, or a revocation is not a SHA-256. Nothing was stored.
    case invalidFloor
    /// A version is below the stored one, which stays. The rest of the new floor was stored.
    case floorLowered
    /// What was revoked is not known. Call `raiseFloor` with what the app knows, then try again.
    case missingFloor
}

public struct TEETenantState: Codable, Equatable, Sendable {
    /// How often the state was written.
    public fileprivate(set) var revision: UInt64 = 0
    public fileprivate(set) var chain = TLChainState()
    public fileprivate(set) var floor = TLTrustFloor()
    /// `raiseFloor` was called, if only with the lowest floor there is. Absent in items older than this field.
    fileprivate var hasFloor: Bool?

    /// Nobody has said what is revoked: the tenant is new, its item was made by an older app, or the item was
    /// lost. These cannot be told apart here, so whoever made the tenant calls `raiseFloor` before its first job.
    public var isMissingFloor: Bool { hasFloor != true }
}

public final class MonotonicSeqStoreV3: Sendable {
    private let locks: TEELockDirectory
    private let secrets: any TEESecretStore

    /// Every process that shares `secrets` must also share `directory`.
    public init(directory: URL, secrets: any TEESecretStore) throws {
        locks = try TEELockDirectory(directory)
        self.secrets = secrets
    }

    public func state(for tenantID: String) throws -> TEETenantState {
        try locked(tenantID) { try load(tenantID) }
    }

    /// The state to make the next job from: its floor for `sealGrant`, and the end of its chain. Throws
    /// `missingFloor` rather than let a job go out under a floor that has forgotten what was revoked, or start the
    /// chain again at 1 because the item is gone. Ask again after waiting for the broker: another process may
    /// have learnt of a revocation, or recorded a result, in the meantime.
    public func stateForNextJob(tenantID: String) throws -> TEETenantState {
        let state = try state(for: tenantID)
        guard !state.isMissingFloor else { throw MonotonicSeqV3Error.missingFloor }
        return state
    }

    /// The floor to collect a parked job under. Throws `missingFloor` rather than let a result pass because nobody
    /// remembers what was revoked.
    public func floorForCollect(tenantID: String) throws -> TLTrustFloor {
        try stateForNextJob(tenantID: tenantID).floor
    }

    /// Records a result under the tenant it was verified for. Rust decides whether it directly follows the
    /// last one. Repeating the result already recorded changes nothing, so a crash right after recording it
    /// does no harm. What was revoked since the result was verified counts here too: then it is
    /// `TLCoreError.revoked`, and nothing is recorded. If the state was lost since then, what is revoked is not known
    /// any more, and it is `missingFloor`.
    @discardableResult
    public func advance(result: TLVerifiedResult, job: TLJobTerms) throws -> TEETenantState {
        guard result.job.terms == job else { throw MonotonicSeqV3Error.resultMismatch }
        return try advance(
            tenantID: job.tenantID, seq: job.seq, prevManifestHash: job.prevManifestHash,
            manifestHash: result.manifestSha256Hex, images: [result.imageDigest, result.job.brokerImageDigest],
            weights: [result.weightsHash])
    }

    @discardableResult
    func advance(
        tenantID: String, seq: UInt64, prevManifestHash: String?, manifestHash: String, images: [String] = [],
        weights: [String] = []
    ) throws -> TEETenantState {
        try locked(tenantID) {
            var state = try load(tenantID)
            // `floorForCollect` looked before the result was opened, and under a lock that it has let go since.
            guard !state.isMissingFloor else { throw MonotonicSeqV3Error.missingFloor }
            guard !state.floor.revokes(images: images, weights: weights) else { throw TLCoreError.revoked }
            if state.chain == TLChainState(lastSeq: seq, lastManifestHash: manifestHash) { return state }
            state.chain = try TLCoreBridge.advanceChain(
                state.chain, seq: seq, prevManifestHash: prevManifestHash, manifestHash: manifestHash)
            return try commit(state, tenantID)
        }
    }

    /// Raises the trust floor. Versions never go down, and a revocation once seen is never forgotten. A floor
    /// with a lower version still adds its revocations and any higher version before `floorLowered` is thrown.
    @discardableResult
    public func raiseFloor(tenantID: String, to new: TLTrustFloor) throws -> TEETenantState {
        let new = try new.validated()
        return try locked(tenantID) {
            var state = try load(tenantID)
            var floor = state.floor
            floor.minPolicyVersion = max(floor.minPolicyVersion, new.minPolicyVersion)
            floor.minBrokerReleaseVersion = max(floor.minBrokerReleaseVersion, new.minBrokerReleaseVersion)
            floor.revokedImageDigests.formUnion(new.revokedImageDigests)
            floor.revokedWeightsHashes.formUnion(new.revokedWeightsHashes)
            if floor != state.floor || state.hasFloor != true {
                (state.floor, state.hasFloor) = (floor, true)
                state = try commit(state, tenantID)
            }
            guard new.minPolicyVersion == floor.minPolicyVersion,
                new.minBrokerReleaseVersion == floor.minBrokerReleaseVersion
            else { throw MonotonicSeqV3Error.floorLowered }
            return state
        }
    }

    // MARK: Loading and saving, always under the lock

    /// Continues the chain that the app's MonotonicSeqStore.swift kept, on every load (not only first use),
    /// so the older store and this store cannot split-brain or fork.
    private func load(_ tenantID: String) throws -> TEETenantState {
        var state = TEETenantState()
        if let data = try secrets.load(account: TEEKeychainNames.statePrefix + tenantID) {
            state = try decode(data)
            guard state.revision > 0, state.floor == (try? state.floor.validated()) else {
                throw MonotonicSeqV3Error.corruptedState
            }
        }
        let (seq, hash) = (state.chain.lastSeq, state.chain.lastManifestHash)
        guard hash.map(isLowercaseHex64) ?? true, (seq == 0) == (hash == nil), seq <= Int64.max else {
            throw MonotonicSeqV3Error.corruptedState
        }
        if let old = try secrets.load(account: TEEKeychainNames.sequencePrefix + tenantID) {
            let legacy: TLChainState = try decode(old)
            guard legacy.lastManifestHash.map(isLowercaseHex64) ?? true,
                  (legacy.lastSeq == 0) == (legacy.lastManifestHash == nil), legacy.lastSeq <= Int64.max
            else { throw MonotonicSeqV3Error.corruptedState }
            if legacy.lastSeq > seq {
                state.chain = legacy
            } else if legacy.lastSeq == seq, legacy.lastManifestHash != hash {
                throw MonotonicSeqV3Error.corruptedState
            }
        }
        return state
    }

    private func commit(_ state: TEETenantState, _ tenantID: String) throws -> TEETenantState {
        var state = state
        let (revision, overflow) = state.revision.addingReportingOverflow(1)
        guard !overflow else { throw MonotonicSeqV3Error.corruptedState }
        state.revision = revision
        try secrets.save(account: TEEKeychainNames.statePrefix + tenantID, data: JSONEncoder().encode(state))
        return state
    }

    /// The older app wrote `last_seq` where this store writes `lastSeq`. Neither has a map whose keys the
    /// decoder could change.
    private func decode<T: Decodable>(_ item: SecretBytes) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try item.withDataView { try decoder.decode(T.self, from: $0) }
        } catch { throw MonotonicSeqV3Error.corruptedState }
    }

    private func locked<T>(_ tenantID: String, _ body: () throws -> T) throws -> T {
        guard isLowercaseHex64(tenantID) else { throw MonotonicSeqV3Error.invalidTenantID }
        return try locks.locked(tenantID, body)
    }
}

extension TLTrustFloor {
    /// Whether any of these is revoked. Each hash counts with or without its `sha256:`, as in Rust.
    public func revokes(images: [String], weights: [String]) -> Bool {
        func bare(_ all: some Sequence<String>) -> Set<String> {
            Set(all.map { $0.hasPrefix("sha256:") ? String($0.dropFirst(7)) : $0 })
        }
        return !bare(revokedImageDigests).isDisjoint(with: bare(images))
            || !bare(revokedWeightsHashes).isDisjoint(with: bare(weights))
    }

    /// This floor with every revocation written as `sha256:<hex>`, the one form Rust takes for images too.
    fileprivate func validated() throws -> Self {
        func digests(_ all: Set<String>) throws -> Set<String> {
            try Set(all.map { digest in
                let hex = digest.hasPrefix("sha256:") ? String(digest.dropFirst(7)) : digest
                guard isLowercaseHex64(hex) else { throw MonotonicSeqV3Error.invalidFloor }
                return "sha256:" + hex
            })
        }
        guard [minPolicyVersion, minBrokerReleaseVersion].allSatisfy({ $0 >= 1 && $0 <= Int64.max }) else {
            throw MonotonicSeqV3Error.invalidFloor
        }
        return try Self(
            minPolicyVersion: minPolicyVersion, minBrokerReleaseVersion: minBrokerReleaseVersion,
            revokedImageDigests: digests(revokedImageDigests),
            revokedWeightsHashes: digests(revokedWeightsHashes))
    }
}
