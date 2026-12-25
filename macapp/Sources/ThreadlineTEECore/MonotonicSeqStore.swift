// MonotonicSeqStore.swift — Anti-rollback monotonic sequence & manifest-hash chain store.
//
// Prevents an untrusted scheduler / GCS operator from replaying an older encrypted
// graph generation or forking the state chain (`S_N` / `manifest.json`).
import Foundation

public enum MonotonicSeqError: Error, Equatable, Sendable {
    case invalidTenantID
    case invalidManifestHash
    case sequenceMismatch(expected: UInt64, got: UInt64)
    case prevManifestHashMismatch(expected: String?, got: String?)
    case corruptedState
}

public struct GenerationChainState: Sendable, Equatable {
    public let lastSeq: UInt64
    public let lastManifestHash: String?

    public init(lastSeq: UInt64, lastManifestHash: String?) {
        self.lastSeq = lastSeq
        self.lastManifestHash = lastManifestHash
    }
}

/// Persists per-tenant `(lastSeq, lastManifestHash)` in `TEEKeyStore`.
public final class MonotonicSeqStore: @unchecked Sendable {
    private static let accountPrefix = "threadline.tee.seq."
    private let keyStore: TEEKeyStore
    private let lock = NSLock()

    public init(keyStore: TEEKeyStore) {
        self.keyStore = keyStore
    }

    private func account(for tenantID: String) throws -> String {
        guard !tenantID.isEmpty, tenantID.count <= 128,
              tenantID.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else {
            throw MonotonicSeqError.invalidTenantID
        }
        return Self.accountPrefix + tenantID
    }

    public func state(for tenantID: String) throws -> GenerationChainState {
        lock.lock()
        defer { lock.unlock() }
        return try loadLocked(tenantID: tenantID)
    }

    /// Expected next `(seq, prevManifestHash)` for a new generation job.
    public func expectedNext(for tenantID: String) throws -> (seq: UInt64, prevManifestHash: String?) {
        let current = try state(for: tenantID)
        return (seq: current.lastSeq + 1, prevManifestHash: current.lastManifestHash)
    }

    /// Validates that `(seq, prevManifestHash)` strictly advances the chain by +1 without rollback or fork.
    public func validateNext(
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        let current = try loadLocked(tenantID: tenantID)
        let expectedSeq = current.lastSeq + 1
        guard seq == expectedSeq else {
            throw MonotonicSeqError.sequenceMismatch(expected: expectedSeq, got: seq)
        }
        if let prevManifestHash {
            guard TEEProtocolConstants.isValidLowercaseHex64(prevManifestHash) else {
                throw MonotonicSeqError.invalidManifestHash
            }
        }
        guard prevManifestHash == current.lastManifestHash else {
            throw MonotonicSeqError.prevManifestHashMismatch(
                expected: current.lastManifestHash,
                got: prevManifestHash
            )
        }
    }

    /// Atomically commits `(seq, manifestHash)` AFTER all cryptographic and manifest checks succeed.
    public func commit(
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?,
        manifestHash: String
    ) throws {
        guard TEEProtocolConstants.isValidLowercaseHex64(manifestHash) else {
            throw MonotonicSeqError.invalidManifestHash
        }
        lock.lock()
        defer { lock.unlock() }
        let current = try loadLocked(tenantID: tenantID)
        let expectedSeq = current.lastSeq + 1
        guard seq == expectedSeq else {
            throw MonotonicSeqError.sequenceMismatch(expected: expectedSeq, got: seq)
        }
        guard prevManifestHash == current.lastManifestHash else {
            throw MonotonicSeqError.prevManifestHashMismatch(
                expected: current.lastManifestHash,
                got: prevManifestHash
            )
        }
        let encoded = CanonicalJSON.encode(.object([
            "last_manifest_hash": .string(manifestHash),
            "last_seq": .int(Int64(seq)),
        ]))
        let acc = try account(for: tenantID)
        try keyStore.save(account: acc, data: encoded)
    }

    /// Validates that `(seq, prevManifestHash)` either strictly advances the chain by +1 OR
    /// matches the already-committed `(lastSeq, lastManifestHash)` for an idempotent resume replay.
    public func validateNextOrAlreadyCommitted(
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?,
        manifestHash: String
    ) throws {
        guard TEEProtocolConstants.isValidLowercaseHex64(manifestHash) else {
            throw MonotonicSeqError.invalidManifestHash
        }
        lock.lock()
        defer { lock.unlock() }
        let current = try loadLocked(tenantID: tenantID)
        if current.lastSeq == seq && current.lastManifestHash == manifestHash {
            return
        }
        let expectedSeq = current.lastSeq + 1
        guard seq == expectedSeq else {
            throw MonotonicSeqError.sequenceMismatch(expected: expectedSeq, got: seq)
        }
        if let prevManifestHash {
            guard TEEProtocolConstants.isValidLowercaseHex64(prevManifestHash) else {
                throw MonotonicSeqError.invalidManifestHash
            }
        }
        guard prevManifestHash == current.lastManifestHash else {
            throw MonotonicSeqError.prevManifestHashMismatch(
                expected: current.lastManifestHash,
                got: prevManifestHash
            )
        }
    }

    /// Idempotent commit for crash-recovery resume: no-op if `(seq, manifestHash)` is already
    /// committed; otherwise enforces strict +1 chain continuity and persists.
    public func commitIdempotent(
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?,
        manifestHash: String
    ) throws {
        guard TEEProtocolConstants.isValidLowercaseHex64(manifestHash) else {
            throw MonotonicSeqError.invalidManifestHash
        }
        lock.lock()
        defer { lock.unlock() }
        let current = try loadLocked(tenantID: tenantID)
        if current.lastSeq == seq && current.lastManifestHash == manifestHash {
            return
        }
        let expectedSeq = current.lastSeq + 1
        guard seq == expectedSeq else {
            throw MonotonicSeqError.sequenceMismatch(expected: expectedSeq, got: seq)
        }
        guard prevManifestHash == current.lastManifestHash else {
            throw MonotonicSeqError.prevManifestHashMismatch(
                expected: current.lastManifestHash,
                got: prevManifestHash
            )
        }
        let encoded = CanonicalJSON.encode(.object([
            "last_manifest_hash": .string(manifestHash),
            "last_seq": .int(Int64(seq)),
        ]))
        let acc = try account(for: tenantID)
        try keyStore.save(account: acc, data: encoded)
    }

    /// One-time (and re-checked on launch/before runs) migration from a legacy tenant ID (e.g. `"local-tenant"`)
    /// to the canonical tenant ID (`SHA256(tenant_pub)`).
    ///
    /// Computes `max(legacy.lastSeq, canonical.lastSeq)`. Whenever `legacy.lastSeq > canonical.lastSeq`
    /// (first upgrade or after a downgrade/re-upgrade), advances `canonical` to `(legacy.lastSeq, legacy.lastManifestHash)`
    /// so `seq` never regresses and `seq > 1` retains a valid 64-hex `prev_manifest_hash` while the caller
    /// sends `priorStateKey = nil` (never trying to open legacy-tenant AAD state under canonical tenant ID).
    /// Legacy entries are kept intact until `clearLegacyIfSuperseded(legacyTenantID:canonicalTenantID:)` is called
    /// after the first canonical run commits.
    ///
    /// Returns `true` if `canonical` was migrated/advanced from `legacy` (caller must send `priorStateKey = nil`).
    @discardableResult
    public func migrateLegacyIfNeeded(
        from legacyTenantID: String,
        to canonicalTenantID: String
    ) throws -> Bool {
        guard legacyTenantID != canonicalTenantID else { return false }
        lock.lock()
        defer { lock.unlock() }
        let legacy = try loadLocked(tenantID: legacyTenantID)
        let canonical = try loadLocked(tenantID: canonicalTenantID)
        guard legacy.lastSeq > canonical.lastSeq, let legacyHash = legacy.lastManifestHash else {
            return false
        }
        let encoded = CanonicalJSON.encode(.object([
            "last_manifest_hash": .string(legacyHash),
            "last_seq": .int(Int64(legacy.lastSeq)),
        ]))
        let canonicalAcc = try account(for: canonicalTenantID)
        try keyStore.save(account: canonicalAcc, data: encoded)
        return true
    }

    /// Removes the legacy tenant's sequence entry ONLY once `canonicalTenantID` has strictly advanced past it.
    public func clearLegacyIfSuperseded(
        legacyTenantID: String,
        canonicalTenantID: String
    ) throws {
        guard legacyTenantID != canonicalTenantID else { return }
        lock.lock()
        defer { lock.unlock() }
        let legacy = try loadLocked(tenantID: legacyTenantID)
        guard legacy.lastSeq > 0 else { return }
        let canonical = try loadLocked(tenantID: canonicalTenantID)
        if canonical.lastSeq > legacy.lastSeq {
            let legacyAcc = try account(for: legacyTenantID)
            try keyStore.delete(account: legacyAcc)
        }
    }

    private func loadLocked(tenantID: String) throws -> GenerationChainState {
        let acc = try account(for: tenantID)
        guard let raw = try keyStore.load(account: acc) else {
            return GenerationChainState(lastSeq: 0, lastManifestHash: nil)
        }
        guard let obj = try? StrictJSONParser.parseObject(raw),
              let seq = obj["last_seq"]?.safeUnsignedInt else {
            throw MonotonicSeqError.corruptedState
        }
        let hash: String?
        switch obj["last_manifest_hash"] {
        case .none, .some(.null):
            hash = nil
        case .some(.string(let s)):
            guard TEEProtocolConstants.isValidLowercaseHex64(s) else {
                throw MonotonicSeqError.corruptedState
            }
            hash = s
        default:
            throw MonotonicSeqError.corruptedState
        }
        if seq == 0 && hash != nil { throw MonotonicSeqError.corruptedState }
        if seq > 0 && hash == nil { throw MonotonicSeqError.corruptedState }
        return GenerationChainState(lastSeq: seq, lastManifestHash: hash)
    }
}
