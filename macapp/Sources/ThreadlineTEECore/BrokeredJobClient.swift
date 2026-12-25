// BrokeredJobClient.swift — "Drop off & close lid" Brokered Private Generation client.
//
// Flow (all verification happens on the Mac, BEFORE any key leaves it):
//   1. Verify worker `signed-policy.json` (+ Rekor) and `broker-release-v1` (+ Rekor) against compiled roots.
//   2. Optional challenge-free broker preflight (`allocate_challenge=false`) before large upload.
//   3. POST {prefix}/jobs (mode=brokered, cobatch_mode, declared_total_bytes) and PUT ciphertext bundles (cap 64).
//   4. GET  {prefix}/broker/attestation?client_nonce_b64=...&allocate_challenge=true -> verify Broker OIDC JWT,
//      `eat_nonce[0..1]`, `active_policy_sha256 == Mac-verified worker policy`, `cobatch_mode == broker release`.
//   5. Sign + HPKE-seal Grant v2 (`ParkGrantSealer`), persist archived trust envelopes + recovery material,
//      POST {prefix}/jobs/{id}/broker-park, verify signed park receipt.
//   6. Poll {prefix}/jobs/{id}/status with exact JSON (status, detail) classification, backoff + jitter,
//      running-aware auto-expiry, challenge-free liveness re-attests, and non-terminal `needsSignIn` on double-401.
//   7. GET {prefix}/jobs/{id}/result -> verify release receipt (supporting historical park-time trust envelopes
//      and merge-cached Google JWKS within 30d window), verify manifest signature + monotonic seq (deferred when
//      `commitSeqOnSuccess == false`), and decrypt locally with 2x integrity refetch retries.
import CryptoKit
import Darwin
import Foundation
import Security

public enum BrokeredStage: Equatable, Sendable {
    case idle
    case verifyingTrust
    case attestingBroker
    case uploadingEncryptedMessages
    case parkingGrant
    case parked(grantID: String)
    case waitingForBatch(grantID: String)
    case verifyingReceipt
    case decryptingLocally
    case completed
    /// Scheduler returned 401 twice (after forced token refresh); pending job is preserved and polling pauses until re-sign-in.
    case needsSignIn
    case lost(grantID: String)
    case failed
}

public enum BrokeredJobClientError: Error, Equatable, Sendable {
    case insecureBaseURL
    case emptyBundles
    case bundleLimitExceeded(count: Int, limit: Int)
    case invalidBundleID(String)
    case randomGenerationFailed
    case httpStatus(step: String, statusCode: Int, bodyPreview: String)
    case invalidResponse(step: String, detail: String)
    case brokerEpochMismatch(grantID: String)
    case challengeExpired
    case challengeRetryable
    case grantAlreadyConsumed(grantID: String)
    case grantLost(grantID: String)
    case jobFailedOnServer(status: String)
    case jobFailed(status: String, failureCode: String?)
    case resultTimedOut
    case rekorInclusionRequired
    case receiptMismatch(String)
    case pendingJobExists
    case noPendingJob
    case needsSignIn
    case wrongAccount(jobID: String)
    case activeJobLimitReached(activeJobID: String?)
    /// `active_job_limit_reached` for a job that is still `queued`: no broker acknowledged a grant for it, so nothing runs
    /// and this Mac has nothing to resume. The service gives the place back once that job has been idle for a while.
    case earlierJobNotStarted(jobID: String)
    case jwksKeyUnavailable
    case serviceUnavailable(String)
    case entitlementRejected(statusCode: Int, detail: String)
    case cancelDisabled
    case sharedModeDisabled
    case dailyLimitReached
    case queueFull
    /// The broker runs a worker policy or broker release that none of the app's verified trust pairs matches: the server
    /// moved on and this app needs a newer signed pair (an app update or the manifest's trust bundle). Not tampering.
    case trustUpdateNeeded
    /// The service takes background updates only at certain times, and this is not one of them (`updates_closed`).
    case updatesClosed(opensAt: Date?)
    /// The service takes no background updates (`updates_disabled`).
    case updatesDisabled
}

/// The words for a build that ended without a result, and for the time until the service lets the next one start.
public enum EndedBuildCopy {
    /// Shown for every lost build: a grant that came too late, a restarted or updated broker, a job the server failed, no
    /// longer knows or whose result expired. So it names no cause.
    public static let lostExplanation = "The build service can no longer return the previous build. You can review and send a replacement."
    /// `earlierJobNotStarted`: the build this Mac just ended, an upload that broke off, or one another Mac is sending now.
    /// Ten minutes is `UNPARKED_IDLE_SECONDS` in `tee/scheduler/config.py`.
    public static let earlierJobHeadline = "An earlier build on your account is still open"
    public static let earlierJobExplanation = "It hasn’t started. The build service closes it after about 10 minutes without activity, and you can start a new one then."
}

public struct BrokeredJobClientConfiguration: Sendable {
    public let baseURL: URL
    public let bearerToken: String?
    /// Async bearer token provider (preferred in production: refreshes via `POST /account/tee-token`).
    public let bearerTokenProvider: (@Sendable (_ forceRefresh: Bool) async throws -> String?)?
    public let allowInsecureLocalhost: Bool
    public let pinnedSPKISHA256s: Set<Data>?
    public let requireRekorInclusion: Bool
    /// Explicit user consent to co-batch with other opted-in tenants (`shared_tee_v1`). Default OFF.
    public let cobatchConsent: Bool
    public let cobatchMaxTenants: Int
    /// Only for a NEW job that asks to be shared: when the verified trust material (signed broker release and
    /// worker policy) shows a shared run is not possible, create it solo (`none`, 1 tenant) instead of failing.
    /// Decided before the job is created and only ever towards solo, the stricter mode: a job created shared still
    /// passes every shared-mode check. Default OFF, so a caller that asks for shared without this flag fails closed.
    public let cobatchFallbackToSolo: Bool
    public let entitlementToken: String?
    public let grantTTLSeconds: Int
    public let statusPollInterval: TimeInterval
    public let statusMaxPolls: Int
    /// While still `parked`, re-attest the broker every N polls (fast/test intervals) or every ~10m (production intervals).
    public let reattestEveryPolls: Int
    public let maxResultBytes: Int
    public let requestTimeout: TimeInterval
    public let parkRequestTimeout: TimeInterval
    public let resourceTimeout: TimeInterval
    /// Optional account subject (`sub`) recorded on `BrokeredPendingJob` to detect account switches.
    public let accountSub: String?
    /// Optional cross-process flock path preventing concurrent app instances from racing on the same tenant.
    public let lockFileURL: URL?
    /// Lowest worker-policy and broker-release versions a trust pair may have (`ProductionTrustFloor` in the app).
    /// Applied on top of the persisted Keychain floors. 1 (the default) adds nothing.
    public let minimumPolicyVersion: UInt64
    public let minimumReleaseVersion: UInt64

    public init(
        baseURL: URL,
        bearerToken: String? = nil,
        bearerTokenProvider: (@Sendable (_ forceRefresh: Bool) async throws -> String?)? = nil,
        allowInsecureLocalhost: Bool = false,
        pinnedSPKISHA256s: Set<Data>? = nil,
        requireRekorInclusion: Bool = true,
        cobatchConsent: Bool = false,
        cobatchMaxTenants: Int = 4,
        cobatchFallbackToSolo: Bool = false,
        entitlementToken: String? = nil,
        grantTTLSeconds: Int = 3600,
        statusPollInterval: TimeInterval = 10,
        statusMaxPolls: Int = 8640,
        reattestEveryPolls: Int = 6,
        maxResultBytes: Int = 512 * 1024 * 1024,
        requestTimeout: TimeInterval = 30,
        parkRequestTimeout: TimeInterval = 60,
        resourceTimeout: TimeInterval = 120,
        accountSub: String? = nil,
        lockFileURL: URL? = nil,
        minimumPolicyVersion: UInt64 = 1,
        minimumReleaseVersion: UInt64 = 1
    ) {
        self.minimumPolicyVersion = max(1, minimumPolicyVersion)
        self.minimumReleaseVersion = max(1, minimumReleaseVersion)
        self.baseURL = baseURL
        self.bearerToken = bearerToken
        self.bearerTokenProvider = bearerTokenProvider
        self.allowInsecureLocalhost = allowInsecureLocalhost
        self.pinnedSPKISHA256s = pinnedSPKISHA256s
        self.requireRekorInclusion = requireRekorInclusion
        self.cobatchConsent = cobatchConsent
        self.cobatchMaxTenants = cobatchMaxTenants
        self.cobatchFallbackToSolo = cobatchFallbackToSolo
        self.entitlementToken = entitlementToken
        self.grantTTLSeconds = grantTTLSeconds
        self.statusPollInterval = statusPollInterval
        self.statusMaxPolls = statusMaxPolls
        self.reattestEveryPolls = max(1, reattestEveryPolls)
        self.maxResultBytes = maxResultBytes
        self.requestTimeout = requestTimeout
        self.parkRequestTimeout = parkRequestTimeout
        self.resourceTimeout = resourceTimeout
        self.accountSub = accountSub
        self.lockFileURL = lockFileURL
    }
}

/// Local journal proving `(jobID, seq, prevManifestHash, manifestHash)` was promoted locally so
/// a crash before `seqStore.commit` or `clearPendingJob` completes idempotently on relaunch.
public struct BrokeredCommitJournal: Codable, Sendable, Equatable {
    public let jobID: String
    public let seq: UInt64
    public let prevManifestHash: String?
    public let manifestHash: String

    public init(jobID: String, seq: UInt64, prevManifestHash: String?, manifestHash: String) {
        self.jobID = jobID
        self.seq = seq
        self.prevManifestHash = prevManifestHash
        self.manifestHash = manifestHash
    }
}

/// Persisted (non-secret) descriptor of an in-flight brokered job so the app can resume after a restart
/// or across policy/app rotations.
public struct BrokeredPendingJob: Codable, Sendable, Equatable {
    public let jobID: String
    public let grantID: String
    public let tenantID: String
    public let seq: UInt64
    public let prevManifestHash: String?
    public let inputManifestSHA256: String
    public let allowedImageDigests: [String]
    public let allowedWeightsHashes: [String]
    public let cobatchMode: String
    public let cobatchMaxTenants: Int
    public var pendingPark: SealedParkGrant? = nil
    public var createdAtUnix: UInt64? = nil
    public var expiresAtUnix: UInt64? = nil
    public var firstSeenRunningUnix: UInt64? = nil
    public var accountSub: String? = nil
    public var policySHA256: String? = nil
    public var policyVersionAtPark: UInt64? = nil
    public var brokerReleaseVersionAtPark: UInt64? = nil
    public var archivedPolicyEnvelope: SignedReleasePolicyEnvelope? = nil
    public var archivedPolicyRekor: RekorInclusionBundle? = nil
    public var archivedBrokerRelease: SignedBrokerReleaseEnvelope? = nil
    public var archivedBrokerReleaseRekor: RekorInclusionBundle? = nil
    public var cachedGoogleJWKSByKid: [String: Data]? = nil
    public var commitJournal: BrokeredCommitJournal? = nil
    public var challengeReplacementsUsed: Int? = nil
    /// Set to `true` ONLY when the server/broker has confirmed a terminal state
    /// (`failed`/`timed_out`/`expired`/`cancelled`/`404 job_not_found`/`410 result_expired`/
    /// a broker attested as another one/signed non-acceptance on park).
    /// Prevents local clearing of an active/queued/parked build without server confirmation.
    public var serverConfirmedTerminal: Bool? = nil
    /// `true` when this job's create request went out WITHOUT the Dedicated pass header: a shared job, a job that
    /// asked to be shared and fell back to solo, or any job created while no pass was held. Such a job never
    /// attaches a pass later (a resume that re-parks), so a Standard build can never spend a stored pass.
    /// `nil` (jobs saved by older builds) keeps the earlier rule: a solo job attaches the pass it is given.
    public var passWithheld: Bool? = nil
    /// `true` for a background update (`BrokeredUpdates.swift`) that nobody has asked to see. Nil for a build, and for an
    /// update from the moment the person starts it with "Update now": from then on it is a build like any other.
    public var isBackgroundUpdate: Bool? = nil
    /// Until when the service holds the update before it runs, as it last said. Nil once it does not wait.
    public var heldUntilUnix: UInt64? = nil

    public init(
        jobID: String,
        grantID: String,
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?,
        inputManifestSHA256: String,
        allowedImageDigests: [String],
        allowedWeightsHashes: [String],
        cobatchMode: String,
        cobatchMaxTenants: Int,
        pendingPark: SealedParkGrant? = nil,
        createdAtUnix: UInt64? = nil,
        expiresAtUnix: UInt64? = nil,
        firstSeenRunningUnix: UInt64? = nil,
        accountSub: String? = nil,
        policySHA256: String? = nil,
        policyVersionAtPark: UInt64? = nil,
        brokerReleaseVersionAtPark: UInt64? = nil,
        archivedPolicyEnvelope: SignedReleasePolicyEnvelope? = nil,
        archivedPolicyRekor: RekorInclusionBundle? = nil,
        archivedBrokerRelease: SignedBrokerReleaseEnvelope? = nil,
        archivedBrokerReleaseRekor: RekorInclusionBundle? = nil,
        cachedGoogleJWKSByKid: [String: Data]? = nil,
        commitJournal: BrokeredCommitJournal? = nil,
        challengeReplacementsUsed: Int? = nil,
        serverConfirmedTerminal: Bool? = nil,
        passWithheld: Bool? = nil
    ) {
        self.jobID = jobID
        self.grantID = grantID
        self.tenantID = tenantID
        self.seq = seq
        self.prevManifestHash = prevManifestHash
        self.inputManifestSHA256 = inputManifestSHA256
        self.allowedImageDigests = allowedImageDigests
        self.allowedWeightsHashes = allowedWeightsHashes
        self.cobatchMode = cobatchMode
        self.cobatchMaxTenants = cobatchMaxTenants
        self.pendingPark = pendingPark
        self.createdAtUnix = createdAtUnix
        self.expiresAtUnix = expiresAtUnix
        self.firstSeenRunningUnix = firstSeenRunningUnix
        self.accountSub = accountSub
        self.policySHA256 = policySHA256
        self.policyVersionAtPark = policyVersionAtPark
        self.brokerReleaseVersionAtPark = brokerReleaseVersionAtPark
        self.archivedPolicyEnvelope = archivedPolicyEnvelope
        self.archivedPolicyRekor = archivedPolicyRekor
        self.archivedBrokerRelease = archivedBrokerRelease
        self.archivedBrokerReleaseRekor = archivedBrokerReleaseRekor
        self.cachedGoogleJWKSByKid = cachedGoogleJWKSByKid
        self.commitJournal = commitJournal
        self.challengeReplacementsUsed = challengeReplacementsUsed
        self.serverConfirmedTerminal = serverConfirmedTerminal
        self.passWithheld = passWithheld
    }
}

public struct BrokeredJobRunResult: Sendable {
    public let jobID: String
    public let grantID: String
    public let openedArtifact: OpenedOutputArtifact
    public let receipt: VerifiedReleaseReceipt
    public let verifiedPolicy: VerifiedReleasePolicy
    public let verifiedBrokerRelease: VerifiedBrokerRelease
    /// Non-nil when attested during this session; may be nil when collecting an already-completed job after a broker reboot.
    public let brokerIdentity: VerifiedBrokerIdentity?
    public let verifiedPolicyRekor: VerifiedRekorInclusion?
}

/// Merge-caches Google JWKS keys by `kid` so historical receipt verification
/// still succeeds if Google rotates a signing key while a parked job is waiting for collection.
final class MergingGoogleJWKSProvider: TEEJWKSProvider, @unchecked Sendable {
    private static let maxCachedKids = 64
    private let upstream: TEEJWKSProvider
    private let allowHistoricalFallback: Bool
    private let lock = NSLock()
    private var cachedByKid: [String: Data]
    private let onUpdate: (@Sendable ([String: Data]) -> Void)?

    init(
        upstream: TEEJWKSProvider,
        initialCache: [String: Data] = [:],
        allowHistoricalFallback: Bool = false,
        onUpdate: (@Sendable ([String: Data]) -> Void)? = nil
    ) {
        self.upstream = upstream
        self.cachedByKid = initialCache
        self.allowHistoricalFallback = allowHistoricalFallback
        self.onUpdate = onUpdate
    }

    var snapshot: [String: Data] {
        lock.lock(); defer { lock.unlock() }
        return cachedByKid
    }

    func jwks(from url: URL) async throws -> Data {
        do {
            let liveData = try await upstream.jwks(from: url)
            let merged = mergeLiveJWKS(liveData)
            return merged ?? liveData
        } catch {
            if allowHistoricalFallback, let cachedJSON = encodeCachedOnly() {
                return cachedJSON
            }
            throw error
        }
    }

    private func mergeLiveJWKS(_ liveData: Data) -> Data? {
        guard let obj = try? StrictJSONParser.parseObject(liveData),
              let liveKeys = obj["keys"]?.arrayValue else {
            return nil
        }
        var updated: [String: Data] = [:]
        lock.lock()
        var merged = cachedByKid
        for item in liveKeys {
            guard let keyObj = item.objectValue,
                  let kid = keyObj["kid"]?.stringValue, !kid.isEmpty else { continue }
            merged[kid] = CanonicalJSON.encode(.object(keyObj))
        }
        if merged.count > Self.maxCachedKids {
            let keep = Set(merged.keys.sorted().suffix(Self.maxCachedKids))
            merged = merged.filter { keep.contains($0.key) }
        }
        cachedByKid = merged
        updated = merged
        lock.unlock()

        onUpdate?(updated)

        guard allowHistoricalFallback else {
            return liveData
        }
        // Return live keys + any historical cached kids not present in live (live wins on collision).
        var liveKids: Set<String> = []
        var combinedKeys: [StrictJSONValue] = []
        for item in liveKeys {
            if let kid = item.objectValue?["kid"]?.stringValue { liveKids.insert(kid) }
            combinedKeys.append(item)
        }
        for (kid, rawKey) in updated.sorted(by: { $0.key < $1.key }) where !liveKids.contains(kid) {
            if let parsed = try? StrictJSONParser.parseObject(rawKey) {
                combinedKeys.append(.object(parsed))
            }
        }
        return CanonicalJSON.encode(.object(["keys": .array(combinedKeys)]))
    }

    private func encodeCachedOnly() -> Data? {
        lock.lock()
        let copy = cachedByKid
        lock.unlock()
        guard !copy.isEmpty else { return nil }
        let items: [StrictJSONValue] = copy.sorted(by: { $0.key < $1.key }).compactMap { _, raw in
            guard let parsed = try? StrictJSONParser.parseObject(raw) else { return nil }
            return .object(parsed)
        }
        guard !items.isEmpty else { return nil }
        return CanonicalJSON.encode(.object(["keys": .array(items)]))
    }
}

public final class BrokeredJobClient: @unchecked Sendable {
    private static let activeLock = NSLock()
    private static var activeTenants: Set<String> = []
    private static let maxChallengeReplacements = 2
    private static let historicalCollectionMaxWindowSeconds: UInt64 = 30 * 86_400
    private static let runningDeadlineSeconds: UInt64 = 7 * 3_600
    private static let parkedExpiryGraceSeconds: UInt64 = 3_600

    static func beginTenantRun(_ tenant: String, lockFileURL: URL?) throws -> Int32? {
        activeLock.lock()
        guard activeTenants.insert(tenant).inserted else {
            activeLock.unlock()
            throw BrokeredJobClientError.pendingJobExists
        }
        activeLock.unlock()

        guard let lockFileURL else { return nil }
        let parent = lockFileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fd = open(lockFileURL.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        if fd < 0 {
            activeLock.lock(); activeTenants.remove(tenant); activeLock.unlock()
            throw BrokeredJobClientError.pendingJobExists
        }
        if flock(fd, LOCK_EX | LOCK_NB) != 0 {
            close(fd)
            activeLock.lock(); activeTenants.remove(tenant); activeLock.unlock()
            throw BrokeredJobClientError.pendingJobExists
        }
        return fd
    }

    static func endTenantRun(_ tenant: String, lockFD: Int32?) {
        if let fd = lockFD {
            flock(fd, LOCK_UN)
            close(fd)
        }
        activeLock.lock(); defer { activeLock.unlock() }
        activeTenants.remove(tenant)
    }

    public static let pendingAccountPrefix = "threadline.tee.brokered-pending."

    public let config: BrokeredJobClientConfiguration
    public let trustAnchor: CompiledRootTrustAnchor
    private let keyStore: TEEKeyStore
    let sealer: ParkGrantSealer
    private let jwksProvider: TEEJWKSProvider
    private let protocolClasses: [AnyClass]?
    private let nonceGenerator: @Sendable () throws -> Data
    let now: @Sendable () -> Date
    private let sleeper: @Sendable (TimeInterval) async throws -> Void
    private let tokenLock = NSLock()
    private var cachedDynamicToken: String?

    public init(
        config: BrokeredJobClientConfiguration,
        trustAnchor: CompiledRootTrustAnchor,
        keyStore: TEEKeyStore,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        protocolClasses: [AnyClass]? = nil,
        nonceGenerator: (@Sendable () throws -> Data)? = nil,
        now: @escaping @Sendable () -> Date = { Date() },
        sleeper: (@Sendable (TimeInterval) async throws -> Void)? = nil
    ) throws {
        let scheme = config.baseURL.scheme?.lowercased()
        let host = config.baseURL.host?.lowercased() ?? ""
        let isLocal = host == "127.0.0.1" || host == "localhost" || host == "::1"
        guard scheme == "https" || (config.allowInsecureLocalhost && scheme == "http" && isLocal) else {
            throw BrokeredJobClientError.insecureBaseURL
        }
        self.config = config
        self.trustAnchor = trustAnchor
        self.keyStore = keyStore
        self.sealer = ParkGrantSealer(keyStore: keyStore)
        self.jwksProvider = jwksProvider
        self.protocolClasses = protocolClasses
        self.nonceGenerator = nonceGenerator ?? {
            var n = Data(count: 32)
            let rc = n.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            guard rc == errSecSuccess else { throw BrokeredJobClientError.randomGenerationFailed }
            return n
        }
        self.now = now
        self.sleeper = sleeper ?? { s in if s > 0 { try await Task.sleep(nanoseconds: UInt64(s * 1_000_000_000)) } }
    }

    public var parkGrantSealer: ParkGrantSealer { sealer }

    /// Brokered tenant id = `SHA256(tenant_pub)` of the persistent per-Mac Ed25519 tenant key.
    public func tenantID() throws -> String { try sealer.tenantID() }

    private func pendingAccount(_ tenantID: String) -> String { Self.pendingAccountPrefix + tenantID }

    public func pendingJob() throws -> BrokeredPendingJob? {
        try Self.pendingJob(keyStore: keyStore)
    }

    /// Pending (parked, not yet collected) brokered job for this Mac's tenant key, if any.
    public static func pendingJob(keyStore: TEEKeyStore) throws -> BrokeredPendingJob? {
        let tid = try ParkGrantSealer(keyStore: keyStore).tenantID()
        guard let data = try keyStore.load(account: pendingAccountPrefix + tid) else { return nil }
        return try JSONDecoder().decode(BrokeredPendingJob.self, from: data)
    }

    func savePending(_ p: BrokeredPendingJob) throws {
        try keyStore.save(account: pendingAccount(p.tenantID), data: try JSONEncoder().encode(p))
    }

    /// Records the local commit journal on the active pending record right after local graph promotion.
    public func saveCommitJournal(_ journal: BrokeredCommitJournal, tenantID: String) throws {
        guard let data = try keyStore.load(account: pendingAccount(tenantID)),
              var pending = try? JSONDecoder().decode(BrokeredPendingJob.self, from: data),
              pending.jobID == journal.jobID else {
            return
        }
        pending.commitJournal = journal
        try savePending(pending)
    }

    func clearPending(_ tenantID: String, expectedJobID: String? = nil) {
        if let expectedJobID,
           let data = try? keyStore.load(account: pendingAccount(tenantID)),
           let existing = try? JSONDecoder().decode(BrokeredPendingJob.self, from: data),
           existing.jobID != expectedJobID {
            return
        }
        try? keyStore.delete(account: pendingAccount(tenantID))
    }

    /// Explicitly removes any stored pending job envelope for `tenantID` once decrypted outputs have
    /// been durably saved and `seqStore` committed. Intentionally preserves the
    /// `.released`/`.lost` anti-reuse record in `ParkGrantSealer` so a finalized grant can never be re-used.
    public func clearPendingJob(tenantID: String, expectedJobID: String? = nil) {
        clearPending(tenantID, expectedJobID: expectedJobID)
    }

    /// Saves a pending job as ended and records `.lost` in `ParkGrantSealer`. `discardLostPending` needs both, so a save
    /// that fails is thrown: a build called lost but not saved as ended could be neither resumed nor replaced.
    func confirmTerminal(_ pending: inout BrokeredPendingJob) throws {
        var ended = pending
        ended.serverConfirmedTerminal = true
        try savePending(ended)
        try sealer.markLost(grantID: ended.grantID)
        pending = ended
    }

    /// Puts back a build of which only one half of `confirmTerminal` is on disk, because the app stopped or a save failed
    /// between the two, or because an older version recorded the loss alone. That half does not say whether the job
    /// ended: after a broker restart it may even have finished. So the server is asked again, about the same grant.
    private func reopenHalfEnded(_ pending: inout BrokeredPendingJob, lost: Bool) throws {
        if lost { try sealer.reopenUnconfirmedLoss(grantID: pending.grantID) }
        guard pending.serverConfirmedTerminal == true else { return }
        pending.serverConfirmedTerminal = nil
        try savePending(pending)
    }

    private func verifySameBootOrConfirmTerminal(_ pending: inout BrokeredPendingJob, current: VerifiedBrokerIdentity) throws {
        do {
            try sealer.requireSameBoot(grantID: pending.grantID, current: current)
        } catch let err as ParkGrantSealerError {
            if case .brokerRebooted = err {
                try confirmTerminal(&pending)
            }
            throw err
        }
    }

    /// A park refused without a valid broker signature (`broker_epoch_mismatch`, `policy_mismatch`, or `challenge_expired`
    /// with no proof) is only the scheduler's word: the broker may hold the grant. Returns when a worker has taken the job,
    /// so the build goes on as usual. Otherwise the broker itself is asked: only an attested identity other than the one the
    /// grant was sealed to ends the build, because that broker can no longer open the grant.
    private func settleUnprovenRefusal(
        session: URLSession, pending: inout BrokeredPendingJob, trust: Trust, jwks: TEEJWKSProvider
    ) async throws {
        let status = try await fetchJobStatus(session: session, pending: &pending)
        if Self.takenByWorkerStatuses.contains(status) { return }
        let fetched = try await fetchAttestation(session: session, allocateChallenge: false)
        let current: AttestedBrokerIdentity
        do {
            current = try await BrokerAttestationVerifier(release: trust.release, jwksProvider: jwks, now: now)
                .verifyIdentityOnly(fetched.response, clientNonce: fetched.nonce)
        } catch where Self.isServerMovedOn(error) {
            throw BrokeredJobClientError.trustUpdateNeeded
        }
        guard try !sealer.isSealed(grantID: pending.grantID, to: current) else {
            throw BrokeredJobClientError.serviceUnavailable("park_refusal_unconfirmed")
        }
        try confirmTerminal(&pending)
        throw BrokeredJobClientError.brokerEpochMismatch(grantID: pending.grantID)
    }

    /// Forget a server-confirmed terminal (`.lost`) pending job so the user can explicitly start a new build.
    /// Refuses to clear any active, queued, parked, or unconfirmed pending job (returns `false` and leaves local state intact).
    /// Also refuses while a run holds this tenant, in this copy of the app or another: a build saved as ended may be about
    /// to get its replacement grant, under the same job id.
    @discardableResult
    public func discardLostPending() throws -> Bool {
        let tenant = try sealer.tenantID()
        let lockFD: Int32?
        do { lockFD = try Self.beginTenantRun(tenant, lockFileURL: config.lockFileURL) } catch BrokeredJobClientError.pendingJobExists { return false }
        defer { Self.endTenantRun(tenant, lockFD: lockFD) }
        guard let p = try pendingJob() else { return false }
        guard p.serverConfirmedTerminal == true,
              let rec = try sealer.record(grantID: p.grantID),
              rec.state == .lost else {
            return false
        }
        clearPending(p.tenantID, expectedJobID: p.jobID)
        return true
    }

    // MARK: - Trust

    struct Trust {
        let policy: VerifiedReleasePolicy
        let policyRekor: VerifiedRekorInclusion?
        let release: VerifiedBrokerRelease
    }

    var trustEvaluator: BrokeredTrustEvaluator {
        BrokeredTrustEvaluator(
            trustAnchor: trustAnchor, keyStore: keyStore, requireRekorInclusion: config.requireRekorInclusion,
            minimumPolicyVersion: config.minimumPolicyVersion, minimumReleaseVersion: config.minimumReleaseVersion, now: now
        )
    }

    /// Verifies one trust pair offline. It does NOT move an anti-rollback floor: floors move only after a broker
    /// attestation matched the pair (`attestBroker`, `attestSelecting`).
    private func verifyTrust(
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekor: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekor: RekorInclusionBundle
    ) throws -> Trust {
        let verified = try trustEvaluator.verify(
            signedPolicy: signedPolicy, policyRekor: policyRekor,
            brokerRelease: brokerRelease, brokerReleaseRekor: brokerReleaseRekor
        )
        return Trust(policy: verified.policy, policyRekor: verified.policyRekor, release: verified.release)
    }

    /// Verifies archived park-time trust envelopes for collecting a completed job after a policy
    /// rotation or app update. Never raises or lowers the global version floor.
    private func verifyHistoricalTrustForCompletedJob(
        pending: BrokeredPendingJob,
        verifiedAtUnix: UInt64,
        fallbackPolicy: SignedReleasePolicyEnvelope,
        fallbackPolicyRekor: RekorInclusionBundle?,
        fallbackBrokerRelease: SignedBrokerReleaseEnvelope,
        fallbackBrokerReleaseRekor: RekorInclusionBundle
    ) throws -> Trust {
        // Pendings without `createdAtUnix` / `expiresAtUnix` receive NO historical exemption.
        guard let createdAtUnix = pending.createdAtUnix,
              let expiresAtUnix = pending.expiresAtUnix,
              let archivedPolicy = pending.archivedPolicyEnvelope,
              let archivedBroker = pending.archivedBrokerRelease,
              let archivedBrokerRekor = pending.archivedBrokerReleaseRekor else {
            return try verifyTrust(
                signedPolicy: fallbackPolicy,
                policyRekor: fallbackPolicyRekor,
                brokerRelease: fallbackBrokerRelease,
                brokerReleaseRekor: fallbackBrokerReleaseRekor
            )
        }

        let nowUnix = UInt64(max(0, now().timeIntervalSince1970))
        guard nowUnix <= expiresAtUnix + Self.historicalCollectionMaxWindowSeconds else {
            throw ReleasePolicyError.policyExpired
        }
        let skew = UInt64(TEEProtocolConstants.maxClockSkewSeconds)
        let minAllowed = createdAtUnix > skew ? (createdAtUnix - skew) : 0
        let maxAllowed = expiresAtUnix + 1_800
        guard verifiedAtUnix >= minAllowed && verifiedAtUnix <= maxAllowed else {
            throw ParkGrantSealerError.releaseReceiptInvalid("verified_at outside historical grant window")
        }

        let releaseClock = Date(timeIntervalSince1970: TimeInterval(verifiedAtUnix))
        let policyVerifier = ReleaseTrustPolicyVerifier(trustAnchor: trustAnchor, keyStore: nil, now: { releaseClock })
        let policy = try policyVerifier.verifyHistorical(
            archivedPolicy,
            at: releaseClock,
            minVersionFloor: pending.policyVersionAtPark ?? 1
        )
        if let recordedSHA = pending.policySHA256 {
            guard TEEProtocolConstants.constantTimeEqual(Data(policy.policySHA256Hex.utf8), Data(recordedSHA.utf8)) else {
                throw ParkGrantSealerError.policyMismatch
            }
        }
        let verifiedRekor: VerifiedRekorInclusion?
        if let archivedRekor = pending.archivedPolicyRekor {
            verifiedRekor = try RekorInclusionVerifier(trustAnchor: trustAnchor)
                .verify(archivedRekor, expectedSHA256Hex: policy.policySHA256Hex)
        } else if config.requireRekorInclusion {
            throw BrokeredJobClientError.rekorInclusionRequired
        } else {
            verifiedRekor = nil
        }

        let releaseVerifier = BrokerReleasePolicyVerifier(trustAnchor: trustAnchor, keyStore: nil, now: { releaseClock })
        let release = try releaseVerifier.verifyHistorical(
            archivedBroker,
            rekorBundle: archivedBrokerRekor,
            at: releaseClock,
            minVersionFloor: pending.brokerReleaseVersionAtPark ?? 1
        )
        try release.requireWorkerPolicy(policy)
        return Trust(policy: policy, policyRekor: verifiedRekor, release: release)
    }

    /// Challenge-free preflight: verifies live broker reachability & policy parity
    /// before uploading large ciphertext bundles, without consuming a one-time broker challenge slot.
    public func preflightBroker(
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle
    ) async throws -> VerifiedBrokerIdentity {
        let trust = try verifyTrust(
            signedPolicy: signedPolicy,
            policyRekor: policyRekorBundle,
            brokerRelease: brokerRelease,
            brokerReleaseRekor: brokerReleaseRekorBundle
        )
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        let (broker, _) = try await attestBroker(
            session: session,
            trust: trust,
            allocateChallenge: false,
            jwks: jwksProvider
        )
        return broker
    }

    /// Challenge-free preflight over several trust candidates: attests the broker once, picks the candidate it matches
    /// (see `attestSelecting`) and commits the floors of that pair only. Throws `trustUpdateNeeded` when the server
    /// runs a policy or release none of the candidates is. A job then runs with the selected candidate's documents.
    public func preflightBroker(candidates: [BrokeredTrustCandidate]) async throws -> BrokeredTrustSelection {
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        return try await attestSelecting(
            session: session, candidates: candidates, allocateChallenge: false, jwks: jwksProvider
        ).selection
    }

    /// The worker images a shared job may use: the policy digests that are also listed as multi-tenant worker
    /// images by the signed broker release. Throws when the release is not opted in, lists none, or shares none.
    private static func sharedWorkerImages(_ trust: Trust) throws -> [String] {
        guard trust.release.cobatchMode == BrokerProtocol.cobatchOptInShared else {
            throw ParkGrantSealerError.invalidInput("broker not opted in to shared_tee_v1")
        }
        guard !trust.release.multiTenantWorkerDigests.isEmpty else {
            throw ParkGrantSealerError.invalidInput("broker release has empty multi_tenant_worker_digests")
        }
        let allowed = trust.policy.approvedImageDigests.intersection(Set(trust.release.multiTenantWorkerDigests)).sorted()
        guard !allowed.isEmpty else {
            throw ParkGrantSealerError.invalidInput("no approved multi-tenant worker image digests")
        }
        return allowed
    }

    // MARK: - Run

    public func run(
        bundles: [EncryptedInputBundle],
        priorStateKey: Data?,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool = true,
        onStageChange: (@Sendable (BrokeredStage) -> Void)? = nil
    ) async throws -> BrokeredJobRunResult {
        let outcome = try await submit(
            kind: .build, bundles: bundles, priorStateKey: priorStateKey, clientExportKey: clientExportKey, seqStore: seqStore,
            signedPolicy: signedPolicy, policyRekorBundle: policyRekorBundle, brokerRelease: brokerRelease,
            brokerReleaseRekorBundle: brokerReleaseRekorBundle, commitSeqOnSuccess: commitSeqOnSuccess,
            clearPendingOnSuccess: clearPendingOnSuccess, onStageChange: onStageChange
        )
        guard case .finished(let result) = outcome else { throw BrokeredJobClientError.resultTimedOut }
        return result
    }

    /// What a new job is for. A build is followed to its result; an update is left with the service once its key is parked.
    enum JobKind { case build, update }

    /// Where a call left a job: with its result, or still with the service (its last status).
    enum JobOutcome {
        case finished(BrokeredJobRunResult)
        case left(status: String)
    }

    /// The job a `submit` made last, for when it breaks off.
    private final class CreatedJob { var jobID: String? }

    func submit(
        kind: JobKind,
        bundles: [EncryptedInputBundle],
        priorStateKey: Data?,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool,
        onStageChange: (@Sendable (BrokeredStage) -> Void)?
    ) async throws -> JobOutcome {
        let activeTenant = try sealer.tenantID()
        let lockFD = try Self.beginTenantRun(activeTenant, lockFileURL: config.lockFileURL)
        defer { Self.endTenantRun(activeTenant, lockFD: lockFD) }
        guard try pendingJob() == nil else { throw BrokeredJobClientError.pendingJobExists }
        guard !bundles.isEmpty else { throw BrokeredJobClientError.emptyBundles }
        guard bundles.count <= BrokerProtocol.maxBundlesPerJob else {
            throw BrokeredJobClientError.bundleLimitExceeded(count: bundles.count, limit: BrokerProtocol.maxBundlesPerJob)
        }
        for b in bundles where !EncryptedInputBundle.isValidBundleID(b.bundleID) {
            throw BrokeredJobClientError.invalidBundleID(b.bundleID)
        }
        let created = CreatedJob()
        do {
            onStageChange?(.verifyingTrust)
            let trust = try verifyTrust(
                signedPolicy: signedPolicy, policyRekor: policyRekorBundle,
                brokerRelease: brokerRelease, brokerReleaseRekor: brokerReleaseRekorBundle
            )
            let tenantID = try sealer.tenantID()
            let (seq, prevHash) = try seqStore.expectedNext(for: tenantID)
            let sorted = bundles.sorted { $0.bundleID < $1.bundleID }
            let inputSHA = DirectJobClient.computeInputManifestSHA256(bundles: sorted)
            let declaredTotalBytes = sorted.reduce(0) { $0 + $1.ciphertext.count }

            let session = makeSession()
            defer { session.invalidateAndCancel() }
            let weights = trust.policy.approvedWeightsHashes.sorted()

            // Allow a single transparent solo fallback (`cobatch_mode="none"`, `max_tenants=1`)
            // if the server returns `403 {"detail":"shared_mode_disabled"}` on a shared run.
            // A job that asked to be shared never carries the Dedicated pass, even after it fell back to solo.
            let askedShared = config.cobatchConsent
            var useShared = askedShared
            var didSoloFallback = false
            while true {
                // 1. Validate co-batch eligibility before creating the job or uploading (fail closed at decision
                //    time). The checks run on verified trust only. If they refuse and the caller allowed the solo
                //    fallback, the job is created solo; otherwise the refusal is thrown. This only ever moves
                //    towards solo (the stricter mode) and nothing is created or uploaded before it is decided.
                var images: [String] = []
                if useShared {
                    do {
                        images = try Self.sharedWorkerImages(trust)
                    } catch where config.cobatchFallbackToSolo {
                        useShared = false
                    }
                }
                if !useShared { images = trust.policy.approvedImageDigests.sorted() }
                let cobatchMode = useShared ? "shared_tee_v1" : "none"
                let effectiveMaxTenants = useShared ? config.cobatchMaxTenants : 1

                do {
                    return try await executeRunAttempt(
                        kind: kind,
                        created: created,
                        session: session,
                        trust: trust,
                        tenantID: tenantID,
                        seq: seq,
                        prevHash: prevHash,
                        sorted: sorted,
                        inputSHA: inputSHA,
                        declaredTotalBytes: declaredTotalBytes,
                        useShared: useShared,
                        withholdPass: askedShared && !useShared,
                        cobatchMode: cobatchMode,
                        effectiveMaxTenants: effectiveMaxTenants,
                        images: images,
                        weights: weights,
                        priorStateKey: priorStateKey,
                        clientExportKey: clientExportKey,
                        seqStore: seqStore,
                        signedPolicy: signedPolicy,
                        policyRekorBundle: policyRekorBundle,
                        brokerRelease: brokerRelease,
                        brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                        commitSeqOnSuccess: commitSeqOnSuccess,
                        clearPendingOnSuccess: clearPendingOnSuccess,
                        onStageChange: onStageChange
                    )
                } catch BrokeredJobClientError.sharedModeDisabled where useShared && !didSoloFallback && ((try? pendingJob()) == nil) {
                    didSoloFallback = true
                    useShared = false
                    continue
                }
            }
        } catch {
            // An update that broke off before its key was parked would keep the account's one place until the service notices.
            if kind == .update, let jobID = created.jobID, (try? pendingJob()) == nil { await dropUnsentUpdate(jobID: jobID) }
            emitTerminalStageIfNeeded(error: error, onStageChange: onStageChange)
            throw error
        }
    }

    private func executeRunAttempt(
        kind: JobKind,
        created: CreatedJob,
        session: URLSession,
        trust: Trust,
        tenantID: String,
        seq: UInt64,
        prevHash: String?,
        sorted: [EncryptedInputBundle],
        inputSHA: String,
        declaredTotalBytes: Int,
        useShared: Bool,
        withholdPass: Bool,
        cobatchMode: String,
        effectiveMaxTenants: Int,
        images: [String],
        weights: [String],
        priorStateKey: Data?,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool,
        onStageChange: (@Sendable (BrokeredStage) -> Void)?
    ) async throws -> JobOutcome {
        // 2. Create job (with cobatch_mode + declared_total_bytes) + upload bundles FIRST so long
        //    uploads cannot expire the one-time broker challenge_id.
        onStageChange?(.uploadingEncryptedMessages)
        let jobID = try await createJob(
            kind: kind,
            session: session,
            tenantID: tenantID,
            seq: seq,
            prev: prevHash,
            inputSHA: inputSHA,
            bundleIDs: sorted.map(\.bundleID),
            cobatchMode: cobatchMode,
            isShared: useShared,
            withholdPass: withholdPass,
            declaredTotalBytes: declaredTotalBytes
        )
        created.jobID = jobID
        for b in sorted {
            try await uploadWithRetry(session: session, jobID: jobID, bundle: b)
        }

        // 3. Attest broker (`allocate_challenge=true`), persist archived trust + recovery material,
        //    then submit the sealed grant. Allow up to 2 replacement grants ONLY with broker-signed
        //    `expired_challenge_proof`.
        var bundleKeys: [String: Data] = [:]
        for b in sorted { bundleKeys[b.bundleID] = b.bundleKey }
        let cachingJWKS = MergingGoogleJWKSProvider(upstream: jwksProvider)

        var replacementsUsed = 0
        while true {
            let grantID = "grant-" + TEEProtocolConstants.hexEncode(try nonceGenerator().prefix(12))
            onStageChange?(.attestingBroker)
            let (broker, maybeChallengeID) = try await attestBroker(
                session: session,
                trust: trust,
                allocateChallenge: true,
                jwks: cachingJWKS
            )
            guard let challengeID = maybeChallengeID, BrokerProtocol.isValidID(challengeID) else {
                throw BrokeredJobClientError.invalidResponse(step: "broker_attestation", detail: "missing challenge_id")
            }

            onStageChange?(.parkingGrant)
            let grant = try sealer.sealGrant(
                ParkGrantInput(
                    grantID: grantID, jobID: jobID, seq: seq, prevManifestHash: prevHash,
                    inputManifestSHA256: inputSHA, bundleKeys: bundleKeys, priorStateKey: priorStateKey,
                    clientExportPubKey: clientExportKey.publicKeyData, allowedWorkerImageDigests: images,
                    allowedWorkerWeightsHashes: weights, challengeID: challengeID, ttlSeconds: config.grantTTLSeconds,
                    cobatchMode: cobatchMode, cobatchMaxTenants: effectiveMaxTenants
                ),
                broker: broker, workerPolicy: trust.policy, brokerRelease: trust.release, now: now()
            )
            let createdUnix = UInt64(max(0, now().timeIntervalSince1970))
            let expiresUnix = createdUnix + UInt64(max(BrokerProtocol.minGrantTTLSeconds, config.grantTTLSeconds))
            var pending = BrokeredPendingJob(
                jobID: jobID,
                grantID: grantID,
                tenantID: tenantID,
                seq: seq,
                prevManifestHash: prevHash,
                inputManifestSHA256: inputSHA,
                allowedImageDigests: images,
                allowedWeightsHashes: weights,
                cobatchMode: cobatchMode,
                cobatchMaxTenants: effectiveMaxTenants,
                pendingPark: grant,
                createdAtUnix: createdUnix,
                expiresAtUnix: expiresUnix,
                firstSeenRunningUnix: nil,
                accountSub: config.accountSub,
                policySHA256: trust.policy.policySHA256Hex,
                policyVersionAtPark: trust.policy.policyVersion,
                brokerReleaseVersionAtPark: trust.release.releaseVersion,
                archivedPolicyEnvelope: signedPolicy,
                archivedPolicyRekor: policyRekorBundle,
                archivedBrokerRelease: brokerRelease,
                archivedBrokerReleaseRekor: brokerReleaseRekorBundle,
                cachedGoogleJWKSByKid: cachingJWKS.snapshot.isEmpty ? nil : cachingJWKS.snapshot,
                commitJournal: nil,
                challengeReplacementsUsed: replacementsUsed,
                passWithheld: useShared || withholdPass || entitlementPass == nil
            )
            if kind == .update { pending.isBackgroundUpdate = true }
            _ = try sealer.prepareGrantRecord(for: grant, broker: broker)
            try savePending(pending)

            var brokerHasGrant = true
            do {
                let parkOutcome = try await park(
                    session: session,
                    jobID: jobID,
                    grant: grant,
                    challengeID: challengeID,
                    isShared: useShared,
                    withholdPass: withholdPass
                )
                switch parkOutcome {
                case .accepted(let parkReceipt, let heldUntil):
                    _ = try sealer.verifyParkReceipt(parkReceipt, for: grant, broker: broker)
                    pending.heldUntilUnix = heldUntil
                case .alreadyConsumed:
                    // Ack was lost and the broker already consumed this exact grant.
                    // NEVER re-seal a new grant (preserves max_attempts == 1).
                    _ = try sealer.recordAlreadyConsumedGrant(for: grant, broker: broker)
                case .refused(let expiryProof):
                    guard let expiryProof,
                          sealer.verifyChallengeExpiredProof(
                            expiryProof,
                            grantID: grantID,
                            jobID: jobID,
                            challengeID: challengeID,
                            brokerSignPub: broker.signPub,
                            expectedBootID: broker.bootID
                          ) else {
                        // Nothing signed says that the broker did not accept the grant.
                        try await settleUnprovenRefusal(session: session, pending: &pending, trust: trust, jwks: cachingJWKS)
                        brokerHasGrant = false
                        break
                    }
                    // Saved as ended before the replacement is tried: if that fails or the app quits, the person can
                    // start again. The replacement saves a new, live pending job in its place.
                    try confirmTerminal(&pending)
                    guard replacementsUsed < Self.maxChallengeReplacements else {
                        throw BrokeredJobClientError.grantLost(grantID: grantID)
                    }
                    replacementsUsed += 1
                    continue
                }
            } catch let err as BrokeredJobClientError {
                // Any other refusal, a pass one included, keeps the build: it is unsigned, and the broker may hold the grant.
                if case .sharedModeDisabled = err {
                    // Server rejected parking a shared job. Confirm the server job is actually terminal
                    // before clearing local pending & allowing solo fallback so we never orphan or duplicate
                    // a live job on the server.
                    let statusAfterReject: String
                    do {
                        statusAfterReject = try await fetchJobStatus(session: session, pending: &pending)
                    } catch {
                        // Clear local pending & allow solo fallback ONLY when `fetchJobStatus` confirmed
                        // a server terminal state (`serverConfirmedTerminal == true`); otherwise retain
                        // local pending safely (inconclusive network/503/non-terminal error).
                        if pending.serverConfirmedTerminal == true {
                            clearPending(tenantID, expectedJobID: jobID)
                        }
                        throw err
                    }
                    if statusAfterReject == "completed" {
                        pending.pendingPark = nil
                        try? savePending(pending)
                        return .finished(try await collectCompleted(
                            session: session,
                            pending: pending,
                            broker: broker,
                            liveTrust: trust,
                            signedPolicy: signedPolicy,
                            policyRekorBundle: policyRekorBundle,
                            brokerRelease: brokerRelease,
                            brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                            clientExportKey: clientExportKey,
                            seqStore: seqStore,
                            commitSeqOnSuccess: commitSeqOnSuccess,
                            clearPendingOnSuccess: clearPendingOnSuccess,
                            isResumePath: false,
                            onStageChange: onStageChange
                        ))
                    }
                    // Server still reports the job live (`queued`/`parked`/`batched`/`running`):
                    // retain local pending safely and do NOT create a duplicate solo job.
                    throw err
                }
                throw err
            }

            // Without a broker acknowledgement the sealed grant is kept, so a later resume can still send the same one.
            if brokerHasGrant {
                pending.pendingPark = nil
                try savePending(pending)
            }
            onStageChange?(.parked(grantID: grantID))
            if kind == .update { return .left(status: "parked") }

            return .finished(try await finish(
                session: session,
                pending: pending,
                broker: broker,
                liveTrust: trust,
                signedPolicy: signedPolicy,
                policyRekorBundle: policyRekorBundle,
                brokerRelease: brokerRelease,
                brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                clientExportKey: clientExportKey,
                seqStore: seqStore,
                commitSeqOnSuccess: commitSeqOnSuccess,
                clearPendingOnSuccess: clearPendingOnSuccess,
                isResumePath: false,
                onStageChange: onStageChange
            ))
        }
    }

    /// Resumes a previously parked job (e.g. after an app restart or policy/app update).
    /// Polls `/status` FIRST before checking live trust expiry so completed jobs can be collected
    /// using their archived park-time trust envelopes.
    public func resumePending(
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool = true,
        trustCandidates: [BrokeredTrustCandidate]? = nil,
        onStageChange: (@Sendable (BrokeredStage) -> Void)? = nil
    ) async throws -> BrokeredJobRunResult {
        let outcome = try await resume(
            follow: true, collect: true, clientExportKey: clientExportKey, seqStore: seqStore, signedPolicy: signedPolicy,
            policyRekorBundle: policyRekorBundle, brokerRelease: brokerRelease, brokerReleaseRekorBundle: brokerReleaseRekorBundle,
            commitSeqOnSuccess: commitSeqOnSuccess, clearPendingOnSuccess: clearPendingOnSuccess,
            trustCandidates: trustCandidates, onStageChange: onStageChange
        )
        guard case .finished(let result) = outcome else { throw BrokeredJobClientError.resultTimedOut }
        return result
    }

    /// Takes up the pending job. With `follow` it polls until there is a result. Without, it looks once, and collects a result
    /// that is ready only if `collect` says so.
    func resume(
        follow: Bool,
        collect: Bool,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool,
        trustCandidates: [BrokeredTrustCandidate]?,
        onStageChange: (@Sendable (BrokeredStage) -> Void)?
    ) async throws -> JobOutcome {
        let activeTenant = try sealer.tenantID()
        let lockFD = try Self.beginTenantRun(activeTenant, lockFileURL: config.lockFileURL)
        defer { Self.endTenantRun(activeTenant, lockFD: lockFD) }
        guard var pending = try pendingJob() else { throw BrokeredJobClientError.noPendingJob }
        do {
            guard BrokerProtocol.isValidID(pending.jobID), BrokerProtocol.isValidID(pending.grantID) else {
                throw BrokeredJobClientError.invalidResponse(step: "resume_pending", detail: "job_id/grant_id")
            }
            guard let existingRec = try sealer.record(grantID: pending.grantID) else {
                throw ParkGrantSealerError.grantNotFound(grantID: pending.grantID)
            }
            let recordedLost = existingRec.state == .lost
            if recordedLost, pending.serverConfirmedTerminal == true {
                throw ParkGrantSealerError.grantLost(grantID: pending.grantID)
            }
            try reopenHalfEnded(&pending, lost: recordedLost)

            let session = makeSession()
            defer { session.invalidateAndCancel() }

            // Check `/status` BEFORE requiring unexpired live trust so already-completed jobs
            // remain collectible even after a 14-day policy rotation or app update.
            if let grant = pending.pendingPark {
                let preStatus = try await fetchJobStatus(session: session, pending: &pending)
                if preStatus == "completed" {
                    guard collect else { return .left(status: preStatus) }
                    return .finished(try await collectCompleted(
                        session: session,
                        pending: pending,
                        broker: nil,
                        liveTrust: nil,
                        signedPolicy: signedPolicy,
                        policyRekorBundle: policyRekorBundle,
                        brokerRelease: brokerRelease,
                        brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                        clientExportKey: clientExportKey,
                        seqStore: seqStore,
                        commitSeqOnSuccess: commitSeqOnSuccess,
                        clearPendingOnSuccess: clearPendingOnSuccess,
                        isResumePath: true,
                        onStageChange: onStageChange
                    ))
                }
                onStageChange?(.verifyingTrust)
                let liveTrust: Trust
                if let trustCandidates {
                    // The same selection a new build runs: a job parked before a rollout keeps working while the broker
                    // still runs its policy, and gets `trustUpdateNeeded` (nothing is replayed) when it does not.
                    onStageChange?(.attestingBroker)
                    liveTrust = try await attestSelecting(
                        session: session, candidates: trustCandidates, allocateChallenge: false, jwks: jwksProvider
                    ).trust
                } else {
                    liveTrust = try verifyTrust(
                        signedPolicy: signedPolicy, policyRekor: policyRekorBundle,
                        brokerRelease: brokerRelease, brokerReleaseRekor: brokerReleaseRekorBundle
                    )
                }
                do {
                    let parkOutcome = try await park(
                        session: session,
                        jobID: pending.jobID,
                        grant: grant,
                        challengeID: grant.challengeID,
                        isShared: pending.cobatchMode == "shared_tee_v1",
                        withholdPass: pending.passWithheld == true
                    )
                    switch parkOutcome {
                    case .accepted(let ack, let heldUntil):
                        try sealer.verifyReplayedParkReceipt(ack, for: grant)
                        pending.pendingPark = nil
                        pending.heldUntilUnix = heldUntil
                        try savePending(pending)
                    case .alreadyConsumed:
                        // Older brokers cannot replay acknowledgements; release verification remains mandatory.
                        pending.pendingPark = nil
                        try savePending(pending)
                    case .refused(let expiryProof):
                        guard let expiryProof,
                              let recSignPub = Data(base64Encoded: existingRec.signPubB64),
                              sealer.verifyChallengeExpiredProof(
                                expiryProof,
                                grantID: pending.grantID,
                                jobID: pending.jobID,
                                challengeID: grant.challengeID,
                                brokerSignPub: recSignPub,
                                expectedBootID: existingRec.bootID
                              ) else {
                            // When it returns, the job is running or finished and is followed below like any other.
                            try await settleUnprovenRefusal(session: session, pending: &pending, trust: liveTrust, jwks: jwksProvider)
                            break
                        }
                        try confirmTerminal(&pending)
                        throw BrokeredJobClientError.grantLost(grantID: pending.grantID)
                    }
                } catch BrokeredJobClientError.challengeRetryable {
                    // `challenge_unknown_or_used`: re-check status & live broker boot.
                    let afterStatus = try await fetchJobStatus(session: session, pending: &pending)
                    if afterStatus == "completed" {
                        guard collect else { return .left(status: afterStatus) }
                        return .finished(try await collectCompleted(
                            session: session,
                            pending: pending,
                            broker: nil,
                            liveTrust: liveTrust,
                            signedPolicy: signedPolicy,
                            policyRekorBundle: policyRekorBundle,
                            brokerRelease: brokerRelease,
                            brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                            clientExportKey: clientExportKey,
                            seqStore: seqStore,
                            commitSeqOnSuccess: commitSeqOnSuccess,
                            clearPendingOnSuccess: clearPendingOnSuccess,
                            isResumePath: true,
                            onStageChange: onStageChange
                        ))
                    }
                    // Check if the live broker rebooted while this challenge was in flight (only while still queued/parked;
                    // a `batched`/`running` job already received keys and can still complete despite a broker reboot).
                    if afterStatus == "parked" || afterStatus == "queued",
                       let (current, _) = try? await attestBroker(session: session, trust: liveTrust, allocateChallenge: false, jwks: jwksProvider) {
                        try verifySameBootOrConfirmTerminal(&pending, current: current)
                    }
                    throw BrokeredJobClientError.challengeRetryable
                }
            }

            onStageChange?(.waitingForBatch(grantID: pending.grantID))
            let initialStatus = try await fetchJobStatus(session: session, pending: &pending)
            if initialStatus == "completed" {
                guard collect else { return .left(status: initialStatus) }
                return .finished(try await collectCompleted(
                    session: session,
                    pending: pending,
                    broker: nil,
                    liveTrust: nil,
                    signedPolicy: signedPolicy,
                    policyRekorBundle: policyRekorBundle,
                    brokerRelease: brokerRelease,
                    brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                    clientExportKey: clientExportKey,
                    seqStore: seqStore,
                    commitSeqOnSuccess: commitSeqOnSuccess,
                    clearPendingOnSuccess: clearPendingOnSuccess,
                    isResumePath: true,
                    onStageChange: onStageChange
                ))
            }

            // Only verify current live trust if we need to attest the live broker (while `parked`).
            // If already `batched`/`running`, we can poll to `completed` and collect with archived trust even if live trust rotated!
            var liveTrust: Trust? = nil
            var liveBroker: VerifiedBrokerIdentity? = nil
            if initialStatus == "parked" {
                onStageChange?(.verifyingTrust)
                let cachingJWKS = MergingGoogleJWKSProvider(
                    upstream: jwksProvider,
                    initialCache: pending.cachedGoogleJWKSByKid ?? [:]
                )
                let verifiedLive: Trust
                let broker: VerifiedBrokerIdentity
                if let trustCandidates {
                    onStageChange?(.attestingBroker)
                    let selected = try await attestSelecting(
                        session: session, candidates: trustCandidates, allocateChallenge: false, jwks: cachingJWKS
                    )
                    verifiedLive = selected.trust
                    broker = selected.broker
                } else {
                    verifiedLive = try verifyTrust(
                        signedPolicy: signedPolicy, policyRekor: policyRekorBundle,
                        brokerRelease: brokerRelease, brokerReleaseRekor: brokerReleaseRekorBundle
                    )
                    onStageChange?(.attestingBroker)
                    (broker, _) = try await attestBroker(
                        session: session,
                        trust: verifiedLive,
                        allocateChallenge: false,
                        jwks: cachingJWKS
                    )
                }
                liveTrust = verifiedLive
                try verifySameBootOrConfirmTerminal(&pending, current: broker)
                liveBroker = broker
                if !cachingJWKS.snapshot.isEmpty, cachingJWKS.snapshot != (pending.cachedGoogleJWKSByKid ?? [:]) {
                    pending.cachedGoogleJWKSByKid = cachingJWKS.snapshot
                    try? savePending(pending)
                }
            }

            guard follow else { return .left(status: initialStatus) }
            return .finished(try await finish(
                session: session,
                pending: pending,
                broker: liveBroker,
                liveTrust: liveTrust,
                signedPolicy: signedPolicy,
                policyRekorBundle: policyRekorBundle,
                brokerRelease: brokerRelease,
                brokerReleaseRekorBundle: brokerReleaseRekorBundle,
                clientExportKey: clientExportKey,
                seqStore: seqStore,
                commitSeqOnSuccess: commitSeqOnSuccess,
                clearPendingOnSuccess: clearPendingOnSuccess,
                isResumePath: true,
                onStageChange: onStageChange
            ))
        } catch {
            emitTerminalStageIfNeeded(error: error, onStageChange: onStageChange)
            throw error
        }
    }

    private func emitTerminalStageIfNeeded(error: Error, onStageChange: (@Sendable (BrokeredStage) -> Void)?) {
        if case BrokeredJobClientError.needsSignIn = error {
            onStageChange?(.needsSignIn)
        } else if case BrokeredJobClientError.grantLost(let g) = error {
            onStageChange?(.lost(grantID: g))
        } else if case BrokeredJobClientError.brokerEpochMismatch(let g) = error {
            onStageChange?(.lost(grantID: g))
        } else if case ParkGrantSealerError.brokerRebooted(let g) = error {
            onStageChange?(.lost(grantID: g))
        } else if case ParkGrantSealerError.grantLost(let g) = error {
            onStageChange?(.lost(grantID: g))
        } else {
            onStageChange?(.failed)
        }
    }

    // MARK: - Finish (poll + receipt + decrypt)

    private func finish(
        session: URLSession,
        pending initialPending: BrokeredPendingJob,
        broker: VerifiedBrokerIdentity?,
        liveTrust: Trust?,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool,
        isResumePath: Bool,
        onStageChange: (@Sendable (BrokeredStage) -> Void)?
    ) async throws -> BrokeredJobRunResult {
        var pending = initialPending
        onStageChange?(.waitingForBatch(grantID: pending.grantID))
        try await pollUntilCompleted(
            session: session,
            pending: &pending,
            liveTrust: liveTrust,
            signedPolicy: signedPolicy,
            policyRekorBundle: policyRekorBundle,
            brokerRelease: brokerRelease,
            brokerReleaseRekorBundle: brokerReleaseRekorBundle
        )
        return try await collectCompleted(
            session: session,
            pending: pending,
            broker: broker,
            liveTrust: liveTrust,
            signedPolicy: signedPolicy,
            policyRekorBundle: policyRekorBundle,
            brokerRelease: brokerRelease,
            brokerReleaseRekorBundle: brokerReleaseRekorBundle,
            clientExportKey: clientExportKey,
            seqStore: seqStore,
            commitSeqOnSuccess: commitSeqOnSuccess,
            clearPendingOnSuccess: clearPendingOnSuccess,
            isResumePath: isResumePath,
            onStageChange: onStageChange
        )
    }

    private func collectCompleted(
        session: URLSession,
        pending initialPending: BrokeredPendingJob,
        broker: VerifiedBrokerIdentity?,
        liveTrust: Trust?,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        commitSeqOnSuccess: Bool,
        clearPendingOnSuccess: Bool,
        isResumePath: Bool,
        onStageChange: (@Sendable (BrokeredStage) -> Void)?
    ) async throws -> BrokeredJobRunResult {
        var pending = initialPending
        // On corruption/decryption errors, re-fetch `/result` twice (3 total attempts) before failing.
        let maxCollectionAttempts = 3
        for collectionAttempt in 0..<maxCollectionAttempts {
            do {
                onStageChange?(.verifyingReceipt)
                let doc = try await fetchResult(session: session, pending: pending)
                guard let receiptWrap = doc.object["release_receipt"]?.objectValue,
                      let receiptObj = receiptWrap["receipt"]?.objectValue,
                      let workerAtt = doc.object["worker_attestation"]?.objectValue,
                      let workerJWT = workerAtt["oidc_jwt"]?.stringValue, !workerJWT.isEmpty else {
                    throw BrokeredJobClientError.invalidResponse(step: "result", detail: "missing release_receipt/worker_attestation")
                }

                // Resolve trust: the pair the job was parked under. Live trust is used when it is that pair, otherwise the
                // archived park-time envelopes via historical verification. A newer release can keep
                // the policy and drop the worker image this job honestly ran on.
                let trust: Trust
                let verifiedAtUnix = receiptObj["verified_at_unix"]?.safeUnsignedInt
                let samePolicy = liveTrust.flatMap { live in
                    pending.policySHA256 == nil || live.policy.policySHA256Hex == pending.policySHA256 ? live : nil
                }
                let parkedRelease = pending.archivedBrokerRelease.map { TEEProtocolConstants.sha256Hex($0.canonicalPayload) }
                if let samePolicy, parkedRelease == nil || samePolicy.release.releaseSHA256Hex == parkedRelease {
                    trust = samePolicy
                } else if let verifiedAtUnix {
                    do {
                        trust = try verifyHistoricalTrustForCompletedJob(
                            pending: pending,
                            verifiedAtUnix: verifiedAtUnix,
                            fallbackPolicy: signedPolicy,
                            fallbackPolicyRekor: policyRekorBundle,
                            fallbackBrokerRelease: brokerRelease,
                            fallbackBrokerReleaseRekor: brokerReleaseRekorBundle
                        )
                    } catch {
                        // The archived pair no longer verifies (for example after a root rotation), but a live pair with the
                        // same policy does.
                        guard let samePolicy else { throw error }
                        trust = samePolicy
                    }
                } else {
                    trust = try verifyTrust(
                        signedPolicy: signedPolicy, policyRekor: policyRekorBundle,
                        brokerRelease: brokerRelease, brokerReleaseRekor: brokerReleaseRekorBundle
                    )
                }

                // Allow merge-cached Google JWKS fallback strictly within the 30-day historical window.
                let nowUnix = UInt64(max(0, now().timeIntervalSince1970))
                let withinHistoricalWindow = pending.expiresAtUnix.map {
                    nowUnix <= $0 + Self.historicalCollectionMaxWindowSeconds
                } ?? false
                let collectionJWKS = MergingGoogleJWKSProvider(
                    upstream: jwksProvider,
                    initialCache: pending.cachedGoogleJWKSByKid ?? [:],
                    allowHistoricalFallback: withinHistoricalWindow
                )

                let historicalWindow: (createdAtUnix: UInt64, expiresAtUnix: UInt64)? = {
                    guard let c = pending.createdAtUnix, let e = pending.expiresAtUnix else { return nil }
                    return (c, e)
                }()

                let receipt: VerifiedReleaseReceipt
                do {
                    receipt = try await sealer.verifyReleaseReceipt(
                        receiptWrap,
                        workerJWT: workerJWT,
                        broker: broker,
                        workerPolicy: trust.policy,
                        brokerRelease: trust.release,
                        poolAddendum: doc.object["pool_addendum"],
                        historicalWindow: historicalWindow,
                        jwksProvider: collectionJWKS,
                        now: now
                    )
                } catch ParkGrantSealerError.workerAttestationFailed(let reason)
                    where reason.lowercased().contains("jwks") || reason.lowercased().contains("signing key") || reason.lowercased().contains("kid") {
                    // Missing Google signing key is non-terminal; preserve pending job.
                    throw BrokeredJobClientError.jwksKeyUnavailable
                }

                if !collectionJWKS.snapshot.isEmpty, collectionJWKS.snapshot != (pending.cachedGoogleJWKSByKid ?? [:]) {
                    pending.cachedGoogleJWKSByKid = collectionJWKS.snapshot
                    try? savePending(pending)
                }

                // Receipt must bind THIS job/seq/input and the grant's allow-lists.
                guard receipt.jobID == pending.jobID, receipt.grantID == pending.grantID else {
                    throw BrokeredJobClientError.receiptMismatch("job/grant")
                }
                guard receipt.seq == pending.seq, receipt.prevManifestHash == pending.prevManifestHash,
                      receipt.inputManifestSHA256 == pending.inputManifestSHA256 else {
                    throw BrokeredJobClientError.receiptMismatch("seq/prev/input")
                }
                guard pending.allowedImageDigests.contains(receipt.workerImageDigest),
                      pending.allowedWeightsHashes.contains(receipt.workerWeightsHash),
                      receipt.nTenants <= pending.cobatchMaxTenants else {
                    throw BrokeredJobClientError.receiptMismatch("allow-list/cobatch")
                }
                // Scheduler-relayed attestation fields must agree with the signed receipt.
                for (a, r) in [("worker_x25519_pub_b64", "worker_x25519_pub_b64"),
                               ("worker_ed25519_pub_b64", "worker_ed25519_pub_b64"),
                               ("runtime_manifest_hash_hex", "runtime_manifest_hash")] {
                    if let av = workerAtt[a], av != receiptObj[r] {
                        throw BrokeredJobClientError.receiptMismatch("worker_attestation.\(a)")
                    }
                }

                onStageChange?(.decryptingLocally)
                guard let manifestB64 = doc.object["manifest_json_b64"]?.stringValue, let manifest = Data(base64Encoded: manifestB64),
                      let sigB64 = doc.object["manifest_signature_b64"]?.stringValue, let sig = Data(base64Encoded: sigB64),
                      let wrappedB64 = doc.object["wrapped_artifact_keys_b64"]?.stringValue, let wrapped = Data(base64Encoded: wrappedB64) else {
                    throw BrokeredJobClientError.invalidResponse(step: "result", detail: "missing sealed artifact fields")
                }
                let resultJobID = pending.jobID
                let resultGrantID = pending.grantID
                let members: [String: Data]
                do {
                    members = try await SealedResultMemberLoader.loadMembers(
                        resultObject: doc.object,
                        maxTotalBytes: config.maxResultBytes,
                        pollInterval: config.statusPollInterval,
                        sleeper: sleeper,
                        makeFieldError: { detail in
                            BrokeredJobClientError.invalidResponse(step: "result", detail: detail)
                        },
                        makeHTTPError: { statusCode, data in
                            // The result expired between `/result` and its parts: over, as when `/result` says so.
                            if statusCode == 410, Self.parseJSONDetail(data) == "result_expired" {
                                return BrokeredJobClientError.grantLost(grantID: resultGrantID)
                            }
                            return BrokeredJobClientError.httpStatus(step: "result_part", statusCode: statusCode, bodyPreview: self.preview(data))
                        },
                        fetchPart: { encodedMember, partIndex in
                            let req = self.request(
                                "jobs/\(resultJobID)/result-parts/\(encodedMember)/\(partIndex)",
                                "GET",
                                accept: "application/octet-stream"
                            )
                            return try await self.performWithAuthRetry(session: session, request: req, step: "result_part")
                        }
                    )
                } catch let error as BrokeredJobClientError {
                    if case .grantLost = error { try confirmTerminal(&pending) }
                    throw error
                }

                // Pin manifest `weights_hash` strictly to the receipt's attested `workerWeightsHash`.
                let expectedReplay: (seq: UInt64, manifestHash: String)? = isResumePath
                    ? pending.commitJournal.map { ($0.seq, $0.manifestHash) }
                    : nil
                let opened = try DirectJobKeyRelease.openOutputArtifact(
                    EncryptedOutputArtifact(manifestBytes: manifest, manifestSignature: sig, wrappedArtifactKeys: wrapped, encryptedMembers: members),
                    attestation: receipt.makeJobAttestation(),
                    tenantID: pending.tenantID,
                    clientExportKey: clientExportKey,
                    approvedWeightsHashes: [receipt.workerWeightsHash],
                    seqStore: seqStore,
                    commitSequence: commitSeqOnSuccess,
                    expectedIdempotentReplay: expectedReplay
                )
                if clearPendingOnSuccess {
                    clearPending(pending.tenantID, expectedJobID: pending.jobID)
                }
                onStageChange?(.completed)
                return BrokeredJobRunResult(
                    jobID: pending.jobID, grantID: pending.grantID, openedArtifact: opened, receipt: receipt,
                    verifiedPolicy: trust.policy, verifiedBrokerRelease: trust.release, brokerIdentity: broker,
                    verifiedPolicyRekor: trust.policyRekor
                )
            } catch {
                if Self.isRetryableResultIntegrityError(error), collectionAttempt + 1 < maxCollectionAttempts {
                    try await sleeper(min(max(config.statusPollInterval, 0), 2.0))
                    continue
                }
                throw error
            }
        }
        throw BrokeredJobClientError.resultTimedOut
    }

    private static func isRetryableResultIntegrityError(_ error: Error) -> Bool {
        if let releaseErr = error as? DirectJobKeyReleaseError {
            switch releaseErr {
            case .memberDecryptionFailed, .memberHashMismatch, .missingEncryptedMember, .invalidManifestSignature:
                return true
            default:
                return false
            }
        }
        if case BrokeredJobClientError.invalidResponse(step: "result", _) = error {
            return true
        }
        return false
    }

    /// Closed terminal error status set. Unknown strings are non-terminal.
    private static let terminalErrorStatuses: Set<String> = ["failed", "timed_out", "expired", "cancelled"]
    /// A worker has the job or finished it. Anything else, an unknown word included, is not proof that a grant arrived.
    private static let takenByWorkerStatuses: Set<String> = ["batched", "running", "completed"]

    func fetchJobStatus(session: URLSession, pending: inout BrokeredPendingJob) async throws -> String {
        let (data, http) = try await performWithAuthRetry(
            session: session,
            request: request("jobs/\(pending.jobID)/status", "GET"),
            step: "status"
        )
        let detail = Self.parseJSONDetail(data)

        // Exact JSON `(status, detail)` terminal classification.
        if http.statusCode == 409, detail == "broker_epoch_mismatch" || detail == "policy_mismatch" {
            // A claim about the broker, which only its attestation can prove. Every caller attests the broker while a job is
            // parked, and ends the build there if it is another one.
            return "parked"
        }
        if http.statusCode == 404, detail == "job_not_found" {
            try confirmTerminal(&pending)
            throw BrokeredJobClientError.grantLost(grantID: pending.grantID)
        }
        if http.statusCode == 410, detail == "result_expired" {
            try confirmTerminal(&pending)
            throw BrokeredJobClientError.grantLost(grantID: pending.grantID)
        }
        if http.statusCode == 403, detail == "cancel_disabled" {
            // Never mark lost or clear pending on `cancel_disabled`.
            throw BrokeredJobClientError.cancelDisabled
        }
        if http.statusCode == 403, detail == "forbidden" {
            // Wrong account — NEVER auto-mark lost.
            throw BrokeredJobClientError.wrongAccount(jobID: pending.jobID)
        }
        if http.statusCode == 429 {
            if Self.isDailyLimitDetail(detail) {
                throw BrokeredJobClientError.dailyLimitReached
            }
            if detail == "queue_full" {
                throw BrokeredJobClientError.queueFull
            }
        }
        if http.statusCode == 503 {
            if detail == "queue_full" {
                throw BrokeredJobClientError.queueFull
            }
            throw BrokeredJobClientError.serviceUnavailable((detail?.isEmpty == false) ? detail! : "service_unavailable_503")
        }
        guard http.statusCode == 200 else {
            throw BrokeredJobClientError.httpStatus(step: "status", statusCode: http.statusCode, bodyPreview: preview(data))
        }
        let obj = try parse(data, step: "status", maxBytes: 65_536)
        let status = obj["status"]?.stringValue ?? ""
        let failureCode = obj["failure_code"]?.stringValue

        if Self.terminalErrorStatuses.contains(status) {
            try confirmTerminal(&pending)
            if let failureCode, !failureCode.isEmpty {
                throw BrokeredJobClientError.jobFailed(status: status, failureCode: failureCode)
            }
            throw BrokeredJobClientError.grantLost(grantID: pending.grantID)
        }

        // A waiting update says until when; anything else waits for nothing.
        let heldUntil = status == "parked" ? obj["held_until"]?.safeUnsignedInt : nil
        if pending.heldUntilUnix != heldUntil {
            pending.heldUntilUnix = heldUntil
            try? savePending(pending)
        }

        // Record first-seen running timestamp for diagnostics, but never unilaterally mark a job `.lost`
        // purely from the Mac's local clock while the server reports it active.
        if status == "running", pending.firstSeenRunningUnix == nil {
            pending.firstSeenRunningUnix = UInt64(max(0, now().timeIntervalSince1970))
            try? savePending(pending)
        }
        return status
    }

    private static func isTransientPollError(_ error: Error) -> Bool {
        if let urlError = error as? URLError {
            return urlError.code != .cancelled
        }
        if case BrokeredJobClientError.httpStatus(let step, statusCode: let code, _) = error {
            if step == "status" || step == "broker_attestation" {
                return code == 408 || code == 429 || (500...599).contains(code)
                    || (step == "status" && code == 409)
            }
        }
        if case BrokeredJobClientError.invalidResponse(step: "status", _) = error {
            return true
        }
        if case BrokeredJobClientError.serviceUnavailable = error {
            return true
        }
        return false
    }

    private func pollDelay(elapsedSeconds: TimeInterval, retryAfter: TimeInterval? = nil) -> TimeInterval {
        if let retryAfter, retryAfter > 0 {
            return min(retryAfter, 120)
        }
        // Keep fast/unit-test poll intervals deterministic; apply normative 10s -> 30s -> 60s +/-20% schedule in prod.
        guard config.statusPollInterval >= 10 else {
            return config.statusPollInterval
        }
        let base: TimeInterval
        if elapsedSeconds < 120 {
            base = 10
        } else if elapsedSeconds < 600 {
            base = 30
        } else {
            base = 60
        }
        return base * Double.random(in: 0.8...1.2)
    }

    private func pollUntilCompleted(
        session: URLSession,
        pending: inout BrokeredPendingJob,
        liveTrust: Trust?,
        signedPolicy: SignedReleasePolicyEnvelope,
        policyRekorBundle: RekorInclusionBundle?,
        brokerRelease: SignedBrokerReleaseEnvelope,
        brokerReleaseRekorBundle: RekorInclusionBundle
    ) async throws {
        let attempts = max(1, config.statusMaxPolls)
        let maxConsecutiveTransientErrors = 10
        var consecutiveTransientErrors = 0
        let pollStart = now()
        var lastReattestAt = pollStart
        var cachedLiveTrust = liveTrust
        var cachedJWKSFetchedForRunning = false

        for attempt in 0..<attempts {
            let status: String
            do {
                status = try await fetchJobStatus(session: session, pending: &pending)
                consecutiveTransientErrors = 0
            } catch {
                if error is CancellationError { throw error }
                consecutiveTransientErrors += 1
                if Self.isTransientPollError(error),
                   consecutiveTransientErrors < maxConsecutiveTransientErrors,
                   attempt + 1 < attempts {
                    let delay = pollDelay(elapsedSeconds: now().timeIntervalSince(pollStart))
                    try await sleeper(delay)
                    continue
                }
                throw error
            }
            if status == "completed" { return }

            // Opportunistically warm Google JWKS cache on first sight of `running`.
            if status == "running", !cachedJWKSFetchedForRunning {
                cachedJWKSFetchedForRunning = true
                let warmer = MergingGoogleJWKSProvider(
                    upstream: jwksProvider,
                    initialCache: pending.cachedGoogleJWKSByKid ?? [:]
                )
                if (try? await warmer.jwks(from: TEEProtocolConstants.gcpJWKSURL)) != nil,
                   !warmer.snapshot.isEmpty,
                   warmer.snapshot != (pending.cachedGoogleJWKSByKid ?? [:]) {
                    pending.cachedGoogleJWKSByKid = warmer.snapshot
                    try? savePending(pending)
                }
            }

            if status == "parked" {
                let shouldReattest: Bool
                if config.statusPollInterval >= 10 {
                    // Normative liveness cadence: every 10 min +/-20%.
                    shouldReattest = now().timeIntervalSince(lastReattestAt) >= 600
                } else {
                    shouldReattest = (attempt + 1) % config.reattestEveryPolls == 0
                }
                if shouldReattest {
                    lastReattestAt = now()
                    if cachedLiveTrust == nil {
                        cachedLiveTrust = try? verifyTrust(
                            signedPolicy: signedPolicy,
                            policyRekor: policyRekorBundle,
                            brokerRelease: brokerRelease,
                            brokerReleaseRekor: brokerReleaseRekorBundle
                        )
                    }
                    if let trustForLiveness = cachedLiveTrust {
                        do {
                            let livenessJWKS = MergingGoogleJWKSProvider(
                                upstream: jwksProvider,
                                initialCache: pending.cachedGoogleJWKSByKid ?? [:]
                            )
                            let (current, _) = try await attestBroker(
                                session: session,
                                trust: trustForLiveness,
                                allocateChallenge: false,
                                jwks: livenessJWKS
                            )
                            try verifySameBootOrConfirmTerminal(&pending, current: current)
                            if !livenessJWKS.snapshot.isEmpty,
                               livenessJWKS.snapshot != (pending.cachedGoogleJWKSByKid ?? [:]) {
                                pending.cachedGoogleJWKSByKid = livenessJWKS.snapshot
                                try? savePending(pending)
                            }
                        } catch let err where Self.isTransientPollError(err) {
                            // Transient 429/503/network error during parked liveness does NOT mark grant lost.
                        }
                    }
                }
            }
            if attempt + 1 < attempts {
                let delay = pollDelay(elapsedSeconds: now().timeIntervalSince(pollStart))
                try await sleeper(delay)
            }
        }
        throw BrokeredJobClientError.resultTimedOut
    }

    // MARK: - HTTP

    private struct ParsedDoc { let object: [String: StrictJSONValue] }

    private enum ParkOutcome {
        case accepted([String: StrictJSONValue], heldUntil: UInt64?)
        case alreadyConsumed
        /// `challenge_expired`, `broker_epoch_mismatch` or `policy_mismatch`. Only the broker-signed proof that comes with
        /// `challenge_expired` shows that the grant was not accepted; without a valid one see `settleUnprovenRefusal`.
        case refused(expiryProof: [String: StrictJSONValue]?)
    }

    func makeSession() -> URLSession {
        EphemeralTransport.makeSession(
            pinnedSPKISHA256s: config.pinnedSPKISHA256s, pinnedHost: config.baseURL.host,
            timeoutForRequest: config.requestTimeout, timeoutForResource: config.resourceTimeout,
            protocolClasses: protocolClasses
        )
    }

    private func storeCachedDynamicToken(_ token: String?) {
        tokenLock.lock()
        cachedDynamicToken = token
        tokenLock.unlock()
    }

    private func currentBearerToken(forceRefresh: Bool = false) async throws -> String? {
        if let provider = config.bearerTokenProvider {
            let token = try await provider(forceRefresh)
            storeCachedDynamicToken(token)
            return token
        }
        return config.bearerToken
    }

    func request(
        _ path: String,
        _ method: String,
        contentType: String? = nil,
        accept: String = "application/json",
        query: [URLQueryItem]? = nil,
        timeout: TimeInterval? = nil
    ) -> URLRequest {
        var url = config.baseURL.appendingPathComponent("v1/teegen/" + path)
        if let query, var c = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            // Strict RFC 3986 unreserved-only encoding so base64 `+`, `/`, `=` survive form-style decoding.
            let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            c.percentEncodedQuery = query.map {
                "\($0.name.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "")="
                    + ($0.value ?? "").addingPercentEncoding(withAllowedCharacters: unreserved)!
            }.joined(separator: "&")
            url = c.url ?? url
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if let timeout { req.timeoutInterval = timeout }
        req.setValue(accept, forHTTPHeaderField: "Accept")
        if let contentType { req.setValue(contentType, forHTTPHeaderField: "Content-Type") }
        if let t = config.bearerToken, !t.isEmpty { req.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization") }
        return req
    }

    /// Executes `request` with dynamic bearer-token attachment and single 401 refresh retry.
    /// On a double-401 (when `bearerTokenProvider` is configured), throws `.needsSignIn` without marking lost.
    func performWithAuthRetry(
        session: URLSession,
        request baseRequest: URLRequest,
        step: String
    ) async throws -> (Data, HTTPURLResponse) {
        var req = baseRequest
        if config.bearerTokenProvider != nil {
            if let token = try await currentBearerToken(forceRefresh: false), !token.isEmpty {
                req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            }
        }
        var (data, http) = try await perform(session: session, request: req, step: step)
        if http.statusCode == 401, config.bearerTokenProvider != nil {
            if let refreshed = try await currentBearerToken(forceRefresh: true), !refreshed.isEmpty {
                var retryReq = baseRequest
                retryReq.setValue("Bearer \(refreshed)", forHTTPHeaderField: "Authorization")
                (data, http) = try await perform(session: session, request: retryReq, step: step)
            }
            if http.statusCode == 401 {
                throw BrokeredJobClientError.needsSignIn
            }
        }
        return (data, http)
    }

    private func perform(session: URLSession, request: URLRequest, step: String) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw BrokeredJobClientError.invalidResponse(step: step, detail: "non-HTTP response")
        }
        return (data, http)
    }

    func parse(_ data: Data, step: String, maxBytes: Int) throws -> [String: StrictJSONValue] {
        do { return try StrictJSONParser.parseObject(data, maxBytes: maxBytes, maxDepth: 16) } catch {
            throw BrokeredJobClientError.invalidResponse(step: step, detail: redact("\(error)"))
        }
    }

    /// The configured Dedicated pass, trimmed, or nil.
    private var entitlementPass: String? {
        guard let raw = config.entitlementToken?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        return raw
    }

    /// The pass goes only on a solo job's requests. `isShared` and `withholdPass` describe the job being sent (the
    /// attempt in `run`, or the persisted pending job on a resume), never the client's current configuration, so a
    /// shared job, and a job that asked to be shared and fell back to solo, can never spend a stored pass.
    private func attachEntitlementIfNeeded(_ req: inout URLRequest, isShared: Bool, withholdPass: Bool) {
        guard !isShared, !withholdPass, let raw = entitlementPass else { return }
        req.setValue(raw, forHTTPHeaderField: "X-Threadline-Entitlement")
    }

    private func redact(_ s: String) -> String {
        var out = s
        if let t = config.bearerToken, !t.isEmpty {
            out = out.replacingOccurrences(of: t, with: "[REDACTED]")
        }
        tokenLock.lock()
        let dyn = cachedDynamicToken
        tokenLock.unlock()
        if let dyn, !dyn.isEmpty {
            out = out.replacingOccurrences(of: dyn, with: "[REDACTED]")
        }
        if let e = config.entitlementToken?.trimmingCharacters(in: .whitespacesAndNewlines), !e.isEmpty {
            out = out.replacingOccurrences(of: e, with: "[REDACTED]")
        }
        return out
    }

    func preview(_ data: Data) -> String {
        let text = String(data: data.prefix(256), encoding: .utf8) ?? "<binary \(data.count) bytes>"
        return redact(text)
    }

    /// The scheduler refuses a job over the daily quota with `429 daily_build_limit`. `daily_job_limit_reached`
    /// is accepted as the same answer.
    private static func isDailyLimitDetail(_ detail: String?) -> Bool {
        detail == "daily_build_limit" || detail == "daily_job_limit_reached"
    }

    static func parseJSONDetail(_ data: Data) -> String? {
        guard let obj = try? StrictJSONParser.parseObject(data, maxBytes: 16_384, maxDepth: 8) else {
            return nil
        }
        return obj["detail"]?.stringValue
    }

    private static func isDedicatedEntitlementDetail(_ detail: String) -> Bool {
        detail == "dedicated_entitlement_required"
            || detail == "dedicated_entitlement_invalid"
            || detail == "dedicated_entitlement_expired"
            || detail == "dedicated_entitlement_tenant_mismatch"
            || detail == "dedicated_entitlement_exhausted"
            || detail.hasPrefix("dedicated_entitlement_")
    }

    /// One broker attestation response with the nonce it answers; verified against one trust pair at a time.
    private struct FetchedAttestation {
        let nonce: Data
        let response: BrokerAttestationResponse
        let challengeID: String?
    }

    private func fetchAttestation(session: URLSession, allocateChallenge: Bool) async throws -> FetchedAttestation {
        let nonce = try nonceGenerator()
        guard nonce.count == 32 else { throw BrokeredJobClientError.randomGenerationFailed }
        var query = [URLQueryItem(name: "client_nonce_b64", value: nonce.base64EncodedString())]
        if !allocateChallenge {
            query.append(URLQueryItem(name: "allocate_challenge", value: "false"))
        } else {
            query.append(URLQueryItem(name: "allocate_challenge", value: "true"))
        }
        let req = request("broker/attestation", "GET", query: query)
        let (data, http) = try await performWithAuthRetry(session: session, request: req, step: "broker_attestation")
        guard http.statusCode == 200 else {
            let detail = Self.parseJSONDetail(data) ?? ""
            if http.statusCode == 403, detail == "cancel_disabled" {
                throw BrokeredJobClientError.cancelDisabled
            }
            if http.statusCode == 429 {
                if Self.isDailyLimitDetail(detail) { throw BrokeredJobClientError.dailyLimitReached }
                if detail == "queue_full" { throw BrokeredJobClientError.queueFull }
            }
            if http.statusCode == 503 {
                if detail == "queue_full" { throw BrokeredJobClientError.queueFull }
                throw BrokeredJobClientError.serviceUnavailable(detail.isEmpty ? "broker_unavailable_503" : detail)
            }
            throw BrokeredJobClientError.httpStatus(step: "broker_attestation", statusCode: http.statusCode, bodyPreview: preview(data))
        }
        let obj = try parse(data, step: "broker_attestation", maxBytes: 131_072)
        guard let identity = obj["identity_doc"]?.objectValue, let jwt = obj["oidc_jwt"]?.stringValue else {
            throw BrokeredJobClientError.invalidResponse(step: "broker_attestation", detail: "identity_doc/oidc_jwt")
        }
        let challengeID = obj["challenge_id"]?.stringValue
        if allocateChallenge {
            guard let cid = challengeID, BrokerProtocol.isValidID(cid) else {
                throw BrokeredJobClientError.invalidResponse(step: "broker_attestation", detail: "challenge_id")
            }
        }
        return FetchedAttestation(
            nonce: nonce,
            response: BrokerAttestationResponse(identityDoc: identity, oidcJWT: jwt, challengeID: challengeID),
            challengeID: challengeID
        )
    }

    private func verifyAttestation(_ fetched: FetchedAttestation, trust: Trust, jwks: TEEJWKSProvider) async throws -> VerifiedBrokerIdentity {
        try await BrokerAttestationVerifier(release: trust.release, jwksProvider: jwks, now: now)
            .verify(fetched.response, clientNonce: fetched.nonce, macVerifiedWorkerPolicy: trust.policy)
    }

    /// Persists the anti-rollback floors of a pair a broker attestation just matched. Raised, never lowered.
    private func commitFloors(_ trust: Trust) throws {
        try trustEvaluator.commitFloors(BrokeredVerifiedTrust(policy: trust.policy, policyRekor: trust.policyRekor, release: trust.release))
    }

    private func attestBroker(
        session: URLSession,
        trust: Trust,
        allocateChallenge: Bool,
        jwks: TEEJWKSProvider
    ) async throws -> (VerifiedBrokerIdentity, String?) {
        let fetched = try await fetchAttestation(session: session, allocateChallenge: allocateChallenge)
        let verified = try await verifyAttestation(fetched, trust: trust, jwks: jwks)
        // The broker matched this pair: only now do its versions become the floors (never before, never lowered).
        try commitFloors(trust)
        return (verified, fetched.challengeID)
    }

    /// True for the attestation failures that mean "the server runs a policy or release this pair is not": the broker's
    /// active policy differs, or its Google-attested image is not one this pair's release lists. Anything else (a bad
    /// signature, a wrong nonce, an invalid identity document) is not "the server moved on".
    private static func isServerMovedOn(_ error: Error) -> Bool {
        switch error {
        case BrokerAttestationError.activePolicyMismatch, BrokerAttestationError.activePolicyVersionMismatch:
            return true
        case BrokerAttestationError.oidcVerificationFailed(let reason):
            // TEEGCPAttestationVerifier: "Workload image, project, service identity, or protection policy does not match."
            return reason.hasPrefix("Workload image")
        default:
            return false
        }
    }

    /// Verifies every candidate offline (dropping and counting the ones that fail), fetches ONE broker attestation, and
    /// returns the best candidate that the attestation matches: its policy sha256 and version are the broker's active
    /// policy and its signed release lists the broker's attested image digest (every existing attestation check runs
    /// unchanged for that pair). Ties go to the highest release version. Floors move only for the picked pair, after
    /// the match. When nothing matches because the server runs something the app does not have, it throws
    /// `trustUpdateNeeded`; any other failure is thrown as it is.
    private func attestSelecting(
        session: URLSession,
        candidates: [BrokeredTrustCandidate],
        allocateChallenge: Bool,
        jwks: TEEJWKSProvider
    ) async throws -> (trust: Trust, broker: VerifiedBrokerIdentity, challengeID: String?, selection: BrokeredTrustSelection) {
        var eligible: [(offset: Int, candidate: BrokeredTrustCandidate, trust: BrokeredVerifiedTrust)] = []
        var firstFailure: Error?
        var dropped = 0
        for (offset, candidate) in candidates.enumerated() {
            do {
                eligible.append((offset, candidate, try trustEvaluator.verify(candidate)))
            } catch {
                dropped += 1
                if firstFailure == nil { firstFailure = error }
            }
        }
        guard !eligible.isEmpty else { throw firstFailure ?? BrokeredJobClientError.trustUpdateNeeded }
        eligible.sort {
            if $0.trust.release.releaseVersion != $1.trust.release.releaseVersion { return $0.trust.release.releaseVersion > $1.trust.release.releaseVersion }
            if $0.trust.policy.policyVersion != $1.trust.policy.policyVersion { return $0.trust.policy.policyVersion > $1.trust.policy.policyVersion }
            return $0.offset < $1.offset
        }
        let fetched = try await fetchAttestation(session: session, allocateChallenge: allocateChallenge)
        var failures: [Error] = []
        for entry in eligible {
            let trust = Trust(policy: entry.trust.policy, policyRekor: entry.trust.policyRekor, release: entry.trust.release)
            let broker: VerifiedBrokerIdentity
            do {
                broker = try await verifyAttestation(fetched, trust: trust, jwks: jwks)
            } catch {
                if error is CancellationError { throw error }
                failures.append(error)
                continue
            }
            // Matched: only now do this pair's versions become the floors. A failure to save them is not a reason to try another pair.
            try commitFloors(trust)
            let selection = BrokeredTrustSelection(
                candidate: entry.candidate, trust: entry.trust, broker: broker, droppedCandidateCount: dropped
            )
            return (trust, broker, fetched.challengeID, selection)
        }
        if failures.contains(where: Self.isServerMovedOn) { throw BrokeredJobClientError.trustUpdateNeeded }
        throw failures.first ?? BrokeredJobClientError.trustUpdateNeeded
    }

    private func createJob(
        kind: JobKind,
        session: URLSession,
        tenantID: String,
        seq: UInt64,
        prev: String?,
        inputSHA: String,
        bundleIDs: [String],
        cobatchMode: String,
        isShared: Bool,
        withholdPass: Bool,
        declaredTotalBytes: Int
    ) async throws -> String {
        var req = request("jobs", "POST", contentType: "application/json")
        attachEntitlementIfNeeded(&req, isShared: isShared, withholdPass: withholdPass)
        var fields: [String: StrictJSONValue] = [
            "bundle_ids": .array(bundleIDs.map { .string($0) }),
            "client_nonce_b64": .string(try nonceGenerator().base64EncodedString()),
            "cobatch_mode": .string(cobatchMode),
            "declared_total_bytes": .int(Int64(declaredTotalBytes)),
            "input_manifest_sha256": .string(inputSHA),
            "mode": .string("brokered"),
            "prev_manifest_hash": prev.map { .string($0) } ?? .null,
            "seq": .int(Int64(seq)),
            "tenant_id": .string(tenantID),
        ]
        // Only an update names its kind: a scheduler from before updates refuses a field it does not know.
        if kind == .update { fields["kind"] = .string("update") }
        req.httpBody = CanonicalJSON.encode(.object(fields))
        let (data, http) = try await performWithAuthRetry(session: session, request: req, step: "create_job")
        guard http.statusCode == 200 || http.statusCode == 201 else {
            let errObj = try? StrictJSONParser.parseObject(data, maxBytes: 16_384, maxDepth: 8)
            let detail = errObj?["detail"]?.stringValue ?? ""
            if http.statusCode == 409, detail == "updates_closed" {
                throw BrokeredJobClientError.updatesClosed(opensAt: errObj?["opens_at"]?.safeUnsignedInt.map { Date(timeIntervalSince1970: TimeInterval($0)) })
            }
            if http.statusCode == 409, detail == "updates_disabled" { throw BrokeredJobClientError.updatesDisabled }
            if http.statusCode == 409, detail == "active_job_limit_reached" {
                let activeID = errObj?["active_job_id"]?.stringValue
                if let activeID, await isQueued(session: session, jobID: activeID) {
                    throw BrokeredJobClientError.earlierJobNotStarted(jobID: activeID)
                }
                throw BrokeredJobClientError.activeJobLimitReached(activeJobID: activeID)
            }
            if http.statusCode == 403 {
                if detail == "shared_mode_disabled" {
                    throw BrokeredJobClientError.sharedModeDisabled
                }
                if detail == "cancel_disabled" {
                    throw BrokeredJobClientError.cancelDisabled
                }
            }
            if http.statusCode == 429 {
                if Self.isDailyLimitDetail(detail) {
                    throw BrokeredJobClientError.dailyLimitReached
                }
                if detail == "queue_full" {
                    throw BrokeredJobClientError.queueFull
                }
            }
            if http.statusCode == 503 {
                if detail == "queue_full" {
                    throw BrokeredJobClientError.queueFull
                }
                throw BrokeredJobClientError.serviceUnavailable(detail.isEmpty ? "service_unavailable_503" : detail)
            }
            throw BrokeredJobClientError.httpStatus(step: "create_job", statusCode: http.statusCode, bodyPreview: preview(data))
        }
        guard let id = try parse(data, step: "create_job", maxBytes: 32_768)["job_id"]?.stringValue,
              BrokerProtocol.isValidID(id) else {
            throw BrokeredJobClientError.invalidResponse(step: "create_job", detail: "job_id")
        }
        return id
    }

    /// Whether the scheduler lists a job of this account as `queued`. Only chooses the words for a refused create, so any
    /// failure counts as "no".
    private func isQueued(session: URLSession, jobID: String) async -> Bool {
        guard BrokerProtocol.isValidID(jobID),
              let (data, http) = try? await performWithAuthRetry(session: session, request: request("jobs/\(jobID)/status", "GET"), step: "status"),
              http.statusCode == 200 else { return false }
        return (try? parse(data, step: "status", maxBytes: 65_536))?["status"]?.stringValue == "queued"
    }

    /// Uploads one ciphertext bundle with per-bundle transient retry and 120s part timeout.
    private func uploadWithRetry(session: URLSession, jobID: String, bundle: EncryptedInputBundle) async throws {
        let maxAttempts = 3
        for attempt in 0..<maxAttempts {
            do {
                try await upload(session: session, jobID: jobID, bundle: bundle)
                return
            } catch let error as URLError where error.code != .cancelled && attempt + 1 < maxAttempts {
                try await sleeper(min(max(config.statusPollInterval, 0), TimeInterval(1 << attempt)))
                continue
            } catch BrokeredJobClientError.serviceUnavailable where attempt + 1 < maxAttempts {
                try await sleeper(min(max(config.statusPollInterval, 0), TimeInterval(1 << attempt)))
                continue
            } catch BrokeredJobClientError.httpStatus(step: "upload_bundle", statusCode: let code, _)
                where (code == 408 || code == 429 || (500...599).contains(code)) && attempt + 1 < maxAttempts {
                try await sleeper(min(max(config.statusPollInterval, 0), TimeInterval(1 << attempt)))
                continue
            }
        }
    }

    private func upload(session: URLSession, jobID: String, bundle: EncryptedInputBundle) async throws {
        var req = request(
            "jobs/\(jobID)/bundles/\(bundle.bundleID)",
            "PUT",
            contentType: "application/octet-stream",
            timeout: max(config.requestTimeout, 120)
        )
        req.setValue(bundle.ciphertextSHA256Hex, forHTTPHeaderField: "X-Bundle-SHA256")
        req.httpBody = bundle.ciphertext
        let (data, http) = try await performWithAuthRetry(session: session, request: req, step: "upload_bundle")
        guard http.statusCode == 200 else {
            let detail = Self.parseJSONDetail(data) ?? ""
            if http.statusCode == 403, detail == "cancel_disabled" {
                throw BrokeredJobClientError.cancelDisabled
            }
            if http.statusCode == 503 {
                throw BrokeredJobClientError.serviceUnavailable(detail.isEmpty ? "service_unavailable_503" : detail)
            }
            throw BrokeredJobClientError.httpStatus(step: "upload_bundle", statusCode: http.statusCode, bodyPreview: preview(data))
        }
        let obj = try parse(data, step: "upload_bundle", maxBytes: 16_384)
        guard obj["bundle_id"]?.stringValue == bundle.bundleID, obj["sha256"]?.stringValue == bundle.ciphertextSHA256Hex else {
            throw BrokeredJobClientError.invalidResponse(step: "upload_bundle", detail: "bundle_id/sha256")
        }
    }

    private func park(
        session: URLSession,
        jobID: String,
        grant: SealedParkGrant,
        challengeID: String,
        isShared: Bool,
        withholdPass: Bool
    ) async throws -> ParkOutcome {
        guard let aad = String(data: grant.aad, encoding: .utf8) else {
            throw BrokeredJobClientError.invalidResponse(step: "broker_park", detail: "aad")
        }
        var req = request("jobs/\(jobID)/broker-park", "POST", contentType: "application/json", timeout: config.parkRequestTimeout)
        attachEntitlementIfNeeded(&req, isShared: isShared, withholdPass: withholdPass)
        req.httpBody = CanonicalJSON.encode(.object([
            "aad_json": .string(aad),
            "challenge_id": .string(challengeID),
            "grant_id": .string(grant.grantID),
            "sealed_grant_b64": .string(grant.sealedPayload.base64EncodedString()),
        ]))
        let (data, http) = try await performWithAuthRetry(session: session, request: req, step: "broker_park")
        guard http.statusCode == 200 else {
            let errObj = try? StrictJSONParser.parseObject(data, maxBytes: 32_768, maxDepth: 12)
            let detail = errObj?["detail"]?.stringValue ?? ""
            if http.statusCode == 403 {
                if detail == "shared_mode_disabled" {
                    throw BrokeredJobClientError.sharedModeDisabled
                }
                if detail == "cancel_disabled" {
                    throw BrokeredJobClientError.cancelDisabled
                }
            }
            if (http.statusCode == 402 || http.statusCode == 403), Self.isDedicatedEntitlementDetail(detail) {
                throw BrokeredJobClientError.entitlementRejected(statusCode: http.statusCode, detail: detail)
            }
            if http.statusCode == 429 {
                if Self.isDailyLimitDetail(detail) {
                    throw BrokeredJobClientError.dailyLimitReached
                }
                if detail == "queue_full" {
                    throw BrokeredJobClientError.queueFull
                }
            }
            if http.statusCode == 503 {
                if detail == "queue_full" {
                    throw BrokeredJobClientError.queueFull
                }
                throw BrokeredJobClientError.serviceUnavailable(detail.isEmpty ? "broker_unavailable_503" : detail)
            }
            if http.statusCode == 409 || http.statusCode == 400 {
                if detail == "challenge_expired" || detail == "broker_epoch_mismatch" || detail == "policy_mismatch" {
                    return .refused(expiryProof: errObj?["expired_challenge_proof"]?.objectValue)
                }
                if detail == "job_already_consumed" || detail == "grant_already_consumed" {
                    return .alreadyConsumed
                }
                if detail == "challenge_unknown_or_used" {
                    throw BrokeredJobClientError.challengeRetryable
                }
            }
            throw BrokeredJobClientError.httpStatus(step: "broker_park", statusCode: http.statusCode, bodyPreview: preview(data))
        }
        let obj = try parse(data, step: "broker_park", maxBytes: 65_536)
        guard let ack = obj["park_ack"]?.objectValue else {
            throw BrokeredJobClientError.invalidResponse(step: "broker_park", detail: "park_ack")
        }
        return .accepted(ack, heldUntil: obj["held_until"]?.safeUnsignedInt)
    }

    private func fetchResult(session: URLSession, pending: BrokeredPendingJob) async throws -> ParsedDoc {
        // Normative 5 attempts on transient 404/409/5xx immediately after `/status` flips to `"completed"`.
        let maxAttempts = 5
        for attempt in 0..<maxAttempts {
            let (data, http) = try await performWithAuthRetry(
                session: session,
                request: request("jobs/\(pending.jobID)/result", "GET"),
                step: "result"
            )
            if http.statusCode == 200 {
                return ParsedDoc(object: try parse(data, step: "result", maxBytes: config.maxResultBytes))
            }
            let detail = Self.parseJSONDetail(data)
            if http.statusCode == 410, detail == "result_expired" {
                var terminalPending = pending
                try confirmTerminal(&terminalPending)
                throw BrokeredJobClientError.grantLost(grantID: pending.grantID)
            }
            if http.statusCode == 403, detail == "cancel_disabled" {
                throw BrokeredJobClientError.cancelDisabled
            }
            if http.statusCode == 403, detail == "forbidden" {
                throw BrokeredJobClientError.wrongAccount(jobID: pending.jobID)
            }
            if (http.statusCode == 404 || http.statusCode == 409 || http.statusCode == 429 || (500...599).contains(http.statusCode))
                && attempt + 1 < maxAttempts {
                try await sleeper(min(config.statusPollInterval, 1.0))
                continue
            }
            if http.statusCode == 503 {
                throw BrokeredJobClientError.serviceUnavailable((detail?.isEmpty == false) ? detail! : "service_unavailable_503")
            }
            throw BrokeredJobClientError.httpStatus(step: "result", statusCode: http.statusCode, bodyPreview: preview(data))
        }
        throw BrokeredJobClientError.resultTimedOut
    }
}
