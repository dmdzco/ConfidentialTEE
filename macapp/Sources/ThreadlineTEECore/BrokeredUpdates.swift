// BrokeredUpdates.swift — Background updates: a build that is sent ahead and waits at the service for the weekly run.
//
// It is an ordinary brokered job (same bundles, same sealed grant, same checks on the result) with three differences: the
// service says when it takes one, the job waits after its key is parked, and until it starts it can be started early or dropped.
import Foundation

/// When the service takes updates: the run that is open now, else the next one.
public struct BrokeredUpdateSchedule: Equatable, Sendable {
    public var isEnabled: Bool
    public var isAccepting: Bool
    public var opensAt: Date?
    /// When the updates that were sent run. It also names the run: two answers with the same time are about the same one.
    public var runsAt: Date?
    public var closesAt: Date?

    public init(isEnabled: Bool, isAccepting: Bool = false, opensAt: Date? = nil, runsAt: Date? = nil, closesAt: Date? = nil) {
        self.isEnabled = isEnabled
        self.isAccepting = isAccepting
        self.opensAt = opensAt
        self.runsAt = runsAt
        self.closesAt = closesAt
    }

    public static let disabled = BrokeredUpdateSchedule(isEnabled: false)
}

/// Where an update is, after one look.
public enum BrokeredUpdateStep: Sendable {
    /// It waits for the run.
    case waiting(until: Date)
    /// The service has it and it is not done.
    case running
    /// Its result is there and was left there.
    case ready
    case finished(BrokeredJobRunResult)
}

public enum BrokeredUpdateCancellation: Equatable, Sendable {
    /// The service dropped it (or never had it), and this Mac has forgotten it.
    case cancelled
    /// It has started, or the person started it: it goes on to its result.
    case alreadyStarted
}

extension BrokeredJobClient {
    /// `GET /updates`. A scheduler without the feature answers 404, which is the same as one that has it switched off.
    public func updateSchedule() async throws -> BrokeredUpdateSchedule {
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        let (data, http) = try await performWithAuthRetry(session: session, request: request("updates", "GET"), step: "updates")
        if http.statusCode == 404 { return .disabled }
        guard http.statusCode == 200 else { throw refusal(step: "updates", data: data, http: http) }
        let reply = try parse(data, step: "updates", maxBytes: 16_384)
        guard reply["enabled"]?.boolValue == true else { return .disabled }
        func time(_ key: String) -> Date? { reply[key]?.safeUnsignedInt.map { Date(timeIntervalSince1970: TimeInterval($0)) } }
        return BrokeredUpdateSchedule(
            isEnabled: true, isAccepting: reply["accepting"]?.boolValue == true,
            opensAt: time("opens_at"), runsAt: time("runs_at"), closesAt: time("closes_at")
        )
    }

    /// Sends an update and leaves it with the service. Returns until when it waits; nil when it runs at once.
    public func sendUpdate(
        bundles: [EncryptedInputBundle],
        priorStateKey: Data?,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        trust: BrokeredTrustCandidate
    ) async throws -> Date? {
        _ = try await submit(
            kind: .update, bundles: bundles, priorStateKey: priorStateKey, clientExportKey: clientExportKey, seqStore: seqStore,
            signedPolicy: trust.signedPolicy, policyRekorBundle: trust.policyRekorBundle, brokerRelease: trust.brokerRelease,
            brokerReleaseRekorBundle: trust.brokerReleaseRekorBundle, commitSeqOnSuccess: false, clearPendingOnSuccess: false,
            onStageChange: nil
        )
        return try pendingJob()?.heldUntil
    }

    /// Looks at the pending update once. A result that is ready is fetched, verified and opened when `collect` is true, exactly as a
    /// build's is; the caller installs it and then clears the pending job.
    public func checkUpdate(
        collect: Bool,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        fallbackTrust: BrokeredTrustCandidate,
        trustCandidates: [BrokeredTrustCandidate]
    ) async throws -> BrokeredUpdateStep {
        let outcome = try await resume(
            follow: false, collect: collect, clientExportKey: clientExportKey, seqStore: seqStore,
            signedPolicy: fallbackTrust.signedPolicy, policyRekorBundle: fallbackTrust.policyRekorBundle,
            brokerRelease: fallbackTrust.brokerRelease, brokerReleaseRekorBundle: fallbackTrust.brokerReleaseRekorBundle,
            commitSeqOnSuccess: false, clearPendingOnSuccess: false, trustCandidates: trustCandidates, onStageChange: nil
        )
        switch outcome {
        case .finished(let result): return .finished(result)
        case .left(status: "completed"): return .ready
        case .left(status: "parked"):
            if let until = try pendingJob()?.heldUntil { return .waiting(until: until) }
            return .running
        case .left: return .running
        }
    }

    /// "Update now": asks the service to run the waiting update at once. From here on it is a build like any other, to be followed with
    /// `resumePending`. That is also so when it had started by itself (`not_waiting`).
    public func startUpdate() async throws {
        try await withPendingUpdate { session, pending in
            let (data, http) = try await self.performWithAuthRetry(
                session: session, request: self.request("jobs/\(pending.jobID)/start", "POST"), step: "start_update"
            )
            let isUnderWay = http.statusCode == 409 && Self.parseJSONDetail(data) == "not_waiting"
            guard http.statusCode == 200 || isUnderWay else { throw self.refusal(step: "start_update", data: data, http: http) }
            pending.isBackgroundUpdate = nil
            pending.heldUntilUnix = nil
            try self.savePending(pending)
        }
    }

    /// Drops an update that has not started, with its sealed messages and its key.
    public func cancelUpdate() async throws -> BrokeredUpdateCancellation {
        guard let current = try pendingJob() else { return .cancelled }
        guard current.isBackgroundUpdate == true else { return .alreadyStarted }
        return try await withPendingUpdate { session, pending in
            let (data, http) = try await self.performWithAuthRetry(
                session: session, request: self.request("jobs/\(pending.jobID)/cancel", "POST"), step: "cancel_update"
            )
            switch (http.statusCode, Self.parseJSONDetail(data)) {
            case (200, _), (404, "job_not_found"),
                 // Another account is signed in now. The update was the earlier account's; nobody here can collect it.
                 (403, "forbidden"):
                try self.confirmTerminal(&pending)
                self.clearPending(pending.tenantID, expectedJobID: pending.jobID)
                return .cancelled
            case (409, "already_started"), (409, "not_an_update"):
                return .alreadyStarted
            default:
                throw self.refusal(step: "cancel_update", data: data, http: http)
            }
        }
    }

    /// Forgets an update without asking the service: its result came and cannot be used.
    public func forgetUpdate() throws {
        guard var pending = try pendingJob(), pending.isBackgroundUpdate == true else { return }
        try confirmTerminal(&pending)
        clearPending(pending.tenantID, expectedJobID: pending.jobID)
    }

    /// Frees the account's place after an update that broke off before its key was parked. Nothing depends on it: the service closes such a
    /// job by itself after a while.
    func dropUnsentUpdate(jobID: String) async {
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        _ = try? await performWithAuthRetry(session: session, request: request("jobs/\(jobID)/cancel", "POST"), step: "cancel_update")
    }

    private func withPendingUpdate<T>(_ work: (URLSession, inout BrokeredPendingJob) async throws -> T) async throws -> T {
        let tenant = try sealer.tenantID()
        let lockFD = try Self.beginTenantRun(tenant, lockFileURL: config.lockFileURL)
        defer { Self.endTenantRun(tenant, lockFD: lockFD) }
        guard var pending = try pendingJob(), BrokerProtocol.isValidID(pending.jobID) else { throw BrokeredJobClientError.noPendingJob }
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        return try await work(session, &pending)
    }

    private func refusal(step: String, data: Data, http: HTTPURLResponse) -> BrokeredJobClientError {
        let detail = Self.parseJSONDetail(data) ?? ""
        if http.statusCode == 503 { return .serviceUnavailable(detail.isEmpty ? "service_unavailable_503" : detail) }
        return .httpStatus(step: step, statusCode: http.statusCode, bodyPreview: preview(data))
    }
}

extension BrokeredPendingJob {
    /// Until when the service holds it, as a date.
    public var heldUntil: Date? { heldUntilUnix.map { Date(timeIntervalSince1970: TimeInterval($0)) } }
}
