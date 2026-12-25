// WorkerSharing.swift — How many people were on the worker that ran a build, and the words for it.
//
// The signed receipt's `n_tenants` counts only the people released in the same step. A shared worker may already run
// builds of earlier steps, may have finished others, and may take more people later. Those numbers are in
// `pool_addendum`, a second document the broker signs and binds to the receipt. The scheduler relays it and can leave it
// out, so without a valid one the app says only what the person's own grant allows. It never refuses a finished build
// for it.
import Foundation

public enum WorkerSharing: Sendable, Equatable {
    /// The signed receipt says the worker ran this build and nothing else.
    case alone
    /// Broker-signed: the people with a build on the worker when this build's keys were released, everyone it had taken by
    /// then (also those whose builds had finished), and the most it may take in all. A restart of the worker's model
    /// server starts the last two again.
    case shared(atRelease: Int, soFar: Int, limit: Int)
    /// Shared, and nothing proves how many people there were: the limit is the one in the person's own signed grant.
    case sharedUpTo(limit: Int)

    /// The receipt's "Isolation" row. `sharing` is nil when the summary was made without one.
    public static func isolationRow(profile: String, nTenants: Int, sharing: WorkerSharing?) -> String {
        guard profile == BrokerProtocol.isolationProfileSharedTEE else {
            return "\(profile) · \(nTenants) \(nTenants == 1 ? "tenant" : "tenants")"
        }
        func people(_ n: Int) -> String { n == 1 ? "1 person" : "\(n) people" }
        switch sharing {
        case .shared(let atRelease, let soFar, let limit):
            let earlier = soFar > atRelease ? ", \(soFar) so far" : ""
            return "\(profile) · shared, \(people(atRelease)) when this build started\(earlier), up to \(limit) in all"
        case .sharedUpTo(let limit):
            return "\(profile) · shared, up to \(people(limit))"
        case .alone, nil:
            return "\(profile) · shared"
        }
    }

    /// The isolation lines of the copied technical receipt. On a shared worker the receipt's `n_tenants` gets a name that
    /// says what it counts, so it is not read as everyone on the machine.
    public static func technicalLines(profile: String, nTenants: Int, sharing: WorkerSharing?) -> String {
        guard profile == BrokerProtocol.isolationProfileSharedTEE else {
            return "isolation_profile=\(profile)\nn_tenants=\(nTenants)"
        }
        let (atRelease, soFar, limit): (String, String, String) = switch sharing {
        case .shared(let atRelease, let soFar, let limit): ("\(atRelease)", "\(soFar)", "\(limit)")
        case .sharedUpTo(let limit): ("unknown", "unknown", "\(limit)")
        case .alone, nil: ("unknown", "unknown", "unknown")
        }
        return """
        isolation_profile=\(profile)
        tenants_released_together=\(nTenants)
        tenants_on_worker_at_release=\(atRelease)
        tenants_on_worker_so_far=\(soFar)
        tenants_on_worker_limit=\(limit)
        """
    }

    /// What a verified receipt and the unverified `pool_addendum` beside it prove. A document that is missing, does not
    /// verify, or is about another machine counts as absent.
    static func proven(
        profile: String,
        nTenants: Int,
        grantLimit: Int,
        poolAddendum: StrictJSONValue?,
        receipt: [String: StrictJSONValue],
        brokerSignPub: Data,
        workerInstanceID: String?
    ) -> WorkerSharing {
        guard profile == BrokerProtocol.isolationProfileSharedTEE else { return .alone }
        guard let poolAddendum,
              let pool = try? BrokerProtocol.verifyPoolAddendum(poolAddendum, brokerSignPub: brokerSignPub, receipt: receipt),
              pool.vmMode == BrokerProtocol.vmModeSharedPool,
              // The document must be about the machine Google attested for this build.
              let workerInstanceID, !workerInstanceID.isEmpty,
              pool.instanceIDSHA256 == TEEProtocolConstants.sha256Hex(Data(workerInstanceID.utf8)),
              pool.concurrentTenants >= nTenants else {
            return .sharedUpTo(limit: grantLimit)
        }
        return .shared(atRelease: pool.concurrentTenants, soFar: pool.genTenantCount, limit: pool.generationCap)
    }
}

/// A `tl.broker-pool-addendum/v1` document that the broker signed for one release receipt.
struct VerifiedPoolAddendum: Sendable, Equatable {
    let vmMode: String
    let instanceIDSHA256: String
    let generation: Int
    let releaseSeq: Int
    let concurrentTenants: Int
    let genTenantCount: Int
    let generationCap: Int
    /// A random value per broker process. It is NOT the boot id in the receipt.
    let brokerEpoch: String
}

extension BrokerProtocol {
    static let poolAddendumFields: Set<String> = [
        "schema", "receipt_sha256", "vm_mode", "instance_id_sha256", "generation", "release_seq", "concurrent_tenants",
        "gen_tenant_count", "generation_cap", "broker_epoch",
    ]

    /// Mirrors Python `verify_pool_addendum_v1` with `expected_receipt`: exact field set, schema, signature, types and
    /// ranges, and the hash of the canonical receipt. `wrap` is `{"addendum": {...}, "sig_b64": "..."}`.
    static func verifyPoolAddendum(
        _ wrap: StrictJSONValue, brokerSignPub: Data, receipt: [String: StrictJSONValue]
    ) throws -> VerifiedPoolAddendum {
        func bad(_ why: String) -> BrokerProtocolError { .invalidField("pool addendum \(why)") }
        guard let doc = wrap.objectValue?["addendum"]?.objectValue, Set(doc.keys) == poolAddendumFields,
              doc["schema"]?.stringValue == poolAddendumSchema else { throw bad("schema") }
        guard let signature = wrap.objectValue?["sig_b64"]?.stringValue,
              verifyBrokerMessage(domain: sigDomainPoolAddendum, body: .object(doc), signatureB64: signature, brokerSignPub: brokerSignPub) else {
            throw bad("signature")
        }
        func hash(_ key: String) throws -> String {
            guard let s = doc[key]?.stringValue, isHex64(s) else { throw bad(key) }
            return s
        }
        func count(_ key: String, atLeast minimum: Int64) throws -> Int {
            guard let n = doc[key]?.int64Value, n >= minimum else { throw bad(key) }
            return Int(n)
        }
        guard let vmMode = doc["vm_mode"]?.stringValue, vmModes.contains(vmMode) else { throw bad("vm_mode") }
        let receiptSHA256 = try hash("receipt_sha256")
        let pool = VerifiedPoolAddendum(
            vmMode: vmMode, instanceIDSHA256: try hash("instance_id_sha256"),
            generation: try count("generation", atLeast: 0), releaseSeq: try count("release_seq", atLeast: 0),
            concurrentTenants: try count("concurrent_tenants", atLeast: 1), genTenantCount: try count("gen_tenant_count", atLeast: 1),
            generationCap: try count("generation_cap", atLeast: 1), brokerEpoch: try hash("broker_epoch")
        )
        guard pool.genTenantCount <= pool.generationCap else { throw bad("gen_tenant_count exceeds generation_cap") }
        guard pool.concurrentTenants <= pool.genTenantCount else { throw bad("concurrent_tenants exceeds gen_tenant_count") }
        guard receiptSHA256 == TEEProtocolConstants.sha256Hex(CanonicalJSON.encode(.object(receipt))) else { throw bad("receipt_sha256") }
        return pool
    }
}
