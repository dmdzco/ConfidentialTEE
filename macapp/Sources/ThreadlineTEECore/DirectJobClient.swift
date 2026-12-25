// DirectJobClient.swift — Full 5-step direct Mac-to-TEE Private Generation client
// implementing the frozen `v1/teegen` Scheduler HTTP Protocol strictly over
// `EphemeralTransport` (+ optional `TLSSPKIPinningDelegate`).
//
// Protocol steps:
//   1. POST /v1/teegen/jobs
//   2. PUT  /v1/teegen/jobs/{job_id}/bundles/{bundle_id}  (raw ciphertext + X-Bundle-SHA256)
//   3. GET  /v1/teegen/jobs/{job_id}/attestation
//      -> Verify SignedReleasePolicy + optional RekorInclusionBundle + H100 CC OIDC JWT
//         (TEEGCPAttestationVerifier) BEFORE sealing or posting key release!
//   4. POST /v1/teegen/jobs/{job_id}/key-release
//   5. GET  /v1/teegen/jobs/{job_id}/result
//      -> Verify Ed25519 manifest signature + MonotonicSeqStore anti-rollback + decrypt
//         `graph.db` and `graph-state.json` locally -> expose `LocalGraphV2Reader`.
//
// Security invariants:
//   - Always uses hardened `EphemeralTransport.makeSession(...)` (never shared sessions).
//   - Compiled-in root trust anchors only (never mutable preference-store anchors).
//   - Zero root key export (`CLIENT_EXPORT_KEY` private key never leaves the Mac).
import CryptoKit
import Foundation
import Security

public enum PrivateGenerationStage: String, Sendable, Equatable {
    case idle
    case uploadingEncryptedMessages
    case waitingForEnclaveHandshake
    case verifyingAttestation
    case releasingJobKeys
    case extractingPrivately
    case decryptingLocally
    case completed
    case failed
}

public enum DirectJobClientError: Error, Equatable, Sendable {
    case insecureBaseURL
    case emptyBundles
    case invalidBundleID(String)
    case randomGenerationFailed
    case httpStatus(step: String, statusCode: Int, bodyPreview: String)
    case invalidResponseJSON(step: String, detail: String)
    case responseFieldMismatch(step: String, field: String)
    case attestationTimedOut
    case resultTimedOut
    case jobFailedOnServer(status: String)
    case rekorInclusionRequired
    case attestationFailed(String)
    case unapprovedImageDigest(String)
    case unapprovedWeightsHash(String)
    case tlsSPKIPinMismatch
    case missingGraphDatabaseMember
}

/// Encrypted input bundle ready for upload to `/v1/teegen/jobs/{job_id}/bundles/{bundle_id}`.
public struct EncryptedInputBundle: Sendable, Equatable {
    public let bundleID: String
    public let ciphertext: Data
    /// 32-byte per-bundle symmetric key released ONLY to the attested enclave in Step 4.
    public let bundleKey: Data

    public init(bundleID: String, ciphertext: Data, bundleKey: Data) {
        self.bundleID = bundleID
        self.ciphertext = ciphertext
        self.bundleKey = bundleKey
    }

    public var ciphertextSHA256Hex: String {
        TEEProtocolConstants.sha256Hex(ciphertext)
    }

    /// Validates `bundleID`, generates a random 32-byte ChaCha20Poly1305 key, and seals
    /// `plaintext` with empty AAD in combined format (`nonce 12B || ciphertext || tag 16B`).
    public static func sealPlaintext(bundleID: String, plaintext: Data) throws -> EncryptedInputBundle {
        guard isValidBundleID(bundleID) else {
            throw DirectJobClientError.invalidBundleID(bundleID)
        }
        let symmetricKey = SymmetricKey(size: .bits256)
        let keyData = symmetricKey.withUnsafeBytes { Data($0) }
        let combined = try ChaChaPoly.seal(plaintext, using: symmetricKey, authenticating: Data()).combined
        return EncryptedInputBundle(bundleID: bundleID, ciphertext: combined, bundleKey: keyData)
    }

    static func isValidBundleID(_ bundleID: String) -> Bool {
        let bytes = Array(bundleID.utf8)
        guard !bytes.isEmpty, bytes.count <= 128 else { return false }
        let first = bytes[0]
        let firstAlnum = (first >= 48 && first <= 57) || (first >= 65 && first <= 90) || (first >= 97 && first <= 122)
        guard firstAlnum else { return false }
        return bytes.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
                ($0 >= 97 && $0 <= 122) || $0 == 45 || $0 == 95 || $0 == 46
        }
    }
}

/// Configuration for `DirectJobClient`.
public struct DirectJobClientConfiguration: Sendable {
    public let baseURL: URL
    public let bearerToken: String?
    public let entitlementToken: String?
    public let allowInsecureLocalhost: Bool
    public let pinnedSPKISHA256s: Set<Data>?
    public let pinnedHost: String?
    public let requireTLSSPKIBinding: Bool
    public let requireRekorInclusion: Bool
    public let attestationPollInterval: TimeInterval
    public let attestationMaxPolls: Int
    public let resultPollInterval: TimeInterval
    public let resultMaxPolls: Int
    public let maxResultBytes: Int
    public let requestTimeout: TimeInterval
    public let resourceTimeout: TimeInterval

    public init(
        baseURL: URL,
        bearerToken: String? = nil,
        entitlementToken: String? = nil,
        allowInsecureLocalhost: Bool = false,
        pinnedSPKISHA256s: Set<Data>? = nil,
        pinnedHost: String? = nil,
        requireTLSSPKIBinding: Bool = false,
        requireRekorInclusion: Bool = true,
        attestationPollInterval: TimeInterval = 5.0,
        attestationMaxPolls: Int = 72,
        resultPollInterval: TimeInterval = 5.0,
        resultMaxPolls: Int = 240,
        maxResultBytes: Int = 512 * 1024 * 1024,
        requestTimeout: TimeInterval = 30,
        resourceTimeout: TimeInterval = 120
    ) {
        self.baseURL = baseURL
        self.bearerToken = bearerToken
        self.entitlementToken = entitlementToken
        self.allowInsecureLocalhost = allowInsecureLocalhost
        self.pinnedSPKISHA256s = pinnedSPKISHA256s
        self.pinnedHost = pinnedHost
        self.requireTLSSPKIBinding = requireTLSSPKIBinding
        self.requireRekorInclusion = requireRekorInclusion
        self.attestationPollInterval = attestationPollInterval
        self.attestationMaxPolls = attestationMaxPolls
        self.resultPollInterval = resultPollInterval
        self.resultMaxPolls = resultMaxPolls
        self.maxResultBytes = maxResultBytes
        self.requestTimeout = requestTimeout
        self.resourceTimeout = resourceTimeout
    }

    /// Production H100 Confidential Computing preset with 20-minute attestation boot window
    /// (`240 * 5s`) and 60-minute generation window (`720 * 5s`).
    public static func productionH100Defaults(
        baseURL: URL,
        bearerToken: String? = nil,
        entitlementToken: String? = nil,
        pinnedSPKISHA256s: Set<Data>? = nil,
        pinnedHost: String? = nil,
        requireTLSSPKIBinding: Bool = false,
        requireRekorInclusion: Bool = true,
        attestationPollInterval: TimeInterval = 5.0,
        attestationMaxPolls: Int = 240,
        resultPollInterval: TimeInterval = 5.0,
        resultMaxPolls: Int = 720,
        maxResultBytes: Int = 512 * 1024 * 1024,
        requestTimeout: TimeInterval = 30,
        resourceTimeout: TimeInterval = 120
    ) -> DirectJobClientConfiguration {
        DirectJobClientConfiguration(
            baseURL: baseURL,
            bearerToken: bearerToken,
            entitlementToken: entitlementToken,
            allowInsecureLocalhost: false,
            pinnedSPKISHA256s: pinnedSPKISHA256s,
            pinnedHost: pinnedHost,
            requireTLSSPKIBinding: requireTLSSPKIBinding,
            requireRekorInclusion: requireRekorInclusion,
            attestationPollInterval: attestationPollInterval,
            attestationMaxPolls: attestationMaxPolls,
            resultPollInterval: resultPollInterval,
            resultMaxPolls: resultMaxPolls,
            maxResultBytes: maxResultBytes,
            requestTimeout: requestTimeout,
            resourceTimeout: resourceTimeout
        )
    }
}

/// Completed Private Generation run result with decrypted local artifacts and verification proofs.
public struct DirectJobRunResult: Sendable {
    public let jobID: String
    public let attemptID: String
    public let openedArtifact: OpenedOutputArtifact
    public let verifiedAttestation: VerifiedTEEJobAttestation
    public let verifiedPolicy: VerifiedReleasePolicy
    public let verifiedRekor: VerifiedRekorInclusion?

    /// Opens the decrypted `graph.db` member in strictly read-only mode via `LocalGraphV2Reader`.
    public func openLocalGraphReader() throws -> LocalGraphV2Reader {
        guard let graphBytes = openedArtifact.members["graph.db"] else {
            throw DirectJobClientError.missingGraphDatabaseMember
        }
        return try LocalGraphV2Reader(decryptedBytes: graphBytes)
    }
}

/// Direct Mac-to-TEE Private Generation HTTP client (`v1/teegen`).
public final class DirectJobClient: @unchecked Sendable {
    public let config: DirectJobClientConfiguration
    public let trustAnchor: CompiledRootTrustAnchor
    public let policyKeyStore: TEEKeyStore?
    public let jwksProvider: TEEJWKSProvider
    public let protocolClasses: [AnyClass]?
    private let nonceGenerator: @Sendable () throws -> Data
    private let now: @Sendable () -> Date
    private let sleeper: @Sendable (TimeInterval) async throws -> Void
    /// Internal test hook for `MockTeegenURLProtocol` tests that bypass real TLS handshakes.
    internal var testObservedTLSSPKIs: (@Sendable () -> Set<Data>)?

    public init(
        config: DirectJobClientConfiguration,
        trustAnchor: CompiledRootTrustAnchor,
        policyKeyStore: TEEKeyStore? = nil,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        protocolClasses: [AnyClass]? = nil,
        nonceGenerator: (@Sendable () throws -> Data)? = nil,
        now: @escaping @Sendable () -> Date = { Date() },
        sleeper: (@Sendable (TimeInterval) async throws -> Void)? = nil
    ) throws {
        let scheme = config.baseURL.scheme?.lowercased()
        let host = config.baseURL.host?.lowercased() ?? ""
        let isLocalhost = host == "127.0.0.1" || host == "localhost" || host == "::1"
        guard scheme == "https" || (config.allowInsecureLocalhost && scheme == "http" && isLocalhost) else {
            throw DirectJobClientError.insecureBaseURL
        }
        self.config = config
        self.trustAnchor = trustAnchor
        self.policyKeyStore = policyKeyStore
        self.jwksProvider = jwksProvider
        self.protocolClasses = protocolClasses
        self.nonceGenerator = nonceGenerator ?? { try Self.defaultNonceGenerator() }
        self.now = now
        self.sleeper = sleeper ?? { seconds in
            if seconds > 0 {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            }
        }
    }

    /// Computes canonical `input_manifest_sha256` over sorted `(bundle_id -> ciphertext sha256)`.
    public static func computeInputManifestSHA256(bundles: [EncryptedInputBundle]) -> String {
        var map: [String: StrictJSONValue] = [:]
        for bundle in bundles {
            map[bundle.bundleID] = .string(bundle.ciphertextSHA256Hex)
        }
        let canonical = CanonicalJSON.encode(.object(map))
        return TEEProtocolConstants.sha256Hex(canonical)
    }

    /// Runs the complete 5-step Private Generation protocol end-to-end.
    public func runJob(
        tenantID: String,
        bundles: [EncryptedInputBundle],
        priorStateKey: Data?,
        clientExportKey: TEEClientExportKey,
        seqStore: MonotonicSeqStore,
        signedPolicy: SignedReleasePolicyEnvelope,
        rekorBundle: RekorInclusionBundle? = nil,
        expectedInputManifestSHA256: String? = nil,
        commitSeqOnSuccess: Bool,
        onStageChange: (@Sendable (PrivateGenerationStage) -> Void)? = nil
    ) async throws -> DirectJobRunResult {
        guard !bundles.isEmpty else {
            throw DirectJobClientError.emptyBundles
        }
        for bundle in bundles {
            guard EncryptedInputBundle.isValidBundleID(bundle.bundleID) else {
                throw DirectJobClientError.invalidBundleID(bundle.bundleID)
            }
        }

        // Verify signed release policy + Rekor inclusion against compiled-in root anchors BEFORE
        // any network I/O and BEFORE advancing the persisted anti-rollback version floor.
        let policyVerifier = ReleaseTrustPolicyVerifier(
            trustAnchor: trustAnchor,
            keyStore: policyKeyStore,
            now: now
        )
        let verifiedPolicy = try policyVerifier.verify(signedPolicy)

        let verifiedRekor: VerifiedRekorInclusion?
        if let rekorBundle {
            let rekorVerifier = RekorInclusionVerifier(trustAnchor: trustAnchor)
            verifiedRekor = try rekorVerifier.verify(
                rekorBundle,
                expectedSHA256Hex: verifiedPolicy.policySHA256Hex
            )
        } else if config.requireRekorInclusion {
            throw DirectJobClientError.rekorInclusionRequired
        } else {
            verifiedRekor = nil
        }
        try policyVerifier.commitVersionFloor(verifiedPolicy)

        let (seq, prevManifestHash) = try seqStore.expectedNext(for: tenantID)
        let clientNonce = try nonceGenerator()
        guard clientNonce.count == 32 else {
            throw DirectJobClientError.randomGenerationFailed
        }

        let sortedBundles = bundles.sorted { $0.bundleID < $1.bundleID }
        let inputManifestSHA256 = expectedInputManifestSHA256 ?? Self.computeInputManifestSHA256(bundles: sortedBundles)
        guard TEEProtocolConstants.isValidLowercaseHex64(inputManifestSHA256) else {
            throw DirectJobKeyReleaseError.invalidInputManifestHash
        }

        let (session, tlsDelegate) = EphemeralTransport.makeSessionWithDelegate(
            pinnedSPKISHA256s: config.pinnedSPKISHA256s,
            pinnedHost: config.pinnedHost ?? config.baseURL.host,
            timeoutForRequest: config.requestTimeout,
            timeoutForResource: config.resourceTimeout,
            httpMaximumConnectionsPerHost: config.requireTLSSPKIBinding ? 1 : nil,
            protocolClasses: protocolClasses
        )
        defer { session.invalidateAndCancel() }

        // MARK: Step 1 — POST /v1/teegen/jobs
        onStageChange?(.uploadingEncryptedMessages)
        let jobID = try await createJob(
            session: session,
            tenantID: tenantID,
            seq: seq,
            prevManifestHash: prevManifestHash,
            inputManifestSHA256: inputManifestSHA256,
            bundleIDs: sortedBundles.map(\.bundleID),
            clientNonce: clientNonce
        )

        // MARK: Step 2 — PUT /v1/teegen/jobs/{job_id}/bundles/{bundle_id}
        var bundleKeys: [String: Data] = [:]
        for bundle in sortedBundles {
            try await uploadBundle(session: session, jobID: jobID, bundle: bundle)
            bundleKeys[bundle.bundleID] = bundle.bundleKey
        }

        // MARK: Step 3 — Poll GET /v1/teegen/jobs/{job_id}/attestation
        onStageChange?(.waitingForEnclaveHandshake)
        let fetchedAttestation = try await pollAttestation(session: session, jobID: jobID)

        // MARK: Step 3b — Verify Release Policy + Rekor Inclusion + H100 CC OIDC JWT BEFORE Key Release
        onStageChange?(.verifyingAttestation)
        guard verifiedPolicy.isImageApproved(fetchedAttestation.imageDigest) else {
            throw DirectJobClientError.unapprovedImageDigest(fetchedAttestation.imageDigest)
        }
        guard verifiedPolicy.isWeightsHashApproved(fetchedAttestation.weightsHash) else {
            throw DirectJobClientError.unapprovedWeightsHash(fetchedAttestation.weightsHash)
        }

        if config.requireTLSSPKIBinding {
            guard let attestedSPKI = fetchedAttestation.tlsSPKISHA256 else {
                throw DirectJobClientError.tlsSPKIPinMismatch
            }
            let observedSet = testObservedTLSSPKIs?() ?? tlsDelegate.observedSPKISHA256s
            // Every observed TLS leaf on this dedicated session MUST equal the attested SPKI (non-empty).
            guard !observedSet.isEmpty,
                  observedSet.allSatisfy({ TEEProtocolConstants.constantTimeEqual($0, attestedSPKI) }) else {
                throw DirectJobClientError.tlsSPKIPinMismatch
            }
            // Install attested SPKI as a dynamic pin for any subsequent TLS handshakes on this session.
            tlsDelegate.installDynamicPin(attestedSPKI)
        }
        if let pins = config.pinnedSPKISHA256s, let attestedSPKI = fetchedAttestation.tlsSPKISHA256 {
            let matched = pins.contains { TEEProtocolConstants.constantTimeEqual($0, attestedSPKI) }
            guard matched else {
                throw DirectJobClientError.tlsSPKIPinMismatch
            }
        }

        let verifier = TEEGCPAttestationVerifier(
            policy: verifiedPolicy,
            jwksProvider: jwksProvider,
            now: now
        )
        let attestationResult = await verifier.verify(
            TEEGCPAttestationInput(
                oidcJWT: fetchedAttestation.oidcJWT,
                ephX25519PubKey: fetchedAttestation.ephX25519PubKey,
                attestationProvider: "gcp",
                localDevFake: nil
            ),
            clientNonce: clientNonce,
            role: .teeGen(
                jobID: jobID,
                manifestHash: fetchedAttestation.runtimeManifestHash,
                ephEd25519PubKey: fetchedAttestation.ephEd25519PubKey,
                tlsSPKISHA256: fetchedAttestation.tlsSPKISHA256
            )
        )
        guard attestationResult.ok, let verifiedAttestation = attestationResult.verifiedJobAttestation else {
            throw DirectJobClientError.attestationFailed(attestationResult.failureReason ?? "unknown attestation failure")
        }

        // MARK: Step 4 — Seal & POST /v1/teegen/jobs/{job_id}/key-release
        onStageChange?(.releasingJobKeys)
        let sealedKeyRelease = try DirectJobKeyRelease.sealJobKeyRelease(
            attestation: verifiedAttestation,
            tenantID: tenantID,
            bundleKeys: bundleKeys,
            priorStateKey: priorStateKey,
            clientExportKey: clientExportKey,
            seq: seq,
            prevManifestHash: prevManifestHash,
            inputManifestSHA256: inputManifestSHA256,
            seqStore: seqStore,
            now: now()
        )
        try await postKeyRelease(session: session, jobID: jobID, sealed: sealedKeyRelease)

        // MARK: Step 5 — Poll GET /v1/teegen/jobs/{job_id}/result & Decrypt Locally
        onStageChange?(.extractingPrivately)
        let fetchedResult = try await pollResult(session: session, jobID: jobID)

        onStageChange?(.decryptingLocally)
        guard fetchedResult.seq == seq else {
            throw DirectJobClientError.responseFieldMismatch(step: "result", field: "seq")
        }
        guard fetchedResult.prevManifestHash == prevManifestHash else {
            throw DirectJobClientError.responseFieldMismatch(step: "result", field: "prev_manifest_hash")
        }

        let openedArtifact = try DirectJobKeyRelease.openOutputArtifact(
            fetchedResult.artifact,
            attestation: verifiedAttestation,
            tenantID: tenantID,
            clientExportKey: clientExportKey,
            approvedWeightsHashes: verifiedPolicy.approvedWeightsHashes,
            seqStore: seqStore,
            commitSequence: commitSeqOnSuccess
        )

        onStageChange?(.completed)
        return DirectJobRunResult(
            jobID: jobID,
            attemptID: fetchedResult.attemptID,
            openedArtifact: openedArtifact,
            verifiedAttestation: verifiedAttestation,
            verifiedPolicy: verifiedPolicy,
            verifiedRekor: verifiedRekor
        )
    }

    // MARK: - HTTP Step Implementations

    private func endpointURL(_ path: String) -> URL {
        let trimmed = path.hasPrefix("/") ? String(path.dropFirst()) : path
        return config.baseURL.appendingPathComponent(trimmed)
    }

    private func buildRequest(
        path: String,
        method: String,
        contentType: String? = nil,
        accept: String? = nil
    ) -> URLRequest {
        var req = URLRequest(url: endpointURL(path))
        req.httpMethod = method
        if let contentType {
            req.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        if let accept {
            req.setValue(accept, forHTTPHeaderField: "Accept")
        }
        if let token = config.bearerToken, !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        return req
    }

    private func createJob(
        session: URLSession,
        tenantID: String,
        seq: UInt64,
        prevManifestHash: String?,
        inputManifestSHA256: String,
        bundleIDs: [String],
        clientNonce: Data
    ) async throws -> String {
        var req = buildRequest(
            path: "v1/teegen/jobs",
            method: "POST",
            contentType: "application/json",
            accept: "application/json"
        )
        if let raw = config.entitlementToken?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            req.setValue(raw, forHTTPHeaderField: "X-Threadline-Entitlement")
        }
        req.httpBody = CanonicalJSON.encode(.object([
            "bundle_ids": .array(bundleIDs.map { .string($0) }),
            "client_nonce_b64": .string(clientNonce.base64EncodedString()),
            "input_manifest_sha256": .string(inputManifestSHA256),
            "prev_manifest_hash": prevManifestHash.map { .string($0) } ?? .null,
            "seq": .int(Int64(seq)),
            "tenant_id": .string(tenantID),
        ]))

        let (data, http) = try await perform(session: session, request: req, step: "create_job")
        guard http.statusCode == 201 else {
            throw DirectJobClientError.httpStatus(
                step: "create_job",
                statusCode: http.statusCode,
                bodyPreview: Self.preview(data, redacting: config.bearerToken)
            )
        }
        let obj = try parseObject(data, step: "create_job", maxBytes: 32_768)
        guard let jobID = obj["job_id"]?.stringValue, BrokerProtocol.isValidID(jobID) else {
            throw DirectJobClientError.responseFieldMismatch(step: "create_job", field: "job_id")
        }
        guard obj["status"]?.stringValue != nil,
              obj["key_release_timeout_seconds"]?.safeUnsignedInt != nil else {
            throw DirectJobClientError.responseFieldMismatch(step: "create_job", field: "status/timeout")
        }
        return jobID
    }

    private func uploadBundle(
        session: URLSession,
        jobID: String,
        bundle: EncryptedInputBundle
    ) async throws {
        let shaHex = bundle.ciphertextSHA256Hex
        var req = buildRequest(
            path: "v1/teegen/jobs/\(jobID)/bundles/\(bundle.bundleID)",
            method: "PUT",
            contentType: "application/octet-stream"
        )
        req.setValue(shaHex, forHTTPHeaderField: "X-Bundle-SHA256")
        req.httpBody = bundle.ciphertext

        let (data, http) = try await perform(session: session, request: req, step: "upload_bundle")
        guard http.statusCode == 200 else {
            throw DirectJobClientError.httpStatus(
                step: "upload_bundle",
                statusCode: http.statusCode,
                bodyPreview: Self.preview(data, redacting: config.bearerToken)
            )
        }
        let obj = try parseObject(data, step: "upload_bundle", maxBytes: 16_384)
        guard obj["bundle_id"]?.stringValue == bundle.bundleID,
              obj["sha256"]?.stringValue == shaHex,
              obj["bytes"]?.safeUnsignedInt == UInt64(bundle.ciphertext.count) else {
            throw DirectJobClientError.responseFieldMismatch(step: "upload_bundle", field: "bundle_id/sha256/bytes")
        }
    }

    private struct FetchedAttestation {
        let oidcJWT: String
        let ephX25519PubKey: Data
        let ephEd25519PubKey: Data
        let runtimeManifestHash: Data
        let tlsSPKISHA256: Data?
        let imageDigest: String
        let weightsHash: String
    }

    private func pollAttestation(session: URLSession, jobID: String) async throws -> FetchedAttestation {
        let attempts = max(1, config.attestationMaxPolls)
        for attempt in 0..<attempts {
            let req = buildRequest(
                path: "v1/teegen/jobs/\(jobID)/attestation",
                method: "GET",
                accept: "application/json"
            )

            let (data, http) = try await perform(session: session, request: req, step: "attestation")
            guard http.statusCode == 200 else {
                throw DirectJobClientError.httpStatus(
                    step: "attestation",
                    statusCode: http.statusCode,
                    bodyPreview: Self.preview(data, redacting: config.bearerToken)
                )
            }
            let obj = try parseObject(data, step: "attestation", maxBytes: 131_072)
            guard obj["job_id"]?.stringValue == jobID,
                  let status = obj["status"]?.stringValue else {
                throw DirectJobClientError.responseFieldMismatch(step: "attestation", field: "job_id/status")
            }
            if Self.terminalJobStatuses.contains(status) {
                throw DirectJobClientError.jobFailedOnServer(status: status)
            }
            if let attVal = obj["attestation"], attVal != .null {
                guard let att = attVal.objectValue,
                      let oidcJWT = att["oidc_jwt"]?.stringValue, !oidcJWT.isEmpty,
                      let x25519B64 = att["eph_x25519_pub_b64"]?.stringValue,
                      let x25519 = Data(base64Encoded: x25519B64), x25519.count == 32,
                      let ed25519B64 = att["eph_ed25519_pub_b64"]?.stringValue,
                      let ed25519 = Data(base64Encoded: ed25519B64), ed25519.count == 32,
                      let manifestHex = att["runtime_manifest_hash_hex"]?.stringValue,
                      TEEProtocolConstants.isValidLowercaseHex64(manifestHex),
                      let manifestHash = TEEProtocolConstants.hexDecode(manifestHex),
                      let imageDigest = att["image_digest"]?.stringValue,
                      TEEProtocolConstants.isValidImageDigest(imageDigest),
                      let weightsHash = att["weights_hash"]?.stringValue,
                      TEEProtocolConstants.isValidWeightsHash(weightsHash) else {
                    throw DirectJobClientError.responseFieldMismatch(step: "attestation", field: "attestation")
                }
                let tlsSPKI: Data?
                switch att["tls_spki_sha256_hex"] {
                case .none, .some(.null):
                    tlsSPKI = nil
                case .some(.string(let s)) where s.isEmpty:
                    tlsSPKI = nil
                case .some(.string(let s)):
                    guard TEEProtocolConstants.isValidLowercaseHex64(s),
                          let decoded = TEEProtocolConstants.hexDecode(s) else {
                        throw DirectJobClientError.responseFieldMismatch(step: "attestation", field: "tls_spki_sha256_hex")
                    }
                    tlsSPKI = decoded
                default:
                    throw DirectJobClientError.responseFieldMismatch(step: "attestation", field: "tls_spki_sha256_hex")
                }
                return FetchedAttestation(
                    oidcJWT: oidcJWT,
                    ephX25519PubKey: x25519,
                    ephEd25519PubKey: ed25519,
                    runtimeManifestHash: manifestHash,
                    tlsSPKISHA256: tlsSPKI,
                    imageDigest: imageDigest,
                    weightsHash: weightsHash
                )
            }
            if attempt + 1 < attempts {
                try await sleeper(config.attestationPollInterval)
            }
        }
        throw DirectJobClientError.attestationTimedOut
    }

    private func postKeyRelease(
        session: URLSession,
        jobID: String,
        sealed: SealedJobKeyRelease
    ) async throws {
        guard let aadString = String(data: sealed.aad, encoding: .utf8) else {
            throw DirectJobClientError.responseFieldMismatch(step: "key_release", field: "aad_json")
        }
        var req = buildRequest(
            path: "v1/teegen/jobs/\(jobID)/key-release",
            method: "POST",
            contentType: "application/json",
            accept: "application/json"
        )
        req.httpBody = CanonicalJSON.encode(.object([
            "aad_json": .string(aadString),
            "sealed_key_release_b64": .string(sealed.sealedPayload.base64EncodedString()),
        ]))

        let (data, http) = try await perform(session: session, request: req, step: "key_release")
        guard http.statusCode == 200 else {
            throw DirectJobClientError.httpStatus(
                step: "key_release",
                statusCode: http.statusCode,
                bodyPreview: Self.preview(data, redacting: config.bearerToken)
            )
        }
        let obj = try parseObject(data, step: "key_release", maxBytes: 16_384)
        guard obj["job_id"]?.stringValue == jobID,
              obj["status"]?.stringValue == "running" else {
            throw DirectJobClientError.responseFieldMismatch(step: "key_release", field: "job_id/status")
        }
    }

    private struct FetchedResult {
        let attemptID: String
        let seq: UInt64
        let prevManifestHash: String?
        let artifact: EncryptedOutputArtifact
    }

    private func pollResult(session: URLSession, jobID: String) async throws -> FetchedResult {
        let attempts = max(1, config.resultMaxPolls)
        for attempt in 0..<attempts {
            let req = buildRequest(
                path: "v1/teegen/jobs/\(jobID)/result",
                method: "GET",
                accept: "application/json"
            )

            let (data, http) = try await perform(session: session, request: req, step: "result")
            if http.statusCode == 409 {
                if let terminal = Self.terminalStatusFromConflictBody(data) {
                    throw DirectJobClientError.jobFailedOnServer(status: terminal)
                }
                if !Self.conflictBodyIndicatesInProgress(data),
                   let terminal = try await probeTerminalJobStatus(session: session, jobID: jobID) {
                    throw DirectJobClientError.jobFailedOnServer(status: terminal)
                }
                if attempt + 1 < attempts {
                    try await sleeper(config.resultPollInterval)
                    continue
                }
                throw DirectJobClientError.resultTimedOut
            }
            if http.statusCode == 202 || http.statusCode == 404 {
                if attempt + 1 < attempts {
                    try await sleeper(config.resultPollInterval)
                    continue
                }
                throw DirectJobClientError.resultTimedOut
            }
            guard http.statusCode == 200 else {
                throw DirectJobClientError.httpStatus(
                    step: "result",
                    statusCode: http.statusCode,
                    bodyPreview: Self.preview(data, redacting: config.bearerToken)
                )
            }
            let obj = try parseObject(data, step: "result", maxBytes: config.maxResultBytes)
            guard let attemptID = obj["attempt_id"]?.stringValue, !attemptID.isEmpty,
                  let seq = obj["seq"]?.safeUnsignedInt,
                  let wrappedB64 = obj["wrapped_artifact_keys_b64"]?.stringValue,
                  let wrappedKeys = Data(base64Encoded: wrappedB64),
                  let manifestB64 = obj["manifest_json_b64"]?.stringValue,
                  let manifestBytes = Data(base64Encoded: manifestB64),
                  let sigB64 = obj["manifest_signature_b64"]?.stringValue,
                  let manifestSig = Data(base64Encoded: sigB64) else {
                throw DirectJobClientError.responseFieldMismatch(step: "result", field: "result_fields")
            }
            let prevHash: String?
            switch obj["prev_manifest_hash"] {
            case .none, .some(.null):
                prevHash = nil
            case .some(.string(let s)):
                prevHash = s
            default:
                throw DirectJobClientError.responseFieldMismatch(step: "result", field: "prev_manifest_hash")
            }

            let encryptedMembers = try await SealedResultMemberLoader.loadMembers(
                resultObject: obj,
                maxTotalBytes: config.maxResultBytes,
                pollInterval: config.resultPollInterval,
                sleeper: sleeper,
                makeFieldError: { field in
                    DirectJobClientError.responseFieldMismatch(step: "result", field: field)
                },
                makeHTTPError: { statusCode, data in
                    DirectJobClientError.httpStatus(
                        step: "result_part",
                        statusCode: statusCode,
                        bodyPreview: Self.preview(data, redacting: config.bearerToken)
                    )
                },
                fetchPart: { encodedMember, partIndex in
                    let req = self.buildRequest(
                        path: "v1/teegen/jobs/\(jobID)/result-parts/\(encodedMember)/\(partIndex)",
                        method: "GET",
                        accept: "application/octet-stream"
                    )
                    return try await self.perform(session: session, request: req, step: "result_part")
                }
            )

            let artifact = EncryptedOutputArtifact(
                manifestBytes: manifestBytes,
                manifestSignature: manifestSig,
                wrappedArtifactKeys: wrappedKeys,
                encryptedMembers: encryptedMembers
            )
            return FetchedResult(
                attemptID: attemptID,
                seq: seq,
                prevManifestHash: prevHash,
                artifact: artifact
            )
        }
        throw DirectJobClientError.resultTimedOut
    }

    private static let terminalJobStatuses: Set<String> = ["failed", "timed_out", "expired", "cancelled"]
    private static let inProgressJobStatuses: Set<String> = [
        "queued", "awaiting_bundles", "booting", "awaiting_key_release", "running", "parked", "batched",
    ]

    private static func terminalStatusFromConflictBody(_ data: Data) -> String? {
        guard let obj = try? StrictJSONParser.parseObject(data, maxBytes: 16_384, maxDepth: 8) else {
            return nil
        }
        if let st = obj["status"]?.stringValue, terminalJobStatuses.contains(st) {
            return st
        }
        if let detail = obj["detail"]?.stringValue {
            for term in ["failed", "timed_out", "expired", "cancelled"] {
                if detail == term || detail.hasSuffix(" \(term)") {
                    return term
                }
            }
        }
        return nil
    }

    private static func conflictBodyIndicatesInProgress(_ data: Data) -> Bool {
        guard let obj = try? StrictJSONParser.parseObject(data, maxBytes: 16_384, maxDepth: 8) else {
            return false
        }
        if let st = obj["status"]?.stringValue, inProgressJobStatuses.contains(st) {
            return true
        }
        if let detail = obj["detail"]?.stringValue {
            for active in inProgressJobStatuses {
                if detail == active || detail.hasSuffix(" \(active)") {
                    return true
                }
            }
        }
        return false
    }

    private func probeTerminalJobStatus(session: URLSession, jobID: String) async throws -> String? {
        let statusReq = buildRequest(
            path: "v1/teegen/jobs/\(jobID)/status",
            method: "GET",
            accept: "application/json"
        )
        let (statusData, statusHTTP) = try await perform(session: session, request: statusReq, step: "status")
        guard statusHTTP.statusCode == 200,
              let obj = try? StrictJSONParser.parseObject(statusData, maxBytes: 16_384, maxDepth: 8),
              let st = obj["status"]?.stringValue,
              Self.terminalJobStatuses.contains(st) else {
            return nil
        }
        return st
    }

    private func perform(
        session: URLSession,
        request: URLRequest,
        step: String
    ) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw DirectJobClientError.invalidResponseJSON(step: step, detail: "non-HTTP response")
        }
        return (data, http)
    }

    private func parseObject(
        _ data: Data,
        step: String,
        maxBytes: Int
    ) throws -> [String: StrictJSONValue] {
        do {
            return try StrictJSONParser.parseObject(data, maxBytes: maxBytes, maxDepth: 16)
        } catch {
            throw DirectJobClientError.invalidResponseJSON(
                step: step,
                detail: Self.redactToken("\(error)", bearerToken: config.bearerToken)
            )
        }
    }

    private static func redactToken(_ text: String, bearerToken: String?) -> String {
        guard let token = bearerToken, !token.isEmpty else { return text }
        return text.replacingOccurrences(of: token, with: "[REDACTED]")
    }

    private static func preview(_ data: Data, redacting bearerToken: String? = nil) -> String {
        let slice = data.prefix(1024)
        guard let text = String(data: slice, encoding: .utf8)
            ?? String(data: data.prefix(256), encoding: .utf8) else {
            return "<binary \(data.count) bytes>"
        }
        let redacted = redactToken(text, bearerToken: bearerToken)
        if redacted.count > 256 {
            return String(redacted.prefix(256))
        }
        return redacted
    }

    private static func defaultNonceGenerator() throws -> Data {
        var nonce = Data(count: 32)
        let rc = nonce.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        guard rc == errSecSuccess else {
            throw DirectJobClientError.randomGenerationFailed
        }
        return nonce
    }
}
