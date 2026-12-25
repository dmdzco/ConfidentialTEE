// BrokerAttestationVerifier.swift — Verifies the Key Broker v2 attestation response.
//
// All pins (image digests, project, service account, min swversion, audience) come ONLY from a
// verified `BrokerReleasePolicy`; nothing in the response is trusted until the Google RS256 JWT
// verifies and `eat_nonce == [challenge, identity]` binds the exact canonical identity document.
// `active_policy_sha256 == macVerifiedWorkerPolicy.policySHA256Hex` defeats broker reboot rollback
// to an older (still signed) worker policy.
import CryptoKit
import Foundation

public enum BrokerAttestationError: Error, Equatable, Sendable {
    case invalidIdentityDocument(String)
    case oidcVerificationFailed(String)
    case activePolicyMismatch
    case activePolicyVersionMismatch
    case cobatchModeMismatch
    case grantTTLExceedsRelease
    case workerPolicyBelowBrokerFloor
    case releaseExpired
}

public struct BrokerAttestationResponse: Sendable, Equatable {
    public let identityDoc: [String: StrictJSONValue]
    public let oidcJWT: String
    public let challengeID: String?

    public init(identityDoc: [String: StrictJSONValue], oidcJWT: String, challengeID: String? = nil) {
        self.identityDoc = identityDoc
        self.oidcJWT = oidcJWT
        self.challengeID = challengeID
    }
}

/// Opaque result of a fully verified broker attestation.
public struct VerifiedBrokerIdentity: Sendable, Equatable {
    public let bootID: String
    public let hpkePub: Data
    public let signPub: Data
    public let activePolicySHA256: String
    public let activePolicyVersion: UInt64
    public let cobatchMode: String
    public let maxGrantTTLSeconds: Int
    public let identityCanonical: Data
    public let identitySHA256Hex: String
    public let oidcJWTSHA256: Data
    public let attestationExpiresAt: Date
}

/// Which broker answered: Google attested an approved broker image holding exactly this identity document. It does not say
/// that the broker runs a policy this Mac accepts, so it is only compared with an earlier identity; nothing is sealed to it.
struct AttestedBrokerIdentity: Sendable, Equatable {
    let bootID: String
    let signPub: Data
    let identitySHA256Hex: String
}

public struct BrokerAttestationVerifier: Sendable {
    public let release: VerifiedBrokerRelease
    private let jwksProvider: TEEJWKSProvider
    private let now: @Sendable () -> Date

    public init(
        release: VerifiedBrokerRelease,
        jwksProvider: TEEJWKSProvider = EphemeralGoogleJWKSProvider(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.release = release
        self.jwksProvider = jwksProvider
        self.now = now
    }

    public func verify(
        _ response: BrokerAttestationResponse,
        clientNonce: Data,
        macVerifiedWorkerPolicy: VerifiedReleasePolicy
    ) async throws -> VerifiedBrokerIdentity {
        guard release.expiresAt > now() else { throw BrokerAttestationError.releaseExpired }
        guard macVerifiedWorkerPolicy.policyVersion >= release.minWorkerPolicyVersion else {
            throw BrokerAttestationError.workerPolicyBelowBrokerFloor
        }
        let (parsed, result, expiresAt) = try await attest(response, clientNonce: clientNonce)
        let (bootID, hpkePub, signPub, policySHA) = (parsed.bootID, parsed.hpkePub, parsed.signPub, parsed.activePolicySHA256)
        let (policyVersion, cobatch, maxTTL, canonical) = (parsed.activePolicyVersion, parsed.cobatchMode, parsed.maxGrantTTLSeconds, parsed.canonical)

        // 3. Post-attestation consistency (attested identity vs. Mac-verified state).
        guard TEEProtocolConstants.constantTimeEqual(
            Data(policySHA.utf8), Data(macVerifiedWorkerPolicy.policySHA256Hex.utf8)
        ) else {
            throw BrokerAttestationError.activePolicyMismatch
        }
        guard policyVersion == macVerifiedWorkerPolicy.policyVersion else {
            throw BrokerAttestationError.activePolicyVersionMismatch
        }
        guard cobatch == release.cobatchMode else { throw BrokerAttestationError.cobatchModeMismatch }
        guard maxTTL <= UInt64(release.maxGrantTTLSeconds) else { throw BrokerAttestationError.grantTTLExceedsRelease }

        return VerifiedBrokerIdentity(
            bootID: bootID,
            hpkePub: hpkePub,
            signPub: signPub,
            activePolicySHA256: policySHA,
            activePolicyVersion: policyVersion,
            cobatchMode: cobatch,
            maxGrantTTLSeconds: Int(maxTTL),
            identityCanonical: canonical,
            identitySHA256Hex: BrokerProtocol.identitySHA256Hex(canonical),
            oidcJWTSHA256: result.reportHash,
            attestationExpiresAt: expiresAt
        )
    }

    /// The broker's identity without the policy checks. A broker that changed its policy no longer passes `verify`, yet the
    /// attestation still proves that it is not the broker a grant was sealed to.
    func verifyIdentityOnly(_ response: BrokerAttestationResponse, clientNonce: Data) async throws -> AttestedBrokerIdentity {
        guard release.expiresAt > now() else { throw BrokerAttestationError.releaseExpired }
        let parsed = try await attest(response, clientNonce: clientNonce).parsed
        return AttestedBrokerIdentity(
            bootID: parsed.bootID, signPub: parsed.signPub, identitySHA256Hex: BrokerProtocol.identitySHA256Hex(parsed.canonical)
        )
    }

    private func attest(
        _ response: BrokerAttestationResponse, clientNonce: Data
    ) async throws -> (parsed: BrokerProtocol.ParsedIdentity, result: TEEGCPAttestationResult, expiresAt: Date) {
        // 1. Strict identity document shape.
        let parsed: BrokerProtocol.ParsedIdentity
        do { parsed = try BrokerProtocol.parseIdentityDoc(response.identityDoc) } catch {
            throw BrokerAttestationError.invalidIdentityDocument("identity schema")
        }

        // 2. Full OIDC verification with pins from the verified broker release ONLY.
        let verifier = TEEGCPAttestationVerifier(
            approvedImageDigests: release.allowedImageDigests,
            projectID: release.projectID,
            serviceAccount: release.serviceAccount,
            minSwVersion: release.minSwVersion,
            allowedZonePrefixes: release.allowedZonePrefixes,
            jwksProvider: jwksProvider,
            now: now
        )
        let result = await verifier.verify(
            TEEGCPAttestationInput(oidcJWT: response.oidcJWT, ephX25519PubKey: parsed.hpkePub),
            clientNonce: clientNonce,
            role: .keyBrokerV2(identityDocCanonical: parsed.canonical)
        )
        guard result.ok, result.summary != nil, let expiresAt = result.expiresAt else {
            throw BrokerAttestationError.oidcVerificationFailed(result.failureReason ?? "unknown")
        }
        return (parsed, result, expiresAt)
    }
}
