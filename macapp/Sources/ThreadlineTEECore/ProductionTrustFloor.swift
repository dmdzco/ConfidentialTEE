// ProductionTrustFloor.swift — The lowest worker-policy and broker-release versions this build will ever use.
//
// A trust pair delivered by the update manifest or read from the on-disk cache (BrokeredTrustSelection.swift) is only a
// candidate when its versions are at or above BOTH the persisted Keychain floor and the floors below. The floors are
// pinned in source, next to `ProductionRootsLock`, at the versions of the trust files a release bundles in
// Resources/TEE, so a fresh install has a real floor even though roots-v1.json only carries 1.
//
// A release must never lock itself out: `lockout(...)` is true when a floor is above the pair the release ships with.
import Foundation

public enum ProductionTrustFloor {
    /// `policy_version` of the signed worker policy bundled with this release.
    public static let minimumPolicyVersion: UInt64 = 22
    /// `release_version` of the signed broker release bundled with this release.
    public static let minimumReleaseVersion: UInt64 = 12

    /// True when a floor is above the bundled pair, which would make the bundled pair ineligible (a lockout).
    public static func lockout(
        bundledPolicyVersion: UInt64,
        bundledReleaseVersion: UInt64,
        minimumPolicyVersion: UInt64 = ProductionTrustFloor.minimumPolicyVersion,
        minimumReleaseVersion: UInt64 = ProductionTrustFloor.minimumReleaseVersion
    ) -> Bool {
        minimumPolicyVersion > bundledPolicyVersion || minimumReleaseVersion > bundledReleaseVersion
    }
}
