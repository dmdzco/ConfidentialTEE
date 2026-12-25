// ProductionRootsLock.swift — Release-build lock for the trust-root bundle.
//
// Release builds NEVER accept a runtime-imported `roots-v1.json`. The only roots a release build
// uses are the ones embedded in the signed app bundle, and they must additionally hash to
// `expectedProductionRootsSHA256`.
import Foundation

public enum ProductionRootsLock {
    /// SHA-256 (lowercase hex) of the exact production `roots-v1.json` bytes shipped in the app bundle.
    /// Pinned in source, never read from preferences, the environment or files.
    /// Nil only in the beta test copy (`AppFlavor`), which cannot be built as a release.
    public static let expectedProductionRootsSHA256: String? = AppFlavor.productionRootsSHA256

    /// True only in DEBUG builds: manual runtime roots import / paste is a developer convenience.
    public static var runtimeRootsOverrideAllowed: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    public enum PinState: Equatable, Sendable {
        /// Bundled roots hash equals the compiled-in production pin.
        case pinnedMatch
        /// Compiled-in pin exists and the bundled roots do NOT match: refuse to use them.
        case pinnedMismatch(actual: String)
        /// No production pin is compiled in (the beta test copy).
        case unpinned
    }

    public static func evaluate(
        rootsData: Data,
        expectedSHA256Hex: String? = ProductionRootsLock.expectedProductionRootsSHA256
    ) -> PinState {
        let actual = TEEProtocolConstants.sha256Hex(rootsData)
        guard let expected = expectedSHA256Hex else { return .unpinned }
        return TEEProtocolConstants.constantTimeEqual(Data(actual.utf8), Data(expected.lowercased().utf8))
            ? .pinnedMatch : .pinnedMismatch(actual: actual)
    }
}
