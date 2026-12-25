// AppFlavor.swift — the one place that says which copy of the app this is.
//
// The shipped app and the beta test copy may run on the same Mac at the same time, so everything
// they would share by name lives here: the data folder, the Keychain names, the URL scheme, the server and the root pin.
// The beta is chosen at compile time (`-D BACKSTORY_BETA`), never by a file, a
// preference or the environment, and it does not compile as a release build: it accepts throwaway beta roots.
import Foundation

#if BACKSTORY_BETA && !DEBUG
#error("The beta test copy is a debug build only: it does not pin the production trust roots")
#endif

public enum AppFlavor {
    #if BACKSTORY_BETA
    public static let isBeta = true
    public static let appName = "Backstory Private Beta"
    public static let bundleIdentifier = "com.backstory.private.beta"
    /// The folder under Application Support that holds the graph, the trust cache and (debug builds) the file key store.
    public static let supportFolderName = "BackstoryPrivateBeta"
    public static let urlScheme = "backstory-private-beta"
    private static let keychainSuffix = ".beta"
    /// Beta runs sign with throwaway roots made for that run; the roots in the app bundle are used as they are.
    static let productionRootsSHA256: String? = nil
    /// The beta never talks to the account server: no sign-in, hosted upload, telemetry or updates. `.invalid` never resolves.
    public static let fixedAccountIssuer: URL? = URL(string: "https://beta.invalid")
    #else
    public static let isBeta = false
    public static let appName = "Backstory Private"
    public static let bundleIdentifier = "com.backstory.private"
    public static let supportFolderName = "ThreadlinePrivate"
    public static let urlScheme = "backstory-private"
    private static let keychainSuffix = ""
    static let productionRootsSHA256: String? = "6ac959979d10b82979eef1da25fee81072001695612e76c4af46dac5966f8691"
    public static let fixedAccountIssuer: URL? = nil
    #endif

    /// Settings a developer may override from the environment (server addresses, invite, pass). A release build ignores them:
    /// it uses only the values in its signed Info.plist, so another program cannot launch it against a different server.
    public static let environmentOverrides: [String: String] = {
        #if DEBUG
        return ProcessInfo.processInfo.environment
        #else
        return [:]
        #endif
    }()

    /// The Keychain service or key tag this copy uses for a base name.
    public static func keychainName(_ base: String) -> String { base + keychainSuffix }
}
