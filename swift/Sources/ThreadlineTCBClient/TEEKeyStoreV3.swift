// TEEKeyStoreV3.swift — keeps the client export key on this Mac.
//
// The X25519 key that results are sealed to is stored in the Data Protection Keychain, for this device
// only and never synced, wrapped by a Secure Enclave key when there is one. Names and the stored format
// are those of the app's TEEKeyStore.swift, so an existing install keeps its key.
import CryptoKit
import Foundation
import Security

public enum TEEKeyStoreV3Error: Error, Equatable, Sendable {
    case keychain(OSStatus)
    case missingEntitlement
    case secureEnclave
    case wrappingKeyMissing
    case invalidStoredKey
    /// The Keychain answered with something other than the bytes or keys it was asked for.
    case unexpectedItem
}

/// Names of what is already in customers' Keychains. They never change (D-429).
public enum TEEKeychainNames {
    public static let service = "com.dyson.threadline.tee.keys"
    public static let wrapKeyTag = "com.dyson.threadline.tee.se-wrap-key"
    public static let clientExportKey = "threadline.tee.client-export-key"
    public static let sequencePrefix = "threadline.tee.seq."
    public static let statePrefix = "threadline.tee.state-v3."
}

/// Where small secrets are kept. Tests use one in memory, so they never touch the Keychain. Every item comes
/// out in memory that is wiped, since any of them may be a key.
public protocol TEESecretStore: Sendable {
    func load(account: String) throws -> SecretBytes?
    /// Creates the item unless there is one, and returns whichever is stored afterwards.
    func create(account: String, item: SecretBytes) throws -> SecretBytes
    /// Creates or replaces an item that holds no key.
    func save(account: String, data: Data) throws
}

/// Encrypts to a key that cannot leave its hardware.
public protocol TEEKeyWrapper: Sendable {
    func wrap(_ secret: SecretBytes) throws -> Data
    func unwrap(_ wrapped: Data) throws -> SecretBytes
}

// MARK: - Client export key

/// The Mac's half of the key exchange that protects a job's results.
public struct TEEClientKeyV3: Sendable {
    public let isSecureEnclaveWrapped: Bool
    private let key: Curve25519.KeyAgreement.PrivateKey

    public var publicKey: Data { key.publicKey.rawRepresentation }

    /// The private key, for `TLCoreBridge.verifyReceiptAndManifest` in this process and nothing else. It is a
    /// copy, wiped with its last reference. `rawRepresentation` itself must not be wiped: it is a view of
    /// the live key, not a temporary buffer, and CryptoKit overwrites it when the key goes away.
    public func secret() -> SecretBytes { SecretBytes(copying: key.rawRepresentation) }

    fileprivate init(raw: SecretBytes, isSecureEnclaveWrapped: Bool) throws {
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else {
            throw TEEKeyStoreV3Error.invalidStoredKey
        }
        self.key = key
        self.isSecureEnclaveWrapped = isSecureEnclaveWrapped
    }
}

public final class TEEKeyStoreV3: Sendable {
    /// First byte of the stored item: what the rest of it is.
    private enum Format: UInt8 { case raw = 1, secureEnclave = 2 }

    /// One for the process, because every store object works on the same Keychain.
    private static let creation = NSLock()

    private let store: any TEESecretStore
    private let wrapper: (any TEEKeyWrapper)?
    private let locks: TEELockDirectory?

    /// Without a `wrapper` the key is stored raw. `locks` also keeps other processes from making a key at
    /// the same time.
    public init(store: any TEESecretStore, wrapper: (any TEEKeyWrapper)?, locks: TEELockDirectory? = nil) {
        self.store = store
        self.wrapper = wrapper
        self.locks = locks
    }

    /// The real Keychain and Secure Enclave. `nameSuffix` keeps a beta copy apart (".beta"). Everything is in
    /// `accessGroup`, or without one in the first that the app is entitled to. All processes that share it must
    /// share `locks` too; without any they meet in a folder in Application Support.
    public static func system(
        nameSuffix: String = "", accessGroup: String? = nil, locks: TEELockDirectory? = nil
    ) throws -> TEEKeyStoreV3 {
        let service = TEEKeychainNames.service + nameSuffix
        let keychain = try DataProtectionKeychain(service: service, accessGroup: accessGroup)
        let locks = try locks ?? .shared(for: service)
        let enclave = SecureEnclaveWrapper(
            tag: TEEKeychainNames.wrapKeyTag + nameSuffix, accessGroup: keychain.accessGroup, locks: locks)
        return TEEKeyStoreV3(store: keychain, wrapper: SecureEnclave.isAvailable ? enclave : nil, locks: locks)
    }

    /// The stored key, or `nil` when there is none. Never creates one.
    public func clientKey() throws -> TEEClientKeyV3? {
        try store.load(account: TEEKeychainNames.clientExportKey).map(parse)
    }

    /// The stored key, or a new one. An item that cannot be read is an error and is never replaced:
    /// results already sealed to it would be lost. A new key that cannot be wrapped is an error too, and is
    /// not stored.
    public func loadOrCreateClientKey() throws -> TEEClientKeyV3 {
        try Self.creation.withLock {
            guard let locks else { return try loadOrCreateLocked() }
            return try locks.locked("client-export-key", loadOrCreateLocked)
        }
    }

    private func loadOrCreateLocked() throws -> TEEClientKeyV3 {
        if let existing = try clientKey() { return existing }
        // A copy, for the reason that `TEEClientKeyV3.secret` gives. The new key's own memory goes with it.
        let raw = SecretBytes(copying: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        return try parse(store.create(account: TEEKeychainNames.clientExportKey, item: newItem(raw)))
    }

    /// Wraps `raw` and proves that it opens again. Only without a wrapper does it stay raw.
    private func newItem(_ raw: SecretBytes) throws -> SecretBytes {
        guard let wrapper else { return Self.item(.raw, raw) }
        let sealed = try wrapper.wrap(raw)
        let check = try wrapper.unwrap(sealed)
        guard raw.withDataView({ raw in check.withDataView { $0 == raw } }) else {
            throw TEEKeyStoreV3Error.secureEnclave
        }
        return Self.item(.secureEnclave, sealed)
    }

    /// Put together in the memory that is wiped, so no other buffer ever holds a raw key.
    private static func item(_ format: Format, _ body: some ContiguousBytes) -> SecretBytes {
        body.withUnsafeBytes { body in
            let item = SecretBytes(zeroed: 1 + body.count)
            item.buffer[0] = format.rawValue
            UnsafeMutableRawBufferPointer(rebasing: item.buffer[1...]).copyMemory(from: body)
            return item
        }
    }

    private func parse(_ item: SecretBytes) throws -> TEEClientKeyV3 {
        let (format, body) = item.withUnsafeBytes {
            ($0.first, SecretBytes(copying: UnsafeRawBufferPointer(rebasing: $0.dropFirst())))
        }
        switch format.flatMap(Format.init(rawValue:)) {
        case .raw:
            return try TEEClientKeyV3(raw: body, isSecureEnclaveWrapped: false)
        case .secureEnclave:
            guard let wrapper else { throw TEEKeyStoreV3Error.wrappingKeyMissing }
            return try TEEClientKeyV3(raw: body.withDataView(wrapper.unwrap), isSecureEnclaveWrapped: true)
        case nil:
            throw TEEKeyStoreV3Error.invalidStoredKey
        }
    }
}

// MARK: - Keychain and Secure Enclave

/// The Data Protection Keychain. Refuses to exist in a process without the entitlement, where macOS
/// would otherwise use the older login Keychain.
///
/// Every call names one access group. Without it the Keychain adds to the first group but reads and changes
/// in all of them, so an app in another shared group could put its item in the place of ours.
public struct DataProtectionKeychain: TEESecretStore {
    private let service: String
    let accessGroup: String

    /// Without an `accessGroup` it is the first one of the entitlement, where macOS has put every item so far.
    public init(service: String, accessGroup: String? = nil) throws {
        let task = SecTaskCreateFromSelf(nil)
        let name = "keychain-access-groups" as CFString
        let groups = task.flatMap { SecTaskCopyValueForEntitlement($0, name, nil) } as? [String]
        try self.init(service: service, accessGroup: accessGroup, entitledTo: groups ?? [])
    }

    init(service: String, accessGroup: String?, entitledTo groups: [String]) throws {
        guard let group = accessGroup ?? groups.first, groups.contains(group) else {
            throw TEEKeyStoreV3Error.missingEntitlement
        }
        (self.service, self.accessGroup) = (service, group)
    }

    func query(_ account: String, _ more: [CFString: Any] = [:]) -> CFDictionary {
        let base: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
            kSecAttrAccessGroup: accessGroup, kSecUseDataProtectionKeychain: true,
        ]
        return base.merging(more) { _, new in new } as CFDictionary
    }

    private func add(_ account: String, _ data: Data) -> OSStatus {
        let item: [CFString: Any] = [
            kSecValueData: data, kSecAttrSynchronizable: false,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        return SecItemAdd(query(account, item), nil)
    }

    private func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else { throw TEEKeyStoreV3Error.keychain(status) }
    }

    public func load(account: String) throws -> SecretBytes? {
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query(account, [kSecReturnData: true]), &item)
        if status == errSecItemNotFound { return nil }
        try check(status)
        return try Self.bytes(item)
    }

    /// Anything but bytes is an error: `nil` would read as "there is no item".
    static func bytes(_ item: CFTypeRef?) throws -> SecretBytes {
        guard let item, CFGetTypeID(item) == CFDataGetTypeID() else { throw TEEKeyStoreV3Error.unexpectedItem }
        return try SecretBytes(copyingCFData: unsafeDowncast(item, to: CFData.self))
    }

    public func create(account: String, item: SecretBytes) throws -> SecretBytes {
        let status = item.withDataView { add(account, $0) }
        if status == errSecDuplicateItem, let winner = try load(account: account) { return winner }
        try check(status)
        return item
    }

    public func save(account: String, data: Data) throws {
        var status = add(account, data)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(query(account), [kSecValueData: data] as CFDictionary)
        }
        try check(status)
    }
}

/// ECIES to a P-256 key that the Secure Enclave made and never lets out. The Keychain allows several keys
/// with one tag, so any of them may be the one that an item was wrapped to.
public struct SecureEnclaveWrapper: TEEKeyWrapper {
    private static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    private static let creation = NSLock()
    private let tag: Data
    private let accessGroup: String?
    private let locks: TEELockDirectory?

    /// `accessGroup` is that of the store its items go to. `locks` also keeps other processes from making a
    /// second key at the same time.
    public init(tag: String, accessGroup: String? = nil, locks: TEELockDirectory? = nil) {
        (self.tag, self.accessGroup, self.locks) = (Data(tag.utf8), accessGroup, locks)
    }

    public func wrap(_ secret: SecretBytes) throws -> Data {
        let key = try onlyKey(existing: existingKeys, create: createKey)
        let wrapped = secret.withDataView { secret in
            SecKeyCopyPublicKey(key).flatMap {
                SecKeyCreateEncryptedData($0, Self.algorithm, secret as CFData, nil)
            }
        }
        guard let wrapped else { throw TEEKeyStoreV3Error.secureEnclave }
        return wrapped as Data
    }

    /// The first key there is, or a new one, with nobody else between the look and the making. The lock is not the
    /// one that `TEEKeyStoreV3` already holds when it wraps: a lock file does not let its own holder in twice.
    func onlyKey(existing: () throws -> [SecKey], create: () throws -> SecKey) throws -> SecKey {
        try Self.creation.withLock {
            guard let locks else { return try existing().first ?? create() }
            return try locks.locked("se-wrap-key") { try existing().first ?? create() }
        }
    }

    public func unwrap(_ wrapped: Data) throws -> SecretBytes {
        try Self.unwrap(wrapped, tryingEach: existingKeys())
    }

    static func unwrap(_ wrapped: Data, tryingEach keys: [SecKey]) throws -> SecretBytes {
        guard !keys.isEmpty else { throw TEEKeyStoreV3Error.wrappingKeyMissing }
        for key in keys {
            if let secret = SecKeyCreateDecryptedData(key, algorithm, wrapped as CFData, nil) {
                return try SecretBytes(copyingCFData: secret)
            }
        }
        throw TEEKeyStoreV3Error.secureEnclave
    }

    /// What finds the key and what makes it name the same group.
    private var place: [CFString: Any] {
        var place: [CFString: Any] = [kSecAttrApplicationTag: tag]
        place[kSecAttrAccessGroup] = accessGroup
        return place
    }

    var existingKeysQuery: [CFString: Any] {
        let query: [CFString: Any] = [
            kSecClass: kSecClassKey, kSecReturnRef: true,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecUseDataProtectionKeychain: true,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecMatchLimit: kSecMatchLimitAll,
        ]
        return query.merging(place) { _, new in new }
    }

    private func existingKeys() throws -> [SecKey] {
        var items: CFTypeRef?
        let status = SecItemCopyMatching(existingKeysQuery as CFDictionary, &items)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw TEEKeyStoreV3Error.keychain(status) }
        guard let keys = items as? [SecKey] else { throw TEEKeyStoreV3Error.unexpectedItem }
        return keys
    }

    func newKeyAttributes(_ access: SecAccessControl) -> [CFString: Any] {
        let key: [CFString: Any] = [kSecAttrIsPermanent: true, kSecAttrAccessControl: access]
        return [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: key.merging(place) { _, new in new },
        ]
    }

    private func createKey() throws -> SecKey {
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil)
        guard let access else { throw TEEKeyStoreV3Error.secureEnclave }
        guard let key = SecKeyCreateRandomKey(newKeyAttributes(access) as CFDictionary, nil) else {
            throw TEEKeyStoreV3Error.secureEnclave
        }
        return key
    }
}
