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

/// Where small secrets are kept. Tests use one in memory, so they never touch the Keychain.
public protocol TEESecretStore: Sendable {
    func load(account: String) throws -> Data?
    /// Creates the item unless there is one, and returns whichever is stored afterwards.
    func create(account: String, data: Data) throws -> Data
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

    /// The private key, for `TLCoreBridge.verifyReceiptAndManifest` in this process and nothing else.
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

    /// The real Keychain and Secure Enclave. `nameSuffix` keeps a beta copy apart (".beta").
    public static func system(nameSuffix: String = "", locks: TEELockDirectory? = nil) throws -> TEEKeyStoreV3 {
        let enclave = SecureEnclaveWrapper(tag: TEEKeychainNames.wrapKeyTag + nameSuffix)
        return TEEKeyStoreV3(
            store: try DataProtectionKeychain(service: TEEKeychainNames.service + nameSuffix),
            wrapper: SecureEnclave.isAvailable ? enclave : nil, locks: locks)
    }

    /// The stored key, or `nil` when there is none. Never creates one.
    public func clientKey() throws -> TEEClientKeyV3? {
        guard var item = try store.load(account: TEEKeychainNames.clientExportKey) else { return nil }
        defer { item.zeroize() }
        return try parse(item)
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
        let raw = SecretBytes(copying: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        var item = try newItem(raw)
        defer { item.zeroize() }
        var stored = try store.create(account: TEEKeychainNames.clientExportKey, data: item)
        defer { stored.zeroize() }
        return try parse(stored)
    }

    /// Wraps `raw` and proves that it opens again. Only without a wrapper does it stay raw.
    private func newItem(_ raw: SecretBytes) throws -> Data {
        guard let wrapper else { return raw.withDataView { Data([Format.raw.rawValue]) + $0 } }
        let sealed = try wrapper.wrap(raw)
        let check = try wrapper.unwrap(sealed)
        guard raw.withDataView({ raw in check.withDataView { $0 == raw } }) else {
            throw TEEKeyStoreV3Error.secureEnclave
        }
        return Data([Format.secureEnclave.rawValue]) + sealed
    }

    private func parse(_ item: Data) throws -> TEEClientKeyV3 {
        let body = SecretBytes(copying: item.dropFirst())  // overwritten when this returns
        switch item.first.flatMap(Format.init(rawValue:)) {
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
public struct DataProtectionKeychain: TEESecretStore {
    private let service: String

    public init(service: String) throws {
        let task = SecTaskCreateFromSelf(nil)
        let name = "keychain-access-groups" as CFString
        let groups = task.flatMap { SecTaskCopyValueForEntitlement($0, name, nil) } as? [String]
        guard groups?.isEmpty == false else { throw TEEKeyStoreV3Error.missingEntitlement }
        self.service = service
    }

    private func query(_ account: String, _ more: [CFString: Any] = [:]) -> CFDictionary {
        let base: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
            kSecUseDataProtectionKeychain: true,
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

    public func load(account: String) throws -> Data? {
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query(account, [kSecReturnData: true]), &item)
        if status == errSecItemNotFound { return nil }
        try check(status)
        return try Self.bytes(item)
    }

    /// Anything but bytes is an error: `nil` would read as "there is no item".
    static func bytes(_ item: CFTypeRef?) throws -> Data {
        guard let data = item as? Data else { throw TEEKeyStoreV3Error.unexpectedItem }
        return data
    }

    public func create(account: String, data: Data) throws -> Data {
        let status = add(account, data)
        if status == errSecDuplicateItem, let winner = try load(account: account) { return winner }
        try check(status)
        return data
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

    public init(tag: String) { self.tag = Data(tag.utf8) }

    public func wrap(_ secret: SecretBytes) throws -> Data {
        let key = try Self.creation.withLock { try existingKeys().first ?? createKey() }
        let wrapped = secret.withDataView { secret in
            SecKeyCopyPublicKey(key).flatMap {
                SecKeyCreateEncryptedData($0, Self.algorithm, secret as CFData, nil)
            }
        }
        guard let wrapped else { throw TEEKeyStoreV3Error.secureEnclave }
        return wrapped as Data
    }

    public func unwrap(_ wrapped: Data) throws -> SecretBytes {
        try Self.unwrap(wrapped, tryingEach: existingKeys())
    }

    static func unwrap(_ wrapped: Data, tryingEach keys: [SecKey]) throws -> SecretBytes {
        guard !keys.isEmpty else { throw TEEKeyStoreV3Error.wrappingKeyMissing }
        for key in keys {
            if let secret = SecKeyCreateDecryptedData(key, algorithm, wrapped as CFData, nil) {
                return SecretBytes(copying: secret as Data)
            }
        }
        throw TEEKeyStoreV3Error.secureEnclave
    }

    var existingKeysQuery: [CFString: Any] {
        [
            kSecClass: kSecClassKey, kSecAttrApplicationTag: tag, kSecReturnRef: true,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecUseDataProtectionKeychain: true,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecMatchLimit: kSecMatchLimitAll,
        ]
    }

    private func existingKeys() throws -> [SecKey] {
        var items: CFTypeRef?
        let status = SecItemCopyMatching(existingKeysQuery as CFDictionary, &items)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw TEEKeyStoreV3Error.keychain(status) }
        guard let keys = items as? [SecKey] else { throw TEEKeyStoreV3Error.unexpectedItem }
        return keys
    }

    private func createKey() throws -> SecKey {
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil)
        guard let access else { throw TEEKeyStoreV3Error.secureEnclave }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag, kSecAttrAccessControl: access,
            ] as [CFString: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else {
            throw TEEKeyStoreV3Error.secureEnclave
        }
        return key
    }
}
