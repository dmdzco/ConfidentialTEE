// TEEKeyStore.swift — Data Protection Keychain & Secure Enclave-backed key storage
// for ThreadlineTEECore.
//
// Security properties:
//   - Production TEE builds use `kSecUseDataProtectionKeychain: true` with an explicit
//     `keychain-access-groups` entitlement check (fail-closed when `requireEntitlement` is true,
//     instead of silently downgrading to the file-based login keychain).
//   - `TEEClientExportKey` holds the Mac's X25519 private key strictly on-Mac (wrapped by a
//     non-exportable Secure Enclave P-256 key when available). Its private key NEVER leaves
//     the Mac and is NEVER serialized into any key-release or enrollment payload.
import CryptoKit
import Foundation
import Security

public enum TEEKeyStoreError: Error, Equatable, Sendable {
    case keychainStatus(OSStatus)
    case lostRaceAndVanished
    case missingDataProtectionEntitlement
    case wrappingKeyMissing
    case invalidStoredKey
    case invalidEnvelope
}

public protocol TEEKeyStore: Sendable {
    func load(account: String) throws -> Data?
    /// Atomic create-if-absent: returns the winning value (caller's `data` if created, or existing item).
    func create(account: String, data: Data) throws -> Data
    func save(account: String, data: Data) throws
    func delete(account: String) throws
}

/// Thread-safe in-memory key store for unit tests and ephemeral verification.
public final class InMemoryTEEKeyStore: TEEKeyStore, @unchecked Sendable {
    private var storage: [String: Data] = [:]
    private let lock = NSLock()

    public init() {}

    public func load(account: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return storage[account]
    }

    public func create(account: String, data: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        if let existing = storage[account] { return existing }
        storage[account] = data
        return data
    }

    public func save(account: String, data: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        storage[account] = data
    }

    public func delete(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        storage[account] = nil
    }
}

/// Inspects the running process's code-signing entitlements for `keychain-access-groups`
/// so Data Protection Keychain access fails closed rather than silently falling back.
public enum DataProtectionKeychainPolicy {
    /// Returns the `keychain-access-groups` entitlement array for the current process, if any.
    public static func currentAccessGroups() -> [String] {
        guard let task = SecTaskCreateFromSelf(nil) else { return [] }
        guard let value = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) else {
            return []
        }
        return (value as? [String]) ?? []
    }

    /// True if the current process carries `keychain-access-groups` (and matches `requiredGroup` when specified).
    public static func isEntitled(accessGroup requiredGroup: String? = nil) -> Bool {
        let groups = currentAccessGroups()
        guard !groups.isEmpty else { return false }
        if let requiredGroup {
            return groups.contains(requiredGroup)
        }
        return true
    }
}

/// macOS Data Protection Keychain store (`kSecUseDataProtectionKeychain: true`).
/// Fails closed if `requireEntitlement` is true and the process lacks `keychain-access-groups`.
public final class DataProtectionKeychainStore: TEEKeyStore, @unchecked Sendable {
    public let service: String
    public let accessGroup: String?
    public let requireEntitlement: Bool
    private let entitlementCheck: @Sendable (String?) -> Bool

    // Legacy reverse-DNS Keychain service identifier preserved for compatibility with existing installs.
    public init(
        service: String = AppFlavor.keychainName("com.dyson.threadline.tee.keys"),
        accessGroup: String? = nil,
        requireEntitlement: Bool = true,
        entitlementCheck: @escaping @Sendable (String?) -> Bool = { DataProtectionKeychainPolicy.isEntitled(accessGroup: $0) }
    ) throws {
        self.service = service
        self.accessGroup = accessGroup
        self.requireEntitlement = requireEntitlement
        self.entitlementCheck = entitlementCheck
        if requireEntitlement && !entitlementCheck(accessGroup) {
            throw TEEKeyStoreError.missingDataProtectionEntitlement
        }
    }

    private func verifyEntitlementIfRequired() throws {
        if requireEntitlement && !entitlementCheck(accessGroup) {
            throw TEEKeyStoreError.missingDataProtectionEntitlement
        }
    }

    private func baseQuery(_ account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup {
            q[kSecAttrAccessGroup as String] = accessGroup
        }
        return q
    }

    private func addQuery(_ account: String, data: Data) -> [String: Any] {
        var q = baseQuery(account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecAttrSynchronizable as String] = false
        return q
    }

    public func load(account: String) throws -> Data? {
        try verifyEntitlementIfRequired()
        var query = baseQuery(account)
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw TEEKeyStoreError.keychainStatus(status)
        }
        return data
    }

    public func create(account: String, data: Data) throws -> Data {
        try verifyEntitlementIfRequired()
        let status = SecItemAdd(addQuery(account, data: data) as CFDictionary, nil)
        switch status {
        case errSecSuccess:
            return data
        case errSecDuplicateItem:
            guard let winner = try load(account: account) else {
                throw TEEKeyStoreError.lostRaceAndVanished
            }
            return winner
        default:
            throw TEEKeyStoreError.keychainStatus(status)
        }
    }

    public func save(account: String, data: Data) throws {
        try verifyEntitlementIfRequired()
        let status = SecItemAdd(addQuery(account, data: data) as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let update: [String: Any] = [kSecValueData as String: data]
            let upStatus = SecItemUpdate(baseQuery(account) as CFDictionary, update as CFDictionary)
            guard upStatus == errSecSuccess else {
                throw TEEKeyStoreError.keychainStatus(upStatus)
            }
            return
        }
        guard status == errSecSuccess else {
            throw TEEKeyStoreError.keychainStatus(status)
        }
    }

    public func delete(account: String) throws {
        try verifyEntitlementIfRequired()
        let status = SecItemDelete(baseQuery(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw TEEKeyStoreError.keychainStatus(status)
        }
    }
}

// MARK: - Secure Enclave ECIES Wrap

enum TEESecureEnclaveWrap {
    // Legacy reverse-DNS Keychain application tag preserved for existing Secure Enclave keys.
    static let defaultKeyTag = Data(AppFlavor.keychainName("com.dyson.threadline.tee.se-wrap-key").utf8)
    static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    static var isAvailable: Bool { SecureEnclave.isAvailable }

    static func loadOrCreateKey(tag: Data = defaultKeyTag) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess {
            return (item as! SecKey)
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [.privateKeyUsage],
            &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    static func wrap(_ plaintext: Data, tag: Data = defaultKeyTag) throws -> Data {
        let key = try loadOrCreateKey(tag: tag)
        guard let pub = SecKeyCopyPublicKey(key) else {
            throw TEEKeyStoreError.wrappingKeyMissing
        }
        var error: Unmanaged<CFError>?
        guard let out = SecKeyCreateEncryptedData(pub, algorithm, plaintext as CFData, &error) as Data? else {
            throw error!.takeRetainedValue() as Error
        }
        return out
    }

    static func unwrapWithExistingKey(_ ciphertext: Data, tag: Data = defaultKeyTag) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else {
            throw TEEKeyStoreError.wrappingKeyMissing
        }
        let key = item as! SecKey
        var error: Unmanaged<CFError>?
        guard let out = SecKeyCreateDecryptedData(key, algorithm, ciphertext as CFData, &error) as Data? else {
            throw error!.takeRetainedValue() as Error
        }
        return out
    }
}

// MARK: - On-Mac Client Export Key (Private Key NEVER Leaves Mac)

/// Strictly on-Mac X25519 key pair used to receive HPKE-wrapped per-job output keys `{K_graph, S_next}`
/// from an attested `gcp-tee-gen` enclave.
///
/// The private key is NEVER exported, NEVER included in key-release payloads, and NEVER sent off-device.
public struct TEEClientExportKey: Sendable {
    public enum Protection: String, Sendable, Equatable {
        case secureEnclaveWrapped = "secure-enclave"
        case dataProtectionKeychain = "data-protection-keychain"
    }

    public static let keychainAccount = "threadline.tee.client-export-key"
    private static let rawTag: UInt8 = 0x01
    private static let secureEnclaveTag: UInt8 = 0x02

    private let privateKey: Curve25519.KeyAgreement.PrivateKey
    public let protection: Protection

    public var publicKeyData: Data { privateKey.publicKey.rawRepresentation }
    public var publicKeyBase64: String { publicKeyData.base64EncodedString() }
    public var publicKeyHex: String { TEEProtocolConstants.hexEncode(publicKeyData) }

    public var fingerprint: String {
        let hex = TEEProtocolConstants.sha256Hex(publicKeyData).prefix(16).uppercased()
        return stride(from: 0, to: hex.count, by: 4).map { offset in
            let lo = hex.index(hex.startIndex, offsetBy: offset)
            let hi = hex.index(lo, offsetBy: min(4, hex.count - offset))
            return String(hex[lo..<hi])
        }.joined(separator: " ")
    }

    private init(privateKey: Curve25519.KeyAgreement.PrivateKey, protection: Protection) {
        self.privateKey = privateKey
        self.protection = protection
    }

    /// Loads an existing key from `keyStore` WITHOUT creating or writing a new keypair.
    /// Safe for read-only UI status refreshes.
    public static func loadExisting(keyStore: TEEKeyStore) throws -> TEEClientExportKey? {
        guard let blob = try keyStore.load(account: Self.keychainAccount) else {
            return nil
        }
        let (priv, prot) = try Self.parse(blob)
        return TEEClientExportKey(privateKey: priv, protection: prot)
    }

    /// Loads an existing key or atomically creates one in `keyStore`.
    public init(keyStore: TEEKeyStore, allowSecureEnclave: Bool = true) throws {
        if let blob = try keyStore.load(account: Self.keychainAccount) {
            (privateKey, protection) = try Self.parse(blob)
            return
        }
        let generated = Curve25519.KeyAgreement.PrivateKey()
        let raw = generated.rawRepresentation
        var candidate = Data([Self.rawTag])
        candidate.append(raw)

        if allowSecureEnclave,
           TEESecureEnclaveWrap.isAvailable,
           let wrapped = try? TEESecureEnclaveWrap.wrap(raw),
           let check = try? TEESecureEnclaveWrap.unwrapWithExistingKey(wrapped),
           check == raw {
            candidate = Data([Self.secureEnclaveTag])
            candidate.append(wrapped)
        }

        let winner = try keyStore.create(account: Self.keychainAccount, data: candidate)
        (privateKey, protection) = try Self.parse(winner)
    }

    /// Ephemeral in-memory key initializer for unit tests.
    public init(ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey = Curve25519.KeyAgreement.PrivateKey()) {
        self.privateKey = ephemeralPrivateKey
        self.protection = .dataProtectionKeychain
    }

    /// Unwraps an HPKE ciphertext sealed to `publicKeyData` with RFC 9180 `Curve25519_SHA256_ChachaPoly`.
    /// Format: `encapsulatedKey (32B) || ciphertext`.
    public func openHPKE(_ sealed: Data, info: Data, authenticating aad: Data? = nil) throws -> Data {
        guard sealed.count > 32 else { throw TEEKeyStoreError.invalidEnvelope }
        let enc = sealed.prefix(32)
        let ct = sealed.dropFirst(32)
        var recipient = try HPKE.Recipient(
            privateKey: privateKey,
            ciphersuite: TEEProtocolConstants.hpkeCiphersuite,
            info: info,
            encapsulatedKey: enc
        )
        if let aad {
            return try recipient.open(ct, authenticating: aad)
        }
        return try recipient.open(ct)
    }

    /// Seals this Mac's `CLIENT_EXPORT_KEY` for offline Lost-Mac recovery using a 24-word
    /// `RecoveryPhrase` (HKDF-SHA256 + ChaCha20Poly1305 with public-key-bound AAD).
    ///
    /// Security invariant: NEVER uses iCloud Keychain escrow and NEVER exposes raw private
    /// key bytes outside the authenticated recovery envelope.
    public func sealForLocalRecoveryBackup(using phrase: RecoveryPhrase) throws -> RecoveryKeyBackup {
        var salt = Data(count: 32)
        let rc = salt.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        guard rc == errSecSuccess else {
            throw RecoveryPhraseError.randomGenerationFailed
        }
        return try sealForLocalRecoveryBackup(using: phrase, salt: salt)
    }

    /// Deterministic-salt overload for unit tests and vector verification.
    public func sealForLocalRecoveryBackup(
        using phrase: RecoveryPhrase,
        salt: Data
    ) throws -> RecoveryKeyBackup {
        guard salt.count == 32 else {
            throw RecoveryPhraseError.invalidBackupFormat("salt must be 32 bytes")
        }
        let wrappingKey = phrase.deriveWrappingKey(salt: salt)
        let aad = RecoveryKeyBackup.aad(version: RecoveryKeyBackup.currentVersion, publicKeyHex: publicKeyHex)
        let sealedBox = try ChaChaPoly.seal(privateKey.rawRepresentation, using: wrappingKey, authenticating: aad)
        return RecoveryKeyBackup(
            version: RecoveryKeyBackup.currentVersion,
            publicKeyBase64: publicKeyBase64,
            salt: salt,
            sealedPrivateKey: sealedBox.combined
        )
    }

    /// Restores a `TEEClientExportKey` on a fresh Mac from a `RecoveryKeyBackup` and the
    /// user's 24-word `RecoveryPhrase`, persisting it into `keyStore` (with Secure Enclave
    /// wrapping when available and `allowSecureEnclave` is true).
    public static func restoreFromLocalRecoveryBackup(
        _ backup: RecoveryKeyBackup,
        using phrase: RecoveryPhrase,
        into keyStore: TEEKeyStore,
        allowSecureEnclave: Bool = true
    ) throws -> TEEClientExportKey {
        guard backup.version == RecoveryKeyBackup.currentVersion else {
            throw RecoveryPhraseError.unsupportedBackupVersion(backup.version)
        }
        guard backup.salt.count == 32 else {
            throw RecoveryPhraseError.invalidBackupFormat("salt must be 32 bytes")
        }
        guard let expectedPub = Data(base64Encoded: backup.publicKeyBase64), expectedPub.count == 32 else {
            throw RecoveryPhraseError.invalidBackupFormat("invalid public_key_b64")
        }
        let expectedPubHex = TEEProtocolConstants.hexEncode(expectedPub)
        let wrappingKey = phrase.deriveWrappingKey(salt: backup.salt)
        let aad = RecoveryKeyBackup.aad(version: backup.version, publicKeyHex: expectedPubHex)
        let rawPrivate: Data
        do {
            let box = try ChaChaPoly.SealedBox(combined: backup.sealedPrivateKey)
            rawPrivate = try ChaChaPoly.open(box, using: wrappingKey, authenticating: aad)
        } catch {
            throw RecoveryPhraseError.unwrapFailed
        }
        guard rawPrivate.count == 32,
              let restoredKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: rawPrivate),
              TEEProtocolConstants.constantTimeEqual(restoredKey.publicKey.rawRepresentation, expectedPub) else {
            throw RecoveryPhraseError.publicKeyMismatch
        }

        var blob = Data([Self.rawTag])
        blob.append(rawPrivate)
        if allowSecureEnclave,
           TEESecureEnclaveWrap.isAvailable,
           let wrapped = try? TEESecureEnclaveWrap.wrap(rawPrivate),
           let check = try? TEESecureEnclaveWrap.unwrapWithExistingKey(wrapped),
           check == rawPrivate {
            blob = Data([Self.secureEnclaveTag])
            blob.append(wrapped)
        }
        try keyStore.save(account: Self.keychainAccount, data: blob)
        return try TEEClientExportKey(keyStore: keyStore, allowSecureEnclave: allowSecureEnclave)
    }

    /// Public diagnostic helper for signing, Keychain and Secure Enclave checks.
    public static var isSecureEnclaveHardwareAvailable: Bool {
        TEESecureEnclaveWrap.isAvailable
    }

    /// Attempts a real Secure Enclave ECIES wrap+unwrap round-trip on this Mac.
    /// Preserves the legacy reverse-DNS Keychain application tag.
    public static func probeSecureEnclaveRoundTrip(
        tag: Data = Data(AppFlavor.keychainName("com.dyson.threadline.tee.se-probe-key").utf8)
    ) throws -> Bool {
        let testPayload = Data("threadline-se-probe-32-byte-data".utf8)
        let wrapped = try TEESecureEnclaveWrap.wrap(testPayload, tag: tag)
        let unwrapped = try TEESecureEnclaveWrap.unwrapWithExistingKey(wrapped, tag: tag)
        return unwrapped == testPayload
    }

    private static func parse(_ blob: Data) throws -> (Curve25519.KeyAgreement.PrivateKey, Protection) {
        guard let tag = blob.first, blob.count > 1 else {
            throw TEEKeyStoreError.invalidStoredKey
        }
        let payload = Data(blob.dropFirst())
        switch tag {
        case rawTag:
            guard payload.count == 32 else { throw TEEKeyStoreError.invalidStoredKey }
            return (try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: payload), .dataProtectionKeychain)
        case secureEnclaveTag:
            let raw = try TEESecureEnclaveWrap.unwrapWithExistingKey(payload)
            guard raw.count == 32 else { throw TEEKeyStoreError.invalidStoredKey }
            return (try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw), .secureEnclaveWrapped)
        default:
            throw TEEKeyStoreError.invalidStoredKey
        }
    }
}
