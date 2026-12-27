// CustodyTests.swift — the client key and the anti-rollback state, in memory, and their locks in temporary folders.
import CryptoKit
import Foundation
import Security
import Testing

@testable import ThreadlineTCBClient

/// Stands in for the Secure Enclave: wraps under a key that only this object has.
private struct SoftwareWrapper: TEEKeyWrapper {
    let key = SymmetricKey(size: .bits256)
    func wrap(_ secret: SecretBytes) throws -> Data {
        try secret.withUnsafeBytes { try ChaChaPoly.seal(Data($0), using: key).combined }
    }
    func unwrap(_ wrapped: Data) throws -> SecretBytes {
        SecretBytes(copying: try ChaChaPoly.open(.init(combined: wrapped), using: key))
    }
}

/// Never gives back what it was given.
private struct BrokenWrapper: TEEKeyWrapper {
    func wrap(_ secret: SecretBytes) throws -> Data { Data(count: 32) }
    func unwrap(_ wrapped: Data) throws -> SecretBytes { SecretBytes(copying: Data(count: 32)) }
}

/// Fails the first `failures` calls of one kind, then works.
private final class FlakyWrapper: TEEKeyWrapper, @unchecked Sendable {
    enum Call { case wrap, unwrap }
    private let inner = SoftwareWrapper()
    private let call: Call
    private var failures: Int
    init(_ call: Call, failures: Int = 1) { (self.call, self.failures) = (call, failures) }

    func failNext() { failures = 1 }

    private func fail(_ now: Call) throws {
        guard now == call, failures > 0 else { return }
        failures -= 1
        throw TEEKeyStoreV3Error.keychain(errSecInteractionNotAllowed)
    }
    func wrap(_ secret: SecretBytes) throws -> Data {
        try fail(.wrap)
        return try inner.wrap(secret)
    }
    func unwrap(_ wrapped: Data) throws -> SecretBytes {
        try fail(.unwrap)
        return try inner.unwrap(wrapped)
    }
}

/// Finds or makes its key in two steps with a pause between them, as a Keychain without a lock would, and
/// like the Keychain accepts a second key under the same name.
private final class RacyWrapper: TEEKeyWrapper, @unchecked Sendable {
    private let lock = NSLock()
    private var made: [SoftwareWrapper] = []
    var keys: [SoftwareWrapper] { lock.withLock { made } }

    func wrap(_ secret: SecretBytes) throws -> Data {
        if let key = keys.first { return try key.wrap(secret) }
        usleep(20_000)
        let key = SoftwareWrapper()
        lock.withLock { made.append(key) }
        return try key.wrap(secret)
    }
    func unwrap(_ wrapped: Data) throws -> SecretBytes { try keys[0].unwrap(wrapped) }
}

/// Remembers what it handed out, and what it was given, without keeping either alive.
private final class WatchingStore: TEESecretStore, @unchecked Sendable {
    private let inner = MemoryStore()
    private(set) weak var given: SecretBytes?
    private(set) weak var handedOut: SecretBytes?
    private(set) var calls = 0

    func load(account: String) throws -> SecretBytes? {
        let item = try inner.load(account: account)
        if item != nil { (handedOut, calls) = (item, calls + 1) }
        return item
    }
    func create(account: String, item: SecretBytes) throws -> SecretBytes {
        let stored = try inner.create(account: account, item: item)
        (given, handedOut, calls) = (item, stored, calls + 1)
        return stored
    }
    func save(account: String, data: Data) throws {}
}

private func temporaryFolder() -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
}

private func setMode(_ mode: Int, _ url: URL) throws {
    try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
}

extension TCBClientTests { @Suite struct TEEKeyStoreV3Tests {
    private let account = "threadline.tee.client-export-key"

    @Test func namesInCustomersKeychainsNeverChange() {
        #expect(TEEKeychainNames.service == "com.dyson.threadline.tee.keys")
        #expect(TEEKeychainNames.wrapKeyTag == "com.dyson.threadline.tee.se-wrap-key")
        #expect(TEEKeychainNames.clientExportKey == account)
        #expect(TEEKeychainNames.sequencePrefix == "threadline.tee.seq.")
        #expect(TEEKeychainNames.statePrefix == "threadline.tee.state-v3.")
    }

    @Test func keyIsCreatedOnceAndWrappedWhenItCanBe() throws {
        let (store, wrapper) = (MemoryStore(), SoftwareWrapper())
        let keys = TEEKeyStoreV3(store: store, wrapper: wrapper)
        #expect(try keys.clientKey() == nil && store[account] == nil)
        let key = try keys.loadOrCreateClientKey()
        #expect(key.isSecureEnclaveWrapped && store[account]?.first == 2)
        let secret = key.secret().withUnsafeBytes { Data($0) }
        // The copies handed out are wiped when they go; the key itself must outlive them.
        #expect(key.secret().withUnsafeBytes { Data($0) } == secret && secret != Data(count: 32))
        #expect(store[account]?.range(of: secret) == nil)
        let same = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret)
        #expect(same.publicKey.rawRepresentation == key.publicKey)
        #expect(try TEEKeyStoreV3(store: store, wrapper: wrapper).loadOrCreateClientKey().publicKey == key.publicKey)

        // Only a Mac without a Secure Enclave stores the key raw.
        let plain = MemoryStore()
        #expect(try !TEEKeyStoreV3(store: plain, wrapper: nil).loadOrCreateClientKey().isSecureEnclaveWrapped)
        #expect(plain[account]?.first == 1)
    }

    @Test func failureToWrapIsAnErrorAndNeverStoresTheKeyRaw() throws {
        for call in [FlakyWrapper.Call.wrap, .unwrap] {
            let store = MemoryStore()
            let keys = TEEKeyStoreV3(store: store, wrapper: FlakyWrapper(call))
            #expect(throws: TEEKeyStoreV3Error.keychain(errSecInteractionNotAllowed)) { try keys.loadOrCreateClientKey() }
            #expect(store[account] == nil)
            #expect(try keys.loadOrCreateClientKey().isSecureEnclaveWrapped && store[account]?.first == 2)
        }
        // Nor is a wrapper that does not give the key back trusted with the only copy.
        let store = MemoryStore()
        #expect(throws: TEEKeyStoreV3Error.secureEnclave) {
            try TEEKeyStoreV3(store: store, wrapper: BrokenWrapper()).loadOrCreateClientKey()
        }
        #expect(store[account] == nil)
    }

    @Test func aFailureToUnwrapTheStoredKeyPassesAndLeavesTheItem() throws {
        let (store, wrapper) = (MemoryStore(), FlakyWrapper(.unwrap, failures: 0))
        let key = try TEEKeyStoreV3(store: store, wrapper: wrapper).loadOrCreateClientKey()
        let item = store[account]
        wrapper.failNext()
        #expect(throws: TEEKeyStoreV3Error.keychain(errSecInteractionNotAllowed)) {
            try TEEKeyStoreV3(store: store, wrapper: wrapper).loadOrCreateClientKey()
        }
        #expect(store[account] == item)
        #expect(try TEEKeyStoreV3(store: store, wrapper: wrapper).loadOrCreateClientKey().publicKey == key.publicKey)
    }

    @Test(arguments: [false, true]) func racingFirstUsesMakeOneKey(withLockFile: Bool) async throws {
        let folder = temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (store, wrapper) = (MemoryStore(), RacyWrapper())
        let locks = withLockFile ? try TEELockDirectory(folder) : nil
        let publicKeys = try await withThrowingTaskGroup(of: Data.self) { group in
            for _ in 0..<16 {
                // Its own store object each time: the lock belongs to the process, not to the object.
                group.addTask {
                    try TEEKeyStoreV3(store: store, wrapper: wrapper, locks: locks).loadOrCreateClientKey().publicKey
                }
            }
            return try await group.reduce(into: Set<Data>()) { $0.insert($1) }
        }
        #expect(publicKeys.count == 1 && wrapper.keys.count == 1)
        #expect(try TEEKeyStoreV3(store: store, wrapper: wrapper).clientKey()?.publicKey == publicKeys.first)
    }

    /// `flock` does not tell a second descriptor in this process from one in another process.
    @Test func firstUseWaitsForAnotherProcess() async throws {
        let folder = temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (store, locks) = (MemoryStore(), try TEELockDirectory(folder))
        let other = Darwin.open(folder.appendingPathComponent("client-export-key.lock").path, O_RDWR | O_CREAT, 0o600)
        #expect(other >= 0 && flock(other, LOCK_EX) == 0)
        let first = Task.detached { try TEEKeyStoreV3(store: store, wrapper: nil, locks: locks).loadOrCreateClientKey() }
        try await Task.sleep(for: .milliseconds(100))
        #expect(store[account] == nil)
        close(other)
        #expect(try await first.value.publicKey == TEEKeyStoreV3(store: store, wrapper: nil).clientKey()?.publicKey)
    }

    /// Real ECIES under software keys. Only the lookup of the keys needs the Secure Enclave.
    @Test func everyKeyWithTheTagIsTriedToUnwrap() throws {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        let keys = try (0..<3).map { _ in try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil)) }
        let secret = Data(0..<32)
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
        for key in keys {
            let publicKey = try #require(SecKeyCopyPublicKey(key))
            let wrapped = try #require(SecKeyCreateEncryptedData(publicKey, algorithm, secret as CFData, nil)) as Data
            #expect(try SecureEnclaveWrapper.unwrap(wrapped, tryingEach: keys).withUnsafeBytes { Data($0) } == secret)
            #expect(throws: TEEKeyStoreV3Error.secureEnclave) {
                try SecureEnclaveWrapper.unwrap(wrapped, tryingEach: keys.filter { $0 != key })
            }
            #expect(throws: TEEKeyStoreV3Error.wrappingKeyMissing) {
                try SecureEnclaveWrapper.unwrap(wrapped, tryingEach: [])
            }
        }
        let query = SecureEnclaveWrapper(tag: "t").existingKeysQuery
        #expect(query[kSecMatchLimit] as? String == kSecMatchLimitAll as String)
        #expect(query[kSecAttrTokenID] as? String == kSecAttrTokenIDSecureEnclave as String)
        #expect(query[kSecAttrKeyClass] as? String == kSecAttrKeyClassPrivate as String)
    }

    @Test func anAnswerThatIsNotBytesIsNotTakenForAMissingItem() throws {
        for bytes in [Data([1, 2]), Data(), Data(repeating: 7, count: 100_000)] {
            let item = try DataProtectionKeychain.bytes(bytes as CFData)
            #expect(item.count == bytes.count && item.withUnsafeBytes { Data($0) } == bytes)
        }
        for answer in [nil, "text" as CFString, [Data()] as CFArray] as [CFTypeRef?] {
            #expect(throws: TEEKeyStoreV3Error.unexpectedItem) { try DataProtectionKeychain.bytes(answer) }
        }
    }

    /// S20: the item as it came from the store is gone once it was read, and `SecretBytes` wipes what it frees.
    @Test func noItemOutlivesTheCallThatReadIt() throws {
        let store = WatchingStore()
        let keys = TEEKeyStoreV3(store: store, wrapper: nil)
        let key = try keys.loadOrCreateClientKey()
        #expect(store.calls == 1 && store.given == nil && store.handedOut == nil)
        #expect(try keys.clientKey()?.publicKey == key.publicKey)
        #expect(store.calls == 2 && store.handedOut == nil)

        let secret = SecretBytes(copying: Data(repeating: 7, count: 33))
        secret.wipe()  // all that `deinit` does before it frees the memory
        #expect(secret.count == 33 && secret.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        SecretBytes(zeroed: 0).wipe()
    }

    /// The copy is the program's own: the immutable original is neither shared nor touched.
    @Test func bytesFromCoreFoundationAreCopiedOnce() throws {
        let raw = Data(0..<32)
        let original = try #require(raw.withUnsafeBytes { CFDataCreate(nil, $0.bindMemory(to: UInt8.self).baseAddress, 32) })
        let secret = try SecretBytes(copyingCFData: original)
        #expect(secret.withUnsafeBytes { $0.baseAddress } != UnsafeRawPointer(CFDataGetBytePtr(original)))
        #expect(secret.withUnsafeBytes { Data($0) } == raw)
        secret.wipe()
        #expect(original as Data == raw)
        #expect(try SecretBytes(copyingCFData: Data() as CFData).count == 0)
    }

    /// #523, L2: 32 zeros in place of a key would seal results to nobody.
    @Test func bytesThatAreAnnouncedButNotThereAreAnError() throws {
        #expect(throws: TEEKeyStoreV3Error.unexpectedItem) { try SecretBytes(zeroed: 32).fill(from: nil) }
        try SecretBytes(zeroed: 0).fill(from: nil)
        // The original may go as soon as the call returns.
        for _ in 0..<100 {
            let bytes = TestJob.randomKey()
            #expect(try SecretBytes(copyingCFData: NSMutableData(data: bytes) as CFData).withUnsafeBytes { Data($0) } == bytes)
        }
    }

    /// `rawRepresentation` is a view of the live key, so only copies of it are wiped. The key has to survive that.
    @Test func wipingACopyOfAKeyLeavesTheKeyWhole() throws {
        let key = try TEEKeyStoreV3(store: MemoryStore(), wrapper: nil).loadOrCreateClientKey()
        let copy = key.secret()
        let before = copy.withUnsafeBytes { Data($0) }
        copy.wipe()
        #expect(before != Data(count: 32) && key.secret().withUnsafeBytes { Data($0) } == before)
        let same = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: key.secret())
        #expect(same.publicKey.rawRepresentation == key.publicKey)
    }

    @Test func readsTheAppsStoredFormat() throws {
        let (store, existing) = (MemoryStore(), Curve25519.KeyAgreement.PrivateKey())
        store[account] = Data([1]) + existing.rawRepresentation
        let key = try TEEKeyStoreV3(store: store, wrapper: SoftwareWrapper()).loadOrCreateClientKey()
        #expect(key.publicKey == existing.publicKey.rawRepresentation && !key.isSecureEnclaveWrapped)
    }

    @Test func unreadableKeyIsAnErrorAndIsNotReplaced() throws {
        for item in [Data(), Data([1]), Data([1, 2, 3]), Data([9]) + Data(count: 32), Data([2]) + Data(count: 60)] {
            let store = MemoryStore()
            store[account] = item
            #expect(throws: (any Error).self) {
                try TEEKeyStoreV3(store: store, wrapper: SoftwareWrapper()).loadOrCreateClientKey()
            }
            #expect(store[account] == item)
        }
        let store = MemoryStore()
        store[account] = Data([2]) + Data(count: 60)
        #expect(throws: TEEKeyStoreV3Error.wrappingKeyMissing) {
            try TEEKeyStoreV3(store: store, wrapper: nil).clientKey()
        }
    }

    /// The test runner has no Keychain entitlement, so this stops before any Keychain call.
    @Test func realKeychainRefusesAProcessWithoutTheEntitlement() {
        #expect(throws: TEEKeyStoreV3Error.missingEntitlement) { try TEEKeyStoreV3.system() }
    }
} }

extension TCBClientTests { @Suite final class MonotonicSeqStoreV3Tests {
    private let folder = temporaryFolder()
    private let secrets = MemoryStore()
    private let tenant = String(repeating: "ab", count: 32)
    private let (a, b) = (String(repeating: "aa", count: 32), String(repeating: "bb", count: 32))

    deinit { try? FileManager.default.removeItem(at: folder) }

    private var account: String { "threadline.tee.state-v3." + tenant }
    private func open() throws -> MonotonicSeqStoreV3 { try MonotonicSeqStoreV3(directory: folder, secrets: secrets) }

    /// Stores what `commit` would, with one part of it replaced.
    private func store(_ state: TEETenantState, replacing old: String = "", with new: String = "") throws {
        let text = String(decoding: try JSONEncoder().encode(state), as: UTF8.self)
        #expect(old.isEmpty || text.contains(old))
        secrets[account] = Data(text.replacingOccurrences(of: old, with: new).utf8)
    }

    // MARK: Results

    @Test func resultsAdvanceTheChainAcrossRestarts() throws {
        let client = try TEEKeyStoreV3(store: secrets, wrapper: nil).loadOrCreateClientKey()
        let seed = TestJob.randomKey()
        var previous: String?
        for seq in 1...2 as ClosedRange<UInt64> {
            let job = try TestJob(seq: seq, prev: previous, client: client, tenantSeed: seed)
            let grant = try job.park()
            let result = try job.collect(job.run(grant, output: [Data("graph".utf8)]).documents, grant.job)
            let state = try open().advance(result: result, job: job.terms)
            #expect(state.chain == TLChainState(lastSeq: seq, lastManifestHash: result.manifestSha256Hex))
            #expect(try open().state(for: job.tenantID) == state)
            #expect(try open().advance(result: result, job: job.terms) == state)  // again is harmless
            previous = result.manifestSha256Hex
        }
    }

    @Test func aResultCountsOnlyForTheJobItWasVerifiedFor() throws {
        let job = try TestJob()
        let grant = try job.park()
        let result = try job.collect(job.run(grant, output: [Data("graph".utf8)]).documents, grant.job)
        let store = try open()
        let changes: [(inout TLJobTerms) -> Void] = [
            { $0.tenantID = String(repeating: "ab", count: 32) }, { $0.seq = 2 }, { $0.prevManifestHash = weights },
            { $0.jobID = "job-2" },
        ]
        for change in changes {
            var other = job.terms
            change(&other)
            #expect(throws: MonotonicSeqV3Error.resultMismatch) { try store.advance(result: result, job: other) }
            #expect(try store.state(for: other.tenantID) == TEETenantState())
        }
        #expect(try store.state(for: job.tenantID) == TEETenantState())
    }

    @Test func rollbackSkipForkAndReplayAreRefusedAndChangeNothing() throws {
        let store = try open()
        try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        let state = try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b)
        let refused: [(UInt64, String?, String)] = [(1, nil, a), (2, a, a), (4, b, a), (3, a, a), (3, nil, a)]
        for (seq, prev, new) in refused {
            #expect(throws: TLCoreError.trust) {
                try store.advance(tenantID: tenant, seq: seq, prevManifestHash: prev, manifestHash: new)
            }
        }
        #expect(throws: TLCoreError.crypto) {
            try store.advance(tenantID: tenant, seq: 3, prevManifestHash: b, manifestHash: "not a hash")
        }
        // The very same result again is harmless.
        #expect(try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b) == state)
        #expect(try store.state(for: tenant) == state && state.revision == 2)
    }

    // MARK: Trust floor

    @Test func trustFloorOnlyRisesAndRevocationsAreKept() throws {
        let store = try open()
        try store.raiseFloor(
            tenantID: tenant,
            to: TLTrustFloor(minPolicyVersion: 5, minBrokerReleaseVersion: 2, revokedImageDigests: [digest("ee")]))
        let next = TLTrustFloor(minPolicyVersion: 6, minBrokerReleaseVersion: 2, revokedWeightsHashes: [weights])
        let state = try store.raiseFloor(tenantID: tenant, to: next)
        #expect(state.floor.minPolicyVersion == 6 && state.floor.revokedImageDigests == [digest("ee")])
        #expect(state.floor.revokedWeightsHashes == [weights])
        #expect(try store.raiseFloor(tenantID: tenant, to: next) == state)  // nothing new, nothing written
        #expect(try open().state(for: tenant) == state)

        // What is stored is what the core enforces: policy 5 no longer passes.
        let world = try TestWorld()
        #expect(throws: TLCoreError.trust) {
            try world.bridge(world.documents()).verifyTrustBundle(floor: state.floor, now: now)
        }
    }

    /// S10: what a tenant had revoked is not known any more, so nothing new may start until the app has said it.
    @Test func noNextJobWithoutAFloor() throws {
        let store = try open()
        #expect(try store.stateForNextJob(tenantID: tenant) == TEETenantState())  // a new tenant has lost nothing
        secrets["threadline.tee.seq." + tenant] = Data(#"{"last_manifest_hash":"\#(a)","last_seq":41}"#.utf8)
        #expect(throws: MonotonicSeqV3Error.missingFloor) { try store.stateForNextJob(tenantID: tenant) }
        try store.advance(tenantID: tenant, seq: 42, prevManifestHash: a, manifestHash: b)
        #expect(throws: MonotonicSeqV3Error.missingFloor) { try open().stateForNextJob(tenantID: tenant) }

        // Said once, it is known, even if there is nothing to revoke and no version to ask for.
        let state = try store.raiseFloor(tenantID: tenant, to: TLTrustFloor())
        #expect(state.floor == TLTrustFloor() && !state.isMissingFloor && state.revision == 2)
        #expect(try store.raiseFloor(tenantID: tenant, to: TLTrustFloor()) == state)
        #expect(try open().stateForNextJob(tenantID: tenant) == state)

        // An item from before this was recorded: its own floor is enough, the lowest one is not.
        // The key is renamed, not cut out: JSON keys come in any order, so a comma may not follow it.
        try self.store(state, replacing: "\"hasFloor\"", with: "\"unknown\"")
        #expect(throws: MonotonicSeqV3Error.missingFloor) { try store.stateForNextJob(tenantID: tenant) }
        let raised = try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 2))
        try self.store(raised, replacing: "\"hasFloor\"", with: "\"unknown\"")
        #expect(try store.stateForNextJob(tenantID: tenant).floor == raised.floor)
        #expect(throws: MonotonicSeqV3Error.invalidTenantID) { try store.stateForNextJob(tenantID: "t") }
    }

    /// #523, CARB-07: a revocation counts at collection too, so a list that was lost may not pass for an empty one.
    @Test func noCollectionWithoutAFloor() throws {
        let store = try open()
        func refuse(_ what: String) {
            #expect(throws: MonotonicSeqV3Error.missingFloor, "\(what)") { try store.floorForCollect(tenantID: tenant) }
        }
        refuse("a tenant with a parked job is not new, so its state was lost")
        #expect(try store.stateForNextJob(tenantID: tenant) == TEETenantState())
        #expect(secrets[account] == nil)

        let floor = TLTrustFloor(minPolicyVersion: 5, revokedImageDigests: [workerImage])
        try store.raiseFloor(tenantID: tenant, to: floor)
        #expect(try store.floorForCollect(tenantID: tenant) == floor)  // before the first result
        try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        #expect(try open().floorForCollect(tenantID: tenant) == floor)

        secrets["threadline.tee.seq." + tenant] = Data(#"{"last_manifest_hash":"\#(a)","last_seq":1}"#.utf8)
        secrets[account] = nil
        refuse("lost, and the older app's chain took its place")
        try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b)
        refuse("a result recorded since does not bring the floor back")
        try store.raiseFloor(tenantID: tenant, to: TLTrustFloor())
        #expect(try store.floorForCollect(tenantID: tenant) == TLTrustFloor())
        #expect(throws: MonotonicSeqV3Error.invalidTenantID) { try store.floorForCollect(tenantID: "t") }
    }

    /// #523, A1-L1: an item that was written without a floor is a known tenant without one, results or not.
    @Test func aStoredItemWithoutAFloorIsMissingOneEvenBeforeTheFirstResult() throws {
        let store = try open()
        let state = try store.raiseFloor(tenantID: tenant, to: TLTrustFloor())
        #expect(state.revision == 1 && state.chain.lastSeq == 0 && !state.isMissingFloor)
        try self.store(state, replacing: "\"hasFloor\"", with: "\"unknown\"")
        #expect(try store.state(for: tenant).isMissingFloor)
        #expect(throws: MonotonicSeqV3Error.missingFloor) { try store.stateForNextJob(tenantID: tenant) }
        #expect(throws: MonotonicSeqV3Error.missingFloor) { try store.floorForCollect(tenantID: tenant) }
    }

    @Test func aLowerVersionIsReportedButItsRevocationsAreKept() throws {
        let store = try open()
        try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 5, minBrokerReleaseVersion: 2))
        let lower = [
            TLTrustFloor(revokedImageDigests: [workerImage]),
            TLTrustFloor(minPolicyVersion: 4, minBrokerReleaseVersion: 3, revokedWeightsHashes: [weights]),
            TLTrustFloor(minPolicyVersion: 7, minBrokerReleaseVersion: 1, revokedImageDigests: [digest("ee")]),
        ]
        for floor in lower {
            #expect(throws: MonotonicSeqV3Error.floorLowered) { try store.raiseFloor(tenantID: tenant, to: floor) }
        }
        let floor = try open().state(for: tenant).floor
        #expect(
            floor == TLTrustFloor(
                minPolicyVersion: 7, minBrokerReleaseVersion: 3, revokedImageDigests: [workerImage, digest("ee")],
                revokedWeightsHashes: [weights]))
    }

    @Test func malformedFloorsAreRefusedAndChangeNothing() throws {
        let store = try open()
        let good = try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 5))
        let item = secrets[account]
        let malformed = [
            "latest", "", "sha256:", String(a.dropLast()), a + "a", a.uppercased(), "SHA256:" + a, "sha256:sha256:" + a,
            "sha512:" + a, a + "\n", " " + a,
        ]
        var floors = malformed.flatMap {
            [
                TLTrustFloor(minPolicyVersion: 9, revokedImageDigests: [digest("ee"), $0]),
                TLTrustFloor(minPolicyVersion: 9, revokedWeightsHashes: [digest("ee"), $0]),
            ]
        }
        for version in [0, UInt64(Int64.max) + 1, .max] {
            floors.append(TLTrustFloor(minPolicyVersion: version, revokedImageDigests: [digest("ee")]))
            floors.append(TLTrustFloor(minPolicyVersion: 9, minBrokerReleaseVersion: version))
        }
        for floor in floors {
            #expect(throws: MonotonicSeqV3Error.invalidFloor) { try store.raiseFloor(tenantID: tenant, to: floor) }
        }
        #expect(try store.state(for: tenant) == good && secrets[account] == item)
        let highest = UInt64(Int64.max)
        let top = TLTrustFloor(minPolicyVersion: highest, minBrokerReleaseVersion: highest)
        #expect(try store.raiseFloor(tenantID: tenant, to: top).floor == top)
    }

    /// The core takes an image only with the prefix, so a bare one must not reach it as it came.
    @Test func revocationsWithoutThePrefixWorkInTheCore() throws {
        let bare = { (digest: String) in String(digest.dropFirst("sha256:".count)) }
        let new = TLTrustFloor(revokedImageDigests: [bare(workerImage), workerImage], revokedWeightsHashes: [bare(weights)])
        let floor = try open().raiseFloor(tenantID: tenant, to: new).floor
        #expect(floor.revokedImageDigests == [workerImage] && floor.revokedWeightsHashes == [weights])
        let job = try TestJob()
        let grant = try job.park()
        let (documents, _) = try job.run(grant, output: [Data("x".utf8)])
        #expect(throws: TLCoreError.revoked) { try job.collect(documents, grant.job, floor: floor) }
    }

    // MARK: Storage

    @Test func filesAreNeverBelieved() throws {
        let store = try open()
        try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 5, revokedImageDigests: [workerImage]))
        let state = try store.state(for: tenant)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["\(tenant).lock"])

        var forged = TEETenantState()
        forged.forge(revision: state.revision + 1)
        for name in ["\(tenant).json", "\(tenant).lock"] {
            try JSONEncoder().encode(forged).write(to: folder.appendingPathComponent(name))
            try setMode(0o600, folder.appendingPathComponent(name))
        }
        #expect(try open().state(for: tenant) == state)
        try FileManager.default.removeItem(at: folder)
        #expect(try open().state(for: tenant) == state)
    }

    @Test func tamperedItemsAreRefusedAndNotReplaced() throws {
        let store = try open()
        try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        let state = try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(revokedImageDigests: [workerImage]))
        let good = try #require(secrets[account])
        var items = [Data(), Data("{}".utf8), Data("2".utf8), good.dropLast(), good + good]
        for (old, new) in [
            (a, "short"), (a, a.uppercased()), ("\"lastSeq\":1", "\"lastSeq\":0"),
            ("\"lastSeq\":1", "\"lastSeq\":\(UInt64.max)"), ("\"lastSeq\":1", "\"lastSeq\":-1"),
            ("\"revision\":2", "\"revision\":0"), (workerImage, "latest"),
            ("\"minPolicyVersion\":1", "\"minPolicyVersion\":0"),
        ] {
            try self.store(state, replacing: old, with: new)
            items.append(try #require(secrets[account]))
        }
        for item in items {
            secrets[account] = item
            #expect(throws: MonotonicSeqV3Error.corruptedState) { try store.state(for: tenant) }
            #expect(throws: MonotonicSeqV3Error.corruptedState) {
                try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b)
            }
            #expect(throws: MonotonicSeqV3Error.corruptedState) {
                try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 9))
            }
            #expect(secrets[account] == item)
        }
        for name in ["", "../" + tenant.dropFirst(3), tenant.uppercased(), "local-tenant"] {
            #expect(throws: MonotonicSeqV3Error.invalidTenantID) { try store.state(for: name) }
        }
    }

    /// Without its item a tenant looks new, and the results that follow the lost ones are refused.
    @Test func aLostItemDoesNotLetTheChainGoOn() throws {
        let store = try open()
        try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        secrets[account] = nil
        #expect(throws: TLCoreError.trust) {
            try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b)
        }
        #expect(secrets[account] == nil)
    }

    @Test func countersAtTheirLimitAreErrorsAndNotTraps() throws {
        var state = TEETenantState()
        state.forge(revision: .max)
        try store(state)
        let (item, store) = (secrets[account], try open())
        #expect(throws: MonotonicSeqV3Error.corruptedState) {
            try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        }
        #expect(throws: MonotonicSeqV3Error.corruptedState) {
            try store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 2))
        }
        #expect(secrets[account] == item)

        // The chain of an older install ends where the core's numbers do.
        secrets[account] = nil
        for (last, error) in [(UInt64(Int64.max), nil), (.max, .corruptedState)] as [(UInt64, MonotonicSeqV3Error?)] {
            secrets["threadline.tee.seq." + tenant] = Data(#"{"last_manifest_hash":"\#(a)","last_seq":\#(last)}"#.utf8)
            for seq in [last, last &+ 1] {
                let thrown = #expect(throws: (any Error).self) {
                    try store.advance(tenantID: tenant, seq: seq, prevManifestHash: a, manifestHash: b)
                }
                if let error { #expect(thrown as? MonotonicSeqV3Error == error) }
            }
            #expect(secrets[account] == nil)
        }
    }

    @Test func aFailedWriteLeavesTheOldState() throws {
        let store = try open()
        let state = try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        secrets.failsToSave = true
        #expect(throws: TEEKeyStoreV3Error.keychain(errSecIO)) {
            try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b)
        }
        secrets.failsToSave = false
        #expect(try store.state(for: tenant) == state)
        #expect(try store.advance(tenantID: tenant, seq: 2, prevManifestHash: a, manifestHash: b).revision == 2)
    }

    @Test func existingInstallKeepsItsChain() throws {
        let old = Data(#"{"last_manifest_hash":"\#(a)","last_seq":41}"#.utf8)
        secrets["threadline.tee.seq." + tenant] = old
        let store = try open()
        #expect(try store.state(for: tenant).chain == TLChainState(lastSeq: 41, lastManifestHash: a))
        #expect(throws: TLCoreError.trust) {
            try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: b)
        }
        // S10: the older app stored no floor, and the state says so until there is one.
        #expect(try store.state(for: tenant).isMissingFloor)
        // Raising the floor first must not lose the chain.
        #expect(try !store.raiseFloor(tenantID: tenant, to: TLTrustFloor(minPolicyVersion: 2)).isMissingFloor)
        try store.advance(tenantID: tenant, seq: 42, prevManifestHash: a, manifestHash: b)
        #expect(try open().state(for: tenant).chain.lastSeq == 42)
        #expect(secrets["threadline.tee.seq." + tenant] == old)
        // S10: without its own item the store falls back to that old chain. The floor is gone, and the state says
        // so, also after another result was recorded.
        secrets[account] = nil
        #expect(try store.state(for: tenant).isMissingFloor)
        try store.advance(tenantID: tenant, seq: 42, prevManifestHash: a, manifestHash: b)
        #expect(try open().state(for: tenant).isMissingFloor)
        #expect(!TEETenantState().isMissingFloor)
        secrets[account] = nil
        secrets["threadline.tee.seq." + tenant] = Data("41".utf8)
        #expect(throws: MonotonicSeqV3Error.corruptedState) { try store.state(for: tenant) }
    }

    // MARK: Locks

    @Test func racingWritersNeverLoseAStep() async throws {
        let (folder, secrets, tenant) = (folder, secrets, tenant)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for version in 1...20 as ClosedRange<UInt64> {
                group.addTask {
                    // Its own store object each time, as another process would have. The versions of lower ones
                    // may lose, their revocations may not.
                    let store = try MonotonicSeqStoreV3(directory: folder, secrets: secrets)
                    let revoked = digest(String(format: "%02x", version))
                    let floor = TLTrustFloor(minPolicyVersion: version, revokedImageDigests: [revoked])
                    do { try store.raiseFloor(tenantID: tenant, to: floor) } catch MonotonicSeqV3Error.floorLowered {}
                }
            }
            try await group.waitForAll()
        }
        let state = try open().state(for: tenant)
        #expect(state.floor.minPolicyVersion == 20 && state.floor.revokedImageDigests.count == 20)
        #expect(state.revision == 20)
    }

    @Test func foldersAndLocksThatOthersCouldChangeAreRefused() throws {
        let store = try open()
        try store.advance(tenantID: tenant, seq: 1, prevManifestHash: nil, manifestHash: a)
        let lock = folder.appendingPathComponent("\(tenant).lock")
        #expect(try mode(folder) == 0o700 && mode(lock) == 0o600)
        for (url, good, bad) in [(folder, 0o755, [0o720, 0o702, 0o777]), (lock, 0o600, [0o620, 0o602])] {
            for mode in bad {
                try setMode(mode, url)
                #expect(throws: TEELockError.notPrivate) { try store.state(for: tenant) }
            }
            try setMode(0o777, folder)
            #expect(throws: TEELockError.notPrivate) { try open() }
            try setMode(0o755, folder)
            try setMode(good, url)
            #expect(try store.state(for: tenant).revision == 1)
        }
        #expect(throws: TEELockError.notPrivate) { try TEELockDirectory(URL(fileURLWithPath: "/usr")) }  // root's

        // A link is not followed, wherever it leads.
        let files = FileManager.default
        let link = folder.appendingPathComponent("link")
        try files.createSymbolicLink(at: link, withDestinationURL: folder)
        #expect(throws: POSIXError.self) { try TEELockDirectory(link) }
        try files.moveItem(at: lock, to: folder.appendingPathComponent("elsewhere"))
        try files.createSymbolicLink(at: lock, withDestinationURL: folder.appendingPathComponent("elsewhere"))
        #expect(throws: POSIXError.self) { try store.state(for: tenant) }
    }

    private func mode(_ url: URL) throws -> Int {
        try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int ?? 0
    }
} }

extension TEETenantState {
    /// A state as an attacker would write it: empty but for its revision.
    fileprivate mutating func forge(revision: UInt64) {
        let text = String(decoding: try! JSONEncoder().encode(self), as: UTF8.self)
        let forged = text.replacingOccurrences(of: "\"revision\":0", with: "\"revision\":\(revision)")
        self = try! JSONDecoder().decode(Self.self, from: Data(forged.utf8))
    }
}
