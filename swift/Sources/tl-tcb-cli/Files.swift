// Files.swift — files and folders that only this user can read, and the keys in one of them.
import CryptoKit
import Foundation
import ThreadlineTCBClient

/// Makes `folder` for this user alone. One that is there already must be a real folder of this user's, closed to others.
func privateFolder(_ folder: URL) throws -> URL {
    if mkdir(folder.path, 0o700) != 0, errno != EEXIST { throw CLIError("folder_not_created") }
    var info = stat()
    guard lstat(folder.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(), info.st_mode & 0o077 == 0
    else { throw CLIError("folder_not_private") }
    return folder
}

func read(_ file: URL) throws -> Data {
    guard let data = try? Data(contentsOf: file) else { throw CLIError("file_unreadable") }
    return data
}

func exists(_ file: URL) -> Bool {
    var info = stat()
    return lstat(file.path, &info) == 0
}

/// A new file that only this user can read. Never replaces one.
func newFile(_ file: URL) throws -> FileHandle {
    let descriptor = open(file.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard descriptor >= 0 else { throw CLIError(errno == EEXIST ? "file_exists" : "file_not_created") }
    return FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
}

/// The file is on the disk when this returns.
func write(_ data: Data, to file: URL) throws {
    let handle = try newFile(file)
    try handle.write(contentsOf: data)
    try handle.synchronize()
    try handle.close()
}

/// Moves a file, or a folder onto an empty one, in one step.
func move(_ old: URL, to new: URL) throws {
    guard rename(old.path, new.path) == 0 else { throw CLIError(errno == ENOTEMPTY ? "file_exists" : "file_not_replaced") }
}

func names(in folder: URL) throws -> [String] {
    guard let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { throw CLIError("folder_unreadable") }
    return names
}

/// A new private folder next to the one it is made for, so on the same disk, that takes its place once it is complete.
/// It is locked as long as its process lives, which tells one in use from one that a crash left behind.
final class StagingFolder {
    let url: URL
    private let target: URL
    private let lock: Int32

    init(for target: URL) throws {
        self.target = target
        let (parent, prefix) = (target.deletingLastPathComponent(), ".\(target.lastPathComponent).staging-")
        // What a crash left here may be plain text, so it does not wait for anybody to find it.
        for name in (try? names(in: parent)) ?? [] where name.hasPrefix(prefix) {
            let old = parent.appendingPathComponent(name)
            guard let lock = Self.lock(old) else { continue }
            try? FileManager.default.removeItem(at: old)
            close(lock)
        }
        url = parent.appendingPathComponent(prefix + UUID().uuidString)
        guard mkdir(url.path, 0o700) == 0 else { throw CLIError("folder_not_created") }
        guard let lock = Self.lock(url) else {
            rmdir(url.path)
            throw CLIError("folder_not_private")
        }
        self.lock = lock
    }

    /// Nil unless it is a real folder of this user's that no process holds.
    private static func lock(_ folder: URL) -> Int32? {
        let descriptor = open(folder.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        var info = stat()
        if fstat(descriptor, &info) == 0, info.st_uid == getuid(), flock(descriptor, LOCK_EX | LOCK_NB) == 0 { return descriptor }
        close(descriptor)
        return nil
    }

    func publish() throws {
        fsync(lock)
        try move(url, to: target)
    }

    /// After `publish` there is nothing left under the old name.
    deinit {
        try? FileManager.default.removeItem(at: url)
        close(lock)
    }
}

/// The next `count` bytes, or fewer at the end of the file.
func next(_ count: Int, of handle: FileHandle) throws -> Data {
    var chunk = Data()
    while chunk.count < count, let part = try handle.read(upToCount: count - chunk.count), !part.isEmpty { chunk += part }
    return chunk
}

/// Keeps small secrets as files in one private folder. The app uses the Keychain, which a command without the app's signature cannot.
struct FolderStore: TEESecretStore {
    let folder: URL

    private func file(_ account: String) throws -> URL {
        let plain = account.utf8.allSatisfy { $0 == 0x2e || $0 == 0x2d || (0x30...0x39).contains($0) || (0x61...0x7a).contains($0) }
        guard plain, !account.hasPrefix(".") else { throw CLIError("account_name") }
        return folder.appendingPathComponent(account)
    }

    func load(account: String) throws -> SecretBytes? {
        let file = try file(account)
        return exists(file) ? SecretBytes(copying: try read(file)) : nil
    }

    func create(account: String, item: SecretBytes) throws -> SecretBytes {
        let data = item.withUnsafeBytes { Data($0) }  // no better kept than the file it goes to
        do { try write(data, to: file(account)) } catch let error as CLIError where error == CLIError("file_exists") {}
        return SecretBytes(copying: try read(file(account)))
    }

    /// Replaces the item in one step.
    func save(account: String, data: Data) throws {
        let (file, new) = (try file(account), folder.appendingPathComponent(".new-\(UUID().uuidString)"))
        try write(data, to: new)
        guard rename(new.path, file.path) == 0 else { throw CLIError("file_not_replaced") }
    }
}

/// The keys of one throwaway test tenant, and what it remembers about its results.
struct TestKeys {
    let tenantSeed: SecretBytes
    let tenantID: String
    let client: TEEClientKeyV3
    let state: MonotonicSeqStoreV3

    init(_ folder: URL) throws {
        let store = FolderStore(folder: try privateFolder(folder))
        let locks = folder.appendingPathComponent("locks")
        let new = SecretBytes(copying: Curve25519.Signing.PrivateKey().rawRepresentation)
        tenantSeed = try store.create(account: "tenant-seed", item: new)
        guard let tenant = try? Curve25519.Signing.PrivateKey(rawRepresentation: tenantSeed) else { throw CLIError("tenant_key_invalid") }
        tenantID = hex(SHA256.hash(data: tenant.publicKey.rawRepresentation))
        client = try TEEKeyStoreV3(store: store, wrapper: nil, locks: TEELockDirectory(locks)).loadOrCreateClientKey()
        state = try MonotonicSeqStoreV3(directory: locks, secrets: store)
    }
}

func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
