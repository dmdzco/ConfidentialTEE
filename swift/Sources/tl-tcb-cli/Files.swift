// Files.swift — files and folders that only this user can read, and the keys in one of them.
import CryptoKit
import Foundation
import ThreadlineTCBClient

/// Makes `folder` for this user alone. One that is there already must be private.
func privateFolder(_ folder: URL) throws -> URL {
    if mkdir(folder.path, 0o700) != 0, errno != EEXIST { throw CLIError("folder_not_created") }
    return try existingPrivateFolder(folder)
}

/// Refuses all but a real folder of this user's that is closed to others.
func existingPrivateFolder(_ folder: URL) throws -> URL {
    var info = stat()
    guard lstat(folder.path, &info) == 0, isPrivateFolder(info) else { throw CLIError("folder_not_private") }
    return folder
}

private func isPrivateFolder(_ info: stat) -> Bool {
    info.st_mode & S_IFMT == S_IFDIR && info.st_uid == getuid() && info.st_mode & 0o077 == 0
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

/// Puts a whole file there in one step: at any time, also after a crash, there is all of it or none. Says whether it
/// did: without `replacing` a file that is there already stays.
@discardableResult
func install(_ data: Data, at file: URL, replacing: Bool) throws -> Bool {
    let folder = file.deletingLastPathComponent()
    let new = folder.appendingPathComponent(".new-\(UUID().uuidString)")
    defer { unlink(new.path) }  // nothing is there once it was renamed
    try write(data, to: new)
    guard renamex_np(new.path, file.path, replacing ? 0 : UInt32(RENAME_EXCL)) == 0 else {
        if !replacing, errno == EEXIST { return false }
        throw CLIError("file_not_replaced")
    }
    sync(folder)
    return true
}

/// Moves a file, or a folder onto an empty one, in one step.
func move(_ old: URL, to new: URL) throws {
    guard rename(old.path, new.path) == 0 else { throw CLIError(errno == ENOTEMPTY ? "file_exists" : "file_not_replaced") }
    sync(new.deletingLastPathComponent())
}

/// Has the names in a folder outlast a power cut, where the disk can do that.
func sync(_ folder: URL) {
    let descriptor = open(folder.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard descriptor >= 0 else { return }
    fsync(descriptor)
    close(descriptor)
}

func names(in folder: URL) throws -> [String] {
    guard let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { throw CLIError("folder_unreadable") }
    return names
}

/// Asks indexers to leave the folder alone. Spotlight on macOS 27 does not heed it in a plain folder: only a hidden folder
/// or one whose name ends in `.noindex` stays out. No file of a result can have the name: an id begins with no dot.
let neverIndexName = ".metadata_never_index"

/// Whether nothing is in the folder but, at most, that file.
func isEmpty(_ folder: URL) throws -> Bool { try names(in: folder).allSatisfy { $0 == neverIndexName } }

/// Marks the folder as not to be indexed, and keeps what will be in it out of Time Machine. Both marks go with the folder
/// when it is renamed.
private func keepToItself(_ folder: URL) throws {
    try write(Data(), to: folder.appendingPathComponent(neverIndexName))
    var (folder, values) = (folder, URLResourceValues())
    values.isExcludedFromBackup = true
    do { try folder.setResourceValues(values) } catch { throw CLIError("folder_not_excluded_from_backup") }
}

/// A new private folder, on the same disk as the one it is made for, that takes its place once it is complete.
///
///     <parent of the target>/.tl-tcb-staging/    private; locked while a run is added or dead ones are removed
///         <a UUID>/                              one run
///             owner                              says that this tool made the run; locked as long as its process lives
///             files/                             `url`, which becomes the target
///
/// Only a run whose `owner` file is right and held by nobody is ever removed: a name alone proves nothing. Spotlight does
/// not look into the folder while it is hidden, but does once it has its final name, unless that name or a folder above it
/// ends in `.noindex`.
final class StagingFolder {
    static let parentName = ".tl-tcb-staging"
    static let ownerName = "owner"
    static let filesName = "files"
    /// What the `owner` file of a run says.
    static func owner(of run: String) -> Data { Data("tl-tcb-cli staging folder v1\n\(run)\n".utf8) }

    let url: URL
    private let target: URL
    private let run: URL
    private let owner: Int32

    /// One for plain text is marked before anything is in it, so no backup ever gets to see that.
    init(for target: URL, holdsPlainText: Bool = true) throws {
        let parent = target.deletingLastPathComponent().appendingPathComponent(Self.parentName)
        guard let lock = try Self.lock(parent, LOCK_EX) else { throw CLIError("folder_not_locked") }
        defer { close(lock) }
        // What a crash left here may be plain text, so it does not wait for anybody to find it.
        for name in try names(in: parent) {
            let old = parent.appendingPathComponent(name)
            guard let owner = Self.deadRun(old) else { continue }
            Self.remove(old)
            close(owner)
        }
        let run = parent.appendingPathComponent(UUID().uuidString)
        guard mkdir(run.path, 0o700) == 0 else { throw CLIError("folder_not_created") }
        // A crash before this is done leaves an empty folder that nobody removes.
        do { try write(Self.owner(of: run.lastPathComponent), to: run.appendingPathComponent(Self.ownerName)) } catch {
            Self.remove(run)
            throw error
        }
        guard let owner = Self.deadRun(run) else { throw CLIError("folder_not_locked") }
        (self.target, self.run, self.owner, url) = (target, run, owner, run.appendingPathComponent(Self.filesName))
        guard mkdir(url.path, 0o700) == 0 else { throw CLIError("folder_not_created") }
        if holdsPlainText { try keepToItself(url) }
    }

    /// Opens and locks the folder of all runs, and makes it if there is none. Nil if someone else has it and `how` says not
    /// to wait.
    private static func lock(_ parent: URL, _ how: Int32) throws -> Int32? {
        while true {
            if mkdir(parent.path, 0o700) != 0, errno != EEXIST { throw CLIError("folder_not_created") }
            let descriptor = open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if descriptor < 0, errno == ENOENT { continue }  // whoever had it last removed it just now
            guard descriptor >= 0 else { throw CLIError("folder_not_private") }
            var (opened, there) = (stat(), stat())
            guard fstat(descriptor, &opened) == 0, isPrivateFolder(opened) else {
                close(descriptor)
                throw CLIError("folder_not_private")
            }
            var result = flock(descriptor, how)
            while result != 0, errno == EINTR { result = flock(descriptor, how) }
            guard result == 0 else {
                close(descriptor)
                return nil
            }
            // It may have been removed while this waited. Then the lock is on nothing.
            if lstat(parent.path, &there) == 0, there.st_dev == opened.st_dev, there.st_ino == opened.st_ino { return descriptor }
            close(descriptor)
        }
    }

    /// The locked `owner` file, if this is a run that this tool made for this user and that no process holds.
    private static func deadRun(_ run: URL) -> Int32? {
        let name = run.lastPathComponent
        guard UUID(uuidString: name)?.uuidString == name, (try? existingPrivateFolder(run)) != nil else { return nil }
        let descriptor = open(run.appendingPathComponent(ownerName).path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        let (expected, handle) = (owner(of: name), FileHandle(fileDescriptor: descriptor, closeOnDealloc: false))
        var info = stat()
        if fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(), info.st_size == expected.count,
            (try? next(expected.count, of: handle)) == expected, flock(descriptor, LOCK_EX | LOCK_NB) == 0
        {
            return descriptor
        }
        close(descriptor)
        return nil
    }

    /// The `owner` file goes last: if this is cut short, the next run still knows whose the rest is.
    private static func remove(_ run: URL) {
        let files = run.appendingPathComponent(filesName)
        try? FileManager.default.removeItem(at: files)
        guard !exists(files) else { return }
        unlink(run.appendingPathComponent(ownerName).path)
        rmdir(run.path)
    }

    func publish() throws {
        sync(url)
        // Only an empty folder can be replaced, and a mark that was left there makes it a full one.
        if exists(target), try isEmpty(target) { unlink(target.appendingPathComponent(neverIndexName).path) }
        try move(url, to: target)
    }

    /// After `publish` there are no files left here. The folder of all runs goes with the last of them, unless someone is
    /// about to add one. `init` may still have it locked when it fails, so this does not wait.
    deinit {
        Self.remove(run)
        close(owner)
        let parent = run.deletingLastPathComponent()
        if let lock = try? Self.lock(parent, LOCK_EX | LOCK_NB) {
            rmdir(parent.path)
            close(lock)
        }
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

    /// Of several callers at once one stores its item, and all get that one. None sees part of it.
    func create(account: String, item: SecretBytes) throws -> SecretBytes {
        let data = item.withUnsafeBytes { Data($0) }  // no better kept than the file it goes to
        try install(data, at: file(account), replacing: false)
        return SecretBytes(copying: try read(file(account)))
    }

    /// Replaces the item in one step.
    func save(account: String, data: Data) throws { try install(data, at: file(account), replacing: true) }
}

/// The keys of one throwaway test tenant, and what it remembers about its results.
struct TestKeys {
    /// There was no tenant in the folder before.
    let isNew: Bool
    let tenantSeed: SecretBytes
    let tenantID: String
    let client: TEEClientKeyV3
    let state: MonotonicSeqStoreV3

    private static let seedAccount = "tenant-seed"

    /// Makes the keys that are not there.
    init(loadingOrCreatingIn folder: URL) throws {
        let store = FolderStore(folder: try privateFolder(folder))
        let new = SecretBytes(copying: Curve25519.Signing.PrivateKey().rawRepresentation)
        let isNew = try store.load(account: Self.seedAccount) == nil
        let seed = try store.create(account: Self.seedAccount, item: new)
        let locks = Self.locks(in: folder)
        let client = try TEEKeyStoreV3(store: store, wrapper: nil, locks: TEELockDirectory(locks)).loadOrCreateClientKey()
        try self.init(isNew, seed, client, store)
    }

    /// Makes none. A parked job's result is sealed to the key that there was, so without it a new one opens nothing, and
    /// would only hide that the old one is gone.
    init(loadingFrom folder: URL) throws {
        guard exists(folder) else { throw CLIError("keys_missing") }
        let store = FolderStore(folder: try existingPrivateFolder(folder))
        guard let seed = try store.load(account: Self.seedAccount), let client = try TEEKeyStoreV3(store: store, wrapper: nil).clientKey()
        else { throw CLIError("keys_missing") }
        try self.init(false, seed, client, store)
    }

    private init(_ isNew: Bool, _ seed: SecretBytes, _ client: TEEClientKeyV3, _ store: FolderStore) throws {
        guard let tenant = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { throw CLIError("tenant_key_invalid") }
        (self.isNew, tenantSeed, self.client) = (isNew, seed, client)
        tenantID = hex(SHA256.hash(data: tenant.publicKey.rawRepresentation))
        state = try MonotonicSeqStoreV3(directory: Self.locks(in: store.folder), secrets: store)
    }

    private static func locks(in folder: URL) -> URL { folder.appendingPathComponent("locks") }
}

func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
