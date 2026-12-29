// LockDirectory.swift — one holder at a time per name, against other threads and other processes alike.
import Foundation

public enum TEELockError: Error, Equatable, Sendable {
    /// The folder or a lock in it belongs to someone else, or others may write to it.
    case notPrivate
}

/// A folder of empty files that exist only to be locked. Nothing is ever read from them.
public struct TEELockDirectory: Sendable {
    private let path: String

    /// Makes the folder if there is none (atomically `0o700` so concurrent callers never observe a wider mode).
    /// One that is a link, or that others can access, is refused.
    public init(_ folder: URL) throws {
        path = folder.path
        let parent = folder.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: parent.path) {
            try FileManager.default.createDirectory(
                at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        if Darwin.mkdir(path, 0o700) != 0 && errno != EEXIST {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        try repairAndCheckFolder()
    }

    /// The one for whoever uses the Keychain items of `service`: another process must find the same folder.
    static func shared(for service: String) throws -> TEELockDirectory {
        try TEELockDirectory(URL.applicationSupportDirectory.appending(components: service, "locks"))
    }

    func locked<T>(_ name: String, _ body: () throws -> T) throws -> T {
        try checkFolder()
        // By its whole path: on macOS, `openat` fails with ENOENT when two callers create one file at once.
        let lock = try open("\(path)/\(name).lock", O_RDWR | O_CREAT, S_IFREG)
        defer { try? lock.close() }
        while flock(lock.fileDescriptor, LOCK_EX) != 0 {
            guard errno == EINTR else { throw lastPOSIXError() }
        }
        return try body()
    }

    /// Upgrades a user-owned directory with wider permissions (e.g. `0o755` from older versions) to `0o700` via `fchmod`.
    /// Symlinks, non-directories, foreign owners, and failed `fchmod` calls fail closed.
    private func repairAndCheckFolder() throws {
        let descriptor = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw lastPOSIXError() }
        defer { _ = Darwin.close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw lastPOSIXError() }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid() else { throw TEELockError.notPrivate }
        if (info.st_mode & 0o077) != 0 {
            guard fchmod(descriptor, 0o700) == 0 else { throw TEELockError.notPrivate }
            var recheck = stat()
            guard fstat(descriptor, &recheck) == 0,
                  recheck.st_mode & S_IFMT == S_IFDIR,
                  recheck.st_uid == getuid(),
                  (recheck.st_mode & 0o077) == 0
            else { throw TEELockError.notPrivate }
        }
    }

    private func checkFolder() throws { try open(path, O_RDONLY | O_DIRECTORY, S_IFDIR).close() }

    /// Opens a folder or a file that only this user can change. Checks what was opened and not the path.
    private func open(_ path: String, _ flags: Int32, _ type: mode_t) throws -> FileHandle {
        let descriptor = Darwin.open(path, flags | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw lastPOSIXError() }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw lastPOSIXError() }
        let isPrivate = info.st_mode & S_IFMT == type && info.st_mode & 0o077 == 0
        guard isPrivate, info.st_uid == getuid() else { throw TEELockError.notPrivate }
        return handle
    }

    private func lastPOSIXError() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}
