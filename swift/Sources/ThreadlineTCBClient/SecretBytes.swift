// SecretBytes.swift — memory for keys, overwritten before it is freed.
import Foundation

/// Overwrites `buffer` in a way the compiler may not remove.
func zeroize(_ buffer: UnsafeMutableRawBufferPointer) {
    guard let base = buffer.baseAddress else { return }
    memset_s(base, buffer.count, 0, buffer.count)
}

extension Data {
    /// Overwrites these bytes in place. Only for values this package made itself. CryptoKit's
    /// `rawRepresentation` is a view of the key's own memory: wiping it would destroy the live key.
    public mutating func zeroize() {
        withUnsafeMutableBytes { ThreadlineTCBClient.zeroize($0) }
    }
}

/// Secret bytes in one allocation that is never copied behind the caller's back, never printed, kept out of
/// swap where the system allows it, and overwritten when the last reference goes away.
public final class SecretBytes: ContiguousBytes, @unchecked Sendable {
    /// Written only while the object is being filled, before anything else can see it.
    let buffer: UnsafeMutableRawBufferPointer
    /// The whole pages that `buffer` begins. The system locks pages and does not count how often, so with a page
    /// shared by two secrets the first to go would unlock the other.
    private let pages: UnsafeMutableRawBufferPointer
    /// False if the system had no more memory to lock. The bytes are of use all the same.
    let isLocked: Bool

    init(zeroed count: Int) {
        let page = Int(getpagesize())
        pages = .allocate(byteCount: max(1, (count + page - 1) / page) * page, alignment: page)
        isLocked = mlock(pages.baseAddress!, pages.count) == 0
        pages.initializeMemory(as: UInt8.self, repeating: 0)
        buffer = UnsafeMutableRawBufferPointer(rebasing: pages[..<count])
    }

    /// Copies the bytes of a Core Foundation object straight from where they are, so no `Data` in between
    /// keeps some. `CFData` is where this package's reach ends: it is immutable, so writing to its bytes is
    /// not allowed, and Security or Core Foundation may share them. That one copy stays until the system
    /// frees it. Callers let go of theirs at once, so it is kept alive until the copy is done.
    convenience init(copyingCFData data: CFData) throws {
        self.init(zeroed: CFDataGetLength(data))
        try withExtendedLifetime(data) { try fill(from: CFDataGetBytePtr(data)) }
    }

    /// Bytes that are announced but not there are an error: zeros would pass for a key.
    func fill(from bytes: UnsafePointer<UInt8>?) throws {
        guard count > 0 else { return }
        guard let bytes else { throw TEEKeyStoreV3Error.unexpectedItem }
        buffer.copyMemory(from: UnsafeRawBufferPointer(start: bytes, count: count))
    }

    /// Copies `bytes`. The caller still has to wipe the original.
    public convenience init(copying bytes: some ContiguousBytes) {
        self.init(zeroed: bytes.withUnsafeBytes { $0.count })
        bytes.withUnsafeBytes { buffer.copyMemory(from: $0) }
    }

    deinit {
        wipe()
        if isLocked { munlock(pages.baseAddress!, pages.count) }
        pages.deallocate()
    }

    /// What `deinit` does before it frees the memory.
    func wipe() { zeroize(buffer) }

    public var count: Int { buffer.count }

    public func withUnsafeBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        defer { withExtendedLifetime(self) {} }
        return try body(UnsafeRawBufferPointer(buffer))
    }

    /// Runs `body` on a view of these bytes that must not outlive the call.
    func withDataView<T>(_ body: (Data) throws -> T) rethrows -> T {
        defer { withExtendedLifetime(self) {} }
        guard let base = buffer.baseAddress, buffer.count > 0 else { return try body(Data()) }
        return try body(Data(bytesNoCopy: base, count: buffer.count, deallocator: .none))
    }
}
