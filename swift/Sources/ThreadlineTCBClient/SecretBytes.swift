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
    mutating func zeroize() {
        withUnsafeMutableBytes { ThreadlineTCBClient.zeroize($0) }
    }
}

/// Secret bytes in one allocation that is never copied behind the caller's back, never printed,
/// and overwritten when the last reference goes away.
public final class SecretBytes: ContiguousBytes, @unchecked Sendable {
    /// Written only while the object is being filled, before anything else can see it.
    let buffer: UnsafeMutableRawBufferPointer

    init(zeroed count: Int) {
        buffer = .allocate(byteCount: count, alignment: 16)
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
    }

    /// Copies `bytes`. The caller still has to wipe the original.
    public convenience init(copying bytes: some ContiguousBytes) {
        self.init(zeroed: bytes.withUnsafeBytes { $0.count })
        bytes.withUnsafeBytes { buffer.copyMemory(from: $0) }
    }

    deinit {
        zeroize(buffer)
        buffer.deallocate()
    }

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
