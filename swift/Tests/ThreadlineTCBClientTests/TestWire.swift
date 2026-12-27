// TestWire.swift — the v4 binary format between our own programs, written separately from the library.
import Foundation

/// One field of a message.
enum W {
    case raw(Data), bytes(Data), text(String), int(Int64), opt(String?), texts([String]), map([String: [W]])

    var data: Data {
        switch self {
        case .raw(let data): data
        case .bytes(let data): W.length(data.count) + data
        case .text(let text): W.bytes(Data(text.utf8)).data
        case .int(let int): withUnsafeBytes(of: int.bigEndian) { Data($0) }
        case .opt(nil): Data([0])
        case .opt(let text?): Data([1]) + W.text(text).data
        case .texts(let texts): W.length(texts.count) + W.join(texts.map(W.text))
        case .map(let map):
            W.length(map.count)
                + map.sorted { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }
                .reduce(Data()) { $0 + W.text($1.key).data + W.join($1.value) }
        }
    }

    static func join(_ fields: [W]) -> Data { fields.reduce(Data()) { $0 + $1.data } }
    private static func length(_ count: Int) -> Data { withUnsafeBytes(of: UInt32(count).bigEndian) { Data($0) } }
}

func wire(_ fields: [W]) -> Data { Data([4]) + W.join(fields) }

/// Texts bound to a ciphertext or a token.
func aad(_ purpose: String, _ parts: String...) -> Data { wire([.texts([purpose] + parts)]) }

/// Reads a message that Rust wrote. Traps on a short one, which fails the test.
struct WireReader {
    private var rest: Data

    init(_ message: Data) throws {
        guard message.first == 4 else { throw FixtureError("wire version") }
        rest = message.dropFirst()
    }

    mutating func raw(_ count: Int) -> Data {
        defer { rest = rest.dropFirst(count) }
        return Data(rest.prefix(count))
    }
    mutating func int() -> Int64 { raw(8).reduce(0) { $0 << 8 | Int64($1) } }
    mutating func count() -> Int { raw(4).reduce(0) { $0 << 8 | Int($1) } }
    mutating func bytes() -> Data { raw(count()) }
    mutating func text() -> String { String(decoding: bytes(), as: UTF8.self) }
    mutating func opt() -> String? { raw(1) == Data([1]) ? text() : nil }
    mutating func texts() -> [String] { (0..<count()).map { _ in text() } }
    var isAtEnd: Bool { rest.isEmpty }
}
