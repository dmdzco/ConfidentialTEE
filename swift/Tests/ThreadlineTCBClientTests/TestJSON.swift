// TestJSON.swift — the canonical JSON that signed documents use, written separately from the library.
import Foundation

enum J: Equatable {
    case null, bool(Bool), int(Int64), str(String), list([J]), obj([String: J])

    static func b64(_ data: Data) -> J { .str(data.base64EncodedString()) }
    static func strs(_ items: [String]) -> J { .list(items.map(J.str)) }

    /// Reads JSON into the same shape, so tests can look inside documents that Rust wrote.
    init(parsing data: Data) throws {
        self = try J(any: JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed))
    }

    private init(any value: Any) throws {
        switch value {
        case is NSNull: self = .null
        case let n as NSNumber where CFGetTypeID(n) == CFBooleanGetTypeID(): self = .bool(n.boolValue)
        case let n as NSNumber: self = .int(n.int64Value)
        case let s as String: self = .str(s)
        case let a as [Any]: self = .list(try a.map(J.init(any:)))
        case let o as [String: Any]: self = .obj(try o.mapValues(J.init(any:)))
        default: throw FixtureError("unexpected JSON")
        }
    }

    /// Sorted by bytes, no spaces, ASCII test data only.
    var text: String {
        switch self {
        case .null: return "null"
        case .bool(let b): return b ? "true" : "false"
        case .int(let i): return "\(i)"
        case .str(let s):
            let escaped = s.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"").replacingOccurrences(of: "\n", with: "\\n")
            return "\"\(escaped)\""
        case .list(let items): return "[" + items.map(\.text).joined(separator: ",") + "]"
        case .obj(let fields):
            let sorted = fields.sorted { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }
            return "{" + sorted.map { "\(J.str($0.key).text):\($0.value.text)" }.joined(separator: ",") + "}"
        }
    }

    var data: Data { Data(text.utf8) }

    subscript(key: String) -> J {
        get {
            guard case .obj(let fields) = self else { return .null }
            return fields[key] ?? .null
        }
        set {
            guard case .obj(var fields) = self else { return }
            fields[key] = newValue
            self = .obj(fields)
        }
    }

    func removing(_ key: String) -> J {
        guard case .obj(var fields) = self else { return self }
        fields[key] = nil
        return .obj(fields)
    }

    func merging(_ other: [String: J]) -> J {
        guard case .obj(let fields) = self else { return self }
        return .obj(fields.merging(other) { _, new in new })
    }

    var string: String? { if case .str(let s) = self { s } else { nil } }
    var bytes: Data? { string.flatMap { Data(base64Encoded: $0) } }
}

struct FixtureError: Error {
    let what: String
    init(_ what: String) { self.what = what }
}
