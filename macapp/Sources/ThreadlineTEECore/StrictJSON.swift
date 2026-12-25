// StrictJSON.swift — Bounded recursive-descent RFC 8259 JSON parser and
// canonical sorted compact JSON encoder.
//
// Replaces regex-based JSON lexing completely. Rejects:
//   - Duplicate object keys at any nesting depth (including via \uXXXX escapes)
//   - Trailing commas or trailing garbage after the root value
//   - Oversized inputs or excessive nesting depth
//   - Non-UTF-8 sequences, unescaped control characters, invalid surrogate pairs
//   - Lossy float/int conflation (integers and floats are distinct AST variants)
import Foundation

public enum StrictJSONError: Error, Equatable, Sendable {
    case inputTooLarge(maxBytes: Int)
    case depthLimitExceeded(maxDepth: Int)
    case invalidUTF8
    case unexpectedEOF
    case unexpectedByte(UInt8, offset: Int)
    case duplicateKey(String)
    case invalidString(offset: Int)
    case invalidNumber(offset: Int)
    case trailingData(offset: Int)
    case nonObjectRoot
}

public enum StrictJSONValue: Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([StrictJSONValue])
    case object([String: StrictJSONValue])

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    /// Strict exact integer accessor. Rejects floats (e.g. `1.0` or `1.0000001`).
    public var int64Value: Int64? {
        if case .int(let n) = self { return n }
        return nil
    }

    /// Strict non-negative integer accessor within IEEE-754 exact safe range (`<= 2^53 - 1`).
    public var safeUnsignedInt: UInt64? {
        guard case .int(let n) = self, n >= 0, n <= 9_007_199_254_740_991 else { return nil }
        return UInt64(n)
    }

    public var arrayValue: [StrictJSONValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var objectValue: [String: StrictJSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }

    public var stringArrayValue: [String]? {
        guard let arr = arrayValue else { return nil }
        var out: [String] = []
        out.reserveCapacity(arr.count)
        for item in arr {
            guard let s = item.stringValue else { return nil }
            out.append(s)
        }
        return out
    }

    public subscript(key: String) -> StrictJSONValue? {
        guard case .object(let dict) = self else { return nil }
        return dict[key]
    }
}

public struct StrictJSONParser {
    public static let defaultMaxBytes = 65_536
    public static let defaultMaxDepth = 32

    private let bytes: [UInt8]
    private var idx: Int = 0
    private let maxDepth: Int

    private init(bytes: [UInt8], maxDepth: Int) {
        self.bytes = bytes
        self.maxDepth = maxDepth
    }

    public static func parse(
        _ data: Data,
        maxBytes: Int = defaultMaxBytes,
        maxDepth: Int = defaultMaxDepth
    ) throws -> StrictJSONValue {
        guard data.count <= maxBytes else {
            throw StrictJSONError.inputTooLarge(maxBytes: maxBytes)
        }
        guard String(data: data, encoding: .utf8) != nil else {
            throw StrictJSONError.invalidUTF8
        }
        var parser = StrictJSONParser(bytes: Array(data), maxDepth: maxDepth)
        parser.skipWhitespace()
        let value = try parser.parseValue(depth: 0)
        parser.skipWhitespace()
        if parser.idx != parser.bytes.count {
            throw StrictJSONError.trailingData(offset: parser.idx)
        }
        return value
    }

    public static func parseObject(
        _ data: Data,
        maxBytes: Int = defaultMaxBytes,
        maxDepth: Int = defaultMaxDepth
    ) throws -> [String: StrictJSONValue] {
        let value = try parse(data, maxBytes: maxBytes, maxDepth: maxDepth)
        guard case .object(let dict) = value else {
            throw StrictJSONError.nonObjectRoot
        }
        return dict
    }

    // MARK: - Recursive Descent

    private mutating func skipWhitespace() {
        while idx < bytes.count {
            switch bytes[idx] {
            case 0x20, 0x09, 0x0A, 0x0D:
                idx += 1
            default:
                return
            }
        }
    }

    private mutating func parseValue(depth: Int) throws -> StrictJSONValue {
        guard depth <= maxDepth else {
            throw StrictJSONError.depthLimitExceeded(maxDepth: maxDepth)
        }
        skipWhitespace()
        guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
        switch bytes[idx] {
        case 0x7B: // '{'
            return .object(try parseObjectBody(depth: depth + 1))
        case 0x5B: // '['
            return .array(try parseArrayBody(depth: depth + 1))
        case 0x22: // '"'
            return .string(try parseString())
        case 0x74: // 't'
            try expectLiteral([0x74, 0x72, 0x75, 0x65]) // true
            return .bool(true)
        case 0x66: // 'f'
            try expectLiteral([0x66, 0x61, 0x6C, 0x73, 0x65]) // false
            return .bool(false)
        case 0x6E: // 'n'
            try expectLiteral([0x6E, 0x75, 0x6C, 0x6C]) // null
            return .null
        case 0x2D, 0x30...0x39:
            return try parseNumber()
        default:
            throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
        }
    }

    private mutating func expectLiteral(_ expected: [UInt8]) throws {
        guard idx + expected.count <= bytes.count else {
            throw StrictJSONError.unexpectedEOF
        }
        for (offset, b) in expected.enumerated() {
            if bytes[idx + offset] != b {
                throw StrictJSONError.unexpectedByte(bytes[idx + offset], offset: idx + offset)
            }
        }
        idx += expected.count
    }

    private mutating func parseObjectBody(depth: Int) throws -> [String: StrictJSONValue] {
        guard depth <= maxDepth else {
            throw StrictJSONError.depthLimitExceeded(maxDepth: maxDepth)
        }
        idx += 1 // consume '{'
        skipWhitespace()
        guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
        if bytes[idx] == 0x7D { // '}'
            idx += 1
            return [:]
        }
        var dict: [String: StrictJSONValue] = [:]
        while true {
            skipWhitespace()
            guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
            guard bytes[idx] == 0x22 else {
                throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
            }
            let key = try parseString()
            if dict[key] != nil {
                throw StrictJSONError.duplicateKey(key)
            }
            skipWhitespace()
            guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
            guard bytes[idx] == 0x3A else { // ':'
                throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
            }
            idx += 1
            let val = try parseValue(depth: depth)
            dict[key] = val
            skipWhitespace()
            guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
            if bytes[idx] == 0x7D { // '}'
                idx += 1
                return dict
            }
            guard bytes[idx] == 0x2C else { // ','
                throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
            }
            idx += 1
            // Trailing comma check: next non-whitespace must NOT be '}'
            skipWhitespace()
            guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
            if bytes[idx] == 0x7D {
                throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
            }
        }
    }

    private mutating func parseArrayBody(depth: Int) throws -> [StrictJSONValue] {
        guard depth <= maxDepth else {
            throw StrictJSONError.depthLimitExceeded(maxDepth: maxDepth)
        }
        idx += 1 // consume '['
        skipWhitespace()
        guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
        if bytes[idx] == 0x5D { // ']'
            idx += 1
            return []
        }
        var items: [StrictJSONValue] = []
        while true {
            items.append(try parseValue(depth: depth))
            skipWhitespace()
            guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
            if bytes[idx] == 0x5D { // ']'
                idx += 1
                return items
            }
            guard bytes[idx] == 0x2C else { // ','
                throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
            }
            idx += 1
            // Trailing comma check: next non-whitespace must NOT be ']'
            skipWhitespace()
            guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
            if bytes[idx] == 0x5D {
                throw StrictJSONError.unexpectedByte(bytes[idx], offset: idx)
            }
        }
    }

    private mutating func parseString() throws -> String {
        let start = idx
        idx += 1 // consume '"'
        var scalars: [UInt8] = []
        while idx < bytes.count {
            let b = bytes[idx]
            if b == 0x22 { // closing '"'
                idx += 1
                guard let str = String(bytes: scalars, encoding: .utf8) else {
                    throw StrictJSONError.invalidString(offset: start)
                }
                return str
            }
            if b < 0x20 {
                // RFC 8259 forbids unescaped control characters U+0000..U+001F.
                throw StrictJSONError.invalidString(offset: idx)
            }
            if b == 0x5C { // '\'
                idx += 1
                guard idx < bytes.count else { throw StrictJSONError.unexpectedEOF }
                let esc = bytes[idx]
                idx += 1
                switch esc {
                case 0x22: scalars.append(0x22) // \"
                case 0x5C: scalars.append(0x5C) // \\
                case 0x2F: scalars.append(0x2F) // \/
                case 0x62: scalars.append(0x08) // \b
                case 0x66: scalars.append(0x0C) // \f
                case 0x6E: scalars.append(0x0A) // \n
                case 0x72: scalars.append(0x0D) // \r
                case 0x74: scalars.append(0x09) // \t
                case 0x75: // \uXXXX
                    let codeUnit = try parseHex4()
                    let scalar: UnicodeScalar
                    if (0xD800...0xDBFF).contains(codeUnit) {
                        // High surrogate must be followed by \uXXXX low surrogate.
                        guard idx + 6 <= bytes.count,
                              bytes[idx] == 0x5C, bytes[idx + 1] == 0x75 else {
                            throw StrictJSONError.invalidString(offset: idx)
                        }
                        idx += 2
                        let low = try parseHex4()
                        guard (0xDC00...0xDFFF).contains(low) else {
                            throw StrictJSONError.invalidString(offset: idx)
                        }
                        let combined = 0x10000 + ((UInt32(codeUnit) - 0xD800) << 10) + (UInt32(low) - 0xDC00)
                        guard let u = UnicodeScalar(combined) else {
                            throw StrictJSONError.invalidString(offset: idx)
                        }
                        scalar = u
                    } else if (0xDC00...0xDFFF).contains(codeUnit) {
                        // Unpaired low surrogate is invalid.
                        throw StrictJSONError.invalidString(offset: idx)
                    } else {
                        guard let u = UnicodeScalar(codeUnit) else {
                            throw StrictJSONError.invalidString(offset: idx)
                        }
                        scalar = u
                    }
                    scalars.append(contentsOf: String(scalar).utf8)
                default:
                    throw StrictJSONError.invalidString(offset: idx - 1)
                }
            } else {
                scalars.append(b)
                idx += 1
            }
        }
        throw StrictJSONError.unexpectedEOF
    }

    private mutating func parseHex4() throws -> UInt16 {
        guard idx + 4 <= bytes.count else { throw StrictJSONError.unexpectedEOF }
        var val: UInt16 = 0
        for _ in 0..<4 {
            let b = bytes[idx]
            idx += 1
            let digit: UInt16
            switch b {
            case 48...57: digit = UInt16(b - 48)
            case 65...70: digit = UInt16(b - 65 + 10)
            case 97...102: digit = UInt16(b - 97 + 10)
            default: throw StrictJSONError.invalidString(offset: idx - 1)
            }
            val = (val << 4) | digit
        }
        return val
    }

    private mutating func parseNumber() throws -> StrictJSONValue {
        let start = idx
        if bytes[idx] == 0x2D { // '-'
            idx += 1
            guard idx < bytes.count else { throw StrictJSONError.invalidNumber(offset: start) }
        }
        if bytes[idx] == 0x30 { // leading '0'
            idx += 1
            if idx < bytes.count, (0x30...0x39).contains(bytes[idx]) {
                // RFC 8259 forbids leading zeros like 01.
                throw StrictJSONError.invalidNumber(offset: start)
            }
        } else if (0x31...0x39).contains(bytes[idx]) {
            idx += 1
            while idx < bytes.count, (0x30...0x39).contains(bytes[idx]) {
                idx += 1
            }
        } else {
            throw StrictJSONError.invalidNumber(offset: start)
        }

        var isFloat = false
        if idx < bytes.count, bytes[idx] == 0x2E { // '.'
            isFloat = true
            idx += 1
            guard idx < bytes.count, (0x30...0x39).contains(bytes[idx]) else {
                throw StrictJSONError.invalidNumber(offset: start)
            }
            while idx < bytes.count, (0x30...0x39).contains(bytes[idx]) {
                idx += 1
            }
        }
        if idx < bytes.count, (bytes[idx] == 0x65 || bytes[idx] == 0x45) { // 'e' or 'E'
            isFloat = true
            idx += 1
            if idx < bytes.count, (bytes[idx] == 0x2B || bytes[idx] == 0x2D) {
                idx += 1
            }
            guard idx < bytes.count, (0x30...0x39).contains(bytes[idx]) else {
                throw StrictJSONError.invalidNumber(offset: start)
            }
            while idx < bytes.count, (0x30...0x39).contains(bytes[idx]) {
                idx += 1
            }
        }

        guard let text = String(bytes: bytes[start..<idx], encoding: .ascii) else {
            throw StrictJSONError.invalidNumber(offset: start)
        }
        if !isFloat {
            // Distinguish -0 from 0: RFC 8259 allows -0 as a number; treat exact integer text.
            if text == "-0" {
                return .double(-0.0)
            }
            guard let intVal = Int64(text) else {
                throw StrictJSONError.invalidNumber(offset: start)
            }
            return .int(intVal)
        }
        guard let dbl = Double(text), dbl.isFinite else {
            throw StrictJSONError.invalidNumber(offset: start)
        }
        return .double(dbl)
    }
}

// MARK: - Canonical Sorted Compact JSON Encoder

public enum CanonicalJSON {
    /// Deterministic sorted-key compact JSON encoding matching Python's
    /// `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
    public static func encode(_ value: StrictJSONValue) -> Data {
        var out = ""
        write(value, to: &out)
        return Data(out.utf8)
    }

    private static func write(_ value: StrictJSONValue, to out: inout String) {
        switch value {
        case .null:
            out.append("null")
        case .bool(let b):
            out.append(b ? "true" : "false")
        case .int(let n):
            out.append(String(n))
        case .double(let d):
            out.append(String(d))
        case .string(let s):
            writeString(s, to: &out)
        case .array(let items):
            out.append("[")
            for (i, item) in items.enumerated() {
                if i > 0 { out.append(",") }
                write(item, to: &out)
            }
            out.append("]")
        case .object(let dict):
            out.append("{")
            let sortedKeys = dict.keys.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
            for (i, k) in sortedKeys.enumerated() {
                if i > 0 { out.append(",") }
                writeString(k, to: &out)
                out.append(":")
                write(dict[k]!, to: &out)
            }
            out.append("}")
        }
    }

    private static func writeString(_ s: String, to out: inout String) {
        out.append("\"")
        for scalar in s.unicodeScalars {
            switch scalar.value {
            case 0x22: out.append("\\\"")
            case 0x5C: out.append("\\\\")
            case 0x08: out.append("\\b")
            case 0x0C: out.append("\\f")
            case 0x0A: out.append("\\n")
            case 0x0D: out.append("\\r")
            case 0x09: out.append("\\t")
            case 0x00..<0x20:
                out.append(String(format: "\\u%04x", scalar.value))
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        out.append("\"")
    }
}
