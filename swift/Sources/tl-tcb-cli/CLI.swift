// CLI.swift — `tl-tcb-cli`: parks one job and collects its result, for tests on beta machines.
//
// A thin shell around ThreadlineTCBClient, which it links as the app would. It prints one line of JSON with
// counts, hashes and ids: never a path, a message or a key. It keeps its keys in files, so it is not for
// customers: the app keeps them in the Keychain.
import Foundation

/// A refusal with a fixed code, which holds no data and no path.
struct CLIError: Error, Equatable {
    let code: String
    init(_ code: String) { self.code = code }
}

let usage = """
    usage:
      tl-tcb-cli tenant  --key-dir <dir>
          Makes the test keys if there are none and prints the tenant id, which `park` must be given. A new tenant
          starts with nothing revoked.
      tl-tcb-cli park    <trust> --broker-url <url> [--relay-token-file <file>] --input <file>... --out-dir <dir>
                         --tenant-id <hex> --job-id <id> --key-dir <dir> --worker-image <sha256:hex> --weights-hash <sha256:hex>
                         [--grant-seconds <60 to 86400>] [--revoked-image <sha256:hex>]... [--revoked-weights <sha256:hex>]...
                         [--allow-init-floor]
          Each input is one upload of the job, sealed as the bundle upload-000, upload-001, ... in <out-dir>/inputs.
          <out-dir> must be empty or not exist. It gets everything in one step, before the request goes out. If it stops
          at any point, the same command again starts afresh or finishes the same job.
          A tenant whose record of revocations is gone is refused. --allow-init-floor starts a new, empty one.
      tl-tcb-cli collect <trust> --park-state <file> --outputs-dir <dir> --decrypt-dir <dir> --key-dir <dir>
                         [--revoked-image <sha256:hex>]... [--revoked-weights <sha256:hex>]...
          <decrypt-dir> must be empty or not exist. It gets all files of the result, or stays as it was.
          Keys that are missing are an error, and none are made.
      <trust> is    --roots <file> --roots-sha256 <hex> --policy <file> --broker-release <file>
                    --rekor-proof <the policy's file> --rekor-proof <the broker release's file>
    """

@main
enum CLI {
    static func main() {
        forbidCoreDumps()
        do {
            let context = Context(now: { Int64(Date().timeIntervalSince1970) }, configuration: .ephemeral)
            try print(run(Array(CommandLine.arguments.dropFirst()), context))
        } catch {
            FileHandle.standardError.write(Data("{\"error\":\"\(code(of: error))\"}\n".utf8))
            if error as? CLIError == CLIError("usage") { FileHandle.standardError.write(Data((usage + "\n").utf8)) }
            exit(1)
        }
    }

    /// A crash must not write the keys to the disk.
    static func forbidCoreDumps() {
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none)
    }

    /// Runs one command and returns the line to print.
    static func run(_ arguments: [String], _ context: Context) throws -> String {
        guard let command = arguments.first else { throw CLIError("usage") }
        let rest = Array(arguments.dropFirst())
        switch command {
        case "tenant": return try tenant(Options(rest, ["--key-dir"]))
        case "park": return try park(Options(rest, trustFlags + parkFlags, switches: [allowInitFloor]), context)
        case "collect": return try collect(Options(rest, trustFlags + collectFlags), context)
        default: throw CLIError("usage")
        }
    }

    /// Names a failure without its text: Foundation's errors contain paths.
    static func code(of error: any Error) -> String {
        if let error = error as? CLIError { return error.code }
        let type = "\(Swift.type(of: error))"
        // The library's own errors are enums of fixed names. Their few payloads are numbers.
        return type.hasPrefix("TL") || type.hasPrefix("TEE") || type.hasPrefix("Monotonic") ? "\(type).\(error)" : type
    }

    /// One line of JSON with sorted keys.
    static func line(_ fields: [String: Any]) throws -> String {
        let json = try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        return String(decoding: json, as: UTF8.self)
    }
}

/// What a test replaces.
struct Context {
    let now: () -> Int64
    let configuration: URLSessionConfiguration
    var limits = BrokerLimits()
}

/// `--name value` pairs, and switches, which are names alone. An unknown or empty one is an error, and so is one that
/// is given twice but wanted once.
struct Options {
    private var values: [String: [String]] = [:]
    private var switches: Set<String> = []

    init(_ arguments: [String], _ known: [String], switches allowed: [String] = []) throws {
        var rest = arguments[...]
        while let name = rest.popFirst() {
            if allowed.contains(name) {
                guard switches.insert(name).inserted else { throw CLIError("usage") }
                continue
            }
            guard known.contains(name), let value = rest.popFirst(), !value.isEmpty else { throw CLIError("usage") }
            values[name, default: []].append(value)
        }
    }

    func has(_ name: String) -> Bool { switches.contains(name) }

    func all(_ name: String) -> [String] { values[name] ?? [] }

    func optional(_ name: String) throws -> String? {
        guard all(name).count <= 1 else { throw CLIError("usage") }
        return all(name).first
    }

    func one(_ name: String) throws -> String {
        guard let value = try optional(name) else { throw CLIError("usage") }
        return value
    }

    func file(_ name: String) throws -> URL { URL(fileURLWithPath: try one(name)) }
}
