// SealedResultMemberLoader.swift — Shared loader for inline `sealed_members` and
// chunked binary `result_parts` downloads with SHA-256 and size verification.
import Foundation

enum SealedResultMemberLoader {
    /// Maximum single result part size accepted from `/result-parts/{member}/{part_index}` (matches server 16 MiB cap).
    static let maxPartBytes = 16 * 1024 * 1024

    static func isValidMemberName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 128, name != ".", name != ".." else { return false }
        guard !name.contains(".."), !name.contains("/"), !name.contains("\\") else { return false }
        return name.unicodeScalars.allSatisfy { s in
            (s.value >= 0x30 && s.value <= 0x39)
                || (s.value >= 0x41 && s.value <= 0x5A)
                || (s.value >= 0x61 && s.value <= 0x7A)
                || s == "." || s == "_" || s == "-"
        }
    }

    static func isValidSHA256Hex(_ hex: String) -> Bool {
        guard hex.count == 64 else { return false }
        return hex.unicodeScalars.allSatisfy { s in
            (s.value >= 0x30 && s.value <= 0x39) || (s.value >= 0x61 && s.value <= 0x66)
        }
    }

    static func loadMembers(
        resultObject: [String: StrictJSONValue],
        maxTotalBytes: Int,
        pollInterval: TimeInterval,
        sleeper: @Sendable (TimeInterval) async throws -> Void,
        makeFieldError: @Sendable (String) -> Error,
        makeHTTPError: @Sendable (Int, Data) -> Error,
        fetchPart: @Sendable (_ encodedMember: String, _ partIndex: Int) async throws -> (Data, HTTPURLResponse)
    ) async throws -> [String: Data] {
        var inlineObj: [String: StrictJSONValue] = [:]
        switch resultObject["sealed_members"] {
        case .none, .some(.null):
            break
        case .some(.object(let obj)):
            inlineObj = obj
        default:
            throw makeFieldError("sealed_members")
        }

        var partsObj: [String: StrictJSONValue] = [:]
        switch resultObject["result_parts"] {
        case .none, .some(.null):
            break
        case .some(.object(let obj)):
            partsObj = obj
        default:
            throw makeFieldError("result_parts")
        }

        guard !inlineObj.isEmpty || !partsObj.isEmpty else {
            throw makeFieldError("sealed_members")
        }

        var members: [String: Data] = [:]
        var runningTotalBytes = 0

        for name in inlineObj.keys.sorted() {
            guard isValidMemberName(name),
                  let b64 = inlineObj[name]?.stringValue,
                  let raw = Data(base64Encoded: b64) else {
                throw makeFieldError("sealed_members.\(name)")
            }
            guard raw.count <= maxTotalBytes - runningTotalBytes else {
                throw makeFieldError("max_result_bytes")
            }
            runningTotalBytes += raw.count
            members[name] = raw
        }

        let maxAttempts = 3
        let retryDelay = max(0, min(pollInterval, 1.0))

        for memberName in partsObj.keys.sorted() {
            guard isValidMemberName(memberName),
                  members[memberName] == nil,
                  let encodedMember = memberName.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
                  let meta = partsObj[memberName]?.objectValue,
                  let partCount64 = meta["part_count"]?.safeUnsignedInt,
                  partCount64 >= 1,
                  partCount64 <= 10_000,
                  let totalBytes64 = (meta["bytes"] ?? meta["total_bytes"])?.safeUnsignedInt,
                  totalBytes64 >= 1,
                  totalBytes64 <= UInt64(maxTotalBytes),
                  let expectedSHA = meta["sha256"]?.stringValue,
                  isValidSHA256Hex(expectedSHA) else {
                throw makeFieldError("result_parts.\(memberName)")
            }
            let totalBytes = Int(totalBytes64)
            guard totalBytes <= maxTotalBytes - runningTotalBytes else {
                throw makeFieldError("max_result_bytes")
            }
            let partCount = Int(partCount64)
            var assembled = Data()
            assembled.reserveCapacity(totalBytes)

            for partIdx in 0..<partCount {
                var downloaded: Data?
                var lastHTTPError: Error?
                var lastTransportError: Error?

                for attempt in 0..<maxAttempts {
                    let partData: Data
                    let http: HTTPURLResponse
                    do {
                        (partData, http) = try await fetchPart(encodedMember, partIdx)
                    } catch {
                        if error is CancellationError { throw error }
                        lastTransportError = error
                        if attempt + 1 >= maxAttempts { throw error }
                        if retryDelay > 0 {
                            try await sleeper(retryDelay)
                        }
                        continue
                    }
                    if http.statusCode == 200 {
                        downloaded = partData
                        break
                    }
                    let err = makeHTTPError(http.statusCode, partData)
                    lastHTTPError = err
                    let transientHTTP = http.statusCode == 404 || http.statusCode == 408 || http.statusCode == 409
                        || http.statusCode == 429 || (500...599).contains(http.statusCode)
                    if !transientHTTP || attempt + 1 >= maxAttempts {
                        throw err
                    }
                    if retryDelay > 0 {
                        try await sleeper(retryDelay)
                    }
                }

                guard let partData = downloaded else {
                    throw lastHTTPError ?? lastTransportError ?? makeFieldError("result_parts.\(memberName).part_\(partIdx)")
                }
                guard partData.count <= maxPartBytes,
                      partData.count <= totalBytes - assembled.count else {
                    throw makeFieldError("result_parts.\(memberName).part_\(partIdx)")
                }
                assembled.append(partData)
            }

            guard assembled.count == totalBytes else {
                throw makeFieldError("result_parts.\(memberName).size")
            }
            guard TEEProtocolConstants.sha256Hex(assembled) == expectedSHA else {
                throw makeFieldError("result_parts.\(memberName).sha256")
            }
            runningTotalBytes += assembled.count
            members[memberName] = assembled
        }

        return members
    }
}
