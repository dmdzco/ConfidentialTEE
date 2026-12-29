// Collect.swift — checks what came back for a parked job and opens its files.
import Foundation
import ThreadlineTCBClient

let collectFlags = ["--park-state", "--outputs-dir", "--decrypt-dir"]
private let sealedChunkBytes = tlChunkBytes + 16
private let resultPadMagic = Data("TLPAD\0\u{04}\0".utf8)
private let resultPadHeaderBytes = 16
private let resultPadMinBucket: UInt64 = 64 * 1024

private func paddedResultLength(rawLength: UInt64) throws -> UInt64 {
    let (needed, overflow) = rawLength.addingReportingOverflow(UInt64(resultPadHeaderBytes))
    guard !overflow else { throw CLIError("bad_pad_bucket") }
    let target = max(needed, resultPadMinBucket)
    var power: UInt64 = resultPadMinBucket
    while power < target {
        let (next, wrap) = power.multipliedReportingOverflow(by: 2)
        guard !wrap else { throw CLIError("bad_pad_bucket") }
        power = next
    }
    return power
}

extension CLI {
    /// Puts every file of the result in the folder in one step, or changes nothing there. After a failure or a crash at
    /// any point the same command can be given again. It makes no keys: the job was parked under the ones there were.
    static func collect(_ options: Options, _ context: Context) throws -> String {
        let keys = try TestKeys(loadingFrom: options.file("--key-dir"))
        guard let job = try? JSONDecoder().decode(TLParkedJob.self, from: read(options.file("--park-state"))) else {
            throw CLIError("park_state_invalid")
        }
        let outputs = try options.file("--outputs-dir")
        func output(_ name: String) throws -> Data { try read(outputs.appendingPathComponent(name)) }
        let documents: TLResultDocuments = (
            receipt: try output("receipt.bin"), workerJWT: String(decoding: try output("worker.jwt"), as: UTF8.self),
            manifest: try output("manifest.bin"), wrappedArtifactKeys: try output("wrapped_keys.bin")
        )
        let floor = try options.floorForCollect(keys)
        // A result that neither follows the last one nor is the last one is refused here, before any of it is opened.
        let result = try options.bridge().verifyReceiptAndManifest(
            documents, for: job, clientExportKey: keys.client.secret(), floor: floor,
            chain: keys.state.state(for: keys.tenantID).chain, now: context.now())

        let folder = try options.file("--decrypt-dir").standardizedFileURL
        if exists(folder) {
            guard try isEmpty(privateFolder(folder)) else { throw CLIError("file_exists") }
        }
        let staging = try StagingFolder(for: folder)
        // Names are ids that Rust checked, so none leads out of the folder or is hidden.
        let names = result.members.keys.sorted()
        var rawLengths: [String: UInt64] = [:]
        for name in names {
            let source = outputs.appendingPathComponent("members").appendingPathComponent(name)
            rawLengths[name] = try open(result, name, from: source, to: newFile(staging.url.appendingPathComponent(name)))
        }
        // This looks at the revocations once more, since one may have come in while the files were opened.
        // Accepting the same result again changes nothing, so a run that ends between these two lines can be repeated.
        try keys.state.advance(result: result, job: job.terms)
        try staging.publish()

        let members = names.map { name -> [String: Any] in
            let meta = result.members[name]!
            return ["name": name, "bytes": rawLengths[name]!, "chunks": meta.chunkCount]
        }
        return try line([
            "verified": true, "job_id": job.terms.jobID, "seq": job.terms.seq, "image_digest": result.imageDigest,
            "weights_hash": result.weightsHash, "runtime_manifest_hash": result.runtimeManifestHash,
            "instance_id": result.instanceId, "manifest_sha256": result.manifestSha256Hex, "members": members,
        ])
    }

    private static func open(_ result: TLVerifiedResult, _ name: String, from file: URL, to target: FileHandle) throws -> UInt64 {
        guard let source = try? FileHandle(forReadingFrom: file) else { throw CLIError("member_missing") }
        guard let meta = result.members[name] else { throw CLIError("member_missing") }
        let totalPlaintext = meta.totalCiphertextBytes - 16 * meta.chunkCount
        guard totalPlaintext >= resultPadMinBucket else { throw CLIError("bad_pad_size") }
        let opener = try TLOpener(result, member: name)
        defer { opener.close() }
        var rawLength: UInt64?
        var bodyRemaining: UInt64 = 0
        var written: UInt64 = 0
        while case let chunk = try next(sealedChunkBytes, of: source), !chunk.isEmpty {
            var part = try opener.openChunk(chunk)
            defer { part.zeroize() }
            var slice = part[...]
            if rawLength == nil {
                guard slice.count >= resultPadHeaderBytes,
                      Data(slice.prefix(8)) == resultPadMagic
                else { throw CLIError("bad_pad_magic") }
                var parsed: UInt64 = 0
                for byte in slice.dropFirst(8).prefix(8) { parsed = (parsed << 8) | UInt64(byte) }
                guard try paddedResultLength(rawLength: parsed) == totalPlaintext else {
                    throw CLIError("bad_pad_bucket")
                }
                rawLength = parsed
                bodyRemaining = parsed
                slice = slice.dropFirst(resultPadHeaderBytes)
            }
            let take = Int(min(bodyRemaining, UInt64(slice.count)))
            if take > 0 {
                try target.write(contentsOf: slice.prefix(take))
                bodyRemaining -= UInt64(take)
                written += UInt64(take)
            }
            let pad = slice.dropFirst(take)
            if !pad.isEmpty {
                guard pad.allSatisfy({ $0 == 0 }) else { throw CLIError("nonzero_pad") }
            }
        }
        try opener.finish()
        guard let expected = rawLength, bodyRemaining == 0, written == expected else {
            throw CLIError("bad_pad_size")
        }
        try target.synchronize()
        try target.close()
        return expected
    }
}
