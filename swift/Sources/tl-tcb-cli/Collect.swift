// Collect.swift — checks what came back for a parked job and opens its files.
import Foundation
import ThreadlineTCBClient

let collectFlags = ["--park-state", "--outputs-dir", "--decrypt-dir"]
private let sealedChunkBytes = tlChunkBytes + 16

extension CLI {
    /// Leaves either every file of the result in the folder, or none.
    static func collect(_ options: Options, _ context: Context) throws -> String {
        let keys = try TestKeys(options.file("--key-dir"))
        guard let job = try? JSONDecoder().decode(TLParkedJob.self, from: read(options.file("--park-state"))) else {
            throw CLIError("park_state_invalid")
        }
        let outputs = try options.file("--outputs-dir")
        func output(_ name: String) throws -> Data { try read(outputs.appendingPathComponent(name)) }
        let documents: TLResultDocuments = (
            receipt: try output("receipt.bin"), workerJWT: String(decoding: try output("worker.jwt"), as: UTF8.self),
            manifest: try output("manifest.bin"), wrappedArtifactKeys: try output("wrapped_keys.bin")
        )
        let result = try options.bridge().verifyReceiptAndManifest(
            documents, for: job, clientExportKey: keys.client.secret(), floor: options.floor(keys), now: context.now())

        let folder = try privateFolder(options.file("--decrypt-dir"))
        let names = result.members.keys.sorted()
        // Names are ids that Rust checked, so none leads out of the folder or is hidden.
        func opened(_ name: String) -> URL { folder.appendingPathComponent(name) }
        func partial(_ name: String) -> URL { folder.appendingPathComponent(".\(name).partial") }
        guard !names.contains(where: { exists(opened($0)) }) else { throw CLIError("file_exists") }
        var made: [URL] = []
        defer { for file in made { unlink(file.path) } }  // after a success there is nothing left under these names
        for name in names {
            let target = try newFile(partial(name))
            made.append(partial(name))
            try open(result, name, from: outputs.appendingPathComponent("members").appendingPathComponent(name), to: target)
        }
        // Refuses a result that does not directly follow the last one. Accepting the same one again changes nothing.
        try keys.state.advance(result: result, job: job.terms)
        for name in names where rename(partial(name).path, opened(name).path) != 0 { throw CLIError("file_not_replaced") }

        let members = names.map { name -> [String: Any] in
            let meta = result.members[name]!
            return ["name": name, "bytes": meta.totalCiphertextBytes - 16 * meta.chunkCount, "chunks": meta.chunkCount]
        }
        return try line([
            "verified": true, "job_id": job.terms.jobID, "seq": job.terms.seq, "image_digest": result.imageDigest,
            "weights_hash": result.weightsHash, "runtime_manifest_hash": result.runtimeManifestHash,
            "instance_id": result.instanceId, "manifest_sha256": result.manifestSha256Hex, "members": members,
        ])
    }

    private static func open(_ result: TLVerifiedResult, _ name: String, from file: URL, to target: FileHandle) throws {
        guard let source = try? FileHandle(forReadingFrom: file) else { throw CLIError("member_missing") }
        let opener = try TLOpener(result, member: name)
        defer { opener.close() }
        while case let chunk = try next(sealedChunkBytes, of: source), !chunk.isEmpty {
            try target.write(contentsOf: opener.openChunk(chunk))
        }
        try opener.finish()
        try target.close()
    }
}
