#ifndef TL_FFI_H
#define TL_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TL_OK 0
#define TL_ERR_INVALID_ARG (-1)
#define TL_ERR_CRYPTO (-2) /* malformed input, bad signature, failed decryption or mismatch */
#define TL_ERR_BUFFER_TOO_SMALL (-3)
#define TL_ERR_HANDLE_NOT_FOUND (-4)
#define TL_ERR_PANIC (-5)
#define TL_ERR_TRUST (-6)
#define TL_ERR_ATTEST (-7)
#define TL_ERR_CAPACITY (-8)
#define TL_ERR_NONCE (-9)
#define TL_ERR_REVOKED (-10) /* an image or weights hash is on the caller's revocation lists */

/* Plaintext size of every chunk but the last, and the most a chunk holds. */
#define TL_MEMBER_CHUNK_BYTES 1048576
/* Room that the answer buffer of tl_call and tl_stream_finish must have. */
#define TL_MAX_ANSWER_BYTES 262144

/*
 * Buffers belong to the caller. No pointer is kept after a call. Across every buffer-taking
 * function (tl_call, tl_stream_chunk, tl_stream_finish), input, output, and out_written must all
 * be valid and mutually disjoint (no pair may overlap), and out_written must be aligned. On success
 * *out_written is the answer's length. On error it is 0, except that TL_ERR_BUFFER_TOO_SMALL writes
 * the size needed. That error is always given before anything changes: no nonce is spent, no stream
 * opened, advanced or finished. Answers may hold keys, so wipe the buffer after use.
 *
 * Messages are v4 binary: the version byte 4, then the fields below in order. Integers are 64-bit
 * big-endian. "text" and "bytes" start with a 32-bit length; "text" is UTF-8. "32" is 32 bytes with
 * no length. "opt" is a byte 0, or a byte 1 and the value. "list" and "map" start with a 32-bit
 * count; the text keys of a map ascend strictly, by bytes. Hashes are lowercase hex text. A
 * missing, extra or malformed field is an error. No other version is read.
 *
 *   trust   = text expected_roots_sha256, bytes roots, policy, policy_rekor, broker_release,
 *             broker_rekor, int min_policy_version, int min_broker_release_version
 *   revoked = list text image_digests, list text weights_hashes      (empty if nothing is revoked;
 *             a weights hash matches with or without its "sha256:" prefix)
 *   terms   = text job_id, grant_id, tenant_id, int seq, opt text prev_manifest_hash,
 *             text input_manifest_sha256
 *   job     = terms, text broker_boot_id
 *   meta    = text ciphertext_sha256, text key_sha256, int chunk_count, int total_ciphertext_bytes
 */

/* int now -> int nonce_id, 32 nonce. Good for one grant, within 15 minutes. At most 256 are kept at a
 * time, or TL_ERR_CAPACITY; when they are that many, those made by a clock far ahead of now go. If no
 * grant will follow, because the broker did not answer, give it back with TL_OP_NONCE_DROP. */
#define TL_OP_NONCE_BEGIN 1u
/* int now, trust -> int policy_version, text policy_sha256, int policy_rekor_index, and the same
 * three for the broker release. */
#define TL_OP_VERIFY_TRUST 2u
/* int now, trust, revoked, int nonce_id, text broker_jwt, bytes broker_challenge, 32 tenant_seed,
 * terms, map 32 bundle_keys, 32 client_export_pubkey, list text allowed_images,
 * list text allowed_weights, int not_after, int max_instances
 *   -> bytes park_request, text grant_digest, text broker_boot_id, 32 broker_sign_pub,
 *      text broker_image_digest, text approved_worker_policy_sha256.
 * park_request is the whole body of the broker's /park. The broker's boot id and image come from its
 * verified evidence, and the policy hash from the verified trust documents, never from the caller; keep
 * all three for the calls below. Each allowed list holds at most 64 entries.
 *
 * Two outcomes spend the nonce: a sealed grant, and a broker whose evidence does not verify
 * (usually TL_ERR_ATTEST; TL_ERR_CRYPTO for a malformed or wrongly signed challenge). These leave it
 * unspent, so the same evidence can be used again while the nonce lives:
 *   - a request that does not parse, or holds a malformed field (TL_ERR_CRYPTO)
 *   - trust documents that do not verify (usually TL_ERR_TRUST)
 *   - TL_ERR_REVOKED: an allowed image or weights hash, or the image the broker runs, is revoked
 *   - TL_ERR_NONCE: the nonce is unknown, spent, expired, or from a clock far ahead of now
 *   - TL_ERR_BUFFER_TOO_SMALL
 *   - a grant that may not be sealed (TL_ERR_CRYPTO): outside the signed policy or lifetime, a
 *     tenant_id that is not the seed's, or a list that is too long
 * TL_ERR_CRYPTO therefore does not say whether the nonce is spent. If it is, the next attempt gets
 * TL_ERR_NONCE. */
#define TL_OP_SEAL_GRANT 3u
/* trust, revoked, 32 broker_sign_pub, text broker_image_digest, text approved_worker_policy_sha256, job,
 * text grant_digest, int grant_not_after, list text allowed_images, list text allowed_weights,
 * int park_time, int collect_time, bytes receipt, text worker_jwt, bytes manifest, bytes wrapped_keys,
 * 32 client_export_secret
 *   -> list of five texts: manifest_sha256, image_digest, weights_hash, runtime_manifest_hash,
 *      instance_id; map of members: meta, 32 key.
 * collect_time may be up to 60 seconds before park_time, for a clock that was set back in between.
 * Trust is checked as of park_time, revocations as of today. The policy in trust must be the very one that
 * the grant was sealed under: any other is TL_ERR_TRUST, however well signed and new. TL_ERR_REVOKED means that the worker's
 * image or weights, or the image of the broker that held the keys, is revoked. It is only ever about
 * this job: a receipt for another one is TL_ERR_CRYPTO. */
#define TL_OP_VERIFY_RESULT 4u
/* int last_seq, opt text last_manifest_hash, int new_seq, opt text prev_manifest_hash,
 * text new_manifest_hash -> int last_seq, opt text last_manifest_hash */
#define TL_OP_ADVANCE_CHAIN 5u
/* list of (text bundle_id, meta), in any order -> bytes input_manifest, text input_manifest_sha256 */
#define TL_OP_INPUT_MANIFEST 6u
/* text job_id, text tenant_id, text bundle_id -> int stream. Encrypts one input bundle. */
#define TL_OP_SEALER_NEW 7u
/* job, text image_digest, text weights_hash, text member, meta, 32 key -> int stream.
 * Decrypts one result member. */
#define TL_OP_OPENER_NEW 8u
/* 32 tenant_seed, text job_id, text tenant_id, text broker_boot_id, text grant_digest
 *   -> 64 bytes with no length: the tenant's signature for the broker's /cancel.
 * It cancels this one grant at this one broker boot, not a later grant with the same job id. The seed
 * must be that of tenant_id. The body of /cancel is the message: text job_id, bytes signature. */
#define TL_OP_SIGN_CANCEL 9u
/* 32 broker_sign_pub, text schema, job, text grant_digest, int grant_not_after, bytes ack
 *   -> text status, int instances_served, int max_instances.
 * Checks the broker's signed answer to /park (schema "tl.park-ack/v4", status "parked") or /cancel
 * ("tl.cancel-ack/v4", "cancelled") against the grant that was sealed: its boot, grant id, job id and
 * digest, which covers everything else in the grant, and for /park when it ends. A park answer states
 * no counts, and both are 0. For /cancel, instances_served VMs already had the keys, of max_instances
 * that could; 0 means that no worker ever got them. Another schema is TL_ERR_INVALID_ARG; an answer
 * that does not match is TL_ERR_CRYPTO.
 *   ack = list of texts, then a 64-byte Ed25519 signature with no length. The texts are schema,
 *         broker_boot_id, grant_id, job_id, grant_digest, then for /park not_after, and for /cancel
 *         instances_served and max_instances. Numbers are decimal. */
#define TL_OP_VERIFY_ACK 10u
/* int nonce_id -> nothing: an answer of no bytes at all, not even a version. Forgets a nonce, which then
 * serves no grant. One that is unknown, spent or already dropped is TL_OK too. */
#define TL_OP_NONCE_DROP 11u

int32_t tl_call(
    uint32_t op,
    const uint8_t *req,
    size_t req_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_written);

#define TL_CHUNK_SEAL 0u      /* sealer: any chunk but the last, exactly TL_MEMBER_CHUNK_BYTES */
#define TL_CHUNK_SEAL_LAST 1u /* sealer: the last chunk, 0 to TL_MEMBER_CHUNK_BYTES */
#define TL_CHUNK_OPEN 2u      /* opener */

/*
 * Streaming AEAD, one chunk per call. A chunk's ciphertext is 16 bytes longer than its plaintext. A
 * file is stored as its chunks back to back. The sealer makes a fresh key and owns the chunk index,
 * so an AEAD nonce cannot repeat. The opener checks order, count, size and hash against the signed
 * manifest. A mode for the other kind of stream is TL_ERR_HANDLE_NOT_FOUND and changes nothing.
 *
 * There is no size query: a chunk whose plaintext is empty needs no room, so passing out_cap=0
 * returns TL_OK and CONSUMES that chunk.
 *
 * Streams may be used from different threads at the same time. Calls on ONE stream must be
 * serialized by the caller: a chunk or a finish that overlaps a chunk gets TL_ERR_HANDLE_NOT_FOUND and
 * changes nothing. Only tl_stream_drop may overlap. After TL_ERR_PANIC the stream is gone.
 */
int32_t tl_stream_chunk(
    uint64_t stream,
    uint32_t mode,
    const uint8_t *in,
    size_t in_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_written);

/*
 * Finishes a stream; its id is gone afterwards, even after TL_ERR_CRYPTO. A sealer answers
 * 32 key, meta. An opener answers nothing: its plaintext is provisional until this returns TL_OK, so
 * do not act on it before, and delete it if finishing fails.
 */
int32_t tl_stream_finish(uint64_t stream, uint8_t *out, size_t out_cap, size_t *out_written);

/* Aborts and drops an unfinished stream. During a chunk it is TL_OK too: that chunk still answers, and
 * the stream ends with it. */
int32_t tl_stream_drop(uint64_t stream);

#ifdef __cplusplus
}
#endif

#endif /* TL_FFI_H */
