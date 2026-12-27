//! One job through the real client (`tl-ffi`), broker (`tl-key-broker`) and kernel (`tl-enclave-kernel`), with a dummy
//! workload in the box. Then the same parts are given altered evidence, documents and files, and must refuse each.
//!
//! `run_hello.py` builds and starts this. The rig around the job is the kernel's own test rig, whose head says what is
//! real. In short: the cryptography, the checks, the control channel, the parked processes, the proxy and `box_stub.py`
//! are real. The certificate authority, the launcher and the model server are stand-ins, and the Linux sandbox is off.

use std::path::{Path, PathBuf};

use tl_enclave_kernel::artifacts::{stage_verified_stream, ArtifactHashes, CLOSED_CODE};
use tl_enclave_kernel::json_out;
use tl_ffi::{
    TL_ERR_ATTEST, TL_ERR_CRYPTO, TL_ERR_REVOKED, TL_ERR_TRUST, TL_OP_VERIFY_RESULT,
    TL_OP_VERIFY_TRUST,
};
use tl_tee_core::attest::BrokerEvidence;
use tl_tee_core::crypto::{sha256, HpkeKey, AEAD_TAG_LEN};
use tl_tee_core::stream::MEMBER_CHUNK_BYTES;
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{decode_message, encode_message, BrokerChallengeV4, Document};
use tl_tee_core::wire::{ReleaseRequest, WorkerClaim};

#[path = "../../../crates/tl-enclave-kernel/tests/common/mod.rs"]
mod common;
use common::testkit::{digest, worker_image, NOW};
use common::{call, open_member, run_vm, Bundles, Chain, Closed, CollectRequest, Collected, Rig};

type VerifiedTrust = (((u64, String), u64), ((u64, String), u64));

/// Prints one line for `run_hello.py`, or ends the program: an attack that works is a failure.
fn refused(attack: &str, got: Result<(), String>, want: &str) {
    match got {
        Err(code) if code == want => println!("REFUSED\t{attack}\t{code}"),
        Err(code) => panic!("{attack}: refused with {code}, not {want}"),
        Ok(()) => panic!("{attack}: accepted"),
    }
}

/// A status of the C ABI, by its name in `tl_ffi.h`.
fn status(rc: i32) -> String {
    match rc {
        TL_ERR_ATTEST => "TL_ERR_ATTEST".into(),
        TL_ERR_CRYPTO => "TL_ERR_CRYPTO".into(),
        TL_ERR_TRUST => "TL_ERR_TRUST".into(),
        TL_ERR_REVOKED => "TL_ERR_REVOKED".into(),
        other => format!("status {other}"),
    }
}

fn http((code, error): (u16, String)) -> String {
    format!("{code} {error}")
}

/// Asks the broker for the keys of `job` as the VM `instance` would with fresh keys. `claim` alters what the VM attests, `change` the request
/// after it was attested.
fn release(
    rig: &Rig,
    instance: &str,
    job: &str,
    claim: impl Fn(&mut WorkerClaim),
    change: impl Fn(&mut ReleaseRequest),
) -> Result<(), String> {
    let evidence: BrokerEvidence = decode_message(&rig.attest(&[0xab; 32])).unwrap();
    let challenge = BrokerChallengeV4::open_self_signed(&evidence.challenge, |c| &c.sign_pub);
    let challenge = challenge.unwrap();
    let hashes = ArtifactHashes::of(&rig.pins).unwrap();
    let mut worker = WorkerClaim {
        x25519_pub: HpkeKey::generate().unwrap().public(),
        ed25519_pub: [4; 32],
        weights_hash: hashes.weights,
        runtime_manifest_hash: hashes.runtime_manifest,
    };
    claim(&mut worker);
    let nonces = worker.eat_nonces(&sha256(&evidence.challenge), &challenge.broker_boot_id, job);
    let mut request = ReleaseRequest {
        job_id: job.into(),
        challenge_id: challenge.challenge_id,
        worker,
        worker_jwt: rig.world.worker_jwt(instance, NOW, &nonces.unwrap()),
    };
    change(&mut request);
    let body = encode_message(&request).unwrap().to_vec();
    rig.http("POST", "/release", body).map(|_| ()).map_err(http)
}

/// Changes one character in the middle of a token's signature.
fn alter_signature(jwt: &mut String) {
    let at = (jwt.rfind('.').unwrap() + jwt.len()) / 2;
    let other = if jwt.as_bytes()[at] == b'A' { "B" } else { "A" };
    jwt.replace_range(at..=at, other);
}

fn main() {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [archive, model_server, input, out] = &args[..] else {
        eprintln!("usage: hello-glassbox <closed-code.tar> <model server> <input> <folder for the results>");
        std::process::exit(2);
    };
    let read =
        |path: &Path| std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let rig = Rig::new(
        "hello",
        Closed {
            code: read(archive),
            import_paths: vec![],
            vllm: model_server.to_str().expect("a path in UTF-8").into(),
        },
    );

    // The client seals its input to an attested broker. The VM attests, gets the keys once, runs the workload and seals
    // the results to the client, who checks the receipt and the manifest before opening anything.
    let inputs: Bundles = vec![("hello".into(), read(input))];
    let mut chain = Chain::default();
    let parked = rig.park("job-1", 1, chain.prev(), &inputs);
    let vm = run_vm(&rig, "111", "job-1", &parked).unwrap();
    let (made, results) = rig.collect(&parked, &vm);
    chain.advance(1, &made[0]);
    assert_eq!((&made[1], &made[4]), (&worker_image(), &"111".to_string()));
    for (name, data) in &results {
        std::fs::write(out.join(name), data).unwrap();
        println!("RESULT\t{name}\t{}", data.len());
    }

    // ---- Attestation and trust documents ----
    let trust = |change: fn(&mut TrustDocs)| {
        let mut docs = rig.world.docs.clone();
        change(&mut docs);
        let request = (NOW, (rig.world.roots_sha256.clone(), docs));
        call::<VerifiedTrust>(TL_OP_VERIFY_TRUST, &request).map(|_| ())
    };
    trust(|_| ()).unwrap();
    refused(
        "altered root keys",
        trust(|d| d.roots[60] ^= 1).map_err(status),
        "TL_ERR_TRUST",
    );
    refused(
        "altered worker policy",
        trust(|d| d.policy[60] ^= 1).map_err(status),
        "TL_ERR_TRUST",
    );
    refused(
        "a policy without its own Rekor entry",
        trust(|d| d.policy_rekor = d.broker_rekor.clone()).map_err(status),
        "TL_ERR_TRUST",
    );
    refused(
        "a policy older than the client accepts",
        trust(|d| d.min_policy_version = 6).map_err(status),
        "TL_ERR_TRUST",
    );

    // ---- The key release ----
    rig.park("job-2", 2, chain.prev(), &inputs);
    let altered = release(
        &rig,
        "999",
        "job-2",
        |_| (),
        |r| alter_signature(&mut r.worker_jwt),
    );
    refused("an altered attestation token", altered, "401 rs256");
    let other_key = release(
        &rig,
        "999",
        "job-2",
        |_| (),
        |r| r.worker.x25519_pub[0] ^= 1,
    );
    refused(
        "a genuine token with another VM's key",
        other_key,
        "401 eat_nonce",
    );
    let weights = release(
        &rig,
        "999",
        "job-2",
        |w| w.weights_hash = digest("ee"),
        |_| (),
    );
    refused(
        "weights that nobody approved",
        weights,
        "401 worker_weights_rejected_by_grant",
    );
    // New keys and a new, genuine token, but the machine is the one that ran the first job.
    let again = release(&rig, "111", "job-2", |_| (), |_| ());
    refused(
        "a second job for a VM that already had one",
        again,
        "409 instance_id_already_burned",
    );
    // Nothing above used up the parked keys: a fresh machine still gets them.
    release(&rig, "222", "job-2", |_| (), |_| ()).unwrap();

    // ---- The receipt and the results ----
    let genuine = rig.collect_request(&parked, &vm);
    let collect = |change: fn(&mut CollectRequest)| {
        let mut request = genuine.clone();
        change(&mut request);
        call::<Collected>(TL_OP_VERIFY_RESULT, &request)
    };
    let (_, members) = collect(|_| ()).unwrap();
    let bad = |change| collect(change).map(|_| ()).map_err(status);
    refused(
        "an altered receipt",
        bad(|r| r.1 .1 .0 .0 .0[60] ^= 1),
        "TL_ERR_CRYPTO",
    );
    refused(
        "a result with an altered attestation token",
        bad(|r| alter_signature(&mut r.1 .1 .0 .0 .1)),
        "TL_ERR_ATTEST",
    );
    refused(
        "an altered result manifest",
        bad(|r| r.1 .1 .0 .1 .0[60] ^= 1),
        "TL_ERR_CRYPTO",
    );
    refused(
        "altered result keys",
        bad(|r| r.1 .1 .0 .1 .1[60] ^= 1),
        "TL_ERR_CRYPTO",
    );
    refused(
        "a result of an image revoked since",
        bad(|r| r.0 .1 .0 = vec![worker_image()]),
        "TL_ERR_REVOKED",
    );

    // ---- The chunks of a result file ----
    let sealed = &vm.members["graph.db"];
    assert!(sealed.len() <= MEMBER_CHUNK_BYTES + AEAD_TAG_LEN);
    let open = |ciphertext: &[u8]| {
        let opened = open_member(&parked, &members["graph.db"], "graph.db", ciphertext);
        opened.map(|_| ()).map_err(status)
    };
    open(sealed).unwrap();
    let mut altered = sealed.clone();
    altered[0] ^= 1;
    refused("an altered chunk", open(&altered), "TL_ERR_CRYPTO");
    refused(
        "a shortened chunk",
        open(&sealed[..sealed.len() - 1]),
        "TL_ERR_CRYPTO",
    );
    refused("a missing last chunk", open(&[]), "TL_ERR_CRYPTO");
    refused(
        "another file's chunk",
        open(&vm.members["kernel_telemetry.json"]),
        "TL_ERR_CRYPTO",
    );

    // ---- The workload ----
    let pin = rig
        .pins
        .iter()
        .find(|pin| pin.rel_path == CLOSED_CODE)
        .unwrap();
    let mut code = read(archive);
    code[600] ^= 1;
    let staged = stage_verified_stream(out, pin, &code[..])
        .map(|_| ())
        .map_err(String::from);
    refused(
        "another workload than the pinned one",
        staged,
        "artifact_sha256_mismatch",
    );
}
