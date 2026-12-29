//! One job through all four crates, with real keys, tokens, sockets and processes.
//!
//! Real: the client over its C ABI; the broker's routes and state; everything that PID 1 does once it
//! has started, over TLS 1.3 to the bucket and the scheduler; the launcher's HTTP; vLLM and the box as
//! processes that are parked and then started; the model link and proxy; and `box_stub.py`.
//!
//! Stand-ins: the closed code (`e2e/closed_box_entry.py`), vLLM (`e2e/fake_vllm.py`), the cloud
//! (`common/cloud.rs`), whose certificate is from an authority of the test, and the authority behind
//! the tokens, whose dates are fixed, so the kernel's clock is too.
//!
//! Not covered: the broker's TCP server and `main.rs`; the kernel's `main.rs` with its settings and
//! profiles; and all of `sandbox.rs`, so neither program runs under its own user, namespaces, mounts
//! or system-call filter.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tl_enclave_kernel::artifacts::ArtifactHashes;
use tl_enclave_kernel::json_out;
use tl_ffi::*;
use tl_tee_core::attest::BrokerEvidence;
use tl_tee_core::crypto::{sha256, HpkeKey, AEAD_TAG_LEN};
use tl_tee_core::json::Obj;
use tl_tee_core::stream::MEMBER_CHUNK_BYTES;
use tl_tee_core::wire::{
    decode_message, encode_message, BrokerChallengeV4, Document, ReleaseReceiptV4, ReleaseRequest,
    WorkerClaim, CANCEL_ACK_V4, PARK_ACK_V4,
};

mod common;
use common::cloud::held;
use common::testkit::{broker_image, digest, text, worker_image, worker_policy, JsonOut, NOW};
use common::{
    call, is_running, open_member, outputs, run_vm, verify_ack, Bundles, Chain, Closed,
    CollectRequest, Collected, DocFields, Finished, Parked, Rig, Vm, E2E, TENANT_SEED,
};

const ANSWER: &str = "from the model";
/// How much one upload to the scheduler may have.
const PART_BYTES: usize = 16 * 1024 * 1024;

/// One file of a plain USTAR archive.
fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut head = [0; 512];
    let size = format!("{:011o}\0", data.len());
    for (at, field) in [
        (0, name.as_bytes()),
        (100, b"0000644\0"),
        (108, b"0000000\0"),
        (116, b"0000000\0"),
        (124, size.as_bytes()),
        (136, b"00000000000\0"),
        (148, b"        "),
        (156, b"0"),
        (257, b"ustar\x0000"),
    ] {
        head[at..at + field.len()].copy_from_slice(field);
    }
    let sum: u32 = head.iter().map(|b| u32::from(*b)).sum();
    head[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut entry = [&head, data].concat();
    entry.resize(entry.len().next_multiple_of(512), 0);
    entry
}

fn rig(name: &str) -> Rig {
    let entry = include_bytes!("e2e/closed_box_entry.py");
    let code = [
        tar_entry("closed_box/__init__.py", b""),
        tar_entry("closed_box/entry.py", entry),
        vec![0; 1024],
    ];
    let closed = Closed {
        code: code.concat(),
        import_paths: vec![E2E.into()],
        vllm: format!("{E2E}/fake_vllm.py"),
    };
    Rig::new(name, closed)
}

/// Exactly one full chunk, so that the results, which add to it, need a second one.
fn inputs() -> Bundles {
    vec![("b0".into(), vec![b'm'; MEMBER_CHUNK_BYTES])]
}

// ---- The tests -------------------------------------------------------------------------------

#[test]
fn two_jobs_in_a_row_run_through_all_four_crates() {
    let rig = rig("chain");
    let mut chain = Chain::default();
    for (seq, instance, job) in [(1, "111", "job-1"), (2, "222", "job-2")] {
        let parked = rig.park(job, seq, chain.prev(), &inputs());
        let vm = run_vm(&rig, instance, job, &parked).unwrap();
        check_result(&rig, &mut chain, (seq, instance), &parked, &vm);
    }
}

/// Verifies and opens a result of [`inputs`] or a longer one, as the client does.
fn check_result(
    rig: &Rig,
    chain: &mut Chain,
    (seq, instance): (u64, &str),
    parked: &Parked,
    vm: &Finished,
) {
    let (made, opened) = rig.collect(parked, vm);
    let receipt = ReleaseReceiptV4::decode_and_verify(&vm.receipt, &parked.broker_pub);
    let runtime = receipt.unwrap().worker.runtime_manifest_hash;
    let weights = rig.weights.clone();
    assert_eq!(
        made[1..],
        [worker_image(), weights, runtime, instance.into()]
    );
    let graph = &opened["graph.db"];
    let messages = graph.strip_suffix(ANSWER.as_bytes()).unwrap();
    assert!(messages.len() >= MEMBER_CHUNK_BYTES && messages.iter().all(|b| *b == b'm'));
    let state = format!(r#"{{"answer": "{ANSWER}"}}"#);
    assert_eq!(opened["graph-state.json"], state.as_bytes());
    assert_eq!(opened["box_telemetry.json"], b"{}");
    assert_eq!(opened["answers.bin"], b"");
    assert!(opened.contains_key("kernel_telemetry.json") && opened.len() == 5);
    // Every uploaded member ciphertext must be padded to a power-of-two bucket >= 64 KiB (+ AEAD tags).
    for (name, ct) in &vm.members {
        let chunks = (ct.len() / (MEMBER_CHUNK_BYTES + 16))
            + usize::from(!ct.len().is_multiple_of(MEMBER_CHUNK_BYTES + 16));
        let pt_len = ct.len() - chunks * 16;
        assert!(
            pt_len >= 64 * 1024 && pt_len.is_power_of_two(),
            "{name}: {pt_len}"
        );
    }
    chain.advance(seq, &made[0]);
}

/// The other kind of VM: it asks the scheduler for a job, and its result is so large that one file has
/// to go up in two parts.
#[test]
fn a_vm_of_the_scheduler_takes_a_job_from_its_queue_and_back() {
    let rig = rig("queue");
    let messages = vec![b'm'; PART_BYTES];
    let parked = rig.park("job-1", 1, None, &vec![("b0".into(), messages)]);
    let (far, scheduler) = rig.scheduled(&parked);
    assert_eq!(Vm::boot(&rig, "111", "job-1").drive(&far), Ok(()));

    for (name, parts) in held(&scheduler.parts).iter() {
        let sizes: Vec<_> = parts.values().map(Vec::len).collect();
        match name.as_str() {
            "graph.db" => assert!(
                sizes.len() == 3 && sizes[0] == PART_BYTES && sizes[1] == PART_BYTES,
                "{sizes:?}"
            ),
            _ => assert_eq!(sizes.len(), 1, "{name}"),
        }
    }
    let vm = Finished::new(scheduler.result());
    check_result(&rig, &mut Chain::default(), (1, "111"), &parked, &vm);
    let done = &mut slot_done(&scheduler.said("slot-done"));
    assert_eq!(done.take::<String>("outcome").unwrap(), "completed");
    let mut members: Vec<String> = done.take("members").unwrap();
    members.sort();
    assert!(vm.members.keys().eq(&members));
    let actions = ["register", "claim", "slot-done", "shutdown"];
    assert_eq!(scheduler.actions(), actions);
}

/// The one signed word that ends a job at the scheduler.
fn slot_done(said: &[String]) -> Obj {
    assert_eq!(said.len(), 1);
    let mut done = Obj::parse_strict(said[0].as_bytes()).unwrap();
    assert_eq!(done.take::<Vec<u8>>("sig_b64").unwrap().len(), 64);
    assert!(done.take::<bool>("wiped").unwrap());
    done
}

/// The failed job still frees its slot, with the kernel's signature, and leaves no result.
#[test]
fn a_vm_says_why_a_job_failed_and_uploads_no_result() {
    let rig = rig("bad");
    let spoiled = |job| {
        let mut parked = rig.park(job, 1, None, &inputs());
        parked.bundles[0].1[0] ^= 1;
        parked
    };
    let want = "job_bundle_decrypt_failed";

    let (far, _broker) = rig.single("job-b", &spoiled("job-b"));
    assert_eq!(Vm::boot(&rig, "444", "job-b").drive(&far), Err(want.into()));
    let made = outputs(&far);
    assert!(made.keys().eq(["done.json", "status.json"]));
    let mut done = Obj::parse_strict(&made["done.json"]).unwrap();
    assert_eq!(done.take::<String>("code").unwrap(), want);
    assert!(done.take::<bool>("wiped").unwrap());
    assert_eq!(done.take::<Vec<u8>>("slot_done_sig_b64").unwrap().len(), 64);

    let (far, scheduler) = rig.scheduled(&spoiled("job-1"));
    assert_eq!(Vm::boot(&rig, "555", "job-1").drive(&far), Err(want.into()));
    assert!(scheduler.result().is_empty());
    let done = &mut slot_done(&scheduler.said("slot-done"));
    assert_eq!(done.take::<String>("outcome").unwrap(), "failed");
    assert_eq!(done.take::<String>("error_code").unwrap(), want);
}

/// The box would go on for a minute. It ends with the next heartbeat, and nothing of the job is left.
#[test]
fn a_cancel_kills_the_running_box_at_once() {
    let rig = rig("stop");
    let parked = rig.park("job-1", 1, None, &vec![("b0".into(), b"wait".to_vec())]);
    let (far, scheduler) = rig.scheduled(&parked);
    let mut vm = Vm::boot(&rig, "111", "job-1");
    let pid_file = vm.job_dir.join("work/pid");
    std::thread::scope(|scope| {
        let running = scope.spawn(|| (vm.drive(&far), Instant::now()));
        let pid = loop {
            // It is there, whole, from one moment to the next.
            if let Ok(pid) = std::fs::read_to_string(&pid_file) {
                break pid.parse().unwrap();
            }
            assert!(!running.is_finished(), "it ended before it was cancelled");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(is_running(pid));
        let asked = Instant::now();
        scheduler.cancelled.store(true, Ordering::Release);
        let (ended, at) = running.join().unwrap();
        assert_eq!(ended, Err("job_cancelled".into()));
        assert!(at - asked < Duration::from_secs(20) && !is_running(pid));
    });
    assert!(scheduler.result().is_empty());
    let done = &mut slot_done(&scheduler.said("slot-done"));
    assert_eq!(done.take::<String>("outcome").unwrap(), "failed");
    assert_eq!(done.take::<String>("error_code").unwrap(), "job_cancelled");
}

/// The body of `/cancel` for the grant `grant_digest` at the broker that `parked` names.
fn cancel_body(parked: &Parked, grant_digest: &str) -> Vec<u8> {
    let job = &parked.binding;
    let at = (job.broker_boot_id.clone(), grant_digest.to_string());
    let request = (
        TENANT_SEED,
        (job.job_id.clone(), (job.tenant_id.clone(), at)),
    );
    let sig: ([u8; 32], [u8; 32]) = call(TL_OP_SIGN_CANCEL, &request).unwrap();
    let body = (job.job_id.clone(), [sig.0, sig.1].concat());
    encode_message(&body).unwrap().to_vec()
}

#[test]
fn a_real_broker_takes_the_clients_cancel_and_the_client_its_answer() {
    let rig = rig("cancel");
    let cancel = |body: Vec<u8>| rig.http("POST", "/cancel", body);
    let first = rig.park("job-1", 1, None, &inputs());
    let second = rig.park("job-2", 1, None, &inputs());

    // A signature for another grant is refused, and the job goes on.
    let wrong = cancel_body(&first, &second.grant_digest);
    assert_eq!(cancel(wrong).unwrap_err().0, 401);
    run_vm(&rig, "111", "job-1", &first).unwrap();

    // One job ran and one did not, and the signed answers say which.
    for (parked, served) in [(&first, 1), (&second, 0)] {
        let body = cancel_body(parked, &parked.grant_digest);
        let ack = cancel(body.clone()).unwrap();
        let answer = verify_ack(parked, CANCEL_ACK_V4, &ack);
        assert_eq!(answer, Ok(("cancelled".into(), (served, 1))));
        assert_eq!(cancel(body).unwrap(), ack, "a retry gets the same answer");

        // The texts end with the two counts, one digit each after its length.
        let mut tampered = ack.clone();
        let served_at = ack.len() - 64 - 1 - 4 - 1;
        assert_eq!(ack[served_at], b'0' + u8::try_from(served).unwrap());
        tampered[served_at] ^= 1;
        let bad = Err(TL_ERR_CRYPTO);
        assert_eq!(verify_ack(parked, CANCEL_ACK_V4, &tampered), bad);
        assert_eq!(verify_ack(parked, PARK_ACK_V4, &ack), bad);
    }
    let refused = refused_release(&rig, "222", "job-2");
    assert_eq!(refused, (409, "grant_not_found_or_consumed".into()));

    // The broker's real answer does not pass for another grant or another boot.
    let ack = cancel(cancel_body(&second, &second.grant_digest)).unwrap();
    let mut other = rig.park("job-3", 1, None, &inputs());
    other.binding = second.binding.clone();
    let bad = Err(TL_ERR_CRYPTO);
    assert_eq!(verify_ack(&other, CANCEL_ACK_V4, &ack), bad, "digest");
    other.grant_digest.clone_from(&second.grant_digest);
    assert!(verify_ack(&other, CANCEL_ACK_V4, &ack).is_ok());
    other.binding.broker_boot_id = "0b".repeat(32);
    assert_eq!(verify_ack(&other, CANCEL_ACK_V4, &ack), bad, "boot");
}

/// The relay keeps every request it carried. A broker that started again has the job id free.
#[test]
fn an_old_cancel_does_nothing_to_the_same_job_parked_again() {
    let old = rig("cancel-old");
    let replayed = old.park("job-1", 1, None, &inputs());
    let replayed = cancel_body(&replayed, &replayed.grant_digest);
    let new = rig("cancel-new");
    let parked = new.park("job-1", 1, None, &inputs());
    let refused = new.http("POST", "/cancel", replayed);
    assert_eq!(refused.unwrap_err().0, 401);
    run_vm(&new, "111", "job-1", &parked).unwrap();
}

#[test]
fn a_vm_that_already_got_keys_gets_no_second_job() {
    let rig = rig("burned");
    let first = rig.park("job-1", 1, None, &inputs());
    run_vm(&rig, "111", "job-1", &first).unwrap();
    let second = rig.park("job-2", 1, None, &inputs());
    // The same machine started again: new keys and a new, genuine token, but the same instance.
    let refused = refused_release(&rig, "111", "job-2");
    assert_eq!(refused, (409, "instance_id_already_burned".into()));
    // The grant is untouched, and another machine can still have it.
    run_vm(&rig, "222", "job-2", &second).unwrap();
}

/// Attests a fresh worker key for `job` and returns the broker's refusal.
fn refused_release(rig: &Rig, instance: &str, job: &str) -> (u16, String) {
    let evidence: BrokerEvidence = decode_message(&rig.attest(&[0xab; 32])).unwrap();
    let challenge = BrokerChallengeV4::open_self_signed(&evidence.challenge, |c| &c.sign_pub);
    let challenge = challenge.unwrap();
    let hashes = ArtifactHashes::of(&rig.pins).unwrap();
    let worker = WorkerClaim {
        x25519_pub: HpkeKey::generate().unwrap().public(),
        ed25519_pub: [4; 32],
        weights_hash: hashes.weights,
        runtime_manifest_hash: hashes.runtime_manifest,
    };
    let nonces = worker.eat_nonces(&sha256(&evidence.challenge), &challenge.broker_boot_id, job);
    let request = ReleaseRequest {
        job_id: job.into(),
        challenge_id: challenge.challenge_id,
        worker,
        worker_jwt: rig.world.worker_jwt(instance, NOW, &nonces.unwrap()),
    };
    let request = encode_message(&request).unwrap().to_vec();
    rig.http("POST", "/release", request)
        .expect_err("a refusal")
}

#[test]
fn the_client_refuses_tampered_and_revoked_results() {
    let rig = rig("refuse");
    let parked = rig.park("job-1", 1, None, &inputs());
    let vm = run_vm(&rig, "111", "job-1", &parked).unwrap();
    let request = rig.collect_request(&parked, &vm);
    let collect = |request: &CollectRequest| call::<Collected>(TL_OP_VERIFY_RESULT, request);
    let (_, members) = collect(&request).unwrap();

    // A changed, shortened, reordered or swapped file never finishes.
    let member = |name: &str| vm.members[name].clone();
    let graph = member("graph.db");
    let split = MEMBER_CHUNK_BYTES + AEAD_TAG_LEN;
    let mut changed = graph.clone();
    *changed.last_mut().unwrap() ^= 1;
    let mut early = graph.clone();
    early[0] ^= 1;
    for bad in [
        changed,
        early,
        graph[..graph.len().min(split) - 1].to_vec(),
        [&graph[1..], &graph[..1]].concat(),
        member("graph-state.json"),
        vec![],
    ] {
        assert!(open_member(&parked, &members["graph.db"], "graph.db", &bad).is_err());
    }

    // One flipped bit in any signed or sealed document.
    let flips: [fn(&mut DocFields); 3] = [
        |docs| docs.0 .0[60] ^= 1,
        |docs| docs.1 .0[60] ^= 1,
        |docs| docs.1 .1[60] ^= 1,
    ];
    for (i, flip) in flips.into_iter().enumerate() {
        let mut request = request.clone();
        flip(&mut request.1 .1 .0);
        assert_eq!(collect(&request).err(), Some(TL_ERR_CRYPTO), "{i}");
    }

    // Another policy that is just as well signed, logged and in time, of the same version or a later one.
    for version in [5, 6] {
        let zones = text(&["us-", "eu-"]);
        let policy = worker_policy(version).val("allowed_zone_prefixes", zones);
        let published = rig.world.publish_policy(&policy);
        let mut request = request.clone();
        let docs = &mut request.0 .0 .1;
        (docs.policy, docs.policy_rekor) = (published.envelope, published.rekor);
        assert!(docs.verify(&rig.world.roots_sha256, NOW).is_ok());
        assert_eq!(collect(&request).err(), Some(TL_ERR_TRUST), "{version}");
    }

    // Revoked since: said apart from every other failure, with or without the prefix.
    let bare = rig.weights.strip_prefix("sha256:").unwrap().to_string();
    let revoked = Some(TL_ERR_REVOKED);
    for (images, weights, want) in [
        (vec![worker_image()], vec![], revoked),
        (vec![], vec![rig.weights.clone()], revoked),
        (vec![], vec![bare], revoked),
        // The broker had the keys as well.
        (vec![broker_image()], vec![], revoked),
        (vec![digest("ee")], vec![digest("ee")], None),
    ] {
        let mut request = request.clone();
        request.0 .1 = (images, weights);
        assert_eq!(collect(&request).err(), want, "{:?}", request.0 .1);
    }
}
