//! The exported C functions, called with damaged requests, unsound pointers and dead streams. A
//! model of every stream predicts each answer, and buffers end at pages that nobody may touch. The
//! programs and the checks are those of the fuzzer in `tee/tcb/fuzz`.
#![allow(dead_code)] // the shared modules hold more than this file uses

#[path = "../../../fuzz/src/alloc.rs"]
mod alloc;
#[path = "../../../fuzz/src/arena.rs"]
mod arena;
#[path = "../../../fuzz/src/engine.rs"]
mod engine;
#[path = "../../../fuzz/src/targets/ffi.rs"]
mod ffi;
#[path = "../../../fuzz/src/fixtures.rs"]
mod fixtures;
#[path = "../../tl-enclave-kernel/src/json_out.rs"]
mod json_out;
#[path = "../../tl-tee-core/tests/testkit/mod.rs"]
mod testkit;
#[path = "../../../fuzz/src/targets/wire.rs"]
mod wire;

use engine::Rng;

/// Also proves that the library gives back every byte: this thread has it to itself, and between the
/// two rounds nothing may be left but what was there before.
#[test]
fn seeded_programs_keep_every_promise_and_leave_no_memory_behind() {
    let _alone = ffi::alone();
    let programs = |from: u64| {
        for index in from..from + 400 {
            ffi::run(&ffi::generate(&mut Rng::for_case(1, "ffi", index)));
        }
        ffi::settle();
        alloc::live()
    };
    let first = programs(0);
    assert_eq!(first, programs(400), "bytes held after each round");
}

#[test]
fn full_tables_recover_in_full_whichever_way_a_stream_ends() {
    let _alone = ffi::alone();
    ffi::tables_fill_and_recover(2);
}

/// Finding 2 of the fuzzer, fixed. Nonces begun with a clock far ahead outlive every right clock, and
/// once filled the table for good. Now a full table drops them, so a right clock gets every place.
#[test]
fn nonces_from_the_far_future_never_block_a_right_clock() {
    let _alone = ffi::alone();
    assert!(!ffi::nonces_from_the_far_future());
}

/// FFI-03: 256 brokers that did not answer left no place for the next nonce.
#[test]
fn attempts_without_a_broker_never_fill_the_table() {
    let _alone = ffi::alone();
    ffi::dropped_nonces_take_no_place(300);
}

#[test]
fn whole_jobs_pass_and_a_nonce_serves_once() {
    let _alone = ffi::alone();
    ffi::whole_jobs(3);
}

#[test]
fn calls_that_overlap_on_one_stream_stay_harmless() {
    let _alone = ffi::alone();
    ffi::one_stream_many_threads(4);
}
