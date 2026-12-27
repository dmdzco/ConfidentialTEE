use tl_tcb_fuzz::alloc::live;
use tl_tcb_fuzz::engine::Rng;
use tl_tcb_fuzz::targets::{ffi, FFI};
use tl_tcb_fuzz::{runner, targets};

#[test]
fn ffi_survives() {
    let _alone = ffi::alone();
    runner::fuzz(&FFI);
    // Whatever half a million programs did, not one place in either table is lost.
    ffi::tables_fill_and_recover(1);
}

/// One thread has the library to itself, so every byte it leaves behind can be counted.
#[test]
fn no_call_leaves_memory_behind() {
    let _alone = ffi::alone();
    let cases = runner::iterations().div_ceil(20);
    let programs = |from: u64| {
        for index in from..from + cases {
            let input = ffi::generate(&mut Rng::for_case(runner::seed(), "ffi-leaks", index));
            ffi::run(&input);
        }
        ffi::settle();
        live()
    };
    let first = programs(0);
    let second = programs(cases);
    println!(
        "[ffi] {cases} programs left {} bytes behind",
        second - first
    );
    assert_eq!(first, second, "bytes held after each round");
}

#[test]
fn full_tables_always_recover() {
    let _alone = ffi::alone();
    ffi::tables_fill_and_recover(20);
}

#[test]
fn nonces_from_the_far_future_never_block_a_right_clock() {
    let _alone = ffi::alone();
    assert!(!ffi::nonces_from_the_far_future());
}

#[test]
fn attempts_without_a_broker_never_fill_the_table() {
    let _alone = ffi::alone();
    ffi::dropped_nonces_take_no_place(5000);
}

#[test]
fn whole_jobs_pass_and_a_nonce_serves_once() {
    let _alone = ffi::alone();
    ffi::whole_jobs(200);
}

#[test]
fn calls_that_overlap_on_one_stream_stay_harmless() {
    let _alone = ffi::alone();
    ffi::one_stream_many_threads(100);
}

#[test]
fn the_header_and_the_library_agree() {
    let header = include_str!("../../crates/tl-ffi/include/tl_ffi.h");
    let exported = [
        "tl_call",
        "tl_stream_chunk",
        "tl_stream_finish",
        "tl_stream_drop",
    ];
    let declared = header
        .lines()
        .filter(|l| l.starts_with("int32_t tl_"))
        .count();
    assert_eq!(declared, exported.len(), "an export that no target calls");
    assert!(exported
        .iter()
        .all(|f| header.contains(&format!("int32_t {f}("))));
}

/// Not a check: `FUZZ_CORPUS=folder` writes a first corpus for libFuzzer.
#[test]
fn corpus() {
    let Ok(folder) = std::env::var("FUZZ_CORPUS") else {
        return;
    };
    for target in [
        &targets::JSON,
        &targets::WIRE,
        &targets::ATTEST,
        &targets::HTTP1,
        &targets::BROKER,
        &targets::FFI,
    ] {
        let folder = std::path::Path::new(&folder).join(target.name);
        runner::write_corpus(target, &folder, 2000);
    }
}
