//! libFuzzer entry point for the `http1` target. See `../README.md`.
#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    tl_tcb_fuzz::runner::one(&tl_tcb_fuzz::targets::HTTP1, input);
});
