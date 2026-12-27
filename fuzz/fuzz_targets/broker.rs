//! libFuzzer entry point for the `broker` target. See `../README.md`.
#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    tl_tcb_fuzz::runner::one(&tl_tcb_fuzz::targets::BROKER, input);
});
