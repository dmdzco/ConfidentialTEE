use tl_tcb_fuzz::{runner, targets};

#[test]
fn json_survives() {
    runner::fuzz(&targets::JSON);
}

/// The kernel's limits are repeated in the target. This fails when the kernel changes its own.
#[test]
fn the_vllm_limits_are_the_kernels() {
    let kernel = include_str!("../../crates/tl-enclave-kernel/src/proxy.rs");
    let want = "pub const PROFILE_VLLM: JsonProfile = JsonProfile {
    max_bytes: MAX_BODY_BYTES,
    allow_floats: true,
    ..PROFILE_STRICT
};";
    assert!(kernel.contains(want));
    assert!(kernel.contains("const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;"));
    assert_eq!(targets::json::PROFILE_VLLM.max_bytes, 8 * 1024 * 1024);
}
