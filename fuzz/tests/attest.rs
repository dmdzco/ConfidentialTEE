use tl_tcb_fuzz::{runner, targets};

#[test]
fn attest_survives() {
    runner::fuzz(&targets::ATTEST);
}
