use tl_tcb_fuzz::{runner, targets};

#[test]
fn http1_survives() {
    runner::fuzz(&targets::HTTP1);
}
