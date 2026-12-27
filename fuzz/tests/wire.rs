use tl_tcb_fuzz::{runner, targets};

#[test]
fn wire_survives() {
    runner::fuzz(&targets::WIRE);
}
