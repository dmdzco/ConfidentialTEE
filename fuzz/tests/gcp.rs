use tl_tcb_fuzz::{runner, targets};

#[test]
fn gcp_survives() {
    runner::fuzz(&targets::GCP);
}
