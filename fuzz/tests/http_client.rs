use tl_tcb_fuzz::{runner, targets};

#[test]
fn http_client_survives() {
    runner::fuzz(&targets::HTTP_CLIENT);
}
