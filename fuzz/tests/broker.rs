use tl_tcb_fuzz::{runner, targets};

/// Beyond the five parsers: what the broker does with a request once it is read. Every case starts a
/// broker with keys of its own, so there are fewer.
#[test]
fn broker_survives() {
    runner::fuzz_cases(&targets::BROKER, runner::iterations().div_ceil(2));
}
