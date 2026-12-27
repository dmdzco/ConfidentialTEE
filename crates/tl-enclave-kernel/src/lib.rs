//! PID 1 of a worker VM that serves one job: it attests, opens the job's keys and inputs, runs the
//! closed code in a sandbox, seals the results, wipes and ends.

pub mod artifacts;
pub mod control;
pub mod fd_pass;
#[path = "../../tl-key-broker/src/http1.rs"]
pub mod http1;
pub mod jail;
pub mod job;
pub mod json_out;
pub mod live;
pub mod model_link;
pub mod proxy;
#[cfg(target_os = "linux")]
pub mod sandbox;
pub mod spawn;
#[path = "../../tl-key-broker/src/uds_peer.rs"]
pub mod uds_peer;

pub use http1::ensure;

#[cfg(test)]
#[path = "../build.rs"]
pub mod build;

#[cfg(test)]
#[path = "../../tl-tee-core/tests/testkit/mod.rs"]
mod testkit;
