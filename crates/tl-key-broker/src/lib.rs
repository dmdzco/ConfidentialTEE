//! In-memory key broker for single-tenant, single-job worker VMs.
//!
//! Parked keys live only in RAM. Every challenge carries its own X25519 key, signed by an Ed25519
//! key that the boot token attests. A VM gets keys once: its `instance_id` is burned on release, for
//! 48 hours, which is twice the longest grant's life. The list is in RAM, so it ends with this boot;
//! so does every grant, and a later boot has another identity that no earlier grant is bound to.

pub mod http;
pub mod http1;
pub mod state;

#[cfg(test)]
#[path = "../../tl-enclave-kernel/src/json_out.rs"]
mod json_out;
#[cfg(test)]
#[path = "../../tl-tee-core/tests/testkit/mod.rs"]
mod testkit;
