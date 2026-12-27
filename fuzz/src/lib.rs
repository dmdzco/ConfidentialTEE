//! Fuzz and property tests for every parser of the TCB that reads bytes it cannot trust. See
//! `README.md` for how to run them and how to repeat a case.

pub mod alloc;
pub mod arena;
pub mod engine;
pub mod fixtures;
pub mod runner;
pub mod targets;

#[path = "../../crates/tl-enclave-kernel/src/json_out.rs"]
mod json_out;
#[path = "../../crates/tl-tee-core/tests/testkit/mod.rs"]
mod testkit;
