//! One module per parser. Each makes cases, runs them, and knows what must hold.

pub mod attest;
pub mod broker;
pub mod ffi;
pub mod gcp;
pub mod http1;
pub mod http_client;
pub mod json;
pub mod wire;

use crate::runner::Target;

macro_rules! targets {
    ($($name:ident $module:ident $frees_all:literal;)*) => {
        $(pub static $name: Target = Target {
            name: stringify!($module),
            generate: $module::generate,
            run: $module::run,
            frees_all: $frees_all,
            reaches: $module::REACHES,
        };)*
    };
}

targets! {
    JSON json true;
    WIRE wire true;
    ATTEST attest true;
    HTTP1 http1 true;
    BROKER broker true;
    HTTP_CLIENT http_client true;
    GCP gcp true;
    // Its tables outlive a case. `tests/ffi.rs` checks for leaks with the library to itself.
    FFI ffi false;
}
