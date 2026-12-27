//! Tells the runner which profile it is in. `debug_assertions` cannot: they are on in release too.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(fuzz_release)");
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-cfg=fuzz_release");
    }
}
