//! Compiles the pins of the closed code, the runtime manifest and the weights into the kernel.
//! `TL_CLOSED_PINS_JSON` names a `closed-pins.json`. Without it there are no pins, and a kernel
//! without pins refuses to start. A file that is there but wrong stops the build.

use std::{env, fs, path::Path};

use tl_tee_core::crypto::{sha256, sha256_hex};
use tl_tee_core::json::Obj;
use tl_tee_core::{hex_decode_fixed, CoreResult};

pub type Pin = (String, u64, [u8; 32]);

/// The pins in the file's order, and the weights hash that it publishes. The runtime manifest is
/// this file itself, byte for byte.
pub fn pins(raw: &[u8]) -> CoreResult<(Vec<Pin>, String)> {
    let mut doc = Obj::parse_strict(raw)?;
    let mut code: Obj = doc.take("closed_code")?;
    let mut weights: Obj = doc.take("weights")?;
    let mut pins = vec![
        pin(&mut code, "closed-code.tar".into())?,
        (
            "runtime-manifest.json".into(),
            raw.len() as u64,
            sha256(raw),
        ),
    ];
    for mut file in weights.take::<Vec<Obj>>("files")? {
        let path: String = file.take("path")?;
        pins.push(pin(&mut file, format!("weights/{path}"))?);
    }
    Ok((pins, doc.take("weights_hash")?))
}

fn pin(file: &mut Obj, path: String) -> CoreResult<Pin> {
    let sha: String = file.take("sha256")?;
    Ok((path, file.take("size")?, hex_decode_fixed(&sha, true)?))
}

pub fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=TL_CLOSED_PINS_JSON");
    let mut source = String::from("&[");
    if let Some(file) = env::var_os("TL_CLOSED_PINS_JSON") {
        println!("cargo:rerun-if-changed={}", Path::new(&file).display());
        let raw = fs::read(&file).expect("TL_CLOSED_PINS_JSON cannot be read");
        let (pins, published) = pins(&raw).expect("TL_CLOSED_PINS_JSON is not a closed-pins.json");
        let mut listing = String::new();
        for (path, size, sha256) in &pins {
            source += &format!(
                "ArtifactPin {{ rel_path: {path:?}, size: {size}, sha256: {sha256:?} }},\n"
            );
            if let Some(path) = path.strip_prefix("weights/") {
                listing += &format!("{path}\0{}\n", tl_tee_core::hex_encode(sha256));
            }
        }
        let computed = format!("sha256:{}", sha256_hex(listing.as_bytes()));
        assert_eq!(computed, published, "weights_hash is not that of the files");
    }
    let out = env::var_os("OUT_DIR").expect("cargo sets OUT_DIR");
    fs::write(Path::new(&out).join("pins.rs"), source + "]").expect("OUT_DIR is writable");
}
