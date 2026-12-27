//! The closed code, runtime manifest and weights, pinned at compile time. Each file is hashed while
//! it is written, the finished set must match the pins exactly, and a snapshot of every file's
//! metadata shows later that nothing changed.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use ring::digest::{Context, SHA256};
use tl_tee_core::crypto::{ct_eq, sha256_hex};
use tl_tee_core::hex_encode;

use crate::ensure;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactPin {
    pub rel_path: &'static str,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

/// Every file's metadata, by its path under the artifacts folder.
pub type ArtifactSnapshot = BTreeMap<String, FileStat>;

/// Made by `build.rs` from the `closed-pins.json` that `TL_CLOSED_PINS_JSON` names, in the order of
/// that file. Empty without one.
pub const COMPILED_PINS: &[ArtifactPin] = include!(concat!(env!("OUT_DIR"), "/pins.rs"));
/// That same file, byte for byte, which [`RUNTIME_MANIFEST`] is. Empty without one.
pub const COMPILED_MANIFEST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/manifest.bin"));

pub const CLOSED_CODE: &str = "closed-code.tar";
pub const RUNTIME_MANIFEST: &str = "runtime-manifest.json";
pub const WEIGHTS_DIR: &str = "weights";

/// What a worker attests about its artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactHashes {
    pub weights: String,
    pub runtime_manifest: String,
}

impl ArtifactHashes {
    /// Only the pins decide. An image without a pin for either has nothing it could attest to.
    pub fn of(pins: &[ArtifactPin]) -> Result<Self, &'static str> {
        let manifest = pins.iter().find(|p| p.rel_path == RUNTIME_MANIFEST);
        Ok(Self {
            weights: pinned_weights_hash(pins).ok_or("weights_not_pinned")?,
            runtime_manifest: hex_encode(&manifest.ok_or("runtime_manifest_not_pinned")?.sha256),
        })
    }
}

/// The same digest as `directory_digest_sha256` in Python: every file's path and hash, in order.
fn pinned_weights_hash(pins: &[ArtifactPin]) -> Option<String> {
    let mut listing = String::new();
    for pin in pins {
        if let Some(path) = pin.rel_path.strip_prefix("weights/") {
            listing += &format!("{path}\0{}\n", hex_encode(&pin.sha256));
        }
    }
    (!listing.is_empty()).then(|| format!("sha256:{}", sha256_hex(listing.as_bytes())))
}

pub fn validate_rel_path(rel: &str) -> Result<PathBuf, &'static str> {
    let text_ok = (1..=255).contains(&rel.len()) && !rel.contains(['\0', '\\']);
    ensure(text_ok, "invalid_artifact_relpath")?;
    let path = Path::new(rel);
    let mut parts = path.components();
    let plain = parts.all(|c| matches!(c, Component::Normal(_)));
    ensure(plain, "disallowed_path_component")?;
    Ok(path.to_path_buf())
}

/// Copies one pinned file in. It gets its real name only once its size and hash are right. The
/// folder must have been empty at first, so that nothing in it leads elsewhere.
pub fn stage_verified_stream<R: Read>(
    staging_dir: &Path,
    pin: &ArtifactPin,
    reader: R,
) -> Result<PathBuf, &'static str> {
    let final_path = staging_dir.join(validate_rel_path(pin.rel_path)?);
    let parent = final_path.parent().ok_or("missing_parent")?;
    fs::create_dir_all(parent).map_err(|_| "mkdir_failed")?;
    let name = final_path.file_name().and_then(|n| n.to_str());
    let partial = parent.join(format!(".{}.partial", name.ok_or("bad_filename")?));
    let staged = copy_verified(&partial, pin, reader)
        .and_then(|()| fs::rename(&partial, &final_path).map_err(|_| "rename_failed"));
    if staged.is_err() {
        let _ = fs::remove_file(&partial);
    }
    staged.map(|()| final_path)
}

fn copy_verified(
    partial: &Path,
    pin: &ArtifactPin,
    mut reader: impl Read,
) -> Result<(), &'static str> {
    let mut options = OpenOptions::new();
    let options = options.write(true).create_new(true).mode(0o600);
    let options = options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(partial).map_err(|_| "open_partial_failed")?;
    let mut hash = Context::new(&SHA256);
    let mut buf = [0; 64 * 1024];
    let mut left = pin.size;
    loop {
        let n = reader.read(&mut buf).map_err(|_| "stream_read_failed")?;
        if n == 0 {
            break;
        }
        let after = left.checked_sub(n as u64);
        left = after.ok_or("artifact_size_exceeded")?;
        hash.update(&buf[..n]);
        let written = file.write_all(&buf[..n]);
        written.map_err(|_| "artifact_write_failed")?;
    }
    ensure(left == 0, "artifact_size_short")?;
    let genuine = ct_eq(hash.finish(), pin.sha256);
    ensure(genuine, "artifact_sha256_mismatch")?;
    let read_only = file.set_permissions(fs::Permissions::from_mode(0o444));
    read_only.map_err(|_| "chmod_file")?;
    file.sync_all().map_err(|_| "fsync_failed")
}

/// The files must be exactly the pinned ones. Nobody can add to the folders after this.
pub fn finalize_and_snapshot(
    staging_dir: &Path,
    pins: &[ArtifactPin],
) -> Result<ArtifactSnapshot, &'static str> {
    ensure(!pins.is_empty(), "empty_artifact_pins")?;
    let expected: HashSet<&str> = pins.iter().map(|p| p.rel_path).collect();
    let mut found = BTreeMap::new();
    walk_exact(staging_dir, staging_dir, &mut found)?;
    let exact = found.len() == expected.len() && expected.iter().all(|k| found.contains_key(*k));
    ensure(exact, "artifact_file_set_mismatch")?;
    let mut sizes = pins.iter().map(|p| (found.get(p.rel_path), p.size));
    let sizes_ok = sizes.all(|(file, size)| file.is_some_and(|f| f.size == size));
    ensure(sizes_ok, "artifact_stat_size_mismatch")?;
    lock_dirs_ro(staging_dir)?;
    Ok(found)
}

pub fn verify_snapshot_unchanged(
    staging_dir: &Path,
    snap: &ArtifactSnapshot,
) -> Result<(), &'static str> {
    let mut current = BTreeMap::new();
    walk_exact(staging_dir, staging_dir, &mut current)?;
    ensure(current == *snap, "artifact_snapshot_changed")
}

fn walk_exact(root: &Path, dir: &Path, out: &mut ArtifactSnapshot) -> Result<(), &'static str> {
    for entry in fs::read_dir(dir).map_err(|_| "readdir_failed")? {
        let path = entry.map_err(|_| "dirent_failed")?.path();
        let m = fs::symlink_metadata(&path).map_err(|_| "lstat_failed")?;
        ensure(!m.is_symlink(), "artifact_symlink_forbidden")?;
        if m.is_dir() {
            walk_exact(root, &path, out)?;
            continue;
        }
        ensure(m.is_file(), "artifact_special_file_forbidden")?;
        let rel = path.strip_prefix(root).ok().and_then(Path::to_str);
        let stat = FileStat {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            nlink: m.nlink(),
            size: m.size(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        };
        out.insert(rel.ok_or("utf8")?.into(), stat);
    }
    Ok(())
}

fn lock_dirs_ro(dir: &Path) -> Result<(), &'static str> {
    for entry in fs::read_dir(dir).map_err(|_| "readdir_failed")? {
        let entry = entry.map_err(|_| "dirent_failed")?;
        if entry.file_type().map_err(|_| "lstat_failed")?.is_dir() {
            lock_dirs_ro(&entry.path())?;
        }
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).map_err(|_| "chmod_dir")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build;
    use tl_tee_core::crypto::sha256;

    fn pin(rel_path: &'static str, sha256: [u8; 32]) -> ArtifactPin {
        ArtifactPin {
            rel_path,
            size: 1,
            sha256,
        }
    }

    /// The repository's own pins, as `build.rs` reads them.
    fn repository_pins(raw: &[u8]) -> (Vec<ArtifactPin>, String) {
        let (pins, published) = build::pins(raw).unwrap();
        let pins = pins.into_iter().map(|(path, size, sha256)| ArtifactPin {
            rel_path: path.leak(),
            size,
            sha256,
        });
        (pins.collect(), published)
    }

    #[test]
    fn the_build_script_pins_every_file_and_the_published_hashes() {
        let raw = include_bytes!("../tests/closed-pins.example.json");
        let (pins, published) = repository_pins(raw);
        let hashes = ArtifactHashes::of(&pins).unwrap();
        assert_eq!(hashes.weights, published);
        assert_eq!(hashes.runtime_manifest, sha256_hex(raw));
        assert_eq!(pins[0].rel_path, CLOSED_CODE);
        assert_eq!(pins[1].size, raw.len() as u64);
        for pin in &pins {
            validate_rel_path(pin.rel_path).unwrap();
        }
        assert!(build::pins(b"{}").is_err());
        // Empty in an ordinary build. With `TL_CLOSED_PINS_JSON` set, this checks the real ones.
        let raw = option_env!("TL_CLOSED_PINS_JSON").map(|file| fs::read(file).unwrap());
        assert_eq!(COMPILED_MANIFEST, raw.as_deref().unwrap_or_default());
        let expected = raw.map_or(vec![], |raw| repository_pins(&raw).0);
        assert_eq!(COMPILED_PINS, expected);
    }

    #[test]
    fn hashes_come_from_pins_and_an_image_without_them_does_not_start() {
        let pins = [pin("weights/a", [1; 32]), pin(RUNTIME_MANIFEST, [2; 32])];
        let hashes = ArtifactHashes::of(&pins).unwrap();
        assert_eq!(hashes.runtime_manifest, "02".repeat(32));
        assert_eq!(Some(hashes.weights), pinned_weights_hash(&pins));
        let refused = |pins: &[ArtifactPin]| ArtifactHashes::of(pins).unwrap_err();
        assert_eq!(refused(&pins[..1]), "runtime_manifest_not_pinned");
        assert_eq!(refused(&pins[1..]), "weights_not_pinned");
        assert_eq!(refused(&[]), "weights_not_pinned");
    }

    #[test]
    fn rejects_empty_pins_tamper_and_verifies_full_stat_snapshot() {
        let dir = std::env::temp_dir().join(format!("tl-art-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            finalize_and_snapshot(&dir, &[]).err(),
            Some("empty_artifact_pins")
        );

        let data = b"hello-weights-shard";
        let pin = ArtifactPin {
            rel_path: "base/shard-0.safetensors",
            size: data.len() as u64,
            sha256: sha256(data),
        };
        assert_eq!(
            stage_verified_stream(&dir, &pin, &b"wrong-weights-shard"[..]).err(),
            Some("artifact_sha256_mismatch")
        );
        assert_eq!(
            stage_verified_stream(&dir, &pin, &b"hello-weights-shard-EXTRA"[..]).err(),
            Some("artifact_size_exceeded")
        );
        std::os::unix::fs::symlink("base", dir.join("link")).unwrap();
        assert_eq!(
            finalize_and_snapshot(&dir, &[pin]).err(),
            Some("artifact_symlink_forbidden")
        );
        fs::remove_file(dir.join("link")).unwrap();
        stage_verified_stream(&dir, &pin, &data[..]).unwrap();
        let snap = finalize_and_snapshot(&dir, &[pin]).unwrap();
        verify_snapshot_unchanged(&dir, &snap).unwrap();

        let _ = fs::set_permissions(dir.join("base"), fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&dir);
    }
}
