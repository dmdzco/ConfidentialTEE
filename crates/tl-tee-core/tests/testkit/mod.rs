//! A complete test world with real keys: a root and a leaf certificate authority, threshold-signed
//! releases, a Rekor log, and Confidential Space tokens. Every crate's tests include this file by
//! path, so they all check the same documents. Nothing here is mocked: production code verifies
//! real signatures over everything this file makes.
#![allow(dead_code)] // each crate uses its own part of the kit

use std::collections::BTreeMap;
use std::io::Read;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tl_tee_core::attest::AttestationRole;
use tl_tee_core::crypto::{ed25519_from_seed, ed25519_sign, sha256, sha256_hex, sha256_parts};
use tl_tee_core::json::{JsonProfile, JsonValue, Obj, PROFILE_STRICT};
use tl_tee_core::trust::{TrustDocs, VerifiedTrustBundle};
use tl_tee_core::wire::{signing_input, BROKER_AUDIENCE_V4, WORKER_AUDIENCE_V4};
use tl_tee_core::wire::{BrokerChallengeV4, JobBinding, KeyBundle, ParkGrantV4};
use tl_tee_core::{b64_decode, hex_encode};

// The kernel owns this file. Every other crate's tests include it by path at their root.
pub use crate::json_out::JsonOut;

pub const NOW: i64 = 1_800_000_000;
pub const INSTANCE: &str = "1234567890";
pub const PROJECT: &str = "example-project";
pub const WORKER_ACCOUNT: &str = "w@example.iam.gserviceaccount.com";
pub const BROKER_ACCOUNT: &str = "b@example.iam.gserviceaccount.com";
pub const REKOR_ORIGIN: &str = "rekor.sigstore.dev - 1193050959916656506";

/// Claims of a Confidential Space 261100 worker on one H100 whose TDX TCB is `UpToDate`, with the
/// values a live probe reported. Identity, time and nonces are filled in per token.
pub const CS_261100_CLAIMS: &str = include_str!("cs_261100_h100_uptodate.json");

/// Ends an answer the way a stand-in server must on macOS, which has two quirks. A timeout cannot be
/// set on a socket whose peer is gone, so the caller should leave first. But about one in 10,000
/// readers is never woken by a peer that only stops writing, so this does not wait for long: the
/// full close that follows always wakes it. Real servers just close, and Linux has neither quirk.
pub fn end_answer(mut sock: UnixStream) {
    // Each step fails only if the caller has already left.
    let _ = sock.shutdown(Shutdown::Write);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = sock.read_to_end(&mut Vec::new());
}

/// Production code only ever reads Base64, so its encoder lives here.
pub fn b64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(group);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(bits >> (18 - 6 * i)) as usize & 63]));
        }
        out.push_str(&"=="[..3 - chunk.len()]);
    }
    out
}

/// What only tests write into JSON: documents that the release tooling makes in production.
pub trait ObjExt {
    fn b64(self, k: &str, v: &[u8]) -> Obj;
    fn obj(self, k: &str, v: Obj) -> Obj;
    fn objs(self, k: &str, v: Vec<Obj>) -> Obj;
}

impl ObjExt for Obj {
    fn b64(self, k: &str, v: &[u8]) -> Obj {
        self.s(k, &b64_encode(v))
    }

    fn obj(self, k: &str, v: Obj) -> Obj {
        self.val(k, JsonValue::Object(v.0))
    }

    fn objs(self, k: &str, v: Vec<Obj>) -> Obj {
        let items = v.into_iter().map(|o| JsonValue::Object(o.0));
        self.val(k, JsonValue::Array(items.collect()))
    }
}

fn b64url_encode(bytes: &[u8]) -> String {
    let standard = b64_encode(bytes);
    let url = standard.trim_end_matches('=');
    url.replace('+', "-").replace('/', "_")
}

pub fn digest(byte: &str) -> String {
    format!("sha256:{}", byte.repeat(32))
}

pub fn worker_image() -> String {
    digest("a2")
}

pub fn other_worker_image() -> String {
    digest("a9")
}

pub fn broker_image() -> String {
    digest("b1")
}

pub fn weights() -> String {
    digest("c3")
}

pub fn text(items: &[impl AsRef<str>]) -> JsonValue {
    let items = items.iter().map(|s| JsonValue::str(s.as_ref()));
    JsonValue::Array(items.collect())
}

/// Replaces the value at a dotted path, creating nothing but the last key.
pub fn set(obj: &mut Obj, path: &str, value: JsonValue) {
    let (parents, last) = path.rsplit_once('.').unwrap_or(("", path));
    let mut map = &mut obj.0;
    for key in parents.split('.').filter(|k| !k.is_empty()) {
        let Some(JsonValue::Object(child)) = map.get_mut(key) else {
            panic!("no object at {key} in {path}");
        };
        map = child;
    }
    map.insert(last.into(), value);
}

pub mod pki {
    use super::*;

    fn rsa_key(pkcs8_b64: &str) -> KeyPair {
        let der = PrivatePkcs8KeyDer::from(b64_decode(pkcs8_b64).unwrap());
        KeyPair::from_der_and_sign_algo(&der.into(), &rcgen::PKCS_RSA_SHA256).unwrap()
    }

    fn ca(name: &str, is_ca: IsCa, until: i32) -> CertificateParams {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = is_ca;
        p.distinguished_name.push(DnType::CommonName, name);
        p.not_before = rcgen::date_time_ymd(2025, 1, 1);
        p.not_after = rcgen::date_time_ymd(until, 1, 1);
        p
    }

    fn leaf() -> CertificateParams {
        let name = "confidentialcomputing.googleapis.com".to_string();
        let mut p = CertificateParams::new(vec![name]).unwrap();
        p.not_before = rcgen::date_time_ymd(2026, 1, 1);
        p.not_after = rcgen::date_time_ymd(2028, 1, 1);
        p
    }

    fn root() -> (rcgen::Certificate, KeyPair) {
        let kp = rsa_key(ROOT_KEY);
        let any_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (
            ca("Test CS Root", any_ca, 2035).self_signed(&kp).unwrap(),
            kp,
        )
    }

    pub fn root_der() -> Vec<u8> {
        root().0.der().to_vec()
    }

    pub fn leaf_der() -> Vec<u8> {
        let (root, root_kp) = root();
        let cert = leaf().signed_by(&rsa_key(LEAF_KEY), &root, &root_kp);
        cert.unwrap().der().to_vec()
    }

    /// Issues root -> intermediate -> leaf; returns the leaf and the intermediate.
    pub fn issue_through_intermediate(is_ca: bool, until: i32) -> (Vec<u8>, Vec<u8>) {
        let (root, root_kp) = root();
        let inter_kp = rsa_key(INTERMEDIATE_KEY);
        let kind = match is_ca {
            true => IsCa::Ca(BasicConstraints::Unconstrained),
            false => IsCa::ExplicitNoCa,
        };
        let inter = ca("Test CS Intermediate", kind, until);
        let inter = inter.signed_by(&inter_kp, &root, &root_kp).unwrap();
        let leaf = leaf().signed_by(&rsa_key(LEAF_KEY), &inter, &inter_kp);
        (leaf.unwrap().der().to_vec(), inter.der().to_vec())
    }

    /// Issues root -> intermediate (with an optional EKU OID) -> leaf.
    pub fn issue_through_intermediate_with_eku(eku_oid: Option<&[u64]>) -> (Vec<u8>, Vec<u8>) {
        let (root, root_kp) = root();
        let inter_kp = rsa_key(INTERMEDIATE_KEY);
        let mut inter = ca(
            "Test CS Intermediate",
            IsCa::Ca(BasicConstraints::Unconstrained),
            2030,
        );
        if let Some(oid) = eku_oid {
            inter.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(oid.to_vec())];
        }
        let inter = inter.signed_by(&inter_kp, &root, &root_kp).unwrap();
        let leaf = leaf().signed_by(&rsa_key(LEAF_KEY), &inter, &inter_kp);
        (leaf.unwrap().der().to_vec(), inter.der().to_vec())
    }

    /// Signs `claims` with the leaf key under the given certificate chain, leaf first.
    pub fn sign_jwt(x5c: &[&[u8]], claims: &Obj) -> String {
        let x5c: Vec<String> = x5c.iter().map(|der| b64_encode(der)).collect();
        let header = Obj::default().s("alg", "RS256").val("x5c", text(&x5c));
        let [h, p] = [&header, claims].map(|o| b64url_encode(&o.encode()));
        let signed = format!("{h}.{p}");
        let key = RsaKeyPair::from_pkcs8(&b64_decode(LEAF_KEY).unwrap()).unwrap();
        let mut sig = vec![0u8; key.public().modulus_len()];
        let rng = SystemRandom::new();
        key.sign(&RSA_PKCS1_SHA256, &rng, signed.as_bytes(), &mut sig)
            .unwrap();
        format!("{signed}.{}", b64url_encode(&sig))
    }

    // Throwaway RSA keys made for these tests; `ring` cannot generate RSA keys.
    const ROOT_KEY: &str = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCxpfbPWK/iwfTuVB2Pl/gtTvIcgbMRH8ecxny/O37t8mcUa/kkBLplHbwNio+ZhdPfOYY+1x0nypVlaTc++CfD9NuIE8BGcT0S9I8dXoTlPufPOdJtuGwqTgYzwOhxzrF7rnvLwNBXKKEUZuuMlTTMUD0lnBTlnDL38sizY31iVh2U9ACkIfI7CcOA4i4yqFeRaaM+GIh2M4t+1h7g2ucCRhGtJLl0Q4uHJ/Rjsw0tV86Q0r7D/OW1uDDifpnEOzYSp8x2GYHzZjp2NdJfw6IaiACnC6qF+Upbo4gTZh4NPlvpUiRTbX1l6RIQJJYuTQgDwNvkW6R9qeIKa2HxiH+lAgMBAAECggEAG4lxGl9yNilgDOBzi5pgMS/DVllhdzZQpBPdauwvRvWT9mWtQyDLftiO2Z+AlmjY+Ilrboq8PXqI0WUvl95yFY07SVrca17qu2k21PPdkEaBuszI+lKDy8P38KZGsbt7JgOcM2+CK/yDiYzRluNbAY+vhsissZHWkbor06jImwkho6cygNxUIxA4mF4EPwCuS/AI8jfSHMXdRrao9Yp8kURok4sDoAE+8ynl/EWEe/wVP1OPXsue+drk9DyCj5OJkannNcw41YbWOWxbotcpwo9B80G2g8pTUXlYYhjWsogYXylZumasAIY70cjr9CP4KOWxeb/AugsOH3ri7Fs0kQKBgQDW7gnDwqFQDrAoZaYK4TfpbgLb8jKKsODTeSDgZUde3nZGp1qLgofIBzLcxP/Pd4EkfT+nZvvZyTDN855jd9fKV3ySo7YFBs+3d4HSWUsfIs65yQFzEnT0eC+Fpnw1lqpWnEKjG9bef1utfuJKVOg1ZAy1TbZt1ixv/y5YVbHsdQKBgQDTmC7130ugHal6vB1o+gKBvakyJobFcLPIEP/JmA9WH8r72uQP16rX0c+HKcjwJRHFc8LnOPF0HR4ct2lha20JiNHu2mw93H/wVlcWHUTn5oSdb2Oc5l0KLIqfrLILgcqGOueaeUfmBCZnknGPIAzV+pJ3yL5QMXi3X9c50p6gcQKBgAXoCrqneZlinfKuQG7iG5A9prR2pm7rR3JoTL/96IUx5dwxMyrMToDvubUZcNI5vYHMM1idWuR0Q/QU8tBW9cYou1KoTxM6SbEIBrhKHedgJIA0huarpi0ltGCe36D1X/77UlV7KV957oIJD5ztUmhNNJAy74V7MkNtps9ko3wVAoGAGJ/uXyjkeTbagXEhDxWBcy3qYe6/4nxyP8dSrVhn+ILssZDQ19Mmi8VcHIPNYb0+qzcEqLokx3mYBomF1xOUdfaZT+3ViQF/Vi4GJomzejWGm3faJOleTI/QdjK36cTqF+MFDyIsLuWuvoD5fEmjlMd7gjs3gsevH9AkkRMk6NECgYBliQfUlsEP5/NDmLXvQN+MD9RdX9AOHJwUhJ4FOvYfudxxpCbZ6avF8V+SFoyICC5LWs7UuYeV3AzdX0NNFyU2jPk810R/po2ESZo2HwWQ1uiFNdkCgQJtXt49Uh6q4yFTTXiehV/uMHO97G/O0aNS96DcAE9mACXWJeaKfYqSNw==";
    const LEAF_KEY: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCgm/oyQEsisnfR5hjJrEKnYudzDypH4pKwmyCDuNIvuSd3q5KO2AkA92EXYFUwlrtEVfctk+972GcCukAmWtw/d/c44hMwMsV7557aRsmPvukU6LwxTEC9Kka/UNnalBqIPiRMX2M4uAnGabHBn6x3ELbOKv6Lr5M1555xuGym45UPs5JPPwvHkV93E7tq+9nIwHxd8+zU4+SdeV6yIoq0udG1I1WtTuFM3LlC9VeobO9Wou61h+/nAv98n6Xak1xNRU3oxU0m2LkhdxrNcIxQ6leYcsNwbvZ/wqi3TUvRqR8FWJ3baaaVqvKuq16dcVpvJYSOnwuXLTcIhJRwDzytAgMBAAECggEAOC53tc5RuiBt04nGz/0nD8CEL/Z1FtJF9+s703f6ZmFBUhY9XSRq+eCPIQs8oZOIjF356gKeula3qfeW6xPLiZQgcdB7X9fSxwX9xmMOrO7eP8ct1ZzT5Jf+SXwxyMkYAuKh9elEHxoZqUNdv9poDPpWyAW4JwrS1v9fqG4X68SQicAz5Nu9UPGkPgFsbPmSAj+1JXKuBU458+nCY5xnbXVsLCF6AMV2P92NVmXN2cWXMxCQjv3gcg7Zrp92CtVsPE0DlA8U0pK4CWX/ZtUgo2PzivXsXJpxtpfk2BL7T9IV955GMScUeNRhPC6HUbPfMn1KjQfsT86NLlATt2ssrQKBgQDMBSvjR0iGlI1tXgH9C8nfbfL+ox7ULDkJsdSGOy9Jnk/RQyOPaBJeoahNG7YeY/C+5DaQBDjVau3CVlku9u+QJ3CnvYHkwvqFxhv7p/gonozdV8uHVO+A5jnV9u6Vxta6RBW0NbZfwQLPmFuaNMFC5cgm+Pp9uW+RtSwkLa6EkwKBgQDJh2lqEzwCePcLwIrSKo4D6mDHBvsorBqh5qfS4Ij6mpvgg1s34+82mLb17jGnOJZl7ck/r+48wakI9ifcHQhA7wsWvb4fINan+2vRfnbSIY7brFGdbolnzuqYZNN6gLpo2GV56DIi4reuOyGexinVg56XNoplx7uDWKtOr6tBvwKBgQCM+LXOoZ63f0YJ3/83vkGLJQnWcRgIO1ZeIIZdCeAu2jkEu4OCv8KRqNoGDbPVY/EhtccN1B0BOpV2xvtwvCfkT5xEC2oJi8BXVwBW70VFq+hhuRxlMocbZflooutQisgshIcKsmKF33P1xazl7LXtZ6DZbQiIfu1cnPcXOIlyCQKBgGshoAkytmj+Ex5dOa7lzl8Ifm/vJx8E9pdwfXCdylOmUwzz5077zZOxdTmhaSXi8Bi5Yo2HodcMgCZybNgXWubh7HwnW+VCWLot7rAMUW/9ROtEXJKbS1Iy7gUbPEzYF8BaoP9ATz66VTi62HGGGIEXmfv6k3HtzqHRRifrPNgTAoGBAMm+IlO4buAAN2ChOD42xFpDC319jP74vKA2qZbXGNPhxGeeryi8Qcl8Ea+OjY9mf28hlPF53XkWAW6P1XxmSkpOkZ/ZCKSYiIQyeGfDlIfMX2F94cH+PL/hcGngqcGBt+zHtdnjJXMs1PfyxAixfsgwqijDKjD6bA5dYqvbqsvl";
    const INTERMEDIATE_KEY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDcTUFryeIOLVa6jnI+m3Sv31Bcqqr0nyBwZqlTFxeBhwnE2dqetipJY7EnLnapPBw/mxd90auSindJrqmvawsgsJISb/XFgcgLrfsWOTdWQWeTbvbZCLlFIsJxoXEHTM/DWqg+kptJrrFbhswsvd1M/cg4TEQqwo/xP4S2ZKJo3+V+CF40knCFqnBxwd8+kEjoxEEXISMKU2XNG7Rs1Zb7JWeK9/uhSBVxZkY60m6ZTImJvHAOhKFTEUux8109HqkTlKvxDc2oRjUYKJLRVUeo58QAryJgc/266UexdXN2JLYE8HgIqviD+V+YScCL9dpJXPQ8qXD4StcRYLJy1gtRAgMBAAECggEAD7TgW69+kvUvkEh0o7sQpDNfNuQiISOxO+JN4zMrxVvb2fGQUS16sVXOvRTmd+VlvDEyCRHoUh/WJmYyCeQvXGrKV08tLiI1IYQLeUemBtvN5yiLp+ij0OaMB27zsIoM7AgsI53vPV8bnQNszinRO9qCKmVhnMzXV2NoclqVa7Wc+WJD+35MINVlPnudxno1+PdeHci59J5a2buR0gK3b8M1OvlnPV2ClYH8fc3F8l2zhruesAweIdpSMnZpBff4gESWv06Lf2HJmFxagenLVnMed+2ifd4hgZqBOXgQqCp6QxNM5tlZTAtMiAg43hYau8wPcJOjty3Eh7BkdACUUwKBgQDvGPibWIZUtXopZlLAMJbF14/kZZn1K4A9N6NxcGvniwr1m13xreTgyfqbIqlPLHnbPOisLRQRr5FkDKEK/3JTzYBJOufimncyKSUZpM2aXP2XUQImKoW6pS62m9x2uvACMPpAbWr8/KooTR1+QzlcgyQ2wKW6Kboqjlez/4Fu/wKBgQDr4CGTJt+PDdMT5/dPz7VGhBrogXysjN8TpllbovDhE9vSb6myWznJyajeCCzcr1QK84qEXxSrsSwFTF3F2gNPzyfquuYSnYfzqrjpxwR4xKvbYJUoEaBjCo0hA/6dALmtsFF/Ee+SeieniZc2Pbmt92DcIZTcUdb0zs/leP/VrwKBgQCx7UFESVJdw1cPa+f0wbPRsqKP8tPpUN/zrm3gwyppel1DfMUiTqfeaDAoNlkMZCqibecwCbO/nYlyjLtjNclcd7cZx848IXrGRzwmoy+lycGlU1FoGYi+5qGmnsInUOG+n7f7LfHKJjRyHUDvbxNGtwjB/gbWTKsPdDHr7x3g/QKBgCTdpAG+yqQuMfZjg/jaaue5kAcU7ep+HgORNVgoMGPNWccbIre4oGCUfysste5MDOOlStoDjlSDXXD6jZF10JyxsPhz+6+fJXeFEF+hdmZ1vrKL9uQLVTkFlic525qoWVz3ONWWdQ48v2PlElgs749sIZxmN0D0HZenl0CzV7ELAoGAeMH4WzQXF3Cr4JnEve7/t5yzcaWkWOFYVzq4W0IlJJNEGFnd17hF9mJvCCCDLHmf7LQvISphh308gmgk+dv7KRwJIMfpkJd9y5b+rhkyPrYK9R9UkHmB1uNHEFagzi6OarTA5yg2sSHFJ6xvWxMR9u35ITnv1v/Vw0NVt59khSw=";
}

/// Claims for one role: a broker runs the same image format on TDX but has no GPU.
pub fn claims(role: AttestationRole, instance: &str, issued: i64, nonces: &[String]) -> Obj {
    let profile = JsonProfile {
        allow_floats: true,
        ..PROFILE_STRICT
    };
    let mut c = Obj::parse(CS_261100_CLAIMS.as_bytes(), profile).unwrap();
    let (audience, account, image) = match role {
        AttestationRole::Broker => (BROKER_AUDIENCE_V4, BROKER_ACCOUNT, broker_image()),
        AttestationRole::Worker => (WORKER_AUDIENCE_V4, WORKER_ACCOUNT, worker_image()),
    };
    set(&mut c, "aud", JsonValue::str(audience));
    set(&mut c, "google_service_accounts", text(&[account]));
    set(
        &mut c,
        "submods.container.image_digest",
        JsonValue::str(&image),
    );
    set(&mut c, "submods.gce.instance_id", JsonValue::str(instance));
    set(&mut c, "eat_nonce", text(nonces));
    set(&mut c, "iat", JsonValue::Int(issued));
    set(&mut c, "nbf", JsonValue::Int(issued));
    set(&mut c, "exp", JsonValue::Int(issued + 3600));
    if role == AttestationRole::Broker {
        let mut submods: Obj = c.take("submods").unwrap();
        submods.0.remove("nvidia_gpu");
        c = c.obj("submods", submods);
    }
    c
}

pub fn worker_policy(version: u64) -> Obj {
    Obj::default()
        .s("schema", "tl.worker-policy/v3")
        .i("policy_version", version as i64)
        .i("issued_at", NOW - 60)
        .i("expires_at", NOW + 40 * 86_400)
        .i("min_swversion", 261_100)
        .val("allowed_zone_prefixes", text(&["us-"]))
        .s("project_id", PROJECT)
        .s("service_account", WORKER_ACCOUNT)
        .val(
            "allowed_image_digests",
            text(&[worker_image(), other_worker_image()]),
        )
        .val("allowed_weights_hashes", text(&[weights()]))
}

pub fn broker_release() -> Obj {
    Obj::default()
        .s("schema", "tl.broker-release/v1")
        .i("release_version", 2)
        .i("issued_at", NOW - 60)
        .i("expires_at", NOW + 40 * 86_400)
        .i("min_swversion", 261_100)
        .i("min_worker_policy_version", 5)
        .i("max_grant_ttl_seconds", 3600)
        .s("project_id", PROJECT)
        .s("service_account", BROKER_ACCOUNT)
        .val("allowed_image_digests", text(&[broker_image()]))
}

/// A signed release envelope and the proof that it was logged.
pub struct Published {
    pub envelope: Vec<u8>,
    pub rekor: Vec<u8>,
}

pub struct World {
    pub docs: TrustDocs,
    pub roots_sha256: String,
    leaf_der: Vec<u8>,
    ed_root: Ed25519KeyPair,
    p256_root: P256,
    rekor: P256,
}

/// One P-256 key that signs in both forms: envelopes carry the fixed one, Rekor the DER one.
pub struct P256 {
    fixed: EcdsaKeyPair,
    der: EcdsaKeyPair,
}

impl P256 {
    pub fn generate() -> Self {
        let (fixed, der) = (
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &ECDSA_P256_SHA256_ASN1_SIGNING,
        );
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(fixed, &rng).unwrap();
        let key = |alg| EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
        Self {
            fixed: key(fixed),
            der: key(der),
        }
    }

    pub fn point(&self) -> &[u8] {
        self.der.public_key().as_ref()
    }

    pub fn pem(&self) -> String {
        pem(&p256_spki(self.point()))
    }

    pub fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        let sig = self.der.sign(&SystemRandom::new(), msg).unwrap();
        sig.as_ref().to_vec()
    }

    fn sign_fixed(&self, msg: &[u8]) -> Vec<u8> {
        let sig = self.fixed.sign(&SystemRandom::new(), msg).unwrap();
        sig.as_ref().to_vec()
    }
}

fn p256_spki(point: &[u8]) -> Vec<u8> {
    const PREFIX: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAA";
    let mut der = b64_decode(PREFIX).unwrap();
    der.pop();
    [&der, point].concat()
}

pub fn pem(spki: &[u8]) -> String {
    let body = b64_encode(spki);
    format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n")
}

/// A `hashedrekord` entry recording that the key in `signer_pem` made `sig` over `payload`.
pub fn rekor_entry(payload: &[u8], signer_pem: &str, sig: &[u8]) -> Vec<u8> {
    let hash = Obj::default()
        .s("algorithm", "sha256")
        .s("value", &sha256_hex(payload));
    let key = Obj::default().b64("content", signer_pem.as_bytes());
    let signature = Obj::default().b64("content", sig).obj("publicKey", key);
    let spec = Obj::default()
        .obj("data", Obj::default().obj("hash", hash))
        .obj("signature", signature);
    let entry = Obj::default()
        .s("apiVersion", "0.0.1")
        .s("kind", "hashedrekord")
        .obj("spec", spec);
    entry.encode().to_vec()
}

impl World {
    pub fn new() -> Self {
        Self::with_policy(&worker_policy(5))
    }

    /// Two root keys of different kinds, both of which must sign, and one P-256 Rekor log.
    pub fn with_policy(policy: &Obj) -> Self {
        let (ed_root, ed_pub) = ed25519_from_seed(&[1; 32]).unwrap();
        let (p256_root, rekor) = (P256::generate(), P256::generate());
        let keys = vec![
            Obj::default()
                .s("key_id", "root-ed25519")
                .b64("ed25519_pubkey_b64", &ed_pub),
            Obj::default()
                .s("key_id", "root-p256")
                .s("algorithm", "ecdsa-p256-sha256")
                .b64("pubkey_b64", p256_root.point()),
        ];
        let logs = vec![Obj::default()
            .s("log_id_hex", &sha256_hex(&p256_spki(rekor.point())))
            .s("origin", REKOR_ORIGIN)
            .s("algorithm", "ecdsa-p256-sha256")
            .b64("pubkey_b64", rekor.point())];
        let roots = Obj::default()
            .i("schema_version", 1)
            .i("min_policy_version", 1)
            .i("min_broker_release_version", 1)
            .i("signature_threshold", 2)
            .objs("root_keys", keys)
            .objs("rekor_logs", logs)
            .val(
                "cs_root_certs_der_b64",
                text(&[b64_encode(&pki::root_der())]),
            )
            .encode()
            .to_vec();
        let mut world = Self {
            roots_sha256: sha256_hex(&roots),
            docs: TrustDocs {
                roots,
                min_policy_version: 1,
                min_broker_release_version: 1,
                ..TrustDocs::default()
            },
            leaf_der: pki::leaf_der(),
            ed_root,
            p256_root,
            rekor,
        };
        let policy = world.publish_policy(policy);
        let release = world.publish_release(&broker_release());
        (world.docs.policy, world.docs.policy_rekor) = (policy.envelope, policy.rekor);
        (world.docs.broker_release, world.docs.broker_rekor) = (release.envelope, release.rekor);
        world
    }

    pub fn publish_policy(&self, policy: &Obj) -> Published {
        self.publish(policy, "tl.worker-policy/v3", "policy_sha256_hex")
    }

    pub fn publish_release(&self, release: &Obj) -> Published {
        self.publish(release, "tl.broker-release/v1", "release_sha256_hex")
    }

    fn publish(&self, payload: &Obj, schema: &str, sha_field: &str) -> Published {
        let payload = payload.encode();
        let (sha, msg) = (sha256_hex(&payload), signing_input(schema, &payload));
        let signature = |id: &str, sig: &[u8]| {
            let entry = Obj::default().s("key_id", id);
            entry.b64("signature_b64", sig)
        };
        let signatures = vec![
            signature("root-ed25519", &ed25519_sign(&self.ed_root, &msg)),
            signature("root-p256", &self.p256_root.sign_fixed(&msg)),
        ];
        let envelope = Obj::default()
            .b64("canonical_payload_b64", &payload)
            .s(sha_field, &sha)
            .objs("signatures", signatures);
        let entry_sig = self.p256_root.sign_der(&payload);
        let entry = rekor_entry(&payload, &self.p256_root.pem(), &entry_sig);
        Published {
            envelope: envelope.encode().to_vec(),
            rekor: self.log(&entry),
        }
    }

    pub fn root_pem(&self) -> String {
        self.p256_root.pem()
    }

    /// Logs `entry` as the first leaf of a two-leaf tree.
    pub fn log(&self, entry: &[u8]) -> Vec<u8> {
        let (leaf, sibling) = (sha256_parts(&[&[0], entry]), sha256(b"sibling"));
        let root = b64_encode(&sha256_parts(&[&[1], &leaf, &sibling]));
        let checkpoint = format!("{REKOR_ORIGIN}\n2\n{root}\n");
        let sig = self.rekor.sign_der(checkpoint.as_bytes());
        let log_id = sha256(&p256_spki(self.rekor.point()));
        let proof = Obj::default()
            .s("log_id_hex", &hex_encode(&log_id))
            .i("log_index", 0)
            .i("tree_size", 2)
            .b64("entry_bytes_b64", entry)
            .val("inclusion_proof_hashes_b64", text(&[b64_encode(&sibling)]))
            .s("checkpoint_body", &checkpoint)
            .b64("checkpoint_signature_b64", &sig);
        proof.encode().to_vec()
    }

    pub fn verify(&self) -> VerifiedTrustBundle {
        self.docs.verify(&self.roots_sha256, NOW).unwrap()
    }

    pub fn jwt(&self, claims: &Obj) -> String {
        pki::sign_jwt(&[&self.leaf_der], claims)
    }

    pub fn broker_jwt(&self, issued: i64, nonces: &[String]) -> String {
        self.jwt(&claims(AttestationRole::Broker, "5550001", issued, nonces))
    }

    pub fn worker_jwt(&self, instance: &str, issued: i64, nonces: &[String]) -> String {
        self.jwt(&claims(AttestationRole::Worker, instance, issued, nonces))
    }
}

/// One key per named bundle, for tests that need some map of secrets.
pub fn bundle_keys(names: &[&str]) -> BTreeMap<String, zeroize::Zeroizing<[u8; 32]>> {
    let keys = names.iter().enumerate();
    keys.map(|(i, n)| (n.to_string(), zeroize::Zeroizing::new([i as u8 + 1; 32])))
        .collect()
}

/// The tenant whose jobs the tests park.
pub fn tenant() -> (Ed25519KeyPair, [u8; 32]) {
    ed25519_from_seed(&[7; 32]).unwrap()
}

/// A tenant's first job with one input bundle, `b0`, for the broker and policy of `challenge`.
pub fn grant(challenge: &BrokerChallengeV4, job: &str, client_pub: [u8; 32]) -> ParkGrantV4 {
    let (_, tenant_pub) = tenant();
    ParkGrantV4 {
        binding: JobBinding {
            job_id: job.into(),
            grant_id: format!("grant-{job}"),
            tenant_id: sha256_hex(&tenant_pub),
            seq: 1,
            prev_manifest_hash: None,
            input_manifest_sha256: "cd".repeat(32),
            broker_boot_id: challenge.broker_boot_id.clone(),
        },
        keys: KeyBundle {
            bundle_keys: bundle_keys(&["b0"]),
            client_export_pubkey: client_pub,
        },
        challenge_id: challenge.challenge_id.clone(),
        approved_worker_policy_sha256: challenge.policy_sha256.clone(),
        allowed_worker_image_digests: vec![worker_image()],
        allowed_worker_weights_hashes: vec![weights()],
        not_after: challenge.issued_at + 3600,
        max_instances: 1,
        tenant_pub,
    }
}
