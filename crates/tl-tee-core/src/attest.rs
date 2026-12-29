//! Bounded Confidential Space PKI (`x5c`) JWT verifier using `rustls-webpki`.
//!
//! Order: strict header parse BEFORE signature check; RS256 BEFORE payload parse;
//! full `x5c` chain check BEFORE payload parse on `TimeCheck::Live`, or at bounded
//! `iat` (max 30-day window) on `TimeCheck::Issued`. Requires >= 1 TDX TCB status.
//! [`verify_token`] checks less, for a broker that reads the time from its own token.

use std::time::Duration;

use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use webpki::{ring::RSA_PKCS1_2048_8192_SHA256, EndEntityCert, KeyUsage};

use crate::crypto::{ct_eq, sha256_hex};
use crate::json::{Field, JsonProfile, JsonValue, Obj, PROFILE_STRICT};
use crate::trust::{SignedWorkload, VerifiedTrustBundle};
use crate::wire::{broker_boot_eat_nonces, validate_digits_id, BrokerChallengeV4, Codec, Document};
use crate::wire::{Fields, BROKER_AUDIENCE_V4, WORKER_AUDIENCE_V4};
use crate::{b64url_decode, CoreResult, Domain};

pub const CONFIDENTIAL_SPACE_ISSUER: &str = "https://confidentialcomputing.googleapis.com";
pub const MIN_CS_SWVERSION: u64 = 261_100;
pub const MAX_TOKEN_BYTES: usize = 65_536;
pub const MAX_HEADER_BYTES: usize = 16_384;
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;
pub const MAX_HISTORICAL_WINDOW_SECS: i64 = 30 * 86_400;
/// A broker serves one token until it refreshes it, so it may be older than a worker's.
pub const BROKER_TOKEN_MAX_AGE_SECS: i64 = 1800;
const MAX_X5C_CERTS: usize = 6;

const CLAIMS_PROFILE: JsonProfile = JsonProfile {
    max_bytes: MAX_TOKEN_BYTES,
    allow_floats: true,
    ..PROFILE_STRICT
};

/// The TCB statuses that pass without the signed policy asking for it. In all four the platform's
/// security versions are current: nothing known is left unpatched in firmware or microcode.
///
/// `SWHardeningNeeded` says that software inside a guest should carry its own mitigation for a known
/// issue, and `ConfigurationNeeded` that a host setting, such as hyper-threading, may matter. Both
/// stay for as long as Intel's advisory does. Google runs the host, so neither we nor a tenant can
/// clear them, and refusing them would stop every VM on such a machine without closing anything.
/// What we can do is done elsewhere: a VM runs one job for one tenant and then ends.
///
/// `OutOfDate` is different: a fix exists and is missing. It needs `allow_outofdate_tdx_tcb` in the
/// signed workload policy. `Revoked` and every status not named here are always refused.
const STRICT_TDX_TCB: &[&str] = &[
    "UPTODATE",
    "SWHARDENINGNEEDED",
    "CONFIGURATIONNEEDED",
    "CONFIGURATIONANDSWHARDENINGNEEDED",
];
const OUTOFDATE_TDX_TCB: &[&str] = &["OUTOFDATE", "OUTOFDATECONFIGURATIONNEEDED"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationRole {
    Broker,
    Worker,
}

#[derive(Debug, Clone, Copy)]
pub enum TimeCheck {
    /// The token must be valid now and at most `max_age` seconds old, give or take the clock skew.
    Live { now: i64, max_age: i64 },
    /// The token must have been issued in this window, and valid then. The caller's clock may have been
    /// set back by up to the skew in between, so `to` may be that much before `from`.
    Issued { from: i64, to: i64 },
}

#[derive(Debug, Clone)]
pub struct AttestationExpectation<'a> {
    pub role: AttestationRole,
    pub workload: &'a SignedWorkload,
    pub eat_nonces: &'a [String],
    pub time_check: TimeCheck,
}

/// What a valid token proves. The image is one the signed workload allows; a caller with a
/// narrower list still has to check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub jwt_sha256_hex: String,
    pub instance_id: String,
    pub image_digest: String,
    pub iat: i64,
    pub expires: i64,
}

const ATTEST: Domain = Domain("attest");

/// Requires string claim `k` to equal `want`; the claim name doubles as the error detail.
fn claim(o: &mut Obj, k: &'static str, want: &str) -> CoreResult<()> {
    ATTEST.check(o.take::<String>(k)? == want, k)
}

/// TCG `tcg-kp-EKCertificate` (`2.23.133.8.1`). Google's newer regional Confidential Space
/// Intermediate CAs (e.g., `us-east5`) carry this EKU while older ones (e.g., `us-central1`) omit
/// EKU entirely; `KeyUsage::required_if_present` accepts both and refuses unrelated EKUs.
const EKU_TCG_EK_CERT: &[u8] = &[0x67, 0x81, 0x05, 0x08, 0x01];

fn verify_chain(
    leaf: &EndEntityCert<'_>,
    anchors: &[TrustAnchor<'_>],
    intermediates: &[CertificateDer<'_>],
    unix: i64,
) -> CoreResult<()> {
    let secs = u64::try_from(unix).map_err(|_| ATTEST.err("neg time"))?;
    let time = UnixTime::since_unix_epoch(Duration::from_secs(secs));
    let algs = &[RSA_PKCS1_2048_8192_SHA256];
    let usage = KeyUsage::required_if_present(EKU_TCG_EK_CERT);
    leaf.verify_for_usage(algs, anchors, intermediates, time, usage, None, None)
        .map(|_| ())
        .map_err(|_| ATTEST.err("x5c chain"))
}

/// Parses the JOSE header: RS256 only, no key-injection or critical extensions, bounded `x5c`.
fn parse_x5c(header: &[u8]) -> CoreResult<Vec<CertificateDer<'static>>> {
    let mut hdr = Obj::parse_strict(header)?;
    for forbidden in ["crit", "jku", "x5u", "jwk"] {
        ATTEST.check(!hdr.0.contains_key(forbidden), "bad header")?;
    }
    claim(&mut hdr, "alg", "RS256")?;
    let x5c: Vec<Vec<u8>> = hdr.take("x5c")?;
    ATTEST.check((1..=MAX_X5C_CERTS).contains(&x5c.len()), "x5c len")?;
    Ok(x5c.into_iter().map(CertificateDer::from).collect())
}

/// Checks a token's form, signature and certificate chain, and returns its claims with `iat`, `nbf`
/// and `exp`. The chain must be valid at `live_at`, or without one when the token was issued.
fn open_signed(
    tok: &str,
    anchors: &[TrustAnchor<'_>],
    live_at: Option<i64>,
) -> CoreResult<(Obj, [i64; 3])> {
    let size_ok = (1..=MAX_TOKEN_BYTES).contains(&tok.len());
    ATTEST.check(size_ok && tok.is_ascii(), "bad token")?;
    ATTEST.check(!anchors.is_empty(), "no anchors")?;
    let parts: Vec<&str> = tok.splitn(4, '.').collect();
    let [h, p, s] = parts[..] else {
        return Err(ATTEST.err("jwt parts"));
    };
    ATTEST.check(h.len() <= MAX_HEADER_BYTES, "header len")?;
    let payload = b64url_decode(p, MAX_TOKEN_BYTES)?;
    let sig = b64url_decode(s, 2048)?;
    let der = parse_x5c(&b64url_decode(h, MAX_HEADER_BYTES)?)?;

    let leaf = EndEntityCert::try_from(&der[0]).map_err(|_| ATTEST.err("leaf cert"))?;
    let signed = &tok.as_bytes()[..h.len() + 1 + p.len()];
    leaf.verify_signature(RSA_PKCS1_2048_8192_SHA256, signed, &sig)
        .map_err(|_| ATTEST.err("rs256"))?;
    if let Some(now) = live_at {
        verify_chain(&leaf, anchors, &der[1..], now)?;
    }

    let mut c = Obj::parse(&payload, CLAIMS_PROFILE)?;
    let (iat, nbf, expires): (i64, i64, i64) = (c.take("iat")?, c.take("nbf")?, c.take("exp")?);
    let ordered = iat > 0 && nbf > 0 && expires > iat && expires > nbf;
    ATTEST.check(ordered, "timestamps")?;
    if live_at.is_none() {
        verify_chain(&leaf, anchors, &der[1..], iat)?;
    }
    Ok((c, [iat, nbf, expires]))
}

fn check_nonces(c: &mut Obj, want: &[String]) -> CoreResult<()> {
    let nonces: Vec<String> = c.take("eat_nonce")?;
    ATTEST.check(!nonces.is_empty() && nonces == want, "eat_nonce")
}

/// Checks that Google signed `tok` for this audience and exactly these nonces, and returns when. It
/// takes no time from the caller, whose clock may be wrong, and does not look at the workload: a
/// broker asks this about its own token, and whoever relies on the broker checks the rest.
pub fn verify_token(
    tok: &str,
    anchors: &[TrustAnchor<'_>],
    audience: &str,
    eat_nonces: &[String],
) -> CoreResult<i64> {
    let (mut c, [iat, nbf, _]) = open_signed(tok, anchors, None)?;
    ATTEST.check(nbf <= iat.saturating_add(MAX_CLOCK_SKEW_SECS), "token time")?;
    claim(&mut c, "iss", CONFIDENTIAL_SPACE_ISSUER)?;
    claim(&mut c, "aud", audience)?;
    check_nonces(&mut c, eat_nonces)?;
    Ok(iat)
}

pub fn verify_cs_pki_jwt(
    tok: &str,
    anchors: &[TrustAnchor<'_>],
    exp: &AttestationExpectation<'_>,
) -> CoreResult<VerifiedAttestation> {
    let (earliest, latest, live_at) = match exp.time_check {
        TimeCheck::Live { now, max_age } => {
            ATTEST.check(max_age >= 0, "max_age")?;
            (now.saturating_sub(max_age), now, Some(now))
        }
        TimeCheck::Issued { from, to } => {
            let window = -MAX_CLOCK_SKEW_SECS..=MAX_HISTORICAL_WINDOW_SECS;
            let span_ok = to.checked_sub(from).is_some_and(|s| window.contains(&s));
            ATTEST.check(span_ok, "historical window")?;
            (from, to.max(from), None)
        }
    };
    let (mut c, [iat, nbf, expires]) = open_signed(tok, anchors, live_at)?;
    let valid_at = live_at.unwrap_or(iat);
    // The two clocks may differ either way. Expiry stays exact: it is far beyond both age limits.
    let time_ok = iat >= earliest.saturating_sub(MAX_CLOCK_SKEW_SECS)
        && iat <= latest.saturating_add(MAX_CLOCK_SKEW_SECS)
        && nbf <= valid_at.saturating_add(MAX_CLOCK_SKEW_SECS)
        && expires > valid_at;
    ATTEST.check(time_ok, "token time")?;

    let w = exp.workload;
    let audience = match exp.role {
        AttestationRole::Broker => BROKER_AUDIENCE_V4,
        AttestationRole::Worker => WORKER_AUDIENCE_V4,
    };
    claim(&mut c, "iss", CONFIDENTIAL_SPACE_ISSUER)?;
    claim(&mut c, "aud", audience)?;
    claim(&mut c, "hwmodel", "GCP_INTEL_TDX")?;
    claim(&mut c, "swname", "CONFIDENTIAL_SPACE")?;
    claim(&mut c, "dbgstat", "disabled-since-boot")?;
    ATTEST.check(c.take("secboot")?, "secboot")?;
    let swversion = parse_swversion(c.take("swversion")?)?;
    let min_swversion = MIN_CS_SWVERSION.max(w.min_swversion);
    ATTEST.check(swversion >= min_swversion, "swversion")?;
    check_nonces(&mut c, exp.eat_nonces)?;
    let accounts: Vec<String> = c.take("google_service_accounts")?;
    ATTEST.check(accounts == [w.service_account.as_str()], "service_account")?;

    let mut sub: Obj = c.take("submods")?;
    let tdx = [&mut c, &mut sub].map(|o| [o.0.remove("tdx"), o.0.remove("intel_tdx")]);
    let tdx = tdx.into_iter().flatten().flatten().collect();
    check_tdx_tcb(tdx, w.allow_outofdate_tdx_tcb)?;

    let mut ctr: Obj = sub.take("container")?;
    let image_digest: String = ctr.take("image_digest")?;
    let image_ok = w.allowed_image_digests.contains(&image_digest);
    ATTEST.check(image_ok, "image_digest")?;
    let cmd: Vec<JsonValue> = ctr.take_or("cmd_override", vec![])?;
    let env: Obj = ctr.take_or("env_override", Obj::default())?;
    ATTEST.check(cmd.is_empty() && env.0.is_empty(), "overrides")?;

    let mut cs: Obj = sub.take("confidential_space")?;
    let attrs: Vec<String> = cs.take("support_attributes")?;
    let is_debug = |a: &String| a.to_ascii_lowercase().contains("debug");
    let stable = attrs.iter().any(|a| a == "STABLE") && !attrs.iter().any(is_debug);
    ATTEST.check(stable, "attrs")?;
    let monitoring: Obj = cs.take("monitoring_enabled")?;
    let monitoring_off = monitoring.0 == [("memory".into(), JsonValue::Bool(false))].into();
    ATTEST.check(monitoring_off, "monitoring")?;

    let mut gce: Obj = sub.take("gce")?;
    let instance_id = gce.take_valid("instance_id", validate_digits_id)?;
    claim(&mut gce, "project_id", &w.project_id)?;
    let zone: String = gce.take("zone")?;
    let mut zones = w.allowed_zone_prefixes.iter();
    ATTEST.check(zones.any(|p| zone.starts_with(p)), "gce zone")?;

    if exp.role == AttestationRole::Worker {
        claim(&mut ctr, "restart_policy", "Never")?;
        check_h100_cc(sub.take("nvidia_gpu")?)?;
    }
    Ok(VerifiedAttestation {
        jwt_sha256_hex: sha256_hex(tok.as_bytes()),
        instance_id,
        image_digest,
        iat,
        expires,
    })
}

/// Requires exactly one H100 with confidential computing `ON` in single-GPU passthrough.
fn check_h100_cc(mut gpu: Obj) -> CoreResult<()> {
    let mut gpus: Vec<Obj> = gpu.take("gpus")?;
    ATTEST.check(gpus.len() == 1, "gpu count")?;
    claim(&mut gpus[0], "hwmodel", "GCP_NVIDIA_H100")?;
    claim(&mut gpu, "cc_mode", "ON")?;
    claim(&mut gpu, "cc_feature", "SPT")
}

/// Every reported TDX TCB status must be allowed, and at least one must be reported.
fn check_tdx_tcb(reports: Vec<JsonValue>, allow_outofdate: bool) -> CoreResult<()> {
    let mut found = false;
    for report in reports {
        let mut report = Obj::from_json(report)?;
        for k in ["gcp_attester_tcb_status", "tcb_status"] {
            let Some(status) = report.0.remove(k) else {
                continue;
            };
            let status = String::from_json(status)?.replace(['_', '-', ' '], "");
            let status = status.to_ascii_uppercase();
            let ok = STRICT_TDX_TCB.contains(&status.as_str())
                || (allow_outofdate && OUTOFDATE_TDX_TCB.contains(&status.as_str()));
            ATTEST.check(ok, "tdx tcb")?;
            found = true;
        }
    }
    ATTEST.check(found, "missing tdx tcb status")
}

/// Accepts a positive integer or its exact decimal string, alone or as a list of one.
fn parse_swversion(claim: JsonValue) -> CoreResult<u64> {
    let v = match claim {
        JsonValue::Array(mut a) if a.len() == 1 => a.remove(0),
        v => v,
    };
    let parsed = match v {
        JsonValue::Str(s) => s.parse().ok().filter(|n: &u64| n.to_string() == *s),
        v => u64::from_json(v).ok(),
    };
    parsed.filter(|&n| n > 0).ok_or(ATTEST.err("swversion"))
}

/// A broker's answer to `/attest`: its token, and a challenge signed by the key it vouches for.
#[derive(Clone, Default)]
pub struct BrokerEvidence {
    pub jwt: String,
    pub challenge: Vec<u8>,
}

impl Fields for BrokerEvidence {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.jwt.fields(c)?;
        self.challenge.fields(c)
    }
}

impl BrokerEvidence {
    /// Checks that an approved broker image, running the current worker policy, made this challenge
    /// for `client_nonce`. The challenge names the key that signed it, and the token names that key,
    /// the boot and the policy. Also returns what the token proves, so that a client can refuse a
    /// broker image it knows to be revoked.
    pub fn verify(
        &self,
        trust: &VerifiedTrustBundle,
        client_nonce: &[u8; 32],
        now: i64,
    ) -> CoreResult<(BrokerChallengeV4, VerifiedAttestation)> {
        let mut challenge = BrokerChallengeV4::open_self_signed(&self.challenge, |c| &c.sign_pub)?;
        let policy = &trust.worker_policy.workload;
        let policy_ok = challenge.policy_sha256 == policy.sha256_hex
            && challenge.policy_version == policy.version;
        ATTEST.check(policy_ok, "broker policy")?;
        // The broker boots without broker_release, so it advertises the protocol maximum; clamp
        // here so no caller of BrokerEvidence::verify can exceed the signed broker release's TTL.
        challenge.max_grant_ttl_seconds = challenge
            .max_grant_ttl_seconds
            .min(trust.broker_release.max_grant_ttl_seconds);
        let max_age = BROKER_TOKEN_MAX_AGE_SECS;
        let (boot, sign_pub) = (&challenge.broker_boot_id, &challenge.sign_pub);
        let exp = AttestationExpectation {
            role: AttestationRole::Broker,
            workload: &trust.broker_release.workload,
            eat_nonces: &broker_boot_eat_nonces(boot, sign_pub, &policy.sha256_hex)?,
            time_check: TimeCheck::Live { now, max_age },
        };
        let broker = verify_cs_pki_jwt(&self.jwt, &trust.roots.cs_anchors, &exp)?;
        let issued = challenge.issued_at <= now.saturating_add(MAX_CLOCK_SKEW_SECS);
        ATTEST.check(issued && challenge.expires_at > now, "challenge time")?;
        let ours = ct_eq(challenge.client_nonce, client_nonce);
        ATTEST.check(ours, "challenge binding")?;
        Ok((challenge, broker))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_from_seed;
    use crate::testkit::{broker_image, claims, other_worker_image, pki, set, text, worker_image};
    use crate::testkit::{JsonOut, World, INSTANCE, NOW};
    use ring::signature::Ed25519KeyPair;

    const LIVE: TimeCheck = TimeCheck::Live {
        now: NOW,
        max_age: 900,
    };

    fn nonces() -> Vec<String> {
        vec!["11".repeat(32), "22".repeat(32)]
    }

    fn worker_claims() -> Obj {
        claims(AttestationRole::Worker, INSTANCE, NOW - 5, &nonces())
    }

    struct Checker {
        trust: VerifiedTrustBundle,
        chain: Vec<Vec<u8>>,
        time: TimeCheck,
    }

    impl Checker {
        fn new() -> Self {
            Self {
                trust: World::new().verify(),
                chain: vec![pki::leaf_der()],
                time: LIVE,
            }
        }

        fn check(&self, claims: &Obj) -> CoreResult<VerifiedAttestation> {
            let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
            let exp = AttestationExpectation {
                role: AttestationRole::Worker,
                workload: &self.trust.worker_policy.workload,
                eat_nonces: &nonces(),
                time_check: self.time,
            };
            let tok = pki::sign_jwt(&chain, claims);
            verify_cs_pki_jwt(&tok, &self.trust.roots.cs_anchors, &exp)
        }

        fn error(&self, path: &str, value: JsonValue) -> &'static str {
            let mut c = worker_claims();
            set(&mut c, path, value);
            self.check(&c).expect_err(path).detail
        }
    }

    #[test]
    fn cs_261100_uptodate_claims_pass_and_every_changed_claim_fails() {
        let k = Checker::new();
        let ok = k.check(&worker_claims()).unwrap();
        assert_eq!(ok.instance_id, INSTANCE);
        assert_eq!(ok.image_digest, worker_image());

        let s = JsonValue::str;
        let empty = || JsonValue::Object(Obj::default().0);
        let env = JsonValue::Object(Obj::default().s("LD_PRELOAD", "x").0);
        let nvidia = "submods.nvidia_gpu";
        for (path, value, want) in [
            ("iss", s("https://example.com"), "iss"),
            ("aud", s(BROKER_AUDIENCE_V4), "aud"),
            ("hwmodel", s("GCP_AMD_SEV"), "hwmodel"),
            ("swname", s("GCE"), "swname"),
            ("dbgstat", s("enabled"), "dbgstat"),
            ("secboot", JsonValue::Bool(false), "secboot"),
            ("swversion", text(&["261099"]), "swversion"),
            ("swversion", text(&["0261100"]), "swversion"),
            ("swversion", text(&["261100", "261100"]), "swversion"),
            (
                "eat_nonce",
                text(&["22".repeat(32), "11".repeat(32)]),
                "eat_nonce",
            ),
            (
                "google_service_accounts",
                text(&["x@example.com"]),
                "service_account",
            ),
            ("tdx", empty(), "missing tdx tcb status"),
            ("tdx.tcb_status", s("Revoked"), "tdx tcb"),
            ("tdx.gcp_attester_tcb_status", s("OutOfDate"), "tdx tcb"),
            // A long s, which Unicode rules turn into the same capital letter.
            ("tdx.tcb_status", s("\u{17f}WHardeningNeeded"), "tdx tcb"),
            (
                "submods.container.image_digest",
                s("sha256:00"),
                "image_digest",
            ),
            ("submods.container.cmd_override", text(&["sh"]), "overrides"),
            ("submods.container.env_override", env, "overrides"),
            (
                "submods.container.restart_policy",
                s("Always"),
                "restart_policy",
            ),
            (
                "submods.confidential_space.support_attributes",
                text(&["USABLE"]),
                "attrs",
            ),
            (
                "submods.confidential_space.support_attributes",
                text(&["STABLE", "Debug"]),
                "attrs",
            ),
            (
                "submods.confidential_space.monitoring_enabled",
                empty(),
                "monitoring",
            ),
            ("submods.gce.project_id", s("other"), "project_id"),
            ("submods.gce.zone", s("europe-west4-a"), "gce zone"),
            ("submods.gce.instance_id", s("12a"), "bad instance_id"),
            ("submods.nvidia_gpu.cc_mode", s("DEVTOOLS"), "cc_mode"),
            ("submods.nvidia_gpu.cc_feature", s("PPCIE"), "cc_feature"),
            (
                "submods.nvidia_gpu.gpus",
                JsonValue::Array(vec![]),
                "gpu count",
            ),
            (nvidia, JsonValue::Null, "obj"),
        ] {
            assert_eq!(k.error(path, value), want, "{path}");
        }
        // An empty override is what a launcher may report when there is none.
        let mut c = worker_claims();
        set(&mut c, "submods.container.cmd_override", text(&[""; 0]));
        set(&mut c, "submods.container.env_override", empty());
        assert!(k.check(&c).is_ok());
    }

    #[test]
    fn a_challenge_is_its_attested_brokers_own_and_tells_which_image_that_is() {
        let world = World::new();
        let trust = world.verify();
        let policy = &trust.worker_policy.workload;
        let (key, sign_pub) = ed25519_from_seed(&[10; 32]).unwrap();
        let good = BrokerChallengeV4 {
            challenge_id: "chal-1".into(),
            client_nonce: [1; 32],
            eph_x25519_pub: [3; 32],
            broker_boot_id: "0b".repeat(32),
            sign_pub,
            policy_sha256: policy.sha256_hex.clone(),
            policy_version: policy.version,
            max_grant_ttl_seconds: 3600,
            issued_at: NOW,
            expires_at: NOW + 300,
        };
        let nonces = broker_boot_eat_nonces(&good.broker_boot_id, &sign_pub, &policy.sha256_hex);
        let jwt = world.broker_jwt(NOW - 5, &nonces.unwrap());
        let verify = |challenge: &BrokerChallengeV4, key: &Ed25519KeyPair| {
            let evidence = BrokerEvidence {
                jwt: jwt.clone(),
                challenge: challenge.sign_and_encode(key).unwrap().to_vec(),
            };
            let verified = evidence.verify(&trust, &[1; 32], NOW);
            verified.map_err(|e| e.detail)
        };
        let (challenge, broker) = verify(&good, &key).unwrap();
        assert_eq!(challenge, good);
        assert_eq!(broker.image_digest, broker_image());

        type Change = fn(&mut BrokerChallengeV4);
        let changes: [(Change, &str); 6] = [
            (|c| c.client_nonce = [2; 32], "challenge binding"),
            (|c| c.broker_boot_id = "0c".repeat(32), "eat_nonce"),
            (|c| c.policy_sha256 = "0c".repeat(32), "broker policy"),
            (|c| c.policy_version += 1, "broker policy"),
            (
                |c| (c.issued_at, c.expires_at) = (NOW - 300, NOW),
                "challenge time",
            ),
            (
                |c| (c.issued_at, c.expires_at) = (NOW + 61, NOW + 300),
                "challenge time",
            ),
        ];
        for (change, want) in changes {
            let mut changed = good.clone();
            change(&mut changed);
            assert_eq!(verify(&changed, &key).err(), Some(want));
        }
        // A relay with a key of its own can sign anything, but no token vouches for that key.
        let (relay, relay_pub) = ed25519_from_seed(&[11; 32]).unwrap();
        assert_eq!(verify(&good, &relay).err(), Some("bad signature"));
        let own = BrokerChallengeV4 {
            sign_pub: relay_pub,
            ..good
        };
        assert_eq!(verify(&own, &relay).err(), Some("eat_nonce"));
    }

    #[test]
    fn out_of_date_tcb_needs_the_signed_policy_to_opt_in() {
        let mut k = Checker::new();
        let mut c = worker_claims();
        set(&mut c, "tdx.tcb_status", JsonValue::str("OUT_OF_DATE"));
        assert_eq!(k.check(&c), Err(ATTEST.err("tdx tcb")));
        k.trust.worker_policy.workload.allow_outofdate_tdx_tcb = true;
        assert!(k.check(&c).is_ok());
        // The policy also decides the image list and can raise the launcher version.
        let mut other = worker_claims();
        let image = JsonValue::str(&other_worker_image());
        set(&mut other, "submods.container.image_digest", image);
        let digest = k.check(&other).unwrap().image_digest;
        assert_eq!(digest, other_worker_image());
        k.trust.worker_policy.workload.min_swversion = 261_101;
        assert_eq!(k.check(&c), Err(ATTEST.err("swversion")));
    }

    #[test]
    fn token_time_is_bounded_live_and_historically() {
        let mut k = Checker::new();
        let issued = |at: i64| claims(AttestationRole::Worker, INSTANCE, at, &nonces());
        for (at, ok) in [(-960, true), (-961, false), (60, true), (61, false)] {
            assert_eq!(k.check(&issued(NOW + at)).is_ok(), ok, "issued at {at}");
        }
        // Skew moves neither `nbf` further than `iat`, nor `exp` at all.
        let timed = |path: &str, at: i64| {
            let mut c = issued(NOW - 5);
            set(&mut c, path, JsonValue::Int(NOW + at));
            k.check(&c).map_err(|e| e.detail).err()
        };
        assert_eq!(timed("nbf", 60), None);
        assert_eq!(timed("nbf", 61), Some("token time"));
        assert_eq!(timed("exp", 1), None);
        assert_eq!(timed("exp", 0), Some("token time"));
        let mut historical = |park: i64, collect: i64| {
            k.time = TimeCheck::Issued {
                from: NOW + park,
                to: NOW + collect,
            };
            k.check(&issued(NOW)).is_ok()
        };
        let window = MAX_HISTORICAL_WINDOW_SECS;
        assert!(historical(0, window));
        assert!(!historical(0, window + 1));
        assert!(!historical(100, 0), "collected before it was parked");
        // The clock was set back between park and collection: up to the skew that is no reason to refuse.
        for (back, ok) in [(-1, true), (-60, true), (-61, false)] {
            assert_eq!(historical(0, back), ok, "collected at {back}");
            assert_eq!(historical(30, 30 + back), ok, "collected at {back}");
        }
        assert!(
            historical(-60, -61),
            "the later end still counts for the token"
        );
        assert!(!historical(-61, -62), "token newer than the later end");
        for (from, to) in [(-1, i64::MAX), (i64::MAX, -2)] {
            assert!(
                !historical(from - NOW, to - NOW),
                "a span that no number holds"
            );
        }
        assert!(!historical(61, 100), "token older than the grant");
        assert!(!historical(-100, -61), "token newer than collection");
    }

    #[test]
    fn a_broker_reads_the_time_from_its_own_token_and_from_no_other() {
        let anchors = World::new().verify().roots.cs_anchors;
        let good = claims(AttestationRole::Broker, INSTANCE, NOW, &nonces());
        let verify = |chain: &[Vec<u8>], claims: &Obj, nonces: &[String]| {
            let chain: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            let tok = pki::sign_jwt(&chain, claims);
            verify_token(&tok, &anchors, BROKER_AUDIENCE_V4, nonces).map_err(|e| e.detail)
        };
        let chain = [pki::leaf_der()];
        assert_eq!(verify(&chain, &good, &nonces()), Ok(NOW));
        // It says nothing about how old the token is: that is for the caller, who has a clock.
        let old = claims(AttestationRole::Broker, INSTANCE, NOW - 86_400, &nonces());
        assert_eq!(verify(&chain, &old, &nonces()), Ok(NOW - 86_400));

        for (path, value, want) in [
            ("iss", JsonValue::str("https://example.com"), "iss"),
            ("aud", JsonValue::str(WORKER_AUDIENCE_V4), "aud"),
            ("eat_nonce", text(&["11".repeat(32)]), "eat_nonce"),
            ("nbf", JsonValue::Int(NOW + 61), "token time"),
            ("exp", JsonValue::Int(NOW), "timestamps"),
        ] {
            let mut changed = good.clone();
            set(&mut changed, path, value);
            assert_eq!(verify(&chain, &changed, &nonces()), Err(want), "{path}");
        }
        assert_eq!(verify(&chain, &good, &[]), Err("eat_nonce"));
        let (leaf, expired) = pki::issue_through_intermediate(true, 2026);
        assert_eq!(verify(&[leaf, expired], &good, &nonces()), Err("x5c chain"));

        let tok = pki::sign_jwt(&[&chain[0]], &good);
        for broken in [
            &tok[..tok.len() - 8],
            &tok[..tok.rfind('.').unwrap()],
            "a.b.c",
            "",
        ] {
            assert!(verify_token(broken, &anchors, BROKER_AUDIENCE_V4, &nonces()).is_err());
        }
    }

    #[test]
    fn x5c_intermediate_chain_must_be_complete_ordered_in_date_and_ca_only() {
        let mut k = Checker::new();
        let (leaf, inter) = pki::issue_through_intermediate(true, 2030);
        let (no_ca_leaf, no_ca) = pki::issue_through_intermediate(false, 2030);
        let (old_leaf, expired) = pki::issue_through_intermediate(true, 2026);
        let root = pki::root_der();
        let historical = TimeCheck::Issued {
            from: NOW - 30,
            to: NOW + 86_400 * 29,
        };
        for time in [LIVE, historical] {
            k.time = time;
            let mut verify = |chain: &[&Vec<u8>]| {
                k.chain = chain.iter().map(|c| c.to_vec()).collect();
                k.check(&worker_claims()).map_err(|e| e.detail).err()
            };
            assert_eq!(verify(&[&leaf, &inter]), None);
            // Google may append the root itself; it is ignored in favour of the pinned anchor.
            assert_eq!(verify(&[&leaf, &inter, &root]), None);
            // Without its intermediate the leaf no longer reaches the anchor.
            assert_eq!(verify(&[&leaf]), Some("x5c chain"));
            assert_eq!(verify(&[&leaf, &root]), Some("x5c chain"));
            // The leaf must come first: the token is not signed by the intermediate's key.
            assert_eq!(verify(&[&inter, &leaf]), Some("rs256"));
            // An intermediate that is not a CA, or has expired, cannot vouch for a leaf.
            assert_eq!(verify(&[&no_ca_leaf, &no_ca]), Some("x5c chain"));
            assert_eq!(verify(&[&old_leaf, &expired]), Some("x5c chain"));
            // More certificates than the bound are refused before any chain building.
            let too_many = [&leaf, &inter, &inter, &inter, &inter, &inter, &inter];
            assert_eq!(verify(&too_many), Some("x5c len"));
        }
    }

    #[test]
    fn x5c_intermediate_with_tcg_ek_eku_passes_and_unrelated_eku_fails() {
        let mut k = Checker::new();
        let (ek_leaf, ek_inter) =
            pki::issue_through_intermediate_with_eku(Some(&[2, 23, 133, 8, 1]));
        k.chain = vec![ek_leaf, ek_inter];
        assert_eq!(k.check(&worker_claims()).err(), None);

        let (tls_leaf, tls_inter) =
            pki::issue_through_intermediate_with_eku(Some(&[1, 3, 6, 1, 5, 5, 7, 3, 1]));
        k.chain = vec![tls_leaf, tls_inter];
        assert_eq!(
            k.check(&worker_claims()).map_err(|e| e.detail).err(),
            Some("x5c chain")
        );
    }

    #[test]
    fn negative_max_age_is_rejected_and_excess_challenge_ttl_is_clamped() {
        let mut k = Checker::new();
        k.time = TimeCheck::Live {
            now: NOW,
            max_age: -1,
        };
        assert_eq!(
            k.check(&worker_claims()).map_err(|e| e.detail).err(),
            Some("max_age")
        );

        let world = crate::testkit::World::new();
        let trust = world.verify();
        let (kp, sign_pub) = crate::crypto::ed25519_from_seed(&[9; 32]).unwrap();
        let boot = "0a".repeat(32);
        let policy_sha = trust.worker_policy.workload.sha256_hex.clone();
        let ch = BrokerChallengeV4 {
            challenge_id: "c1".into(),
            client_nonce: [1; 32],
            eph_x25519_pub: [2; 32],
            broker_boot_id: boot.clone(),
            sign_pub,
            policy_sha256: policy_sha.clone(),
            policy_version: trust.worker_policy.workload.version,
            max_grant_ttl_seconds: trust.broker_release.max_grant_ttl_seconds + 10_000,
            issued_at: NOW,
            expires_at: NOW + 60,
        };
        let nonces = broker_boot_eat_nonces(&boot, &sign_pub, &policy_sha).unwrap();
        let claims = crate::testkit::claims(AttestationRole::Broker, "111", NOW, &nonces);
        let (leaf, inter) = pki::issue_through_intermediate(true, 2030);
        let ev = BrokerEvidence {
            jwt: pki::sign_jwt(&[&leaf, &inter], &claims),
            challenge: ch.sign_and_encode(&kp).unwrap().to_vec(),
        };
        let (verified, _) = ev.verify(&trust, &[1; 32], NOW).unwrap();
        assert_eq!(
            verified.max_grant_ttl_seconds,
            trust.broker_release.max_grant_ttl_seconds
        );
    }
}
