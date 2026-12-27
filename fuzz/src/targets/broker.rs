//! The broker behind its HTTP parser: `http::Server::handle` and the state machine it leads to. The
//! first byte of a case picks the way in, the second a variant. Every case gets a new broker, so a
//! case does not depend on the ones before it.

use std::io::{BufReader, Read};
use std::sync::Arc;

use tl_key_broker::http::Server;
use tl_key_broker::http1::{read_head, ParsedHead};
use tl_key_broker::state::{BrokerConfig, BrokerState, CancelRequest};
use tl_tee_core::attest::{AttestationRole, BrokerEvidence};
use tl_tee_core::crypto::{ed25519_from_seed, ed25519_sign, hpke_seal, sha256_hex};
use tl_tee_core::json::Obj;
use tl_tee_core::wire::{
    cancel_signing_input, decode_message, encode_message, signing_input, BrokerChallengeV4,
    Document, ParkGrantV4, ParkRequest, HPKE_INFO_PARK_V4,
};

use super::{http1, wire};
use crate::engine::{havoc, Rng};
use crate::fixtures::Fixtures;
use crate::json_out::JsonOut;
use crate::testkit::{claims, weights, worker_image, INSTANCE, NOW};

const TOKEN: &str = "secret-tok";
const HTTP: u8 = 0;
const BODY: u8 = 1;
const GRANT: u8 = 2;
const MODES: u8 = 3;

pub const REACHES: &[&str] = &[
    "ok",
    "200",
    "400",
    "401",
    "404",
    "409",
    "refused head",
    "short body",
    "tenant_id",
    "map order",
    "grant bounds",
    "grant_binding_mismatch",
    "grant_not_after_invalid",
    "grant_exceeds_policy",
];

fn status(code: u16) -> &'static str {
    match code {
        200 => "200",
        400 => "400",
        401 => "401",
        404 => "404",
        409 => "409",
        other => panic!("status {other}"),
    }
}

fn broker() -> Arc<BrokerState> {
    let f = Fixtures::get();
    let (roots, policy) = (f.trust.roots.clone(), f.trust.worker_policy.clone());
    let broker = BrokerState::new(BrokerConfig::default(), roots, policy).unwrap();
    let nonces = broker.boot_nonces().unwrap();
    let claims = claims(AttestationRole::Broker, INSTANCE, NOW, &nonces);
    let token = f.jwt(&JsonOut::encode(&claims));
    assert!(broker.refresh_boot_token(token, NOW));
    Arc::new(broker)
}

fn parked(broker: &BrokerState) -> i64 {
    let mut health = Obj::parse_strict(&broker.health(NOW)).unwrap();
    health.take("parked_grants").unwrap()
}

/// Answers one request, and checks what must hold for a caller who holds no key.
fn handle(head: &ParsedHead, body: &[u8]) -> &'static str {
    let broker = broker();
    let server = Server::new(broker.clone(), TOKEN.into());
    let (code, answer) = server.handle(head, body, NOW);
    let path = head.target.split('?').next().unwrap();
    let health = head.method == "GET" && path == "/health";
    let known = head
        .headers
        .get("x-broker-relay-token")
        .is_some_and(|t| t == TOKEN);
    assert_eq!(
        code == 401,
        !health && !known,
        "the relay token decides, whole and exact"
    );
    if code == 200 && !health {
        assert_eq!((head.method.as_str(), path), ("GET", "/attest"));
        let evidence: BrokerEvidence = decode_message(&answer).unwrap();
        assert!(BrokerChallengeV4::open_self_signed(&evidence.challenge, |c| &c.sign_pub).is_ok());
    } else {
        assert!(
            Obj::parse_strict(&answer).is_ok(),
            "an answer that is not JSON"
        );
    }
    assert_eq!(parked(&broker), 0);
    status(code)
}

fn http(raw: &[u8]) -> &'static str {
    let mut br = BufReader::new(raw);
    let Ok(head) = read_head(&mut br, 8 * 1024, 256 * 1024) else {
        return "refused head";
    };
    let mut body = vec![0; head.content_len];
    match br.read_exact(&mut body) {
        Ok(()) => handle(&head, &body),
        Err(_) => "short body",
    }
}

fn body(variant: u8, raw: &[u8]) -> &'static str {
    let target = ["/park", "/release", "/cancel"][usize::from(variant) % 3];
    let head = ParsedHead {
        method: "POST".into(),
        target: target.into(),
        headers: [("x-broker-relay-token".into(), TOKEN.into())].into(),
        content_len: raw.len(),
    };
    handle(&head, raw)
}

/// A grant as a tenant would send it: signed and sealed to a real challenge, whatever it says.
fn grant(variant: u8, raw: &[u8]) -> &'static str {
    let broker = broker();
    let evidence = broker.issue_challenge([1; 32], NOW).unwrap();
    let evidence: BrokerEvidence = decode_message(&evidence).unwrap();
    let named = BrokerChallengeV4::open_self_signed(&evidence.challenge, |c| &c.sign_pub);
    let challenge = named.unwrap();
    let (tenant, _) = ed25519_from_seed(&[1; 32]).unwrap();

    let mut plain = raw.to_vec();
    let mut grant_id = "grant-1".to_string();
    if let Ok(mut grant) = decode_message::<ParkGrantV4>(raw) {
        grant_id.clone_from(&grant.binding.grant_id);
        if !variant.is_multiple_of(4) {
            grant
                .binding
                .broker_boot_id
                .clone_from(&challenge.broker_boot_id);
            grant.challenge_id.clone_from(&challenge.challenge_id);
            grant
                .approved_worker_policy_sha256
                .clone_from(&challenge.policy_sha256);
        }
        if variant % 4 > 1 {
            grant.allowed_worker_image_digests = vec![worker_image()];
            grant.allowed_worker_weights_hashes = vec![weights()];
        }
        plain = encode_message(&grant).unwrap().to_vec();
    }
    let sig = ed25519_sign(&tenant, &signing_input(ParkGrantV4::SCHEMA, &plain));
    let mut request = ParkRequest {
        challenge_id: challenge.challenge_id.clone(),
        grant_id,
        sealed_grant: vec![],
    };
    let aad = request
        .aad(&challenge.broker_boot_id, &challenge.policy_sha256)
        .unwrap();
    let to = &challenge.eph_x25519_pub;
    let whole = [&plain[..], &sig].concat();
    request.sealed_grant = hpke_seal(to, HPKE_INFO_PARK_V4, &aad, &whole).unwrap();

    let ack = match broker.park(request.clone(), NOW) {
        Ok(ack) => ack,
        Err(refusal) => {
            assert_eq!(parked(&broker), 0);
            return refusal.code;
        }
    };
    let grant: ParkGrantV4 = decode_message(&plain).expect("a parked grant decodes");
    assert!(grant.not_after > NOW && grant.not_after <= NOW + 86_400);
    assert_eq!(grant.tenant_pub, wire_signer());
    assert_eq!(parked(&broker), 1);
    // The same request is answered the same. Another under its id is refused.
    assert!(broker.park(request.clone(), NOW) == Ok(ack));
    request.sealed_grant[40] ^= 1;
    assert_eq!(
        broker.park(request, NOW).unwrap_err().code,
        "grant_id_conflict"
    );
    // Only the tenant can take it back, and only by naming this very grant: the hash of all that was
    // sealed, with its signature.
    let (job_id, tenant_id) = (grant.binding.job_id, grant.binding.tenant_id);
    let sign = |sealed: &[u8]| {
        let named = sha256_hex(sealed);
        let message = cancel_signing_input(&job_id, &tenant_id, broker.boot_id(), &named).unwrap();
        ed25519_sign(&tenant, &message).to_vec()
    };
    let (tenant_sig, other_sig) = (sign(&whole), sign(&plain));
    let mut cancel = CancelRequest {
        job_id,
        tenant_sig: other_sig,
    };
    assert_eq!(broker.cancel(&cancel, NOW).unwrap_err().status, 401);
    cancel.tenant_sig = tenant_sig;
    cancel.tenant_sig[5] ^= 1;
    assert_eq!(broker.cancel(&cancel, NOW).unwrap_err().status, 401);
    assert_eq!(parked(&broker), 1);
    cancel.tenant_sig[5] ^= 1;
    let done = broker.cancel(&cancel, NOW).unwrap();
    assert!(broker.cancel(&cancel, NOW) == Ok(done) && parked(&broker) == 0);
    "ok"
}

fn wire_signer() -> [u8; 32] {
    ed25519_from_seed(&[1; 32]).unwrap().1
}

pub fn run(input: &[u8]) -> &'static str {
    let [mode, variant, raw @ ..] = input else {
        return "no mode";
    };
    match mode % MODES {
        HTTP => http(raw),
        BODY => body(*variant, raw),
        _ => grant(*variant, raw),
    }
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let variant = rng.byte();
    let mode = [HTTP, HTTP, BODY, GRANT, GRANT][rng.below(5)];
    let mut raw = match mode {
        HTTP if rng.one_in(3) => http1::request(rng),
        HTTP => {
            let nonce = "ab".repeat(rng.range(31, 33));
            let (method, target) = *rng.pick(&[
                &("GET", "/health"),
                &("GET", "/attest?nonce="),
                &("GET", "/attest"),
                &("POST", "/attest?nonce="),
                &("POST", "/park"),
                &("POST", "/release"),
                &("POST", "/cancel?x=y"),
                &("GET", "/park"),
                &("GET", "/nope"),
                &("GET", "//health"),
                &("GET", "/health/../attest"),
            ]);
            let nonce = if target.ends_with('=') { &nonce } else { "" };
            let token = rng.pick(&[
                TOKEN,
                TOKEN,
                TOKEN,
                "secret-to",
                "",
                "secret-tok\0",
                "Secret-tok",
            ]);
            let mut raw =
                format!("{method} {target}{nonce} HTTP/1.1\r\nX-Broker-Relay-Token: {token}\r\n")
                    .into_bytes();
            let kind = [6, 7, 15][rng.below(3)];
            let body = wire::valid(kind, rng);
            raw.extend(format!("Content-Length: {}\r\n\r\n", body.len()).bytes());
            raw.extend(body);
            raw
        }
        BODY => match variant % 3 {
            0 => wire::valid(6, rng),
            1 => wire::valid(7, rng),
            _ => {
                let cancel = CancelRequest {
                    job_id: sha256_hex(&[variant])[..8].into(),
                    tenant_sig: rng.bytes(64),
                };
                encode_message(&cancel).unwrap().to_vec()
            }
        },
        _ => {
            let mut grant: ParkGrantV4 = decode_message(&wire::valid(5, rng)).unwrap();
            grant.not_after = match rng.below(8) {
                0 => rng.number().max(1).cast_signed().max(1),
                1 => NOW,
                2 => NOW + 86_401,
                _ => NOW + 1 + rng.below(86_400) as i64,
            };
            encode_message(&grant).unwrap().to_vec()
        }
    };
    if rng.one_in(3) {
        let dict = if mode == HTTP {
            http1::DICT
        } else {
            wire::DICT
        };
        havoc(rng, &mut raw, dict, &[]);
    }
    [&[mode, variant], &raw[..]].concat()
}
