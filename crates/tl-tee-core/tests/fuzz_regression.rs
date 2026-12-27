//! Hostile documents for the JSON, wire, attestation and trust parsers: a fixed list with the exact
//! refusal of each, and a few thousand seeded cases. The checks behind them, among them a second
//! parser for JSON and one for the wire format, are those of the fuzzer in `tee/tcb/fuzz`, which
//! runs the same code over millions of cases.
#![allow(dead_code)] // the shared modules hold more than this file uses

#[path = "../../../fuzz/src/targets/attest.rs"]
mod attest;
#[path = "../../../fuzz/src/engine.rs"]
mod engine;
#[path = "../../../fuzz/src/fixtures.rs"]
mod fixtures;
#[path = "../../../fuzz/src/targets/json.rs"]
mod json;
#[path = "../../tl-enclave-kernel/src/json_out.rs"]
mod json_out;
mod testkit;
#[path = "../../../fuzz/src/targets/wire.rs"]
mod wire;

use engine::Rng;
use json::PROFILE_VLLM;
use tl_tee_core::json::PROFILE_STRICT;
use tl_tee_core::wire::{decode_message, InputManifestV4, KeyBundle, MemberCipherMeta};

fn cases(
    name: &str,
    count: u64,
    generate: fn(&mut Rng) -> Vec<u8>,
    run: fn(&[u8]) -> &'static str,
) {
    for index in 0..count {
        run(&generate(&mut Rng::for_case(1, name, index)));
    }
}

#[test]
fn json_refuses_each_hostile_document_for_its_own_reason() {
    for (doc, strict, vllm) in [
        // Escapes and surrogates.
        (r#"{"s":"\ud83d\ude00"}"#, "ok", "ok"),
        (r#"{"s":"\ud800"}"#, "surrogate", "surrogate"),
        (r#"{"s":"\ud800\n"}"#, "surrogate", "surrogate"),
        (r#"{"s":"\ud800\u0041"}"#, "unicode", "unicode"),
        (r#"{"s":"\ud800\ud800"}"#, "unicode", "unicode"),
        (r#"{"s":"\udc00"}"#, "unicode", "unicode"),
        (r#"{"s":"\udfff\ud800"}"#, "unicode", "unicode"),
        (r#"{"s":"\u+041"}"#, "bad hex", "bad hex"),
        (r#"{"s":"\u00"#, "bad unicode escape", "bad unicode escape"),
        (r#"{"s":"\x41"}"#, "escape", "escape"),
        (
            r#"{"s":"\"}"#,
            "unterminated or control char",
            "unterminated or control char",
        ),
        (
            "{\"s\":\"\0\"}",
            "unterminated or control char",
            "unterminated or control char",
        ),
        (
            "{\"s\":\"a\nb\"}",
            "unterminated or control char",
            "unterminated or control char",
        ),
        // The same key twice, as it is written and once it is read.
        (r#"{"a":1,"a":1}"#, "duplicate key", "duplicate key"),
        (r#"{"a":1,"\u0061":2}"#, "duplicate key", "duplicate key"),
        (r#"{"x":{"/":1,"\/":2}}"#, "duplicate key", "duplicate key"),
        // Numbers.
        (r#"{"n":9223372036854775807}"#, "ok", "ok"),
        (r#"{"n":9223372036854775808}"#, "i64", "i64"),
        (r#"{"n":-9223372036854775809}"#, "i64", "i64"),
        (r#"{"n":0.5}"#, "float", "ok"),
        (r#"{"n":1e9999}"#, "float", "non-finite"),
        (r#"{"n":-1e9999}"#, "float", "non-finite"),
        (r#"{"n":1e-9999}"#, "float", "ok"),
        (r#"{"n":NaN}"#, "token", "token"),
        (r#"{"n":Infinity}"#, "token", "token"),
        (r#"{"n":-Infinity}"#, "digits", "digits"),
        (r#"{"n":-0}"#, "neg zero", "neg zero"),
        (r#"{"n":007}"#, "zero", "zero"),
        // Structure.
        ("", "size bounds", "size bounds"),
        ("[]", "obj", "obj"),
        ("{}{}", "trailing", "trailing"),
        ("{}\0", "trailing", "trailing"),
        ("\u{feff}{}", "token", "token"),
        (r#"{"a":1,}"#, "key", "key"),
        (r#"{"a":[1,]}"#, "token", "token"),
        (r#"{"a" 1}"#, "delimiter", "delimiter"),
        (r#"{"a":nul}"#, "literal", "literal"),
        (r#"{"a":1/**/}"#, "container", "container"),
    ] {
        assert_eq!(
            json::document(doc.as_bytes(), PROFILE_STRICT),
            strict,
            "{doc:?}"
        );
        assert_eq!(
            json::document(doc.as_bytes(), PROFILE_VLLM),
            vllm,
            "{doc:?}"
        );
    }
    // Overlong, surrogate and out-of-range UTF-8.
    for bytes in [
        &b"\xc0\x80"[..],
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
        b"\xff",
        b"\xc3",
    ] {
        let doc = [&b"{\"s\":\""[..], bytes, b"\"}"].concat();
        assert_eq!(json::document(&doc, PROFILE_STRICT), "utf8");
    }
}

#[test]
fn json_limits_hold_exactly_and_deep_nesting_ends_early() {
    let nest = |n: usize| format!("{{\"d\":{}0{}}}", "[".repeat(n), "]".repeat(n));
    let nodes = |n: usize| format!("{{\"n\":[{}]}}", vec!["0"; n].join(","));
    let long = |n: usize| format!("{{\"s\":\"{}\"}}", "x".repeat(n - 8));
    let strict = |doc: String| json::document(doc.as_bytes(), PROFILE_STRICT);
    // The object, the arrays and the number inside them: 17 levels.
    assert_eq!((strict(nest(15)), strict(nest(16))), ("ok", "limits"));
    assert_eq!(
        (strict(nodes(16_382)), strict(nodes(16_383))),
        ("ok", "limits")
    );
    let most = PROFILE_STRICT.max_bytes;
    assert_eq!(
        (strict(long(most)), strict(long(most + 1))),
        ("ok", "size bounds")
    );
    for open in ["[", "{\"a\":"] {
        let endless = format!("{{\"d\":{}", open.repeat(1_000_000));
        assert_eq!(json::document(endless.as_bytes(), PROFILE_VLLM), "limits");
    }
    let over = long(PROFILE_VLLM.max_bytes + 1);
    assert_eq!(json::document(over.as_bytes(), PROFILE_VLLM), "size bounds");
}

#[test]
fn json_seeded_cases() {
    cases("json", 6000, json::generate, json::run);
}

#[test]
fn every_wire_type_refuses_every_cut_every_extra_byte_and_every_hostile_length() {
    let mut rng = Rng::new(7);
    for (i, kind) in wire::KINDS.iter().enumerate() {
        let raw = loop {
            let raw = wire::valid(i, &mut rng);
            if raw.len() < 1500 {
                break raw;
            }
        };
        assert_eq!(wire::one(kind, &raw), "ok", "{}", kind.name);
        for end in 0..raw.len() {
            assert_ne!(
                wire::one(kind, &raw[..end]),
                "ok",
                "{} cut at {end}",
                kind.name
            );
        }
        let longer = [&raw[..], b"\0"].concat();
        assert_eq!(wire::one(kind, &longer), "trailing bytes", "{}", kind.name);
        for version in [0, 3, 5, b'{', 255] {
            let mut other = raw.clone();
            other[0] = version;
            assert_eq!(wire::one(kind, &other), "wire version");
        }
        // All ones in the place of every four bytes. As a length it promises 4 GiB.
        for at in 1..raw.len() - 3 {
            let mut hostile = raw.clone();
            hostile[at..at + 4].copy_from_slice(&[0xff; 4]);
            wire::one(kind, &hostile);
        }
    }
}

#[test]
fn wire_ids_and_counts_hold_at_their_limits() {
    let manifest = |names: &[String]| {
        let mut raw = vec![4];
        raw.extend((names.len() as u32).to_be_bytes());
        for name in names {
            raw.extend((name.len() as u32).to_be_bytes());
            raw.extend(name.as_bytes());
            for hash in ["88", "99"] {
                raw.extend(64u32.to_be_bytes());
                raw.extend(hash.repeat(32).bytes());
            }
            raw.extend(1u64.to_be_bytes());
            raw.extend(16u64.to_be_bytes());
        }
        let outcome = wire::one(&wire::KINDS[11], &raw);
        assert_eq!(
            decode_message::<InputManifestV4>(&raw).is_ok(),
            outcome == "ok"
        );
        outcome
    };
    for id in [
        "", ".", "..", ".env", "../b", "a/b", "a\\b", "a\0", "a b", "é", "a\n",
    ] {
        assert_eq!(manifest(&[id.into()]), "bad id", "{id:?}");
    }
    assert_eq!(manifest(&["a".repeat(128)]), "ok");
    assert_eq!(manifest(&["a".repeat(129)]), "bad id");
    let names = |n: usize| (0..n).map(|i| format!("b{i:03}")).collect::<Vec<_>>();
    assert_eq!(manifest(&names(128)), "ok");
    assert_eq!(manifest(&names(129)), "too many bundles");
    assert_eq!(manifest(&[]), "empty map");
    assert_eq!(manifest(&["b".into(), "a".into()]), "map order");
    assert_eq!(manifest(&["a".into(), "a".into()]), "map order");
    // A count of 4 billion over no bytes asks for no memory.
    assert!(decode_message::<KeyBundle>(b"\x04\xff\xff\xff\xff").is_err());
}

/// Finding 1 of the fuzzer, fixed. 2^60 chunks need more than `u64::MAX` bytes, but the product
/// saturated there, so that one total passed. None may.
#[test]
fn chunk_counts_too_large_to_add_up_never_pass() {
    let meta = |chunks: u64, total: u64| {
        let mut raw = vec![4];
        for hash in ["88", "99"] {
            raw.extend(64u32.to_be_bytes());
            raw.extend(hash.repeat(32).bytes());
        }
        raw.extend(chunks.to_be_bytes());
        raw.extend(total.to_be_bytes());
        wire::one(&wire::KINDS[3], &raw);
        decode_message::<MemberCipherMeta>(&raw).is_ok()
    };
    assert!(meta(1, 16) && !meta(1, 15) && !meta(0, 16));
    assert!(meta((1 << 60) - 1, u64::MAX - 15) && meta((1 << 60) - 1, u64::MAX));
    for chunks in [1 << 60, (1 << 60) + 1, u64::MAX] {
        assert!(![16, u64::MAX - 1, u64::MAX]
            .into_iter()
            .any(|total| meta(chunks, total)));
    }
}

#[test]
fn wire_seeded_cases() {
    cases("wire", 6000, wire::generate, wire::run);
}

#[test]
fn tokens_with_the_wrong_shape_are_refused_before_any_signature() {
    let good = &fixtures::Fixtures::get().worker_jwt;
    let parts: Vec<&str> = good.split('.').collect();
    let [h, p, s] = parts[..] else { panic!() };
    let token = |token: &str| attest::run(&[&[0, 0], token.as_bytes()].concat());
    assert_eq!(token(good), "ok");
    for (raw, want) in [
        (String::new(), "bad token"),
        ("é".into(), "bad token"),
        ("A".repeat(65_537), "bad token"),
        ("A".into(), "jwt parts"),
        (".".into(), "jwt parts"),
        ("...".into(), "jwt parts"),
        (format!("{good}."), "jwt parts"),
        (format!("{good}.x"), "jwt parts"),
        ("..".into(), "size bounds"),
        (format!("{}.{p}.{s}", "A".repeat(16_388)), "header len"),
        (format!("{h}.{}=.{s}", &p[..p.len() - 1]), "bad b64"),
        (format!("{h}.{p}.{s}\n"), "bad b64"),
        (format!("{h}.{p}.{}", "A".repeat(2732)), "b64 limit"),
        (format!("{h}.{p}."), "rs256"),
        (format!("{h}.{}.{s}", fixtures::b64url(b"{}")), "rs256"),
        (format!("{p}.{h}.{s}"), "missing field"),
        (
            format!(
                "{}.{p}.{s}",
                fixtures::b64url(br#"{"alg":"none","x5c":[]}"#)
            ),
            "alg",
        ),
    ] {
        let start: String = raw.chars().take(40).collect();
        assert_eq!(token(&raw), want, "{start:?}");
    }
}

#[test]
fn merkle_proofs_of_every_small_tree_verify_and_every_change_fails() {
    // Tree size, index, what is changed, where, and with what; see `merkle` in the target.
    for size in 0..17 {
        for index in 0..=size {
            assert_eq!(
                attest::run(&[10, 0, size, index, 0]),
                "ok",
                "{size} {index}"
            );
        }
        for change in 1..10 {
            attest::run(&[10, 0, size, size / 2, change, 1, 3, 5, 1, 1, 1, 1]);
        }
    }
}

#[test]
fn attestation_and_trust_seeded_cases() {
    cases("attest", 1000, attest::generate, attest::run);
}
