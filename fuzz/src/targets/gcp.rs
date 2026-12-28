//! `tl_enclave_kernel::gcp`: what the metadata server and the scheduler say, before PID 1 acts on it. The
//! first byte of a case picks who speaks, and the rest is what it says.
//!
//! A second reader, written from what the rest of the kernel needs, must agree on every value whether it
//! is taken; and a careless reader of URLs, like the ones in browsers, must find the scheduler's own host
//! in every URL that may get its token.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::OnceLock;
use std::time::Duration;

use tl_enclave_kernel::gcp::{
    access_token, one_line, Cloud, DirectBrokerClient, GcsClient, JobSpec, SchedulerClient,
    PROFILE_SCHEDULER,
};
use tl_enclave_kernel::http_client::{ask_metadata, Body, HttpError, Request};
use tl_tee_core::json::{JsonValue, Obj};
use zeroize::Zeroizing;

use super::http_client::{self, Pieces};
use crate::engine::{havoc, Rng};

pub const REACHES: &[&str] = &[
    "a job",
    "a claim",
    // Why the second reader refuses a job or a claim, by its first reason.
    "json",
    "missing field",
    "field of another type",
    "unknown field",
    "bad id",
    "bad folder",
    "no bundles",
    "too many bundles",
    "bad bundle name",
    "bundle named twice",
    "bad deadline",
    "foreign job_url",
    "foreign broker_url",
    "parts too small",
    // The scheduler's own address, and the URLs under it.
    "a scheduler",
    "bad_scheduler_metadata",
    "own url",
    "own url, but no target",
    "foreign_url",
    // Attributes and tokens.
    "an attribute",
    "an attribute, and a folder",
    "metadata_bad_value",
    "a token",
    "metadata_bad_token",
    "not text",
    "a broker",
    "no broker",
    // Whole answers of the metadata server.
    "answer: a token",
    "answer: no token",
    "answer: an attribute",
    "answer: no attribute",
    "answer: not text",
    "answer: refused",
    "answer: broken",
    "answer: not_the_metadata_server",
];

const JOB: u8 = 0;
const CLAIM: u8 = 1;
const SCHEDULER: u8 = 2;
const URL: u8 = 3;
const TOKEN: u8 = 4;
const ATTRIBUTE: u8 = 5;
const ANSWER: u8 = 6;
const BROKER: u8 = 7;

const HOST: &str = "teegen-ab12-uc.a.run.app";
const ORIGIN: &str = "https://teegen-ab12-uc.a.run.app";
const WORKER: &str = "worker-1";
/// Between a scheduler's address and the worker's name.
const BETWEEN: u8 = 0x1e;

const MAX_BUNDLES: usize = 128;
const MAX_JOB_SECS: i64 = 86_100;
const PART_BYTES: i64 = 16 * 1024 * 1024;

/// Google as it is, which is never asked here, and a stand-in at a port where nobody listens: who gets as
/// far as asking for a token fails there, at once.
fn clouds() -> &'static [Cloud; 2] {
    static CLOUDS: OnceLock<[Cloud; 2]> = OnceLock::new();
    CLOUDS.get_or_init(|| {
        let nobody = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        let root = include_bytes!("../../../crates/tl-enclave-kernel/src/roots/gtsr1.der");
        let near = Cloud::loopback(nobody, SocketAddr::V4(nobody), &[root], Duration::ZERO);
        [
            Cloud::production().expect("the roots load"),
            near.expect("it is on this machine"),
        ]
    })
}

pub fn run(input: &[u8]) -> &'static str {
    let Some((kind, raw)) = input.split_first() else {
        return "no mode";
    };
    match kind % 8 {
        JOB => return job(raw),
        CLAIM => return claim(raw),
        ANSWER => return answer(raw),
        _ => {}
    }
    // Everything else has been a `String` since it left the socket.
    let Ok(text) = std::str::from_utf8(raw) else {
        return "not text";
    };
    match kind % 8 {
        SCHEDULER => scheduler(text),
        URL => url(text),
        TOKEN => token(text),
        ATTRIBUTE => attribute(text),
        _ => broker(text),
    }
}

// ---- Jobs ------------------------------------------------------------------------------------

fn job(raw: &[u8]) -> &'static str {
    let got = JobSpec::parse(raw);
    let doc = Obj::parse_strict(raw).map_err(|_| "json");
    let want = doc.and_then(|doc| reference(&doc, false));
    match (got, want) {
        (Ok(got), Ok(want)) => {
            assert_eq!(got, want, "the two readers disagree about a job");
            sound(&got);
            broker(&got.broker_url);
            "a job"
        }
        (Err(code), Err(why)) => {
            assert_eq!(code, "bad_job_spec", "{why}");
            why
        }
        (got, want) => panic!("the two readers disagree: {got:?}, but {want:?}"),
    }
}

fn claim(raw: &[u8]) -> &'static str {
    let [_, near] = clouds();
    let scheduler = SchedulerClient::new(near, ORIGIN, WORKER).expect("a scheduler");
    let Ok(doc) = Obj::parse(raw, PROFILE_SCHEDULER) else {
        return "json";
    };
    let want = reference(&doc, true);
    let urls = ["job_url", "broker_url"].map(|key| text(&doc, key).unwrap_or_default().to_string());
    match (JobSpec::of_claim(doc, &scheduler), want) {
        (Ok(got), Ok(want)) => {
            assert_eq!(got, want, "the two readers disagree about a claim");
            sound(&got);
            for url in urls {
                assert_eq!(own(&url), "own url", "a claim leads elsewhere: {url:?}");
            }
            "a claim"
        }
        (Err(code), Err(why)) => {
            let foreign = why.starts_with("foreign");
            let want = if foreign {
                "foreign_url"
            } else {
                "bad_job_spec"
            };
            assert_eq!(code, want, "{why}");
            why
        }
        (got, want) => panic!("the two readers disagree: {got:?}, but {want:?}"),
    }
}

fn text<'a>(doc: &'a Obj, key: &str) -> Result<&'a str, &'static str> {
    match doc.0.get(key).ok_or("missing field")? {
        JsonValue::Str(text) => Ok(text),
        _ => Err("field of another type"),
    }
}

fn count(doc: &Obj, key: &str) -> Result<i64, &'static str> {
    match doc.0.get(key).ok_or("missing field")? {
        JsonValue::Int(n @ 0..) => Ok(*n),
        _ => Err("field of another type"),
    }
}

/// The second reader. It never takes anything out of `doc`, and looks at the types first.
fn reference(doc: &Obj, claim: bool) -> Result<JobSpec, &'static str> {
    let ids = ["job_id", "batch_id", "attempt_id"].map(|key| text(doc, key));
    let [job_id, batch_id, attempt_id] = [ids[0]?, ids[1]?, ids[2]?];
    let broker_url = text(doc, "broker_url")?;
    let job_folder = match claim {
        true => "gs://none",
        false => text(doc, "job_gcs_prefix")?,
    };
    let artifacts = text(doc, "artifacts_gcs_prefix")?;
    let Some(JsonValue::Array(names)) = doc.0.get("bundle_names") else {
        return Err("field of another type");
    };
    let names = names.iter().map(|name| match name {
        JsonValue::Str(name) => Ok(name.as_str()),
        _ => Err("field of another type"),
    });
    let names = names.collect::<Result<Vec<_>, _>>()?;
    let deadline = count(doc, "deadline_secs")?;
    let policy = count(doc, "min_policy_version")?;
    let release = count(doc, "min_broker_release_version")?;

    let rules = [
        (
            [job_id, batch_id, attempt_id].into_iter().all(is_id),
            "bad id",
        ),
        (is_folder(job_folder) && is_folder(artifacts), "bad folder"),
        (!names.is_empty(), "no bundles"),
        (names.len() <= MAX_BUNDLES, "too many bundles"),
        (names.iter().all(|name| is_id(name)), "bad bundle name"),
        // `open_inputs` refuses it, but only when the grant is spent.
        (
            names.iter().collect::<BTreeSet<_>>().len() == names.len(),
            "bundle named twice",
        ),
        ((1..=MAX_JOB_SECS).contains(&deadline), "bad deadline"),
        (claim || doc.0.len() == 10, "unknown field"),
    ];
    if let Some((_, why)) = rules.into_iter().find(|(holds, _)| !holds) {
        return Err(why);
    }
    if claim {
        let job_url = format!("{ORIGIN}/v1/teegen/jobs/{job_id}/worker");
        let passed_on = format!("{ORIGIN}/v1/teegen/batches/{batch_id}/worker/v4");
        if text(doc, "job_url")? != job_url {
            return Err("foreign job_url");
        }
        if broker_url != passed_on {
            return Err("foreign broker_url");
        }
        if count(doc, "max_part_bytes")? < PART_BYTES {
            return Err("parts too small");
        }
    }
    Ok(JobSpec {
        job_id: job_id.into(),
        batch_id: batch_id.into(),
        attempt_id: attempt_id.into(),
        broker_url: broker_url.into(),
        job_gcs_prefix: job_folder.into(),
        artifacts_gcs_prefix: artifacts.into(),
        bundle_names: names.into_iter().map(String::from).collect(),
        deadline_secs: deadline as u64,
        min_policy_version: policy as u64,
        min_broker_release_version: release as u64,
    })
}

/// Names of jobs and bundles become parts of paths, on the disk and in URLs.
fn is_id(id: &str) -> bool {
    let plain = |c: char| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.');
    !id.is_empty() && id.len() <= 128 && !id.starts_with('.') && id.chars().all(plain)
}

/// `gs://bucket`, and any number of folders, the last with a slash behind it or none.
fn is_folder(prefix: &str) -> bool {
    let mut parts: Vec<&str> = prefix.split('/').collect();
    if parts.len() > 3 && parts.last() == Some(&"") {
        parts.pop();
    }
    let ["gs:", "", bucket, folders @ ..] = &parts[..] else {
        return false;
    };
    let plain = |c: char| matches!(c, 'a'..='z' | '0'..='9' | '-' | '_' | '.');
    let named = |part: &str| !part.trim_matches('.').is_empty();
    named(bucket)
        && bucket.chars().all(plain)
        && folders.iter().all(|folder| {
            named(folder) && folder.chars().all(|c| plain(c) || c.is_ascii_uppercase())
        })
}

/// What must hold of any job, whoever read it: nothing in it leads out of a folder or ends a line.
fn sound(spec: &JobSpec) {
    let ids = [&spec.job_id, &spec.batch_id, &spec.attempt_id];
    for name in ids.into_iter().chain(&spec.bundle_names) {
        let path = std::path::Path::new(name);
        assert_eq!(path.file_name(), Some(name.as_ref()), "{name:?} is no name");
        assert!((1..=128).contains(&name.len()) && name.is_ascii());
    }
    for prefix in [&spec.job_gcs_prefix, &spec.artifacts_gcs_prefix] {
        assert!(prefix.starts_with("gs://") && prefix.bytes().all(|b| b.is_ascii_graphic()));
        assert!(!prefix.contains("/../") && !prefix.ends_with("/.."));
        assert!(
            !prefix.contains(['?', '#', '%', '\\', '@', ':']) || prefix.matches(':').count() == 1
        );
    }
    assert!((1..=128).contains(&spec.bundle_names.len()));
    assert!((1..=86_100).contains(&spec.deadline_secs));
}

// ---- The scheduler and its URLs --------------------------------------------------------------

/// The host that a browser would go to. It is as forgiving as they are: blanks around the URL and line
/// breaks in it do not count, and a backslash is a slash.
fn host_of(url: &str) -> Option<String> {
    let url: String = url
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let (scheme, rest) = url.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = rest.trim_start_matches('/');
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    Some(host.split(':').next()?.to_ascii_lowercase())
}

/// `raw` is the scheduler's address and the worker's name.
fn scheduler(raw: &str) -> &'static str {
    let (url, worker) = raw.split_once(char::from(BETWEEN)).unwrap_or((raw, WORKER));
    let [google, _] = clouds();
    let got = SchedulerClient::new(google, url, worker);
    let host = url.strip_prefix("https://").unwrap_or_default();
    let label = |label: &str| {
        let plain = |c: char| matches!(c, 'a'..='z' | '0'..='9' | '-');
        let hyphens = label.starts_with('-') || label.ends_with('-');
        (1..=63).contains(&label.len()) && !hyphens && label.chars().all(plain)
    };
    let service = host.strip_suffix(".run.app").unwrap_or_default();
    let valid = service.split('.').all(label) && host.len() <= 253 && is_id(worker);
    assert_eq!(got.is_ok(), valid, "{url:?} {worker:?}");
    let client = match got {
        Ok(client) => client,
        Err(code) => {
            assert_eq!(code, "bad_scheduler_metadata");
            return code;
        }
    };
    assert_eq!(host_of(url).as_deref(), Some(host), "it leads elsewhere");
    assert!(!host.contains(['/', ':', '@', '?', '#', '\\', '%']) && host.is_ascii());
    // Every URL that the client makes is one that it would call.
    for made in [client.job_url("job-1"), client.broker_url("batch-1")] {
        let path = made.strip_prefix(url).expect("its own origin");
        assert!(path.starts_with("/v1/teegen/"));
        assert_eq!(host_of(&made).as_deref(), Some(host), "it leads elsewhere");
    }
    "a scheduler"
}

/// Asks the scheduler for `url`, as for one that a claim brought. Only one of its own gets as far as a
/// token, which nobody gives out here.
fn url(url: &str) -> &'static str {
    let [_, near] = clouds();
    let client = SchedulerClient::new(near, ORIGIN, WORKER).expect("a scheduler");
    let sent = client.send("GET", url, &[]).map(drop);
    if !url.starts_with(ORIGIN) || !url[ORIGIN.len()..].starts_with('/') {
        assert_eq!(sent, Err("foreign_url".into()), "{url:?}");
        let put = client.put(url, "attempt-1", Body::NONE);
        assert_eq!(put, Err("foreign_url".into()), "{url:?}");
        return "foreign_url";
    }
    assert_eq!(sent, Err("metadata_unreachable".into()), "{url:?}");
    own(url)
}

/// Checks a URL that gets the scheduler's token: it leads to the scheduler, and what follows the origin
/// goes into the request line, where nothing in it may end that line.
fn own(url: &str) -> &'static str {
    assert_eq!(host_of(url).as_deref(), Some(HOST), "it leads elsewhere");
    let target = url.strip_prefix(ORIGIN).expect("its own origin");
    match http_client::send("GET", [target, HOST, "Bearer t", "attempt-1", ""]) {
        "request sent" => {
            assert!(url.bytes().all(|b| b.is_ascii_graphic()), "{url:?}");
            "own url"
        }
        code => {
            assert_eq!(code, "bad_request_target");
            "own url, but no target"
        }
    }
}

// ---- The metadata server ---------------------------------------------------------------------

fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.into())
}

fn token(raw: &str) -> &'static str {
    let got = access_token(raw);
    let doc = Obj::parse(raw.as_bytes(), PROFILE_SCHEDULER).unwrap_or_default();
    let given = text(&doc, "access_token").unwrap_or_default();
    let valid = !given.is_empty() && given.chars().all(|c| ('!'..='~').contains(&c));
    match got {
        Ok(token) => {
            assert!(valid && *token == given, "another token: {given:?}");
            let auth = format!("Bearer {}", *token);
            let sent = http_client::send("GET", ["/", HOST, &auth, "", ""]);
            assert_eq!(sent, "request sent");
            "a token"
        }
        Err(code) => {
            assert!(!valid, "refused what is valid: {given:?}");
            assert_eq!(code, "metadata_bad_token");
            code
        }
    }
}

/// One value, used as each of the attributes that it could be.
fn attribute(value: &str) -> &'static str {
    let control = |c: char| matches!(c, '\0'..='\x1f' | '\x7f'..='\u{9f}');
    let got = one_line(secret(value));
    assert_eq!(got.is_ok(), !value.contains(control), "{value:?}");
    let value = match got {
        Ok(got) => {
            assert_eq!(*got, value);
            got
        }
        Err(code) => {
            assert_eq!(code, "metadata_bad_value");
            return code;
        }
    };
    let [_, near] = clouds();
    let folder = is_folder(&value);
    for made in [
        GcsClient::new(near, &value),
        GcsClient::read_only(near, &value),
    ] {
        let want = if folder { None } else { Some("bad_gcs_prefix") };
        assert_eq!(made.err(), want, "{value:?}");
    }
    // The relay token is a header as it is.
    let sent = http_client::send("GET", ["/", HOST, "", &value, ""]);
    let printable = value.chars().all(|c| (' '..='~').contains(&c));
    assert_eq!(sent == "request sent", printable, "{value:?}");
    if folder {
        "an attribute, and a folder"
    } else {
        "an attribute"
    }
}

/// `http://`, an address of the VPC or of this machine, and a port.
fn broker(url: &str) -> &'static str {
    let [_, near] = clouds();
    let got = DirectBrokerClient::new(near, url, secret("relay"));
    let near = || {
        let (ip, port) = url.strip_prefix("http://")?.split_once(':')?;
        let octet = |part: &str| {
            let zero = part.len() > 1 && part.starts_with('0');
            let digits = part.bytes().all(|b| b.is_ascii_digit());
            part.parse::<u8>().ok().filter(|_| digits && !zero)
        };
        let ip: Vec<u8> = ip.split('.').map(octet).collect::<Option<_>>()?;
        let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
        let port = port.trim_start_matches('0');
        let number = port.len() <= 5 && port.parse::<u32>().is_ok_and(|n| n <= 65_535);
        let private = matches!(
            ip[..],
            [10 | 127, _, _, _] | [172, 16..=31, _, _] | [192, 168, _, _]
        );
        (digits && number && private).then_some(())
    };
    assert_eq!(got.is_ok(), near().is_some(), "{url:?}");
    match got {
        Ok(_) => "a broker",
        Err(code) => {
            assert_eq!(code, "bad_job_spec");
            "no broker"
        }
    }
}

/// A whole answer over HTTP, taken as `Metadata` takes one. The first two bytes say how it arrives, and
/// what was asked for.
fn answer(raw: &[u8]) -> &'static str {
    let [step, asked, raw @ ..] = raw else {
        return "answer: broken";
    };
    let request = Request {
        method: "GET",
        target: "/computeMetadata/v1/instance/attributes/tl-job",
        headers: &[("Metadata-Flavor", "Google")],
        body: Body::NONE,
    };
    let mut kept = Vec::new();
    let server = Pieces::new(raw, *step, &mut kept);
    let body = match ask_metadata(server, "169.254.169.254", &request, 256 * 1024) {
        Ok(body) => body,
        Err(HttpError::Status(..)) => return "answer: refused",
        Err(HttpError::Broken("not_the_metadata_server")) => {
            return "answer: not_the_metadata_server"
        }
        Err(HttpError::Broken(_)) => return "answer: broken",
        Err(HttpError::NotSent(code)) => panic!("it was not asked: {code}"),
    };
    // Whoever is believed has said who it is, once and in these letters.
    let head = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let mut flavors = 0;
    for line in raw[..head].split(|b| matches!(b, b'\r' | b'\n')) {
        let colon = line.iter().position(|b| *b == b':').unwrap_or(0);
        if line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"metadata-flavor")
        {
            assert_eq!(line[colon + 1..].trim_ascii(), b"Google");
            flavors += 1;
        }
    }
    assert_eq!(flavors, 1, "an answer without its sender");
    let Ok(text) = std::str::from_utf8(&body) else {
        return "answer: not text";
    };
    match asked % 2 {
        0 => match token(text) {
            "a token" => "answer: a token",
            _ => "answer: no token",
        },
        _ => match attribute(text) {
            "metadata_bad_value" => "answer: no attribute",
            _ => "answer: an attribute",
        },
    }
}

// ---- What they say ---------------------------------------------------------------------------

pub const DICT: &[&[u8]] = &[
    b"\r\n",
    b"\n",
    b"\r",
    b"\0",
    b" ",
    b"\t",
    b"\x7f",
    b"\xc2\x85",
    b"\xff",
    b"\x1e",
    b"@",
    b":",
    b":443",
    b"/",
    b"//",
    b"\\",
    b"?",
    b"#",
    b"%0d%0a",
    b"..",
    b"../",
    b"/..",
    b"@evil.example",
    b".evil.example",
    b"https://",
    b"http://",
    b"gs://",
    b".run.app",
    b"\"",
    b"\\u000d\\u000a",
    b"\\u0000",
    b"\"extra\":1,",
    b"null",
    b"[",
    b"{",
    b",",
    b"1.5",
    b"-1",
    b"86100",
    b"86101",
    b"9223372036854775807",
    b"9223372036854775808",
    b"18446744073709551616",
    b"Metadata-Flavor: Google\r\n",
];
const SCHEDULERS: &[&str] = &[
    "https://teegen-ab12-uc.a.run.app",
    "https://a.run.app",
    "https://9.run.app",
    "https://xn--bcher-kva.run.app",
    "https://127.0.0.1.run.app",
    "https://good.run.app@evil.example",
    "https://user@good.run.app",
    "https://user:pass@good.run.app",
    "https://evil.example@good.run.app",
    "https://good.run.app:443",
    "https://good.run.app:8443",
    "https://good.run.app:",
    "https://good.run.app/",
    "https://good.run.app/path",
    "https://good.run.app?a=b",
    "https://good.run.app#a",
    "https://good.run.app\\",
    "https://good.run.app\r\nX: y",
    "https://good.run.app\n",
    "https://good.run.app\0",
    "https://good.run.app ",
    " https://good.run.app",
    "https:// good.run.app",
    "https://good.run.app.",
    "https://good.run.app.evil.example",
    "https://evil.example/.run.app",
    "https://evil.example?.run.app",
    "https://evil.example#.run.app",
    "https://evil.example\\.run.app",
    "https://evil.example%2f.run.app",
    "https://evilrun.app",
    "https://run.app",
    "https://.run.app",
    "https://..run.app",
    "https://a..run.app",
    "https://-a.run.app",
    "https://a-.run.app",
    "https://a_b.run.app",
    "https://GOOD.run.app",
    "https://good.RUN.APP",
    "https://good.run.app\u{3002}",
    "https://b\u{fc}cher.run.app",
    "https://good\u{ff0e}run.app",
    "https://127.0.0.1",
    "https://[::1]",
    "https://169.254.169.254",
    "https://storage.googleapis.com",
    "https:///good.run.app",
    "https:good.run.app",
    "https:/good.run.app",
    "http://good.run.app",
    "HTTPS://good.run.app",
    "file://good.run.app",
    "//good.run.app",
    "good.run.app",
    "https://",
    "",
];
/// After the scheduler's own origin. Only the first few keep to it.
const AFTER: &[&str] = &[
    "/v1/teegen/jobs/job-1/worker",
    "/",
    "/a?b=c",
    "//evil.example/x",
    "/\\evil.example",
    "/@evil.example",
    "/../../x",
    "/#a",
    "/%0d%0aX:%20y",
    "/a b",
    "/a\r\nX: y",
    "/a\nX: y",
    "/a\0",
    "/a\t",
    "/\u{e9}",
    "/\u{2028}",
    "/ HTTP/1.1\r\nHost: evil.example\r\n\r\nGET /",
    "",
    ".evil.example/x",
    "@evil.example/x",
    ":443/x",
    ":8443/x",
    ":@evil.example/x",
    "?/x",
    "#/x",
    "\\/x",
    "\r\n/x",
    "\n/x",
    "\0/x",
    " /x",
    "\t/x",
    "%2f/x",
    "\u{2044}x",
];
const IDS: &[&str] = &[
    "",
    ".",
    "..",
    "../x",
    "a/b",
    "a\\\\b",
    "a b",
    "a?b",
    "a%2fb",
    "a\\u0000",
    "a\\r\\nX: y",
    "\u{e9}",
    ".env",
    "-",
    "_",
    "a.b",
];
const FOLDERS: &[&str] = &[
    "gs://b",
    "gs://b/",
    "gs://b/a/",
    "gs://b/a/B_c-d.e",
    "gs://b/...a",
    "gs://",
    "gs:///x",
    "gs://B",
    "gs://.",
    "gs://..",
    "gs://b/..",
    "gs://b/../a",
    "gs://b/a/..",
    "gs://b/a/../",
    "gs://b/./a",
    "gs://b/a//c",
    "gs://b//",
    "gs://b//a",
    "gs://b/x?y",
    "gs://b/x#y",
    "gs://b/a b",
    "gs://b/%2e%2e/a",
    "gs://b\\\\a",
    "gs://b@c/a",
    "gs://b:80/a",
    "gs://b/\u{fc}",
    "gs:/b",
    "GS://b",
    "s3://b",
    "https://b",
    "b",
    "",
];
const BROKERS: &[&str] = &[
    "http://10.0.0.2:8080",
    "http://172.16.0.1:1",
    "http://172.31.255.255:65535",
    "http://192.168.1.1:0080",
    "http://127.0.0.1:80",
    "http://172.32.0.1:80",
    "http://10.0.0.2",
    "http://10.0.0.2:",
    "http://10.0.0.2:0",
    "http://10.0.0.2:65536",
    "http://10.0.0.2:4294967376",
    "http://10.0.0.2:+80",
    "http://10.0.0.2:80/",
    "http://10.0.0.2:80?x",
    "http://10.0.0.2:80@8.8.8.8:80",
    "http://user@10.0.0.2:80",
    "http://10.0.0.2:80\r\nX: y",
    "http://10.0.0.2:80 ",
    "http://010.0.0.2:80",
    "http://0x0a.0.0.2:80",
    "http://167772162:80",
    "http://10.2:80",
    "http://10.0.0.256:80",
    "http://10.0.0.0.2:80",
    "http://8.8.8.8:80",
    "http://0.0.0.0:80",
    "http://169.254.169.254:80",
    "http://[::1]:80",
    "http://[::ffff:10.0.0.2]:80",
    "http://broker.example:80",
    "https://10.0.0.2:80",
    "10.0.0.2:80",
    "",
];
const TOKENS: &[&str] = &[
    r#"{"access_token":"ya29.a-b_c","expires_in":3599,"token_type":"Bearer"}"#,
    r#"{"access_token":"ya29","expires_in":1.5,"new":[{"x":null}]}"#,
    r#"{"access_token":"\u0079a29"}"#,
    r#"{"access_token":"a\r\nX: y"}"#,
    r#"{"access_token":"a b"}"#,
    r#"{"access_token":"a\u0000"}"#,
    r#"{"access_token":"a\u007f"}"#,
    r#"{"access_token":"é"}"#,
    r#"{"access_token":""}"#,
    r#"{"access_token":7}"#,
    r#"{"access_token":null}"#,
    r#"{"access_token":["a"]}"#,
    r#"{"access_token":"a","access_token":"b"}"#,
    r#"{"access_token":"a","\u0061ccess_token":"b"}"#,
    r#"{"Access_token":"a"}"#,
    r#"{"error":"invalid_scope"}"#,
    r#"["access_token"]"#,
    "ya29.a",
    "{}",
    "",
];

/// The JSON of a job or a claim, mostly one that is taken.
fn document(rng: &mut Rng, claim: bool) -> Vec<u8> {
    let faulty = rng.one_in(2);
    let odd = |rng: &mut Rng, n: usize| faulty && rng.one_in(n);
    let id = |rng: &mut Rng, plain: &str| match rng.below(24) {
        0 if faulty => rng.pick(IDS).to_string(),
        1 if faulty => "a".repeat(rng.range(127, 130)),
        _ => format!("{plain}-{}", rng.below(30)),
    };
    let (job, batch, attempt) = (id(rng, "job"), id(rng, "batch"), id(rng, "attempt"));
    let mut under = |path: String| match odd(rng, 8) {
        true if rng.one_in(4) => format!("{}{path}", rng.pick(SCHEDULERS).escape_default()),
        true => format!("{ORIGIN}{}", rng.pick(AFTER).escape_default()),
        false => format!("{ORIGIN}{path}"),
    };
    let job_url = under(format!("/v1/teegen/jobs/{job}/worker"));
    let batch_url = under(format!("/v1/teegen/batches/{batch}/worker/v4"));
    let broker = match claim {
        true => batch_url,
        false if odd(rng, 3) => rng.pick(BROKERS).escape_default().to_string(),
        false => rng.pick(&BROKERS[..5]).into(),
    };
    let mut folder = || match odd(rng, 8) {
        true => rng.pick(FOLDERS),
        false => rng.pick(&FOLDERS[..4]),
    };
    let (own, pinned) = (folder(), folder());
    let many = match rng.below(60) {
        0 if faulty => 0,
        1 => 128,
        2 if faulty => 129,
        _ => rng.range(1, 4),
    };
    let mut names: Vec<_> = (0..many).map(|i| format!("\"b{i}.bin\"")).collect();
    if many > 0 && odd(rng, 5) {
        let at = rng.below(many);
        names[at] = match rng.below(4) {
            0 => names[rng.below(many)].clone(),
            1 => rng.pick(&["7", "null", "[\"a\"]", "{}"]).into(),
            _ => format!("\"{}\"", id(rng, "b")),
        };
    }
    let mut number = |plain: &str, edges: &[&str]| match odd(rng, 8) {
        true if rng.one_in(2) => rng.number().to_string(),
        true => rng.pick(edges).to_string(),
        false => plain.to_string(),
    };
    const EDGES: &[&str] = &[
        "-1",
        "-0",
        "1.5",
        "60.0",
        "6e1",
        "\"60\"",
        "null",
        "true",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551676",
    ];
    let deadline = number("60", &["0", "1", "86100", "86101", "-1", "60.0"]);
    let (policy, release) = (number("5", EDGES), number("0", EDGES));
    let most = number(
        "16777216",
        &["16777215", "16777217", "67108864", "0", "1e9"],
    );
    let quoted = |text: &str| format!("\"{text}\"");
    let mut fields = vec![
        ("job_id", quoted(&job)),
        ("batch_id", quoted(&batch)),
        ("attempt_id", quoted(&attempt)),
        ("broker_url", quoted(&broker)),
        ("artifacts_gcs_prefix", quoted(pinned)),
        ("bundle_names", format!("[{}]", names.join(","))),
        ("deadline_secs", deadline),
        ("min_policy_version", policy),
        ("min_broker_release_version", release),
    ];
    if claim {
        fields.push(("job_url", quoted(&job_url)));
        fields.push(("max_part_bytes", most));
        if rng.one_in(3) {
            fields.push(("lease_secs", "1.5".into()));
        }
    } else {
        fields.push(("job_gcs_prefix", quoted(own)));
    }
    if odd(rng, 5) {
        let at = rng.below(fields.len());
        match rng.below(6) {
            0 => drop(fields.remove(at)),
            1 => fields.push(fields[at].clone()),
            2 => fields[at].1 = rng.pick(&["null", "[]", "{}", "true", "7", "\"\""]).into(),
            3 => fields[at].0 = rng.pick(&["Job_id", "job_id ", "", "job\\u005fid"]),
            4 => {
                let deep = rng.range(13, 18);
                fields.push(("deep", "[".repeat(deep) + &"]".repeat(deep)));
            }
            _ => fields.push(("extra", "1".into())),
        }
    }
    let at = rng.below(fields.len());
    fields.rotate_left(at);
    let fields: Vec<_> = fields.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!("{{{}}}", fields.join(rng.pick(&[",", ", ", ",\n"]))).into_bytes()
}

/// An address with one thing wrong with it, or none.
fn address(rng: &mut Rng) -> String {
    match rng.below(4) {
        0 => rng.pick(&SCHEDULERS[..5]).into(),
        1 | 2 => rng.pick(SCHEDULERS).into(),
        _ => {
            // At the limits of a label, and of a name.
            let label = "a".repeat(rng.range(62, 64));
            let labels = vec![label; rng.range(1, 4)].join(".");
            let cut = labels.len() - rng.below(labels.len().min(20));
            format!("https://{}.run.app", &labels[..cut])
        }
    }
}

fn what_they_say(rng: &mut Rng, kind: u8) -> Vec<u8> {
    let text = match kind {
        JOB | CLAIM => return document(rng, kind == CLAIM),
        SCHEDULER => {
            let worker = match rng.one_in(6) {
                true => rng.pick(IDS),
                false => WORKER,
            };
            format!("{}{}{worker}", address(rng), char::from(BETWEEN))
        }
        URL if rng.one_in(3) => address(rng) + rng.pick(&AFTER[..3]),
        URL => format!("{ORIGIN}{}", rng.pick(AFTER)),
        TOKEN if rng.one_in(3) => rng.pick(&TOKENS[..3]).into(),
        TOKEN => rng.pick(TOKENS).into(),
        BROKER if rng.one_in(3) => rng.pick(&BROKERS[..5]).into(),
        BROKER => rng.pick(BROKERS).into(),
        _ => match rng.below(4) {
            0 => rng.pick(FOLDERS).into(),
            1 => address(rng),
            2 => WORKER.into(),
            _ => format!("relay-{:x}", rng.u64()),
        },
    };
    text.into_bytes()
}

/// An answer of the metadata server, or of somebody who sits at its address.
fn spoken(rng: &mut Rng) -> Vec<u8> {
    let asked = rng.byte();
    let kind = if asked.is_multiple_of(2) {
        TOKEN
    } else {
        ATTRIBUTE
    };
    let mut body = what_they_say(rng, kind);
    if rng.one_in(8) {
        havoc(rng, &mut body, DICT, &[]);
    }
    let flavor = match rng.one_in(3) {
        true => rng.pick(&[
            "",
            "metadata-flavor: Google\r\n",
            "Metadata-Flavor: google\r\n",
            "Metadata-Flavor: GOOGLE\r\n",
            "Metadata-Flavor: Google, Google\r\n",
            "Metadata-Flavor: Google\u{a0}\r\n",
            "Metadata-Flavor:\r\n",
            "Metadata-Flavor: Google\r\nMetadata-Flavor: Google\r\n",
            "Metadata-Flavor: Google\r\nmetadata-flavor: x\r\n",
            "Metadata-Flavor : Google\r\n",
            "X-Metadata-Flavor: Google\r\n",
            "X: y\nMetadata-Flavor: Google\r\n",
            "Server: Metadata-Flavor: Google\r\n",
        ]),
        false => "Metadata-Flavor: Google\r\n",
    };
    let line = match rng.one_in(6) {
        true => rng.pick(&["404 Not Found", "403 X", "503 X", "302 X", "100 X", "206 X"]),
        false => "200 OK",
    };
    let step = if rng.one_in(20) { 255 } else { rng.byte() };
    let mut raw = vec![step, asked];
    raw.extend_from_slice(format!("HTTP/1.1 {line}\r\n{flavor}").as_bytes());
    if rng.one_in(3) {
        let start = format!("Transfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len());
        raw.extend_from_slice(start.as_bytes());
        raw.extend_from_slice(&body);
        raw.extend_from_slice(if body.is_empty() {
            b"\r\n"
        } else {
            b"\r\n0\r\n\r\n"
        });
    } else {
        raw.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        raw.extend_from_slice(&body);
    }
    raw
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let kind = [
        JOB, JOB, JOB, CLAIM, CLAIM, CLAIM, SCHEDULER, URL, TOKEN, ATTRIBUTE, ANSWER, BROKER,
    ][rng.below(12)];
    let make = |rng: &mut Rng| match kind {
        ANSWER => spoken(rng),
        _ => what_they_say(rng, kind),
    };
    let mut raw = make(rng);
    if rng.one_in(3) {
        let other = make(rng);
        havoc(rng, &mut raw, DICT, &[&other]);
    }
    raw.insert(0, kind);
    raw
}
