//! Entry point of the static broker binary. It refuses to serve with swap on, without the pinned
//! trust documents, without a relay token, or before the launcher has attested its identity.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tl_key_broker::http::{Server, CONN_DEADLINE};
use tl_key_broker::http1::{ensure, fetch_launcher_pki_token, now_unix_checked, LAUNCHER_UDS};
use tl_key_broker::state::{BrokerConfig, BrokerState, BOOT_JWT_REFRESH_SECS};
use tl_tee_core::trust::RootsV1;
use tl_tee_core::wire::BROKER_AUDIENCE_V4;

const TOKEN_REFRESH: Duration = Duration::from_secs(BOOT_JWT_REFRESH_SECS.unsigned_abs());
const BACKGROUND_TICK: Duration = Duration::from_secs(30);

/// Compute Engine's metadata server, by address because the image has no resolver. The relay token is
/// the VM's own attribute `tl-relay-token`, read once, at start. It must not come as a setting: every
/// verifier refuses a VM whose environment was overridden at launch (`tee-env-*`), and one baked into
/// the image is no secret. The attribute is none to whoever may read this VM's metadata either. It
/// only keeps strangers off the routes; no key and no attestation rests on it.
const METADATA_SERVER: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80);
const RELAY_TOKEN_PATH: &str = "/computeMetadata/v1/instance/attributes/tl-relay-token";
const MAX_RELAY_TOKEN_BYTES: usize = 4096;
const MAX_METADATA_ANSWER_BYTES: u64 = 16 * 1024;

/// Keeps the keys in RAM out of swap, core dumps and other processes' reach.
#[cfg(target_os = "linux")]
fn harden_broker() {
    let swaps = std::fs::read_to_string("/proc/swaps").expect("proc_swaps_unreadable");
    assert!(swaps.lines().count() <= 1, "swap_must_be_disabled");
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only change limits of the calling process, and `none` outlives them.
    let hardened = unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
            && libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
    };
    assert!(hardened, "process_hardening_failed");
}

#[cfg(not(target_os = "linux"))]
fn harden_broker() {}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn required(name: &str) -> String {
    env(name).unwrap_or_else(|| panic!("{name}_required"))
}

/// Asks the metadata server for the token that guards the routes. It must be something an HTTP
/// header can carry. There is no way to run without one.
fn fetch_relay_token(server: SocketAddr) -> Result<String, &'static str> {
    let stream = TcpStream::connect_timeout(&server, CONN_DEADLINE);
    let mut stream = stream.map_err(|_| "relay_token_unreachable")?;
    let limited = stream.set_read_timeout(Some(CONN_DEADLINE));
    let request = format!("GET {RELAY_TOKEN_PATH} HTTP/1.0\r\nHost: metadata.google.internal\r\nMetadata-Flavor: Google\r\n\r\n");
    let sent = limited.and_then(|()| stream.write_all(request.as_bytes()));
    sent.map_err(|_| "relay_token_unreachable")?;
    let mut raw = String::new();
    let read = stream
        .take(MAX_METADATA_ANSWER_BYTES)
        .read_to_string(&mut raw);
    read.map_err(|_| "relay_token_unreadable")?;
    let (head, token) = raw.split_once("\r\n\r\n").ok_or("relay_token_unreadable")?;
    let found = head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200");
    ensure(found && !token.is_empty(), "relay_token_required")?;
    let ok = token.len() <= MAX_RELAY_TOKEN_BYTES && token.bytes().all(|b| b.is_ascii_graphic());
    ok.then(|| token.into()).ok_or("relay_token_malformed")
}

/// Tries up to eight times, waiting longer each time: at boot, a VM's services may come up late.
fn persist<T>(work: impl Fn() -> Result<T, &'static str>) -> Result<T, &'static str> {
    let mut attempts = (0..7).map(|attempt: u32| {
        let done = work();
        if done.is_err() {
            std::thread::sleep(Duration::from_secs((1 << attempt).min(15)));
        }
        done
    });
    attempts.find(Result::is_ok).unwrap_or_else(&work)
}

/// Reads the trust documents. Both are pinned by hashes in the image's own settings, which its
/// attested digest covers.
fn load_state(now: i64) -> BrokerState {
    let read = |name| std::fs::read(required(name)).expect("trust_document_unreadable");
    let roots_sha = required("TL_BROKER_ROOTS_SHA256");
    let roots = RootsV1::parse_pinned(&read("TL_BROKER_ROOTS_PATH"), &roots_sha);
    let roots = roots.expect("roots_invalid");
    let policy = roots.worker_policy(&read("TL_BROKER_POLICY_PATH"), now, 0);
    let policy = policy.expect("worker_policy_invalid");
    let pinned = policy.workload.sha256_hex == required("TL_BROKER_POLICY_SHA256");
    assert!(pinned, "worker_policy_not_the_pinned_one");
    BrokerState::new(BrokerConfig::default(), roots, policy).expect("broker_init")
}

fn attest(broker: &BrokerState, uds: &Path) -> Result<(), &'static str> {
    let nonces = broker.boot_nonces().map_err(|e| e.detail)?;
    let token = fetch_launcher_pki_token(uds, BROKER_AUDIENCE_V4, &nonces, CONN_DEADLINE)?;
    broker.refresh_boot_token(token, now_unix_checked()?);
    Ok(())
}

fn main() {
    // A panicking thread may have left the state half changed, so end the process and its keys.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::abort();
    }));
    harden_broker();
    let relay_token = persist(|| fetch_relay_token(METADATA_SERVER));
    let relay_token = relay_token.unwrap_or_else(|code| panic!("{code}"));
    let bind = env("TL_BROKER_BIND").unwrap_or_else(|| "0.0.0.0:8443".into());
    let uds = PathBuf::from(env("TL_LAUNCHER_UDS").unwrap_or_else(|| LAUNCHER_UDS.into()));

    let broker = Arc::new(load_state(now_unix_checked().expect("clock")));
    persist(|| attest(&broker, &uds)).expect("broker_initial_attestation_failed");

    // One timer for both chores. A token that could not be replaced is asked for again at the next
    // tick, long before the old one is refused.
    let background = Arc::clone(&broker);
    std::thread::spawn(move || {
        let mut refreshed = Instant::now();
        loop {
            std::thread::sleep(BACKGROUND_TICK);
            if let Ok(now) = now_unix_checked() {
                background.sweep(now);
            }
            if refreshed.elapsed() >= TOKEN_REFRESH && attest(&background, &uds).is_ok() {
                refreshed = Instant::now();
            }
        }
    });

    let listener = TcpListener::bind(&bind).expect("broker_bind");
    Server::new(broker, relay_token).serve(&listener);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asks a stand-in for the metadata server, which gives `answer`. Returns the request too.
    fn ask(answer: Vec<u8>) -> (Result<String, &'static str>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            peer.write_all(&answer).unwrap();
            String::from_utf8(request).unwrap()
        });
        (fetch_relay_token(addr), server.join().unwrap())
    }

    #[test]
    fn the_relay_token_comes_from_the_vms_metadata_and_nowhere_else() {
        // The only test in this process that touches the environment.
        std::env::set_var("TL_BROKER_RELAY_TOKEN", "from-env");
        std::env::set_var("TL_ALLOW_UNAUTHENTICATED_RELAY", "1");
        let ok = |token: &[u8]| ask([b"HTTP/1.0 200 OK\r\nETag: x\r\n\r\n", token].concat());

        let (token, request) = ok(b"secret-1");
        assert_eq!(token, Ok("secret-1".into()));
        assert!(request.starts_with(&format!("GET {RELAY_TOKEN_PATH} HTTP/1.0\r\n")));
        assert!(request.contains("\r\nMetadata-Flavor: Google\r\n"));

        // One that is missing or wrong is never replaced by anything else.
        let missing = ask(b"HTTP/1.0 404 Not Found\r\n\r\n<html>".into()).0;
        assert_eq!(missing, Err("relay_token_required"));
        for (token, code) in [
            (&b""[..], "relay_token_required"),
            (b"two words", "relay_token_malformed"),
            (b"line\n", "relay_token_malformed"),
            (&[b'a'; 4097], "relay_token_malformed"),
            (b"\xff", "relay_token_unreadable"),
        ] {
            assert_eq!(ok(token).0, Err(code));
        }
        assert_eq!(ask(vec![]).0, Err("relay_token_unreadable"));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
        let nobody = fetch_relay_token(closed.unwrap());
        assert_eq!(nobody, Err("relay_token_unreachable"));
    }
}
