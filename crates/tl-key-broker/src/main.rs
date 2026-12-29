//! Entry point of the static broker binary. It refuses to serve with swap on, without the pinned
//! trust documents, without a relay token, or before the launcher has attested its identity.

use std::fmt::Display;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tl_key_broker::http::{Server, CONN_DEADLINE};
use tl_key_broker::http1::{
    ensure, fetch_launcher_pki_token, now_unix_checked, DeadlineStream, LAUNCHER_UDS,
};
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
/// The runbook makes 64 characters. 32 hold at least 128 bits, even in hex.
const MIN_RELAY_TOKEN_BYTES: usize = 32;
const MAX_RELAY_TOKEN_BYTES: usize = 4096;
const MAX_METADATA_ANSWER_BYTES: u64 = 16 * 1024;

/// Keeps the keys in RAM out of swap, core dumps and other processes' reach.
///
/// The core limit is 1 and not 0: where the host pipes cores to a program, Linux ignores a limit of 0
/// and takes 1 as the order not to dump at all. Should a dump be made all the same, the filter leaves
/// every kind of memory out of it.
#[cfg(target_os = "linux")]
fn harden_broker() {
    let swaps = or_stop(
        std::fs::read_to_string("/proc/swaps"),
        "proc_swaps_unreadable",
    );
    if swaps.lines().count() > 1 {
        stop("swap_must_be_disabled");
    }
    // Before the process stops being dumpable, which also takes this file away from it.
    let _ = std::fs::write("/proc/self/coredump_filter", "0");
    let limit_cores = |bytes| {
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: bytes,
        };
        // SAFETY: the call only changes a limit of this process, and `limit` outlives it.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0 }
    };
    // A process that was started with a hard limit of 0 may not raise it, and then keeps that.
    let limited = limit_cores(1) || limit_cores(0);
    // SAFETY: the call only changes an attribute of this process.
    let hardened = limited && unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 };
    if !hardened {
        stop("process_hardening_failed");
    }
}

#[cfg(not(target_os = "linux"))]
fn harden_broker() {}

/// All that a panic ever says. The message and the place could hold a part of a request.
const PANIC_REPORT: &[u8] = b"broker_panicked\n";
const PANIC_EXIT_CODE: i32 = 70;

/// Whether writes to `fd` now fail instead of waiting for a reader.
fn never_wait(fd: libc::c_int) -> bool {
    // SAFETY: the calls only read and set the flags of a descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
    }
}

/// Ends the process, and its keys with it, at the first panic: the thread may have left the state half
/// changed. It leaves by `_exit`, because PID 1 ignores default `SIGABRT` and an abort can dump core.
/// The report is lost if nobody reads the log: the end must not wait for that.
fn end_on_panic() {
    std::panic::set_hook(Box::new(|_| {
        if never_wait(2) {
            // SAFETY: the buffer is a constant of exactly that length.
            unsafe { libc::write(2, PANIC_REPORT.as_ptr().cast(), PANIC_REPORT.len()) };
        }
        // SAFETY: the call takes a number and does not return.
        unsafe { libc::_exit(PANIC_EXIT_CODE) }
    }));
}

/// Ends a start that failed, and says why with a fixed code, which a panic would not.
fn stop(code: impl Display) -> ! {
    eprintln!("{code}");
    std::process::exit(1)
}

fn or_stop<T, E>(done: Result<T, E>, code: &str) -> T {
    done.unwrap_or_else(|_| stop(code))
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn required(name: &str) -> String {
    env(name).unwrap_or_else(|| stop(format_args!("{name}_required")))
}

/// Asks the metadata server for the token that guards the routes. It must be something an HTTP
/// header can carry, and too long to guess. There is no way to run without one. The whole exchange
/// ends by `limit`, however slowly the answer comes.
fn fetch_relay_token(server: SocketAddr, limit: Duration) -> Result<String, &'static str> {
    let deadline = Instant::now() + limit;
    let stream = TcpStream::connect_timeout(&server, limit);
    let mut stream = stream.map_err(|_| "relay_token_unreachable")?;
    let mut stream = DeadlineStream {
        inner: &mut stream,
        deadline,
        set_timeout: |s: &mut TcpStream, left| {
            s.set_write_timeout(Some(left))?;
            s.set_read_timeout(Some(left))
        },
    };
    let request = format!("GET {RELAY_TOKEN_PATH} HTTP/1.0\r\nHost: metadata.google.internal\r\nMetadata-Flavor: Google\r\n\r\n");
    let sent = stream.write_all(request.as_bytes());
    sent.map_err(|_| "relay_token_unreachable")?;
    let mut raw = String::new();
    let read = stream
        .take(MAX_METADATA_ANSWER_BYTES)
        .read_to_string(&mut raw);
    read.map_err(|_| "relay_token_unreadable")?;
    let (head, token) = raw.split_once("\r\n\r\n").ok_or("relay_token_unreadable")?;
    let found = head.starts_with("HTTP/1.0 200 ") || head.starts_with("HTTP/1.1 200 ");
    ensure(found, "relay_token_required")?;
    ensure(has_metadata_flavor_google(head), "relay_token_unreadable")?;
    // A connection that broke off must not pass for a shorter token.
    let whole = body_length(head) == Some(token.len());
    ensure(whole, "relay_token_unreadable")?;
    ensure(!token.is_empty(), "relay_token_required")?;
    let long_enough = token.len() >= MIN_RELAY_TOKEN_BYTES;
    ensure(long_enough, "relay_token_too_short")?;
    let ok = token.len() <= MAX_RELAY_TOKEN_BYTES && token.bytes().all(|b| b.is_ascii_graphic());
    ok.then(|| token.into()).ok_or("relay_token_malformed")
}

/// Requires exactly one `Metadata-Flavor: Google` header on the response.
fn has_metadata_flavor_google(head: &str) -> bool {
    let mut seen = false;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.eq_ignore_ascii_case("metadata-flavor") {
            if seen || value.trim_matches([' ', '\t']) != "Google" {
                return false;
            }
            seen = true;
        }
    }
    seen
}

/// The body's length as an answer's head gives it: once, in digits alone, and in no other coding.
fn body_length(head: &str) -> Option<usize> {
    let mut lines = head.split("\r\n").skip(1);
    let length = lines.try_fold(None, |length, line| {
        let (name, value) = line.split_once(':')?;
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let digits = value.bytes().all(|b| b.is_ascii_digit());
                let once = digits && length.is_none();
                Some(Some(value.parse().ok().filter(|_| once)?))
            }
            "transfer-encoding" => None,
            _ => Some(length),
        }
    });
    length.flatten()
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
    let read = |name| std::fs::read(required(name));
    let read = |name| or_stop(read(name), "trust_document_unreadable");
    let roots_sha = required("TL_BROKER_ROOTS_SHA256");
    let roots = RootsV1::parse_pinned(&read("TL_BROKER_ROOTS_PATH"), &roots_sha);
    let roots = or_stop(roots, "roots_invalid");
    let policy = roots.worker_policy(&read("TL_BROKER_POLICY_PATH"), now, 0);
    let policy = or_stop(policy, "worker_policy_invalid");
    let pinned = policy.workload.sha256_hex == required("TL_BROKER_POLICY_SHA256");
    if !pinned {
        stop("worker_policy_not_the_pinned_one");
    }
    let broker = BrokerState::new(BrokerConfig::default(), roots, policy);
    or_stop(broker, "broker_init")
}

fn attest(broker: &BrokerState, uds: &Path) -> Result<(), &'static str> {
    let nonces = broker.boot_nonces().map_err(|e| e.detail)?;
    let token = fetch_launcher_pki_token(uds, BROKER_AUDIENCE_V4, &nonces, CONN_DEADLINE)?;
    let taken = broker.refresh_boot_token(token, broker.own_now());
    ensure(taken, "boot_token_refused")
}

fn main() {
    end_on_panic();
    harden_broker();
    let relay_token = persist(|| fetch_relay_token(METADATA_SERVER, CONN_DEADLINE));
    let relay_token = relay_token.unwrap_or_else(|code| stop(code));
    let bind = env("TL_BROKER_BIND").unwrap_or_else(|| "0.0.0.0:8443".into());
    let uds = PathBuf::from(env("TL_LAUNCHER_UDS").unwrap_or_else(|| LAUNCHER_UDS.into()));

    let now = or_stop(now_unix_checked(), "clock_invalid");
    let broker = Arc::new(load_state(now));
    // The first token starts the broker's clock, so it comes before anything asks for the time.
    let attested = persist(|| attest(&broker, &uds));
    or_stop(attested, "broker_initial_attestation_failed");
    // A host whose clock is wrong is no reason to stop: it is refused until NTP has set it right.
    let host = or_stop(now_unix_checked(), "clock_invalid");
    if let Err(refusal) = broker.trusted_now(host) {
        eprintln!("{}", refusal.code);
    }

    // One timer for both chores. A token that could not be replaced is asked for again at the next
    // tick, long before the old one is refused.
    let background = Arc::clone(&broker);
    std::thread::spawn(move || {
        let mut refreshed = Instant::now();
        loop {
            std::thread::sleep(BACKGROUND_TICK);
            background.sweep(background.own_now());
            if refreshed.elapsed() >= TOKEN_REFRESH && attest(&background, &uds).is_ok() {
                refreshed = Instant::now();
            }
        }
    });

    let listener = or_stop(TcpListener::bind(&bind), "broker_bind");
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
        (
            fetch_relay_token(addr, CONN_DEADLINE),
            server.join().unwrap(),
        )
    }

    fn whole(token: &[u8]) -> Vec<u8> {
        let head = format!(
            "HTTP/1.0 200 OK\r\nMetadata-Flavor: Google\r\nETag: x\r\nContent-Length: {}\r\n\r\n",
            token.len()
        );
        [head.as_bytes(), token].concat()
    }

    #[test]
    fn the_relay_token_comes_from_the_vms_metadata_and_nowhere_else() {
        // The only test in this process that touches the environment.
        std::env::set_var("TL_BROKER_RELAY_TOKEN", "from-env");
        std::env::set_var("TL_ALLOW_UNAUTHENTICATED_RELAY", "1");
        let ok = |token: &[u8]| ask(whole(token));

        let secret = "secret-1".repeat(4);
        let (token, request) = ok(secret.as_bytes());
        assert_eq!(token, Ok(secret.clone()));
        assert!(request.starts_with(&format!("GET {RELAY_TOKEN_PATH} HTTP/1.0\r\n")));
        assert!(request.contains("\r\nMetadata-Flavor: Google\r\n"));

        // One that is missing or wrong is never replaced by anything else.
        let missing = ask(b"HTTP/1.0 404 Not Found\r\n\r\n<html>".into()).0;
        assert_eq!(missing, Err("relay_token_required"));
        for (token, code) in [
            (&b""[..], "relay_token_required"),
            (b"secret-1", "relay_token_too_short"),
            (&[b'a'; 31], "relay_token_too_short"),
            (
                b"two words, and enough of them to be long",
                "relay_token_malformed",
            ),
            (
                b"a line that ends as a file does--------\n",
                "relay_token_malformed",
            ),
            (&[b'a'; 4097], "relay_token_malformed"),
            (b"\xff", "relay_token_unreadable"),
        ] {
            assert_eq!(ok(token).0, Err(code));
        }
        assert_eq!(ask(vec![]).0, Err("relay_token_unreadable"));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
        let nobody = fetch_relay_token(closed.unwrap(), CONN_DEADLINE);
        assert_eq!(nobody, Err("relay_token_unreachable"));
    }

    /// RT2A-L3: an answer that broke off gave a shorter token, and any status that began with 200 passed.
    #[test]
    fn an_answer_that_is_not_exactly_one_whole_token_is_refused() {
        let token = "t".repeat(40);
        let answer = |status: &str, headers: &str, body: &str| {
            ask(format!("{status}\r\n{headers}\r\n{body}").into_bytes()).0
        };
        let ok = "HTTP/1.1 200 OK";
        let length = "Metadata-Flavor: Google\r\ncontent-length:\t40 \r\n";
        assert_eq!(answer(ok, length, &token), Ok(token.clone()));
        assert_eq!(
            answer(ok, "content-length: 40\r\n", &token),
            Err("relay_token_unreadable")
        );
        for status in [
            "HTTP/1.1 200",
            "HTTP/1.1 2000 OK",
            "HTTP/1.1 206 Partial",
            "HTTP/2 200 OK",
        ] {
            assert_eq!(
                answer(status, length, &token),
                Err("relay_token_required"),
                "{status}"
            );
        }
        let chunked = format!("Transfer-Encoding: chunked\r\n{length}");
        for (headers, body) in [
            (length, &token[..39]),
            (length, &format!("{token}t")),
            ("", &token),
            (&length.repeat(2), &token),
            (&chunked, &token),
            ("Content-Length: +40\r\n", &token),
            ("Content-Length:\r\n", &token),
            ("Content-Length\r\n", &token),
        ] {
            let refused = answer(ok, headers, body);
            assert_eq!(refused, Err("relay_token_unreadable"), "{headers:?}");
        }
    }

    /// RT2A-L3: each read had ten seconds of its own, so one byte now and then held the start up for good.
    #[test]
    fn a_relay_token_that_trickles_in_is_given_up_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            while peer.write_all(b"H").is_ok() {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        let late = fetch_relay_token(addr, Duration::from_millis(300));
        assert_eq!(late, Err("relay_token_unreadable"));
        assert!(start.elapsed() < Duration::from_secs(5));
        server.join().unwrap();
    }

    /// RT2A-L2: the message went to the log of a VM that others can read, and the abort made a core dump.
    #[test]
    fn a_panic_says_nothing_of_what_it_was_about_and_ends_the_process() {
        const CHILD: &str = "TL_BROKER_TEST_PANICS";
        if std::env::var_os(CHILD).is_some() {
            end_on_panic();
            let thread = std::thread::spawn(|| panic!("job-1 of tenant-1"));
            let _ = thread.join();
            unreachable!("the process outlived the panic");
        }
        let name = "tests::a_panic_says_nothing_of_what_it_was_about_and_ends_the_process";
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(PANIC_EXIT_CODE),
            "it left by no signal"
        );
        assert_eq!(child.stderr, PANIC_REPORT);
        assert!(!String::from_utf8_lossy(&child.stdout).contains("tenant-1"));
    }

    /// L3: the report waited for room in the log's pipe, and the keys stayed in RAM as long as that.
    #[test]
    fn a_panic_ends_the_process_even_if_nobody_reads_its_log() {
        const CHILD: &str = "TL_BROKER_TEST_PANICS_UNREAD";
        if std::env::var_os(CHILD).is_some() {
            // Fill the pipe to the last byte, then let writes to it wait again.
            assert!(never_wait(2));
            while std::io::stderr().write(b"x").is_ok() {}
            // SAFETY: the calls only read and set the flags of a descriptor.
            unsafe {
                let flags = libc::fcntl(2, libc::F_GETFL);
                assert_eq!(libc::fcntl(2, libc::F_SETFL, flags & !libc::O_NONBLOCK), 0);
            }
            end_on_panic();
            panic!("nobody reads this");
        }
        let name = "tests::a_panic_ends_the_process_even_if_nobody_reads_its_log";
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let ended = loop {
            let ended = child.try_wait().unwrap();
            if ended.is_some() || start.elapsed() > Duration::from_secs(10) {
                break ended;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _ = child.kill();
        let mut log = Vec::new();
        let mut pipe = child.stderr.take().unwrap();
        pipe.read_to_end(&mut log).unwrap();
        child.wait().unwrap();
        let code = ended.and_then(|status| status.code());
        assert_eq!(code, Some(PANIC_EXIT_CODE), "it waited for a reader");
        assert!(log.len() > 1000 && log.ends_with(b"x"), "the pipe was full");
    }

    #[test]
    fn fetch_relay_token_requires_single_metadata_flavor_google_header() {
        assert!(has_metadata_flavor_google(
            "HTTP/1.0 200 OK\r\nMetadata-Flavor: Google\r\nContent-Length: 32"
        ));
        assert!(!has_metadata_flavor_google(
            "HTTP/1.0 200 OK\r\nContent-Length: 32"
        ));
        assert!(!has_metadata_flavor_google(
            "HTTP/1.0 200 OK\r\nMetadata-Flavor: Evil\r\nContent-Length: 32"
        ));
        assert!(!has_metadata_flavor_google(
            "HTTP/1.0 200 OK\r\nMetadata-Flavor: Google\r\nMetadata-Flavor: Google"
        ));
    }
}
