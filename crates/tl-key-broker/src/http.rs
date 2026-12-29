//! The broker's HTTP/1.1 server: a fixed pool of threads, a deadline for each part of an exchange,
//! and a rate limit for each route.
#![forbid(unsafe_code)]

use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tl_tee_core::crypto::ct_eq;
use tl_tee_core::hex_decode_fixed;
use tl_tee_core::wire::decode_message;

use crate::http1::{
    answer, check, error_body, now_unix_checked, read_error, read_head, refuse,
    serve_pool_with_full, DeadlineStream, ParsedHead, Refusal,
};
use crate::state::{BrokerState, Reply};

/// How long a peer may take to send its request, and again to take the answer.
pub const CONN_DEADLINE: Duration = Duration::from_secs(10);
/// A head fits in one packet or two, so a peer that has not sent it by now is not going to.
const HEAD_DEADLINE: Duration = Duration::from_secs(2);
/// How long a refused peer may go on sending the body that nobody reads.
const LINGER: Duration = Duration::from_millis(200);
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const WORKER_THREADS: usize = 16;
const OVERFLOW_THREADS: usize = 2;
const OVERFLOW_QUEUE: usize = 64;
const OVERFLOW_LINGER: Duration = Duration::from_millis(50);

/// Reads a whole request: its head by `head_by`, its body by `body_by`. Not one byte of the body is
/// read, nor any memory set aside for it, before `admit` has accepted the head.
fn read_request<R: Read>(
    stream: &mut R,
    head_by: Instant,
    body_by: Instant,
    set_timeout: impl Fn(&mut R, Duration) -> io::Result<()>,
    admit: impl FnOnce(&ParsedHead) -> Result<(), Refusal>,
) -> Result<(ParsedHead, Vec<u8>), Refusal> {
    let bad = |code| refuse(400, code);
    let mut br = BufReader::new(DeadlineStream {
        inner: stream,
        deadline: head_by,
        set_timeout,
    });
    let head = read_head(&mut br, MAX_HEADER_BYTES, MAX_BODY_BYTES).map_err(bad)?;
    admit(&head)?;
    br.get_mut().deadline = body_by;
    let mut body = vec![0; head.content_len];
    let read = br.read_exact(&mut body);
    read.map_err(|e| bad(read_error(&e)))?;
    Ok((head, body))
}

struct TokenBucket {
    rate: f64,
    burst: f64,
    level: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    fn new(rate: f64, burst: f64) -> Self {
        let level = Mutex::new((burst, Instant::now()));
        Self { rate, burst, level }
    }

    fn allow(&self) -> bool {
        let mut level = self.level.lock().unwrap_or_else(PoisonError::into_inner);
        let (tokens, last) = *level;
        let now = Instant::now();
        let refill = now.duration_since(last).as_secs_f64() * self.rate;
        let tokens = (tokens + refill).min(self.burst);
        let allowed = tokens >= 1.0;
        *level = (if allowed { tokens - 1.0 } else { tokens }, now);
        allowed
    }
}

/// The routes behind the relay token, each with its requests per second and its burst.
const ROUTES: [(&str, &str, f64, f64); 4] = [
    ("GET", "/attest", 50.0, 200.0),
    ("POST", "/park", 30.0, 120.0),
    ("POST", "/release", 30.0, 120.0),
    ("POST", "/cancel", 20.0, 60.0),
];

/// The broker behind its routes.
pub struct Server {
    broker: Arc<BrokerState>,
    relay_token: String,
    /// Reads the host's clock, which the broker does not simply believe.
    host_clock: Box<dyn Fn() -> Result<i64, &'static str> + Send + Sync>,
    buckets: [TokenBucket; ROUTES.len()],
}

impl Server {
    /// `relay_token` guards every route but `/health`.
    pub fn new(broker: Arc<BrokerState>, relay_token: String) -> Self {
        Self {
            broker,
            relay_token,
            host_clock: Box::new(now_unix_checked),
            buckets: ROUTES.map(|(_, _, rate, burst)| TokenBucket::new(rate, burst)),
        }
    }

    /// Answers a whole request at the time `now`, which must be one the broker trusts. Returns the HTTP
    /// status and the body: a binary message, or JSON for health and refusals.
    pub fn handle(&self, head: &ParsedHead, body: &[u8], now: i64) -> (u16, Vec<u8>) {
        let admitted = self.admit(head);
        status_and_body(admitted.and_then(|()| self.route(head, body, now)))
    }

    /// Checks what the head alone decides: the relay token, the route, then the route's rate limit, of
    /// which it takes one. Only `/health` is open to anyone, and without a limit.
    fn admit(&self, head: &ParsedHead) -> Result<(), Refusal> {
        let path = head.target.split('?').next().unwrap_or_default();
        let route = (head.method.as_str(), path);
        if route == ("GET", "/health") {
            return Ok(());
        }
        let token = head.headers.get("x-broker-relay-token");
        let supplied = token.map(String::as_str).unwrap_or_default();
        check(ct_eq(supplied, &self.relay_token), 401, "unauthorized")?;
        let mut routes = ROUTES.iter().zip(&self.buckets);
        let known = routes.find(|((method, path, ..), _)| route == (*method, *path));
        let (_, bucket) = known.ok_or(refuse(404, "unknown_route"))?;
        check(bucket.allow(), 429, "rate_limited")
    }

    /// Answers a request whose head was admitted.
    fn route(&self, head: &ParsedHead, body: &[u8], now: i64) -> Reply {
        let (path, query) = head.target.split_once('?').unwrap_or((&head.target, ""));
        match path {
            "/health" => Ok(self.broker.health(now)),
            "/attest" => {
                let nonce = query.strip_prefix("nonce=");
                let nonce = nonce.ok_or(refuse(400, "missing_nonce"))?;
                let nonce = hex_decode_fixed(nonce, true)?;
                self.broker.issue_challenge(nonce, now)
            }
            "/park" => self.broker.park(decode_message(body)?, now),
            "/release" => self.broker.release(&decode_message(body)?, now),
            _ => self.broker.cancel(&decode_message(body)?, now),
        }
    }

    fn serve_one(&self, mut stream: TcpStream) {
        let start = Instant::now();
        let (head_by, body_by) = (start + HEAD_DEADLINE, start + CONN_DEADLINE);
        let set_timeout = |s: &mut TcpStream, left| s.set_read_timeout(Some(left));
        let req = read_request(&mut stream, head_by, body_by, set_timeout, |head| {
            self.admit(head)?;
            let bodiless = head.method != "GET" || head.content_len == 0;
            check(bodiless, 400, "unexpected_body")
        });
        let whole = req.is_ok();
        let reply = req.and_then(|(head, body)| {
            let host = (self.host_clock)().map_err(|code| refuse(500, code))?;
            self.route(&head, &body, self.broker.trusted_now(host)?)
        });
        let (status, body) = status_and_body(reply);
        let mut out = DeadlineStream {
            inner: &mut stream,
            deadline: Instant::now() + CONN_DEADLINE,
            set_timeout: |s: &mut TcpStream, left| s.set_write_timeout(Some(left)),
        };
        // A caller that is gone can ask again: every route repeats or refuses safely.
        let sent = out.write_all(&answer(status, &body));
        if !whole && sent.is_ok() {
            // Closing a socket with unread bytes resets it, and the peer may lose the answer.
            let _ = stream.shutdown(Shutdown::Write);
            let rest = DeadlineStream {
                inner: &mut stream,
                deadline: Instant::now() + LINGER,
                set_timeout,
            };
            let _ = io::copy(
                &mut rest.take((MAX_HEADER_BYTES + MAX_BODY_BYTES) as u64),
                &mut io::sink(),
            );
        }
    }

    /// Serves until the process ends. Overflow connections go to a bounded drainer pool that sends
    /// `503 {"error":"server_busy"}` with a short drain so peers read it cleanly without TCP `RST`,
    /// falling back to a non-blocking send/drain if even the overflow queue is saturated.
    pub fn serve(&self, listener: &TcpListener) {
        let accept = || Some(listener.accept().map(|(stream, _)| stream));
        let idle = Duration::from_millis(50);
        let handle = |stream| self.serve_one(stream);
        let busy = answer(503, &error_body("error", "server_busy"));
        let (busy_tx, busy_rx) = mpsc::sync_channel::<TcpStream>(OVERFLOW_QUEUE);
        let busy_rx = Mutex::new(busy_rx);
        std::thread::scope(|scope| {
            for _ in 0..OVERFLOW_THREADS {
                scope.spawn(|| loop {
                    let next = busy_rx
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .recv();
                    let Ok(stream) = next else { return };
                    drain_busy(stream, &busy);
                });
            }
            let on_full = |stream: TcpStream| {
                if let Err(mpsc::TrySendError::Full(s) | mpsc::TrySendError::Disconnected(s)) =
                    busy_tx.try_send(stream)
                {
                    send_busy_nonblocking(s, &busy);
                }
            };
            serve_pool_with_full(
                WORKER_THREADS,
                WORKER_THREADS * 4,
                idle,
                accept,
                on_full,
                handle,
            );
            drop(busy_tx);
        });
    }
}

fn drain_busy(mut stream: TcpStream, busy: &[u8]) {
    let deadline = Instant::now() + OVERFLOW_LINGER;
    let mut out = DeadlineStream {
        inner: &mut stream,
        deadline,
        set_timeout: |s: &mut TcpStream, left| s.set_write_timeout(Some(left)),
    };
    if out.write_all(busy).is_ok() {
        let _ = stream.shutdown(Shutdown::Write);
        let rest = DeadlineStream {
            inner: &mut stream,
            deadline,
            set_timeout: |s: &mut TcpStream, left| s.set_read_timeout(Some(left)),
        };
        let _ = io::copy(
            &mut rest.take((MAX_HEADER_BYTES + MAX_BODY_BYTES) as u64),
            &mut io::sink(),
        );
    }
}

fn send_busy_nonblocking(mut stream: TcpStream, busy: &[u8]) {
    if stream.set_nonblocking(true).is_err() || stream.write_all(busy).is_err() {
        return;
    }
    let _ = stream.shutdown(Shutdown::Write);
    let mut buf = [0u8; 4096];
    let mut drained = 0usize;
    while drained < MAX_HEADER_BYTES + MAX_BODY_BYTES {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

fn status_and_body(reply: Reply) -> (u16, Vec<u8>) {
    reply.map_or_else(
        |e| (e.status, error_body("error", e.code)),
        |body| (200, body),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::{broker, BrokerConfig, World};
    use crate::state::CancelRequest;
    use crate::testkit::NOW;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicI64, Ordering};
    use tl_tee_core::json::Obj;
    use tl_tee_core::wire::encode_message;

    const TOKEN: (&str, &str) = ("x-broker-relay-token", "secret-tok");

    fn head(method: &str, target: &str, headers: &[(&str, &str)]) -> ParsedHead {
        let headers = headers.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        ParsedHead {
            method: method.into(),
            target: target.into(),
            headers: headers.collect(),
            content_len: 0,
        }
    }

    /// A server whose host clock is set by hand, on a port of its own.
    fn serve(edit: impl FnOnce(&mut Server)) -> (SocketAddr, Arc<AtomicI64>) {
        let broker = Arc::new(broker(&World::new(), BrokerConfig::default()));
        let mut server = Server::new(broker, "secret-tok".into());
        let host = Arc::new(AtomicI64::new(NOW));
        let clock = Arc::clone(&host);
        server.host_clock = Box::new(move || Ok(clock.load(Ordering::SeqCst)));
        edit(&mut server);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || server.serve(&listener));
        (addr, host)
    }

    /// Sends `request` and reads the answer to its end, for at most half the time a request may take.
    fn exchange(addr: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(CONN_DEADLINE / 2)).unwrap();
        stream.write_all(request).unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        String::from_utf8_lossy(&answer).into()
    }

    #[test]
    fn every_route_but_health_needs_the_relay_token() {
        let world = World::new();
        let broker = Arc::new(broker(&world, BrokerConfig::default()));
        let server = Server::new(broker, "secret-tok".into());
        let attest = format!("/attest?nonce={}", "ab".repeat(32));
        for (target, headers, want) in [
            ("/health", &[][..], 200),
            (&attest, &[], 401),
            (&attest, &[("x-broker-relay-token", "secret-to")], 401),
            (&attest, &[("authorization", "Bearer secret-tok")], 401),
            (&attest, &[TOKEN], 200),
            ("/nope", &[], 401),
            ("/nope", &[TOKEN], 404),
            ("/attest", &[TOKEN], 400),
            ("/attest?nonce=ab", &[TOKEN], 400),
            ("/park", &[TOKEN], 404),
        ] {
            let (status, body) = server.handle(&head("GET", target, headers), &[], NOW);
            assert_eq!(status, want, "{target} {headers:?}");
            let json = Obj::parse_strict(&body).is_ok();
            assert_eq!(json, target != attest || status != 200);
        }
    }

    #[test]
    fn bodies_that_are_not_exactly_one_v4_message_are_refused() {
        let world = World::new();
        let broker = Arc::new(broker(&world, BrokerConfig::default()));
        let server = Server::new(broker, "secret-tok".into());
        let cancel = CancelRequest {
            job_id: "j".into(),
            tenant_sig: vec![0; 64],
        };
        let raw = encode_message(&cancel).unwrap();
        let old = br#"{"job_id":"j","tenant_sig_b64":""}"#;
        let mut newer = raw.clone();
        newer[0] = 5;
        for (body, want) in [
            (&raw[..], (409, "grant_not_found")),
            (&[&raw[..], b"\0"].concat(), (400, "trailing bytes")),
            (&raw[..raw.len() - 1], (400, "truncated")),
            (&newer, (400, "wire version")),
            (old, (400, "wire version")),
            (b"", (400, "empty")),
        ] {
            let (status, body) = server.handle(&head("POST", "/cancel", &[TOKEN]), body, NOW);
            let mut body = Obj::parse_strict(&body).unwrap();
            let code: String = body.take("error").unwrap();
            assert_eq!((status, code.as_str()), want);
        }
    }

    #[test]
    fn a_route_is_limited_after_its_burst() {
        let bucket = TokenBucket::new(0.0, 2.0);
        assert_eq!([(); 3].map(|()| bucket.allow()), [true, true, false]);
    }

    /// RT2A-L7: the limit was checked only after the body, so requests far beyond it still held every
    /// thread for ten seconds each.
    #[test]
    fn a_request_over_the_limit_is_answered_before_any_of_its_body() {
        let (addr, _) = serve(|server| server.buckets = ROUTES.map(|_| TokenBucket::new(0.0, 1.0)));
        for path in ["/park", "/release", "/cancel"] {
            let head = |len: usize| {
                format!("POST {path} HTTP/1.1\r\nX-Broker-Relay-Token: secret-tok\r\nContent-Length: {len}\r\n\r\n")
            };
            let first = exchange(addr, &[head(1).as_bytes(), b"\x05"].concat());
            assert!(first.contains("wire version"), "{path}: {first}");
            // The largest body there may be, of which nothing ever comes.
            let start = Instant::now();
            let over = exchange(addr, head(MAX_BODY_BYTES).as_bytes());
            assert!(
                over.starts_with("HTTP/1.1 429 ") && over.contains("rate_limited"),
                "{over}"
            );
            assert!(start.elapsed() < Duration::from_secs(1), "{path}");
        }
        // Who has no token takes nothing from the limit, and `/health` has none.
        for _ in 0..3 {
            let stranger = exchange(addr, b"GET /attest HTTP/1.1\r\n\r\n");
            assert!(stranger.starts_with("HTTP/1.1 401 "), "{stranger}");
            let health = exchange(addr, b"GET /health HTTP/1.1\r\n\r\n");
            assert!(health.starts_with("HTTP/1.1 200 "), "{health}");
        }
        let nonce = "ab".repeat(32);
        let ask = format!(
            "GET /attest?nonce={nonce} HTTP/1.1\r\nX-Broker-Relay-Token: secret-tok\r\n\r\n"
        );
        assert!(exchange(addr, ask.as_bytes()).starts_with("HTTP/1.1 200 "));
        assert!(exchange(addr, ask.as_bytes()).starts_with("HTTP/1.1 429 "));
    }

    /// RT2A-M1 and M2, over a real connection.
    #[test]
    fn no_route_is_served_while_the_hosts_clock_is_wrong() {
        let (addr, host) = serve(|_| ());
        let nonce = "ab".repeat(32);
        let attest = format!(
            "GET /attest?nonce={nonce} HTTP/1.1\r\nX-Broker-Relay-Token: secret-tok\r\n\r\n"
        );
        for request in ["GET /health HTTP/1.1\r\n\r\n", &attest] {
            for (at, want) in [
                (NOW, "HTTP/1.1 200 "),
                (NOW + 10 * 86_400, "clock_jumped"),
                (NOW - 86_400, "clock_behind_attestation"),
                (NOW + 1, "HTTP/1.1 200 "),
            ] {
                host.store(at, Ordering::SeqCst);
                let answer = exchange(addr, request.as_bytes());
                assert!(answer.contains(want), "{at}: {answer}");
                assert_eq!(
                    answer.starts_with("HTTP/1.1 503 "),
                    want.starts_with("clock")
                );
            }
        }
    }

    #[test]
    fn a_slow_body_stops_at_the_connection_deadline() {
        struct Trickle(&'static [u8], usize);
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(1));
                buf[0] = *self.0.get(self.1).unwrap_or(&b'A');
                self.1 += 1;
                Ok(1)
            }
        }
        let head = b"POST /park HTTP/1.1\r\nContent-Length: 200000\r\n\r\n";
        let mut slow = Trickle(head, 0);
        let deadline = Instant::now() + Duration::from_millis(500);
        let late = Some(refuse(400, "conn_deadline_exceeded"));
        let res = read_request(&mut slow, deadline, deadline, |_, _| Ok(()), |_| Ok(()));
        assert_eq!(res.err(), late);
        assert!(slow.1 > head.len(), "the body was reached");

        // S6: a slow head is given up long before that.
        let mut slow = Trickle(b"GET ", 0);
        let (start, long) = (Instant::now(), Duration::from_secs(600));
        let head_by = start + Duration::from_millis(100);
        let res = read_request(&mut slow, head_by, start + long, |_, _| Ok(()), |_| Ok(()));
        assert_eq!(res.err(), late);
        assert!(start.elapsed() < long);
    }

    /// A1-M1: the token and the route were checked only after the whole body had been read, so anyone
    /// who could connect held a thread and 256 KiB for ten seconds.
    #[test]
    fn a_refused_head_is_answered_before_any_of_its_body() {
        let (addr, _) = serve(|_| ());

        let token = "X-Broker-Relay-Token: secret-tok\r\n";
        for (request, token, want) in [
            ("POST /park", "", (401, "unauthorized")),
            (
                "POST /park",
                "X-Broker-Relay-Token: secret-to\r\n",
                (401, "unauthorized"),
            ),
            (
                "POST /release",
                "Authorization: Bearer secret-tok\r\n",
                (401, "unauthorized"),
            ),
            ("POST /nope", "", (401, "unauthorized")),
            ("POST /health", "", (401, "unauthorized")),
            ("POST /nope", token, (404, "unknown_route")),
            ("GET /park", token, (404, "unknown_route")),
            ("POST /attest", token, (404, "unknown_route")),
            ("GET /health", "", (400, "unexpected_body")),
            ("GET /attest", token, (400, "unexpected_body")),
        ] {
            let mut stream = TcpStream::connect(addr).unwrap();
            // Without the fix there is no answer before the peer gives up, ten seconds later.
            let limit = CONN_DEADLINE / 2;
            stream.set_read_timeout(Some(limit)).unwrap();
            let head = format!("{request} HTTP/1.1\r\n{token}Content-Length: 262144\r\n\r\n");
            let start = Instant::now();
            stream.write_all(head.as_bytes()).unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            let took = start.elapsed();
            let (status, code) = want;
            let begins = format!("HTTP/1.1 {status} ");
            let ends = format!("\r\n\r\n{{\"error\":\"{code}\"}}");
            let right = answer.starts_with(&begins) && answer.ends_with(&ends);
            assert!(right, "{request} {token}: {answer}");
            assert!(took < Duration::from_millis(500), "{request}: {took:?}");
        }

        // What the head allows is still read, and refused for what is in it.
        let mut stream = TcpStream::connect(addr).unwrap();
        let head = format!("POST /park HTTP/1.1\r\n{token}Content-Length: 1\r\n\r\n\x05");
        stream.write_all(head.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.contains("wire version"), "{answer}");
    }

    /// A peer that sends its body at once still gets to read why it was refused.
    #[test]
    fn a_refusal_is_not_lost_when_the_body_is_already_on_its_way() {
        let (addr, _) = serve(|_| ());
        for _ in 0..20 {
            let mut stream = TcpStream::connect(addr).unwrap();
            let head = format!("POST /park HTTP/1.1\r\nContent-Length: {MAX_BODY_BYTES}\r\n\r\n");
            let whole = [head.as_bytes(), &vec![4; MAX_BODY_BYTES]].concat();
            stream.write_all(&whole).unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
        }
    }

    #[test]
    fn overflow_busy_response_is_503_server_busy_json() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let busy = answer(503, &error_body("error", "server_busy"));
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            send_busy_nonblocking(stream, &busy);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        server.join().unwrap();
        assert!(got.starts_with("HTTP/1.1 503 "), "{got}");
        assert!(
            got.ends_with("\r\n\r\n{\"error\":\"server_busy\"}"),
            "{got}"
        );
    }

    #[test]
    fn drain_busy_delivers_503_for_full_256k_post_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let busy = answer(503, &error_body("error", "server_busy"));
        let server = std::thread::spawn(move || {
            for _ in 0..20 {
                let (stream, _) = listener.accept().unwrap();
                drain_busy(stream, &busy);
            }
        });
        let head = format!("POST /park HTTP/1.1\r\nContent-Length: {MAX_BODY_BYTES}\r\n\r\n");
        let whole = [head.as_bytes(), &vec![4u8; MAX_BODY_BYTES]].concat();
        for i in 0..20 {
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let _ = client.write_all(&whole);
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            assert!(got.starts_with("HTTP/1.1 503 "), "iter {i}: {got}");
            assert!(
                got.ends_with("\r\n\r\n{\"error\":\"server_busy\"}"),
                "iter {i}: {got}"
            );
        }
        server.join().unwrap();
    }

    #[test]
    fn drain_busy_finishes_within_overflow_linger_for_stalled_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let busy = vec![b'x'; 256];
        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drain_busy(stream, &busy);
            tx.send(()).unwrap();
        });
        let client = TcpStream::connect(addr).unwrap();
        assert!(
            rx.recv_timeout(Duration::from_millis(500)).is_ok(),
            "drain_busy did not finish while stalled peer kept socket open"
        );
        drop(client);
        server.join().unwrap();
    }
}
