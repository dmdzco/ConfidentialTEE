//! The broker's HTTP/1.1 server: a fixed pool of threads, a deadline for each part of an exchange,
//! and a rate limit for each route.
#![forbid(unsafe_code)]

use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tl_tee_core::crypto::ct_eq;
use tl_tee_core::hex_decode_fixed;
use tl_tee_core::wire::decode_message;

use crate::http1::{
    answer, check, error_body, now_unix_checked, read_error, read_head, refuse, serve_pool,
    DeadlineStream, ParsedHead,
};
use crate::state::{BrokerState, Reply};

/// How long a peer may take to send its request, and again to take the answer.
pub const CONN_DEADLINE: Duration = Duration::from_secs(10);
/// A head fits in one packet or two, so a peer that has not sent it by now is not going to.
const HEAD_DEADLINE: Duration = Duration::from_secs(2);
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const WORKER_THREADS: usize = 16;

/// Reads a whole request: its head by `head_by`, its body by `body_by`.
fn read_request<R: Read>(
    stream: &mut R,
    head_by: Instant,
    body_by: Instant,
    set_timeout: impl Fn(&mut R, Duration) -> io::Result<()>,
) -> Result<(ParsedHead, Vec<u8>), &'static str> {
    let mut br = BufReader::new(DeadlineStream {
        inner: stream,
        deadline: head_by,
        set_timeout,
    });
    let head = read_head(&mut br, MAX_HEADER_BYTES, MAX_BODY_BYTES)?;
    br.get_mut().deadline = body_by;
    let mut body = vec![0; head.content_len];
    br.read_exact(&mut body).map_err(|e| read_error(&e))?;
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
    buckets: [TokenBucket; ROUTES.len()],
}

impl Server {
    /// `relay_token` guards every route but `/health`.
    pub fn new(broker: Arc<BrokerState>, relay_token: String) -> Self {
        Self {
            broker,
            relay_token,
            buckets: ROUTES.map(|(_, _, rate, burst)| TokenBucket::new(rate, burst)),
        }
    }

    /// Returns the HTTP status and the body: a binary message, or JSON for health and refusals.
    pub fn handle(&self, head: &ParsedHead, body: &[u8], now: i64) -> (u16, Vec<u8>) {
        self.route(head, body, now).map_or_else(
            |e| (e.status, error_body("error", e.code)),
            |body| (200, body),
        )
    }

    fn route(&self, head: &ParsedHead, body: &[u8], now: i64) -> Reply {
        let (path, query) = head.target.split_once('?').unwrap_or((&head.target, ""));
        let route = (head.method.as_str(), path);
        if route == ("GET", "/health") {
            return Ok(self.broker.health(now));
        }
        let token = head.headers.get("x-broker-relay-token");
        let supplied = token.map(String::as_str).unwrap_or_default();
        check(ct_eq(supplied, &self.relay_token), 401, "unauthorized")?;
        let mut routes = ROUTES.iter().zip(&self.buckets);
        let known = routes.find(|((method, path, ..), _)| route == (*method, *path));
        let (_, bucket) = known.ok_or(refuse(404, "unknown_route"))?;
        check(bucket.allow(), 429, "rate_limited")?;
        match path {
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
        let req = read_request(&mut stream, head_by, body_by, |s, left| {
            s.set_read_timeout(Some(left))
        });
        let (status, body) = match (req, now_unix_checked()) {
            (Ok((head, body)), Ok(now)) => self.handle(&head, &body, now),
            (Err(code), _) => (400, error_body("error", code)),
            (_, Err(code)) => (500, error_body("error", code)),
        };
        let mut stream = DeadlineStream {
            inner: &mut stream,
            deadline: Instant::now() + CONN_DEADLINE,
            set_timeout: |s: &mut TcpStream, left| s.set_write_timeout(Some(left)),
        };
        // A caller that is gone can ask again: every route repeats or refuses safely.
        let _ = stream.write_all(&answer(status, &body));
    }

    /// Serves until the process ends.
    pub fn serve(&self, listener: &TcpListener) {
        let accept = || Some(listener.accept().map(|(stream, _)| stream));
        let idle = Duration::from_millis(50);
        let handle = |stream| self.serve_one(stream);
        serve_pool(WORKER_THREADS, WORKER_THREADS * 4, idle, accept, handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::{broker, BrokerConfig, World};
    use crate::state::CancelRequest;
    use crate::testkit::NOW;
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
        let res = read_request(&mut slow, deadline, deadline, |_, _| Ok(()));
        assert_eq!(res.err(), Some("conn_deadline_exceeded"));
        assert!(slow.1 > head.len(), "the body was reached");

        // S6: a slow head is given up long before that.
        let mut slow = Trickle(b"GET ", 0);
        let (start, long) = (Instant::now(), Duration::from_secs(600));
        let head_by = start + Duration::from_millis(100);
        let res = read_request(&mut slow, head_by, start + long, |_, _| Ok(()));
        assert_eq!(res.err(), Some("conn_deadline_exceeded"));
        assert!(start.elapsed() < long);
    }
}
