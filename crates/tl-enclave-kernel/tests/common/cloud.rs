//! Stand-ins on this machine for what a worker VM talks to: the metadata server, and one TLS server
//! that is Cloud Storage and the scheduler, by the name asked for. The unit tests compile this file by
//! path as well, so it uses nothing of the kernel.
#![allow(dead_code)] // each test file uses its own part

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::PrivateKeyDer;

pub const STORAGE: &str = "storage.googleapis.com";
pub const SCHEDULER: &str = "scheduler.test";
pub const SCHEDULER_URL: &str = "https://scheduler.test";
pub const ACCESS_TOKEN: &str = "ya29-access";
/// What the metadata server gives out for this one scope, and Cloud Storage takes for reading only.
pub const READ_ONLY_TOKEN: &str = "ya29-reader";
const READ_ONLY_TOKEN_PATH: &str =
    "service-accounts/default/token?scopes=https://www.googleapis.com/auth/devstorage.read_only";
/// The token that the metadata server makes out to the scheduler.
pub const IDENTITY_TOKEN: &str = "identity.for.https%3A%2F%2Fscheduler.test";
const PATIENCE: Duration = Duration::from_secs(20);

/// A request as it came.
#[derive(Clone, Debug)]
pub struct Asked {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Asked {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }
}

#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// Breaks the connection after this many bytes of the body.
    pub cut: Option<usize>,
    /// Sends the body in chunks of at most this size, and not its length.
    pub chunks: Option<usize>,
}

impl Reply {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![],
            body: body.into(),
            cut: None,
            chunks: None,
        }
    }
}

/// A server until it is dropped. Each connection carries one request.
pub struct Server {
    pub addr: SocketAddrV4,
    closed: Arc<AtomicBool>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr); // wakes `accept`
    }
}

/// Serves plain HTTP, or HTTPS with `tls`.
pub fn serve(
    tls: Option<Arc<ServerConfig>>,
    handle: impl Fn(&Asked) -> Reply + Send + Sync + 'static,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        panic!("an IPv4 address")
    };
    let closed = Arc::new(AtomicBool::new(false));
    let (ended, handle) = (Arc::clone(&closed), Arc::new(handle));
    thread::spawn(move || {
        for tcp in listener.incoming() {
            if ended.load(Ordering::Acquire) {
                return;
            }
            let (tcp, tls, handle) = (tcp.unwrap(), tls.clone(), Arc::clone(&handle));
            thread::spawn(move || {
                tcp.set_read_timeout(Some(PATIENCE)).unwrap();
                tcp.set_write_timeout(Some(PATIENCE)).unwrap();
                let end = tcp.try_clone().unwrap();
                match tls {
                    None => answer(tcp, &*handle),
                    Some(config) => {
                        let session = ServerConnection::new(config).unwrap();
                        answer(StreamOwned::new(session, tcp), &*handle);
                    }
                }
                let _ = end.shutdown(Shutdown::Write);
                // Closing with unread bytes would reset the connection and lose the answer.
                let _ = std::io::copy(&mut { end }, &mut std::io::sink());
            });
        }
    });
    Server { addr, closed }
}

/// Reads one request and writes the answer. A client that goes away is no failure of the test.
fn answer(mut stream: impl Read + Write, handle: &dyn Fn(&Asked) -> Reply) {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read_exact(&mut byte).is_err() {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let mut first = lines.next().unwrap().split(' ');
    let headers = lines.map(|line| {
        let (name, value) = line.split_once(": ").unwrap();
        (name.to_ascii_lowercase(), value.to_string())
    });
    let mut asked = Asked {
        method: first.next().unwrap().into(),
        target: first.next().unwrap().into(),
        headers: headers.collect(),
        body: vec![],
    };
    let len = asked.headers.get("content-length");
    asked.body = vec![0; len.map_or(0, |len| len.parse().unwrap())];
    if stream.read_exact(&mut asked.body).is_err() {
        return;
    }
    let reply = handle(&asked);
    let mut head = format!("HTTP/1.1 {} X\r\n", reply.status);
    for (name, value) in &reply.headers {
        head += &format!("{name}: {value}\r\n");
    }
    if let Some(size) = reply.chunks {
        let mut raw = (head + "Transfer-Encoding: Chunked\r\n\r\n").into_bytes();
        for part in reply.body.chunks(size) {
            raw.extend([format!("{:x}\r\n", part.len()).as_bytes(), part, b"\r\n"].concat());
        }
        raw.extend(b"0\r\n\r\n");
        let _ = stream.write_all(&raw);
        let _ = stream.flush();
        return;
    }
    head += &format!("Content-Length: {}\r\n\r\n", reply.body.len());
    let sent = &reply.body[..reply.cut.unwrap_or(reply.body.len())];
    let _ = stream.write_all(&[head.as_bytes(), sent].concat());
    let _ = stream.flush();
}

/// An authority of its own, and a server's configuration with a certificate for `names` from it.
pub fn authority(names: &[&str]) -> (Vec<u8>, Arc<ServerConfig>) {
    authority_between(names, [2001, 2099])
}

/// The same with a server's certificate that is good only between the first days of these two years.
pub fn authority_between(names: &[&str], years: [i32; 2]) -> (Vec<u8>, Arc<ServerConfig>) {
    let (ca_key, key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let mut leaf = CertificateParams::new(names).unwrap();
    [leaf.not_before, leaf.not_after] = years.map(|year| rcgen::date_time_ymd(year, 1, 1));
    let leaf = leaf.signed_by(&key, &ca, &ca_key).unwrap();
    #[allow(deprecated)] // as in `tls.rs`
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]);
    let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let config = config.unwrap().with_no_client_auth();
    let config = config.with_single_cert(vec![leaf.der().clone()], key);
    (ca.der().to_vec(), Arc::new(config.unwrap()))
}

/// The answers of the scheduler.
pub type Routes = Box<dyn Fn(&Asked) -> Reply + Send + Sync>;

/// What the stand-ins know and what they were asked.
#[derive(Default)]
struct State {
    attributes: BTreeMap<String, String>,
    /// By `<bucket>/<name>`.
    objects: BTreeMap<String, Vec<u8>>,
    /// How many bytes to send of an object before the connection breaks, for its next answers.
    cuts: BTreeMap<String, Vec<usize>>,
    /// Objects with this in their name are sent only once so many requests for them are waiting.
    crowd: Option<(&'static str, usize)>,
    /// Objects that nobody may write.
    closed: BTreeSet<String>,
    /// Where each request went, and what it was.
    asked: Vec<(String, Asked)>,
}

/// The metadata server, Cloud Storage and the scheduler of one VM.
pub struct Cloud {
    pub metadata: Server,
    pub front: Server,
    /// The authority that the front's certificate is from.
    pub root: Vec<u8>,
    state: Arc<Mutex<State>>,
}

impl Cloud {
    pub fn new(routes: Routes) -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let (root, tls) = authority(&[STORAGE, SCHEDULER]);
        let known = Arc::clone(&state);
        let metadata = serve(None, move |asked| {
            log(&known, "metadata", asked);
            let mut reply = answer_metadata(&held(&known), asked);
            let flavor = ("Metadata-Flavor", "Google".into());
            reply.headers.push(flavor);
            reply
        });
        let known = Arc::clone(&state);
        let front = serve(Some(tls), move |asked| {
            let host = asked.header("host").to_string();
            log(&known, &host, asked);
            await_crowd(&known, &asked.target);
            match host.as_str() {
                STORAGE => answer_storage(&mut held(&known), asked),
                SCHEDULER => match asked.header("authorization") {
                    token if token == format!("Bearer {IDENTITY_TOKEN}") => routes(asked),
                    _ => Reply::new(401, r#"{"detail":"bad_token"}"#),
                },
                _ => Reply::new(421, ""),
            }
        });
        Self {
            metadata,
            front,
            root,
            state,
        }
    }

    pub fn set_attribute(&self, name: &str, value: &str) {
        let attributes = &mut held(&self.state).attributes;
        attributes.insert(name.into(), value.into());
    }

    pub fn attribute(&self, name: &str) -> String {
        held(&self.state).attributes[name].clone()
    }

    pub fn unset_attribute(&self, name: &str) {
        held(&self.state).attributes.remove(name);
    }

    pub fn put(&self, object: &str, content: impl Into<Vec<u8>>) {
        let objects = &mut held(&self.state).objects;
        objects.insert(object.into(), content.into());
    }

    pub fn remove(&self, object: &str) {
        let removed = held(&self.state).objects.remove(object);
        assert!(removed.is_some(), "{object}");
    }

    pub fn object(&self, object: &str) -> Option<Vec<u8>> {
        held(&self.state).objects.get(object).cloned()
    }

    /// Every object whose name starts with `prefix`, without it.
    pub fn objects(&self, prefix: &str) -> BTreeMap<String, Vec<u8>> {
        let state = held(&self.state);
        let found = state.objects.iter();
        let found = found.filter_map(|(k, v)| Some((k.strip_prefix(prefix)?.into(), v.clone())));
        found.collect()
    }

    /// Breaks the next answers with this object after so many bytes each, in this order.
    pub fn cut(&self, object: &str, after: &[usize]) {
        let after = after.iter().rev().copied().collect();
        held(&self.state).cuts.insert(object.into(), after);
    }

    /// Holds back every object with `part` in its name until `count` of them were asked for at once.
    pub fn await_crowd(&self, part: &'static str, count: usize) {
        held(&self.state).crowd = Some((part, count));
    }

    pub fn close(&self, object: &str) {
        held(&self.state).closed.insert(object.into());
    }

    /// The requests that came for `host`; the metadata server is `metadata`.
    pub fn asked(&self, host: &str) -> Vec<Asked> {
        let state = held(&self.state);
        let asked = state.asked.iter().filter(|(to, _)| to == host);
        asked.map(|(_, asked)| asked.clone()).collect()
    }
}

fn log(state: &Mutex<State>, host: &str, asked: &Asked) {
    held(state).asked.push((host.into(), asked.clone()));
}

fn await_crowd(state: &Mutex<State>, target: &str) {
    let Some((part, count)) = held(state).crowd else {
        return;
    };
    let started = Instant::now();
    while target.contains(part) {
        let state = held(state);
        let all = state.asked.iter().filter(|(_, a)| a.target.contains(part));
        if all.count() >= count {
            return;
        }
        drop(state);
        assert!(started.elapsed() < PATIENCE, "never {count} at once");
        thread::sleep(Duration::from_millis(1));
    }
}

fn answer_metadata(state: &State, asked: &Asked) -> Reply {
    if asked.header("metadata-flavor") != "Google" || asked.method != "GET" {
        return Reply::new(403, "");
    }
    let path = asked.target.strip_prefix("/computeMetadata/v1/instance/");
    let path = path.unwrap_or_default();
    if let Some(name) = path.strip_prefix("attributes/") {
        return match state.attributes.get(name) {
            Some(value) => Reply::new(200, value.as_str()),
            None => Reply::new(404, "<html>no such attribute</html>"),
        };
    }
    let audience = path.strip_prefix("service-accounts/default/identity?audience=");
    let token = |token: &str| {
        let answer = r#"{"access_token":"TOKEN","expires_in":3599,"token_type":"Bearer"}"#;
        Reply::new(200, answer.replace("TOKEN", token))
    };
    match (path, audience.and_then(|a| a.strip_suffix("&format=full"))) {
        ("id", _) => Reply::new(200, "4242424242"),
        ("service-accounts/default/token", _) => token(ACCESS_TOKEN),
        (READ_ONLY_TOKEN_PATH, _) => token(READ_ONLY_TOKEN),
        (_, Some(audience)) => Reply::new(200, format!("identity.for.{audience}")),
        _ => Reply::new(404, ""),
    }
}

fn answer_storage(state: &mut State, asked: &Asked) -> Reply {
    let token = asked.header("authorization").strip_prefix("Bearer ");
    match (token, asked.method.as_str()) {
        (Some(ACCESS_TOKEN), _) | (Some(READ_ONLY_TOKEN), "GET") => {}
        (Some(READ_ONLY_TOKEN), _) => return Reply::new(403, ""),
        _ => return Reply::new(401, ""),
    }
    let (path, query) = asked.target.split_once('?').unwrap();
    if asked.method == "POST" {
        let bucket = path.strip_prefix("/upload/storage/v1/b/").unwrap();
        let bucket = bucket.strip_suffix("/o").unwrap();
        let name = query.strip_prefix("uploadType=media&name=").unwrap();
        let object = format!("{bucket}/{}", decoded(name));
        if state.closed.contains(&object) {
            return Reply::new(403, r#"{"error":{"code":403,"message":"private words"}}"#);
        }
        state.objects.insert(object, asked.body.clone());
        return Reply::new(200, r#"{"kind":"storage#object"}"#);
    }
    assert_eq!(query, "alt=media");
    let (bucket, name) = path
        .strip_prefix("/storage/v1/b/")
        .and_then(|rest| rest.split_once("/o/"))
        .unwrap();
    assert!(!name.contains('/'), "an encoded name: {name}");
    let object = format!("{bucket}/{}", decoded(name));
    let Some(data) = state.objects.get(&object) else {
        return Reply::new(404, "No such object");
    };
    let from = asked.headers.get("range").map(|range| {
        let from = range.strip_prefix("bytes=").unwrap();
        from.strip_suffix('-').unwrap().parse::<usize>().unwrap()
    });
    let mut reply = Reply::new(200, &data[from.unwrap_or(0)..]);
    if let Some(from) = from {
        let size = data.len();
        reply.status = 206;
        let range = format!("bytes {from}-{}/{size}", size - 1);
        reply.headers.push(("Content-Range", range));
    }
    reply.cut = state.cuts.get_mut(&object).and_then(Vec::pop);
    reply
}

/// Undoes `%XX`.
fn decoded(text: &str) -> String {
    let mut parts = text.split('%');
    let mut out = parts.next().unwrap().as_bytes().to_vec();
    for part in parts {
        out.push(u8::from_str_radix(&part[..2], 16).unwrap());
        out.extend(&part.as_bytes()[2..]);
    }
    String::from_utf8(out).unwrap()
}

// ---- The scheduler ---------------------------------------------------------------------------

/// Where the one job's routes are, and the broker's, as a claim gives them.
pub const JOB_ROUTES: &str = "/v1/teegen/jobs/job-1/worker";
pub const BROKER_ROUTES: &str = "/v1/teegen/batches/batch-1/worker/v4";
const WORKER_ROUTES: &str = "/v1/teegen/workers/worker-1/";

/// A scheduler with one job in its queue, and what it was sent.
#[derive(Default)]
pub struct Scheduler {
    /// The answers to `claim`, the first one first. After them there is only "drain".
    pub claims: Mutex<Vec<String>>,
    pub bundles: Mutex<BTreeMap<String, Vec<u8>>>,
    /// The job's owner has cancelled it.
    pub cancelled: AtomicBool,
    /// The parts of the results, by name and in the order of their numbers.
    pub parts: Mutex<BTreeMap<String, BTreeMap<usize, Vec<u8>>>>,
    /// Each worker route that was called, and with what.
    pub words: Mutex<Vec<(String, String)>>,
}

/// A claim for `job-1` with the bundles `names` (as JSON), as `tee/scheduler` words one.
pub fn claim(names: &str) -> String {
    format!(
        r#"{{"action":"run_claim","cap":1.5,"generation":1,"claim_id":"claim-1","batch_id":"batch-1","attempt_id":"attempt-1","job_ids":["job-1"],"job_id":"job-1","vm_mode":"single_job","protocol_version":"v4","bundle_names":{names},"job_url":"{SCHEDULER_URL}{JOB_ROUTES}","max_part_bytes":16777216,"broker_url":"{SCHEDULER_URL}{BROKER_ROUTES}","artifacts_gcs_prefix":"gs://bucket/pinned","deadline_secs":60,"min_policy_version":5,"min_broker_release_version":1,"vm_deadline_unix":4102444800}}"#
    )
}

impl Scheduler {
    pub fn new(claims: &[&str], bundles: &[(&str, &[u8])]) -> Arc<Self> {
        let bundles = bundles.iter().map(|(n, b)| (n.to_string(), b.to_vec()));
        Arc::new(Self {
            claims: Mutex::new(claims.iter().map(|c| c.to_string()).collect()),
            bundles: Mutex::new(bundles.collect()),
            ..Self::default()
        })
    }

    /// Its routes. `broker` answers for the broker, by the path that the broker itself would see.
    pub fn routes(self: &Arc<Self>, broker: Routes) -> Routes {
        let me = Arc::clone(self);
        Box::new(move |asked| me.answer(asked, &broker))
    }

    fn answer(&self, asked: &Asked, broker: &Routes) -> Reply {
        let (method, target) = (asked.method.as_str(), asked.target.as_str());
        if let Some(path) = target.strip_prefix(BROKER_ROUTES) {
            let mut asked = asked.clone();
            asked.target = path.into();
            return broker(&asked);
        }
        if let Some(action) = target.strip_prefix(WORKER_ROUTES) {
            assert_eq!(
                (method, asked.header("content-type")),
                ("POST", "application/json")
            );
            return self.word(action, String::from_utf8(asked.body.clone()).unwrap());
        }
        let path = target.strip_prefix(JOB_ROUTES).unwrap_or_default();
        if let Some(name) = path.strip_prefix("/bundles/") {
            let found = held(&self.bundles).get(name).cloned();
            return found.map_or(Reply::new(404, ""), |data| Reply::new(200, data));
        }
        let part = path.strip_prefix("/result-parts/");
        let Some((name, index)) = part.and_then(|part| part.split_once('/')) else {
            return Reply::new(404, r#"{"detail":"Not Found"}"#);
        };
        assert_eq!((method, asked.header("x-attempt-id")), ("PUT", "attempt-1"));
        let mut parts = held(&self.parts);
        let parts = parts.entry(name.into()).or_default();
        parts.insert(index.parse().unwrap(), asked.body.clone());
        Reply::new(200, r#"{"ok":true}"#)
    }

    fn word(&self, action: &str, body: String) -> Reply {
        held(&self.words).push((action.into(), body));
        let answer = match action {
            "claim" if !held(&self.claims).is_empty() => held(&self.claims).remove(0),
            "claim" => r#"{"action":"drain","reason":"single_job_done"}"#.into(),
            "heartbeat" => {
                let cancelled = self.cancelled.load(Ordering::Acquire);
                format!(r#"{{"cap":1.5,"cancelled":{cancelled}}}"#)
            }
            "register" | "slot-done" | "shutdown" => r#"{"ok":true}"#.into(),
            _ => return Reply::new(404, r#"{"detail":"Not Found"}"#),
        };
        Reply::new(200, answer)
    }

    /// The worker routes in the order in which they were called, without the heartbeats.
    pub fn actions(&self) -> Vec<String> {
        let words = held(&self.words);
        let actions = words.iter().map(|(action, _)| action.clone());
        actions.filter(|action| action != "heartbeat").collect()
    }

    /// The bodies that came for one worker route.
    pub fn said(&self, action: &str) -> Vec<String> {
        let words = held(&self.words);
        let said = words.iter().filter(|(to, _)| to == action);
        said.map(|(_, body)| body.clone()).collect()
    }

    /// Every file of the result, put together again.
    pub fn result(&self) -> BTreeMap<String, Vec<u8>> {
        let parts = held(&self.parts);
        let whole = |(name, parts): (&String, &BTreeMap<usize, Vec<u8>>)| {
            assert!(parts.keys().copied().eq(0..parts.len()), "{name}: a gap");
            (name.clone(), parts.values().flatten().copied().collect())
        };
        parts.iter().map(whole).collect()
    }
}

pub fn held<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}
