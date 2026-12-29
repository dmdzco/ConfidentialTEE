//! Whom PID 1 talks to, one type each, and each with the one credential that it is given:
//!
//! | Type | Where | Credential |
//! | --- | --- | --- |
//! | [`Metadata`] | the VM's metadata server | none |
//! | [`GcsClient`] | `storage.googleapis.com` | the service account's access token, for reading only where that is enough |
//! | [`SchedulerClient`] | the scheduler that the metadata names, `https://<name>.run.app` | an identity token made out to it |
//! | [`DirectBrokerClient`] | a broker in the VPC, for a VM made for one job | the relay token |
//!
//! None of them can send its credential anywhere else, and none is trusted: whatever they bring is
//! checked by its hash or signature elsewhere.
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek};
use std::net::{SocketAddr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use tl_tee_core::json::{JsonProfile, JsonValue, Obj, PROFILE_STRICT};
use tl_tee_core::wire::{validate_digits_id, validate_id, validate_member_name_set, MAX_BUNDLES};
use zeroize::Zeroizing;

use crate::ensure;
use crate::http_client::{
    ask, ask_metadata, fetch, fetch_unsized, persist, persist_until, Body, Exact, HttpError,
    Request,
};
use crate::job::MAX_JOB_SECS;
use crate::json_out::JsonOut;
use crate::tls::{
    google_tls_config, tls_config_with_roots, Connection, Endpoint, Limits, METADATA_ADDR,
    STORAGE_HOST,
};

const fn limits(connect: u64, idle: u64, total: u64) -> Limits {
    Limits {
        connect: Duration::from_secs(connect),
        idle: Duration::from_secs(idle),
        total: Duration::from_secs(total),
    }
}
const SMALL: Limits = limits(15, 60, 120);
/// For one connection. A download that takes longer goes on with the next.
const LARGE: Limits = limits(15, 60, 1800);
/// For a heartbeat and its token together. One that does not get through is not worth waiting for: the next
/// one is due, and at its end the VM waits for the last.
const BEAT: Limits = limits(2, 6, 6);

/// A trust document, a manifest, a claim or a broker's answer.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_METADATA_BYTES: usize = 256 * 1024;
/// One encrypted bundle. The scheduler takes 32 MiB at most; a job of its own may bring more.
const MAX_BUNDLE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// How a result is cut, always the same: Cloud Run takes no request over 32 MiB.
pub const PART_BYTES: u64 = 16 * 1024 * 1024;

/// The scheduler's answers. A new field in one, of whatever kind, must not hide the others.
#[doc(hidden)] // public for the fuzzer only
pub const PROFILE_SCHEDULER: JsonProfile = JsonProfile {
    allow_floats: true,
    ..PROFILE_STRICT
};

/// Where everything is.
pub struct Cloud {
    tls: Arc<ClientConfig>,
    metadata: Endpoint,
    /// Answers for every HTTPS host, in tests only.
    front: Option<SocketAddr>,
    second: Duration,
}

impl Cloud {
    pub fn production() -> Result<Self, &'static str> {
        Ok(Self {
            tls: google_tls_config()?,
            metadata: Endpoint::plain(METADATA_ADDR)?,
            front: None,
            second: Duration::from_secs(1),
        })
    }

    /// Stand-ins on this machine, for tests: `front` proves every HTTPS name under `roots`, and every
    /// pause is counted in `second`s. Another machine's address is refused.
    pub fn loopback(
        metadata: SocketAddrV4,
        front: SocketAddr,
        roots: &[&[u8]],
        second: Duration,
    ) -> Result<Self, &'static str> {
        let near = metadata.ip().is_loopback() && front.ip().is_loopback();
        ensure(near, "host_not_allowed")?;
        Ok(Self {
            tls: tls_config_with_roots(roots)?,
            metadata: Endpoint::plain(metadata)?,
            front: Some(front),
            second,
        })
    }

    pub fn second(&self) -> Duration {
        self.second
    }

    pub fn metadata(&self) -> Metadata<'_> {
        Metadata(self)
    }

    fn storage(&self) -> Result<Endpoint, &'static str> {
        match self.front {
            None => Endpoint::storage(&self.tls),
            Some(front) => Endpoint::loopback(STORAGE_HOST, front, &self.tls),
        }
    }

    /// The scheduler, which is a service of Cloud Run and nothing else.
    fn scheduler(&self, host: &str) -> Result<Endpoint, &'static str> {
        match self.front {
            None => Endpoint::cloud_run(host, &self.tls),
            Some(front) => Endpoint::loopback(host, front, &self.tls),
        }
    }
}

// ---- The metadata server ---------------------------------------------------------------------

/// The attributes that a VM of ours may have. Nothing else is ever asked for.
const ATTRIBUTES: [&str; 5] = [
    "tl-job",
    "tl-relay-token",
    "tl-scheduler-url",
    "tl-worker-id",
    "tl-artifacts-gcs-prefix",
];

/// What an access token may be used for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Whatever the service account may do, which a VM for one job needs to write its results.
    Account,
    /// To read objects. A VM of the scheduler sends its results there and writes to no bucket.
    ReadStorage,
}

impl Scope {
    fn token_path(self) -> &'static str {
        match self {
            Self::Account => "service-accounts/default/token",
            Self::ReadStorage => "service-accounts/default/token?scopes=https://www.googleapis.com/auth/devstorage.read_only",
        }
    }
}

/// The VM's own metadata. It says who this VM is and whom to ask, never what to trust.
pub struct Metadata<'a>(&'a Cloud);

impl Metadata<'_> {
    fn get(&self, path: &str) -> Result<Zeroizing<String>, HttpError> {
        persist(self.0.second, || self.get_once(path, &SMALL))
    }

    fn get_until(
        &self,
        path: &str,
        deadline: Instant,
        expired_code: &'static str,
    ) -> Result<Zeroizing<String>, HttpError> {
        persist_until(
            self.0.second,
            deadline,
            Duration::ZERO,
            expired_code,
            || self.get_once_until(path, &SMALL, deadline),
        )
    }

    fn get_once(&self, path: &str, limits: &Limits) -> Result<Zeroizing<String>, HttpError> {
        self.get_once_until(path, limits, Instant::now() + limits.total)
    }

    fn get_once_until(
        &self,
        path: &str,
        limits: &Limits,
        deadline: Instant,
    ) -> Result<Zeroizing<String>, HttpError> {
        let request = Request {
            method: "GET",
            target: &format!("/computeMetadata/v1/instance/{path}"),
            headers: &[("Metadata-Flavor", "Google")],
            body: Body::NONE,
        };
        let server = &self.0.metadata;
        let stream = server.connect_until(limits, deadline)?;
        let mut raw = ask_metadata(stream, server.host(), &request, MAX_METADATA_BYTES)?;
        std::str::from_utf8(&raw).map_err(|_| "not_text")?;
        // The same memory, so that no copy of a token is left.
        let text = String::from_utf8(std::mem::take(&mut *raw));
        Ok(Zeroizing::new(text.map_err(|_| "not_text")?))
    }

    fn known(&self, path: &str) -> Result<Zeroizing<String>, &'static str> {
        self.get(path).map_err(|error| metadata_code(&error))
    }

    pub fn instance_id(&self) -> Result<String, &'static str> {
        let id = self.known("id")?;
        validate_digits_id(&id).map_err(|_| "metadata_bad_value")?;
        Ok(id.to_string())
    }

    /// `None` only if the server says that this VM has no such attribute.
    pub fn attribute(&self, name: &str) -> Result<Option<Zeroizing<String>>, &'static str> {
        ensure(ATTRIBUTES.contains(&name), "metadata_unknown_attribute")?;
        match self.known(&format!("attributes/{name}")) {
            Ok(value) => one_line(value).map(Some),
            Err("metadata_404") => Ok(None),
            Err(code) => Err(code),
        }
    }

    /// The service account's token for Google's own services. The server keeps it and renews it in
    /// time, so nobody here has to.
    fn oauth_token(&self, scope: Scope) -> Result<Zeroizing<String>, &'static str> {
        access_token(&self.known(scope.token_path())?)
    }

    /// The VM's identity, signed by Google for `audience` and of use to nobody else.
    fn identity_token(&self, audience: &str) -> Result<Zeroizing<String>, &'static str> {
        good_token(self.known(&identity_path(audience))?)
    }

    /// The same, asked for once and within `limits`.
    fn identity_token_once(
        &self,
        audience: &str,
        limits: &Limits,
    ) -> Result<Zeroizing<String>, &'static str> {
        let token = self.get_once(&identity_path(audience), limits);
        good_token(token.map_err(|error| metadata_code(&error))?)
    }

    /// The same, bounded by an absolute `deadline` across token fetch attempts and backoff.
    fn identity_token_until(
        &self,
        audience: &str,
        deadline: Instant,
        expired_code: &'static str,
    ) -> Result<Zeroizing<String>, &'static str> {
        let token = self
            .get_until(&identity_path(audience), deadline, expired_code)
            .map_err(|error| match error {
                HttpError::NotSent(code) => code,
                other => metadata_code(&other),
            })?;
        good_token(token)
    }
}

fn identity_path(audience: &str) -> String {
    let audience = percent_encoded(audience);
    format!("service-accounts/default/identity?audience={audience}&format=full")
}

fn metadata_code(error: &HttpError) -> &'static str {
    match error {
        HttpError::Status(404, _) => "metadata_404",
        HttpError::Status(..) => "metadata_refused",
        _ => "metadata_unreachable",
    }
}

/// The value of an attribute. All of ours are one line. More than one could be read as a header of its
/// own.
#[doc(hidden)] // public for the fuzzer only
pub fn one_line(value: Zeroizing<String>) -> Result<Zeroizing<String>, &'static str> {
    ensure(!value.chars().any(char::is_control), "metadata_bad_value").map(|()| value)
}

/// The token in the metadata server's JSON.
#[doc(hidden)] // public for the fuzzer only
pub fn access_token(raw: &str) -> Result<Zeroizing<String>, &'static str> {
    let answer = Obj::parse(raw.as_bytes(), PROFILE_SCHEDULER);
    let token = answer.and_then(|mut doc| doc.take("access_token"));
    good_token(token.map(Zeroizing::new).unwrap_or_default())
}

/// A token goes into a header, so it may not hold anything that ends one.
fn good_token(token: Zeroizing<String>) -> Result<Zeroizing<String>, &'static str> {
    let plain = !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic());
    ensure(plain, "metadata_bad_token").map(|()| token)
}

/// Everything but letters, digits and `_.-~` as `%XX`, slashes too.
fn percent_encoded(text: &str) -> String {
    let encoded = |b: u8| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
            char::from(b).to_string()
        }
        _ => format!("%{b:02X}"),
    };
    text.bytes().map(encoded).collect()
}

fn bearer(token: Result<Zeroizing<String>, &'static str>) -> Result<Zeroizing<String>, HttpError> {
    let token = token.map_err(HttpError::NotSent)?;
    Ok(Zeroizing::new(format!("Bearer {}", *token)))
}

/// Copies a body into a new file under `scratch` that only PID 1 can open and that has no name any
/// more, so nothing needs to delete it.
fn keep(mut body: impl Read, scratch: &Path) -> Result<File, HttpError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!("passing-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let path = scratch.join(name);
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create_new(true).mode(0o600);
    let file = options.open(&path);
    let mut file = file.map_err(|_| HttpError::NotSent("scratch_file"))?;
    fs::remove_file(&path).map_err(|_| HttpError::NotSent("scratch_file"))?;
    io::copy(&mut body, &mut file).map_err(|_| "copy_failed")?;
    file.rewind().map_err(|_| "copy_failed")?;
    Ok(file)
}

// ---- Cloud Storage ---------------------------------------------------------------------------

/// A folder of a bucket, reached as the VM's service account.
pub struct GcsClient<'a> {
    cloud: &'a Cloud,
    storage: Endpoint,
    scope: Scope,
    bucket: String,
    folder: String,
}

impl<'a> GcsClient<'a> {
    /// `prefix` is `gs://bucket` or `gs://bucket/folder`.
    pub fn new(cloud: &'a Cloud, prefix: &str) -> Result<Self, &'static str> {
        Self::with(cloud, prefix, Scope::Account)
    }

    /// The same, but with a token that cannot write.
    pub fn read_only(cloud: &'a Cloud, prefix: &str) -> Result<Self, &'static str> {
        Self::with(cloud, prefix, Scope::ReadStorage)
    }

    fn with(cloud: &'a Cloud, prefix: &str, scope: Scope) -> Result<Self, &'static str> {
        ensure(is_gcs_prefix(prefix), "bad_gcs_prefix")?;
        let path = prefix.strip_prefix("gs://").unwrap_or_default();
        let (bucket, folder) = path.split_once('/').unwrap_or((path, ""));
        let folder = folder.trim_end_matches('/');
        let end = if folder.is_empty() { "" } else { "/" };
        Ok(Self {
            cloud,
            storage: cloud.storage()?,
            scope,
            bucket: bucket.into(),
            folder: format!("{folder}{end}"),
        })
    }

    fn object(&self, name: &str) -> String {
        percent_encoded(&format!("{}{name}", self.folder))
    }

    /// Asks for one object and hands the request to `read`.
    fn get<T>(
        &self,
        name: &str,
        limits: &Limits,
        read: impl Fn(Connection, &Request<'_>) -> Result<T, HttpError>,
    ) -> Result<T, HttpError> {
        let auth = bearer(self.cloud.metadata().oauth_token(self.scope))?;
        let (bucket, object) = (&self.bucket, self.object(name));
        let request = Request {
            method: "GET",
            target: &format!("/storage/v1/b/{bucket}/o/{object}?alt=media"),
            headers: &[("Authorization", &auth)],
            body: Body::NONE,
        };
        read(self.storage.connect(limits)?, &request)
    }

    /// A small object.
    pub fn read(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let read = persist(self.cloud.second, || {
            self.get(name, &SMALL, |stream, request| {
                ask(stream, STORAGE_HOST, request, MAX_MESSAGE_BYTES)
            })
        });
        read.map_err(|e| e.code("download"))
    }

    /// The rest of an object of `size` bytes from byte `from` on. Asks once: the caller goes on after
    /// a failure.
    pub fn open(&self, name: &str, from: u64, size: u64) -> Result<Exact<Connection>, HttpError> {
        self.get(name, &LARGE, |stream, request| {
            fetch(stream, STORAGE_HOST, request, from, size)
        })
    }

    /// A whole encrypted bundle, as a file.
    pub fn file(&self, name: &str, scratch: &Path) -> Result<File, String> {
        let kept = persist(self.cloud.second, || {
            self.get(name, &LARGE, |stream, request| {
                let body = fetch_unsized(stream, STORAGE_HOST, request, MAX_BUNDLE_BYTES)?;
                keep(body, scratch)
            })
        });
        kept.map_err(|e| e.code("download"))
    }

    pub fn write(&self, name: &str, content: Body<'_>) -> Result<(), String> {
        ensure(self.scope == Scope::Account, "folder_is_read_only")?;
        let (bucket, object) = (&self.bucket, self.object(name));
        let target = format!("/upload/storage/v1/b/{bucket}/o?uploadType=media&name={object}");
        let written = persist(self.cloud.second, || {
            let auth = bearer(self.cloud.metadata().oauth_token(self.scope))?;
            let request = Request {
                method: "POST",
                target: &target,
                headers: &[
                    ("Content-Type", "application/octet-stream"),
                    ("Authorization", &auth),
                ],
                body: content,
            };
            let stream = self.storage.connect(&LARGE)?;
            ask(stream, STORAGE_HOST, &request, MAX_MESSAGE_BYTES)
        });
        written.map(drop).map_err(|e| e.code("upload"))
    }
}

/// `gs://`, a bucket, and a folder or none, all of plain characters. No part of the folder is empty or
/// only dots, but one slash may end it.
fn is_gcs_prefix(prefix: &str) -> bool {
    let Some(path) = prefix.strip_prefix("gs://") else {
        return false;
    };
    let (bucket, folder) = path.split_once('/').unwrap_or((path, ""));
    let common = |b: u8| b.is_ascii_digit() || b"._-".contains(&b);
    let in_bucket = |b: u8| common(b) || b.is_ascii_lowercase();
    let in_folder = |b: u8| common(b) || b.is_ascii_alphabetic() || b == b'/';
    let named = |part: &str| part.bytes().any(|b| b != b'.');
    let inner = folder.strip_suffix('/').unwrap_or(folder);
    let plain = bucket.bytes().all(in_bucket) && folder.bytes().all(in_folder);
    plain && named(bucket) && (folder.is_empty() || inner.split('/').all(named))
}

// ---- The scheduler ---------------------------------------------------------------------------

/// The scheduler's routes for this worker, called with the VM's own Google identity.
pub struct SchedulerClient<'a> {
    cloud: &'a Cloud,
    host: Endpoint,
    /// `https://<host>`, with nothing after it.
    url: String,
    worker: String,
}

impl<'a> SchedulerClient<'a> {
    /// `url` is `https://<service>.run.app` and not one character more.
    pub fn new(cloud: &'a Cloud, url: &str, worker: &str) -> Result<Self, &'static str> {
        let refused = "bad_scheduler_metadata";
        let host = url.strip_prefix("https://").ok_or(refused)?;
        validate_id(worker).map_err(|_| refused)?;
        Ok(Self {
            cloud,
            // Refuses whatever is not a plain host name: a port, a path, a query, a user.
            host: cloud.scheduler(host).map_err(|_| refused)?,
            url: url.into(),
            worker: worker.into(),
        })
    }

    /// Where the routes of this one job are.
    pub fn job_url(&self, job_id: &str) -> String {
        format!("{}/v1/teegen/jobs/{job_id}/worker", self.url)
    }

    /// The verified scheduler hostname (`<service>.run.app`).
    pub fn host(&self) -> &str {
        self.host.host()
    }

    /// Where the scheduler passes on what is meant for the broker.
    pub fn broker_url(&self, batch_id: &str) -> String {
        format!("{}/v1/teegen/batches/{batch_id}/worker/v4", self.url)
    }

    /// Makes one request with the VM's identity, which goes to the scheduler and to nobody else: a URL
    /// that does not start with its own is refused before there is a token. A call that is made `once` asks
    /// for its token once as well, and `limits.total` is then for both together.
    fn request<T>(
        &self,
        call: &Call<'_>,
        limits: &Limits,
        read: impl Fn(Connection, &Request<'_>) -> Result<T, HttpError>,
    ) -> Result<T, HttpError> {
        let target = call.url.strip_prefix(&self.url);
        let target = target.filter(|t| t.starts_with('/'));
        let target = target.ok_or(HttpError::NotSent("foreign_url"))?;
        let (metadata, mut limits) = (self.cloud.metadata(), *limits);
        let (auth, deadline) = if let Some((deadline, min_attempt, expired_code)) = call.deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || remaining < min_attempt {
                return Err(HttpError::NotSent(expired_code));
            }
            // Reserve `min_attempt` for the HTTP call itself so token acquisition cannot consume
            // the window required to send and receive the reply before `deadline`.
            let token_deadline = deadline.checked_sub(min_attempt).unwrap_or(deadline);
            let token = metadata.identity_token_until(&self.url, token_deadline, expired_code);
            let auth = bearer(token)?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || left < min_attempt {
                return Err(HttpError::NotSent(expired_code));
            }
            (auth, Some(deadline))
        } else if call.once {
            let started = Instant::now();
            let token = metadata.identity_token_once(&self.url, &limits);
            limits.total = limits.total.saturating_sub(started.elapsed());
            (bearer(token)?, None)
        } else {
            (bearer(metadata.identity_token(&self.url))?, None)
        };
        let mut headers = vec![("Content-Type", call.kind), ("Authorization", &*auth)];
        headers.extend(call.attempt.map(|attempt| ("X-Attempt-Id", attempt)));
        let request = Request {
            method: call.method,
            target,
            headers: &headers,
            body: call.body,
        };
        let stream = match deadline {
            Some(deadline) => self.host.connect_until(&limits, deadline)?,
            None => self.host.connect(&limits)?,
        };
        read(stream, &request)
    }

    /// The same for a small answer.
    fn small(&self, call: &Call<'_>, limits: &Limits) -> Result<Zeroizing<Vec<u8>>, HttpError> {
        self.request(call, limits, |stream, request| {
            ask(stream, self.host.host(), request, MAX_MESSAGE_BYTES)
        })
    }

    /// Where one of this worker's own routes is.
    fn worker_url(&self, action: &str) -> String {
        format!("{}/v1/teegen/workers/{}/{action}", self.url, self.worker)
    }

    /// One of this worker's own routes: JSON there and back.
    pub fn call(&self, action: &str, fields: &Obj) -> Result<Obj, String> {
        let (url, body) = (self.worker_url(action), fields.encode());
        let call = Call::json(&url, &body);
        let answer = persist(self.cloud.second, || self.small(&call, &SMALL));
        let answer = answer.map_err(|e| e.code("scheduler"))?;
        let answer = Obj::parse(&answer, PROFILE_SCHEDULER);
        answer.map_err(|_| format!("scheduler_{action}_unreadable"))
    }

    /// Says that the job goes on, and returns whether its owner has cancelled it. A lost heartbeat
    /// says nothing, and the next one may get through. Nothing is tried twice, so this returns within
    /// seconds, whoever does not answer.
    pub fn is_cancelled(&self, heartbeat: &Obj) -> bool {
        self.beat(heartbeat, &BEAT)
    }

    fn beat(&self, heartbeat: &Obj, limits: &Limits) -> bool {
        let (url, body) = (self.worker_url("heartbeat"), heartbeat.encode());
        let call = Call {
            once: true,
            ..Call::json(&url, &body)
        };
        let answer = self.small(&call, limits).ok();
        let answer = answer.and_then(|raw| Obj::parse(&raw, PROFILE_SCHEDULER).ok());
        answer.is_some_and(|a| matches!(a.0.get("cancelled"), Some(JsonValue::Bool(true))))
    }

    /// A small file, or an answer of the broker that the scheduler passes on.
    pub fn send(
        &self,
        method: &'static str,
        url: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let call = Call::new(method, url, Body::Bytes(body));
        let sent = persist(self.cloud.second, || self.small(&call, &SMALL));
        sent.map_err(|e| e.code("scheduler"))
    }

    /// Like [`Self::send`], but bounded by an absolute `deadline` across identity-token
    /// acquisition, per-attempt HTTP timeouts, and retry backoff, requiring at least `min_attempt`
    /// remaining before starting or retrying the HTTP request.
    pub fn send_until(
        &self,
        method: &'static str,
        url: &str,
        body: &[u8],
        deadline: Instant,
        min_attempt: Duration,
        expired_code: &'static str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let call = Call {
            deadline: Some((deadline, min_attempt, expired_code)),
            ..Call::new(method, url, Body::Bytes(body))
        };
        let sent = persist_until(
            self.cloud.second,
            deadline,
            min_attempt,
            expired_code,
            || self.small(&call, &SMALL),
        );
        sent.map_err(|e| e.code("scheduler"))
    }

    /// A whole encrypted bundle, as a file.
    pub fn file(&self, url: &str, scratch: &Path) -> Result<File, String> {
        let call = Call::new("GET", url, Body::NONE);
        let kept = persist(self.cloud.second, || {
            self.request(&call, &LARGE, |stream, request| {
                let host = self.host.host();
                keep(
                    fetch_unsized(stream, host, request, MAX_BUNDLE_BYTES)?,
                    scratch,
                )
            })
        });
        kept.map_err(|e| e.code("scheduler"))
    }

    /// One part of a result.
    pub fn put(&self, url: &str, attempt: &str, part: Body<'_>) -> Result<(), String> {
        let call = Call {
            attempt: Some(attempt),
            ..Call::new("PUT", url, part)
        };
        let sent = persist(self.cloud.second, || self.small(&call, &LARGE));
        sent.map(drop).map_err(|e| e.code("scheduler"))
    }
}

/// A request to the scheduler, before it has a token.
struct Call<'a> {
    method: &'static str,
    url: &'a str,
    kind: &'a str,
    attempt: Option<&'a str>,
    body: Body<'a>,
    /// Nobody repeats it, and nothing that it needs either.
    once: bool,
    /// Optional absolute deadline, minimum viable HTTP attempt budget, and expiry code bounding
    /// both identity-token acquisition and HTTP I/O.
    deadline: Option<(Instant, Duration, &'static str)>,
}

impl<'a> Call<'a> {
    fn new(method: &'static str, url: &'a str, body: Body<'a>) -> Self {
        Self {
            method,
            url,
            kind: "application/octet-stream",
            attempt: None,
            body,
            once: false,
            deadline: None,
        }
    }

    fn json(url: &'a str, body: &'a [u8]) -> Self {
        Self {
            kind: "application/json",
            ..Self::new("POST", url, Body::Bytes(body))
        }
    }
}

// ---- A broker in the VPC ---------------------------------------------------------------------

/// The broker of a VM that was made for one job. It gets the relay token, which only keeps strangers
/// off its routes, and none of Google's.
pub struct DirectBrokerClient<'a> {
    cloud: &'a Cloud,
    broker: Endpoint,
    relay_token: Zeroizing<String>,
}

impl<'a> DirectBrokerClient<'a> {
    /// `url` is `http://<IPv4 address>:<port>` and no more: no name to look up, and no path.
    pub fn new(
        cloud: &'a Cloud,
        url: &str,
        relay_token: Zeroizing<String>,
    ) -> Result<Self, &'static str> {
        let addr = url.strip_prefix("http://");
        let addr = addr.and_then(|a| a.parse::<SocketAddrV4>().ok());
        // The metadata server is no broker, though it is as near.
        let addr = addr.filter(|addr| !addr.ip().is_link_local());
        let broker = Endpoint::plain(addr.ok_or("bad_job_spec")?);
        Ok(Self {
            cloud,
            broker: broker.map_err(|_| "bad_job_spec")?,
            relay_token,
        })
    }

    pub fn send(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let request = Request {
            method,
            target: path,
            headers: &[("x-broker-relay-token", &self.relay_token)],
            body: Body::Bytes(body),
        };
        let sent = persist(self.cloud.second, || {
            let stream = self.broker.connect(&SMALL)?;
            ask(stream, self.broker.host(), &request, MAX_MESSAGE_BYTES)
        });
        sent.map_err(|e| e.code("broker"))
    }

    /// Like [`Self::send`], but bounded by an absolute `deadline` across per-attempt HTTP timeouts
    /// and retry backoff, requiring at least `min_attempt` remaining to start or retry an attempt.
    pub fn send_until(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
        deadline: Instant,
        min_attempt: Duration,
        expired_code: &'static str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let request = Request {
            method,
            target: path,
            headers: &[("x-broker-relay-token", &self.relay_token)],
            body: Body::Bytes(body),
        };
        let sent = persist_until(
            self.cloud.second,
            deadline,
            min_attempt,
            expired_code,
            || {
                let stream = self.broker.connect_until(&SMALL, deadline)?;
                ask(stream, self.broker.host(), &request, MAX_MESSAGE_BYTES)
            },
        );
        sent.map_err(|e| e.code("broker"))
    }
}

// ---- What to do ------------------------------------------------------------------------------

/// One job, as the attribute `tl-job` or the scheduler's claim describes it. Nothing in it is trusted:
/// what must hold is in the job's signed grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    pub job_id: String,
    pub batch_id: String,
    pub attempt_id: String,
    pub broker_url: String,
    pub job_gcs_prefix: String,
    pub artifacts_gcs_prefix: String,
    pub bundle_names: Vec<String>,
    pub deadline_secs: u64,
    pub min_policy_version: u64,
    pub min_broker_release_version: u64,
}

const BAD_SPEC: &str = "bad_job_spec";

impl JobSpec {
    /// The attribute `tl-job`. A field that is missing, unknown or of another type is an error.
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        let mut doc = Obj::parse_strict(raw).map_err(|_| BAD_SPEC)?;
        let prefix = doc.take("job_gcs_prefix").map_err(|_| BAD_SPEC)?;
        let spec = Self::take(&mut doc, prefix)?;
        doc.done().map_err(|_| BAD_SPEC)?;
        Ok(spec)
    }

    /// The claim of `scheduler`, which says more than this. Its two URLs must be the ones that follow
    /// from the job's names, and it must take a result in parts of [`PART_BYTES`]: no claim decides
    /// where anything goes or how it is cut. Such a job has no folder of its own in a bucket.
    pub fn of_claim(mut claim: Obj, scheduler: &SchedulerClient<'_>) -> Result<Self, &'static str> {
        let spec = Self::take(&mut claim, "gs://none".into())?;
        let job_url: String = claim.take("job_url").map_err(|_| BAD_SPEC)?;
        let known = job_url == scheduler.job_url(&spec.job_id)
            && spec.broker_url == scheduler.broker_url(&spec.batch_id);
        ensure(known, "foreign_url")?;
        let most: u64 = claim.take("max_part_bytes").map_err(|_| BAD_SPEC)?;
        ensure(most >= PART_BYTES, BAD_SPEC).map(|()| spec)
    }

    fn take(doc: &mut Obj, job_gcs_prefix: String) -> Result<Self, &'static str> {
        let read = || {
            Ok::<_, tl_tee_core::CoreError>(Self {
                job_id: doc.take_valid("job_id", validate_id)?,
                batch_id: doc.take_valid("batch_id", validate_id)?,
                attempt_id: doc.take_valid("attempt_id", validate_id)?,
                broker_url: doc.take("broker_url")?,
                job_gcs_prefix,
                artifacts_gcs_prefix: doc.take("artifacts_gcs_prefix")?,
                bundle_names: doc.take("bundle_names")?,
                deadline_secs: doc.take("deadline_secs")?,
                min_policy_version: doc.take("min_policy_version")?,
                min_broker_release_version: doc.take("min_broker_release_version")?,
            })
        };
        let spec = read().map_err(|_| BAD_SPEC)?;
        // PID 1 refuses these later, too, but then the broker may have released the job's only grant.
        let names = &spec.bundle_names;
        let ok = (1..=MAX_BUNDLES).contains(&names.len())
            && validate_member_name_set(names.iter().map(String::as_str)).is_ok()
            && (1..=MAX_JOB_SECS).contains(&spec.deadline_secs)
            && is_gcs_prefix(&spec.job_gcs_prefix)
            && is_gcs_prefix(&spec.artifacts_gcs_prefix);
        ensure(ok, BAD_SPEC).map(|()| spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::{self, Reply, Routes, ACCESS_TOKEN, IDENTITY_TOKEN, SCHEDULER, STORAGE};
    use crate::cloud::{serve, READ_ONLY_TOKEN, SCHEDULER_URL};
    use std::sync::Mutex;

    /// Pauses are shorter here. No limit on a wait is.
    const SECOND: Duration = Duration::from_millis(5);

    fn cloud(routes: Routes) -> (cloud::Cloud, Cloud) {
        let far = cloud::Cloud::new(routes);
        let (metadata, front) = (far.metadata.addr, far.front.addr.into());
        let near = Cloud::loopback(metadata, front, &[&far.root], SECOND).unwrap();
        (far, near)
    }

    fn nowhere() -> Routes {
        Box::new(|_| Reply::new(404, ""))
    }

    fn token(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.into())
    }

    #[test]
    fn only_a_stand_in_on_this_machine_can_replace_google() {
        let (far, _) = cloud(nowhere());
        let near = SocketAddr::from(([127, 0, 0, 1], 443));
        let outside = SocketAddr::from(([8, 8, 8, 8], 443));
        let metadata = far.metadata.addr;
        let made = |metadata, front| Cloud::loopback(metadata, front, &[&far.root], SECOND);
        assert!(made(metadata, near).is_ok());
        assert_eq!(made(metadata, outside).err(), Some("host_not_allowed"));
        assert_eq!(made(METADATA_ADDR, near).err(), Some("host_not_allowed"));
        let cloud = Cloud::production().unwrap();
        assert!(cloud.front.is_none() && cloud.second == Duration::from_secs(1));
        // DC-3: only a service of Cloud Run is a scheduler, and not even Cloud Storage is.
        let new = |url: &str| SchedulerClient::new(&cloud, url, "worker-1").err();
        assert_eq!(new("https://teegen-ab12-uc.a.run.app"), None);
        for url in [
            "https://storage.googleapis.com",
            "https://scheduler.test",
            "https://teegen-ab12-uc.a.run.app/",
            "https://teegen-ab12-uc.a.run.app:443",
            "https://teegen-ab12-uc.a.run.app?a=b",
            "https://teegen-ab12-uc.a.run.app#a",
            "https://user@teegen-ab12-uc.a.run.app",
            "https://teegen-ab12-uc.a.run.app\r\nX: y",
            "http://teegen-ab12-uc.a.run.app",
            "HTTPS://teegen-ab12-uc.a.run.app",
        ] {
            assert_eq!(new(url), Some("bad_scheduler_metadata"), "{url:?}");
        }
    }

    /// DC-4: a VM of the scheduler never holds a token that could write to a bucket.
    #[test]
    fn a_folder_for_reading_has_a_token_for_reading_only() {
        let (far, near) = cloud(nowhere());
        far.put("bucket/a", "content");
        let folder = GcsClient::read_only(&near, "gs://bucket").unwrap();
        assert_eq!(folder.read("a").unwrap().as_slice(), b"content");
        let refused = folder.write("b", Body::Bytes(b"x"));
        assert_eq!(refused, Err("folder_is_read_only".into()));
        let asked = far.asked(STORAGE);
        assert_eq!(asked.len(), 1);
        let token = format!("Bearer {READ_ONLY_TOKEN}");
        assert_eq!(asked[0].header("authorization"), token);
        let asked = far.asked("metadata");
        assert!(asked[0]
            .target
            .ends_with("/token?scopes=https://www.googleapis.com/auth/devstorage.read_only"));
    }

    /// DC-3, DC-15: what the metadata server says ends up in headers and paths.
    #[test]
    fn a_metadata_value_that_is_no_single_line_is_refused() {
        let (far, near) = cloud(nowhere());
        for value in ["a\r\nX: y", "a\n", "\0", "a\u{85}b"] {
            far.set_attribute("tl-relay-token", value);
            let refused = near.metadata().attribute("tl-relay-token");
            assert_eq!(refused.err(), Some("metadata_bad_value"), "{value:?}");
        }
        for (answer, want) in [
            (r#"{"access_token":"a\r\nX: y"}"#, "metadata_bad_token"),
            (r#"{"access_token":"a b"}"#, "metadata_bad_token"),
            (r#"{"access_token":""}"#, "metadata_bad_token"),
            (r#"{"access_token":7}"#, "metadata_bad_token"),
            ("a\r\nX: y", "metadata_bad_token"),
        ] {
            let server = serve(None, move |_| {
                let mut reply = Reply::new(200, answer);
                let flavor = ("Metadata-Flavor", "Google".to_string());
                reply.headers.push(flavor);
                reply
            });
            let near = Cloud::loopback(server.addr, far.front.addr.into(), &[&far.root], SECOND);
            let near = near.unwrap();
            let refused = near.metadata().oauth_token(Scope::Account);
            assert_eq!(refused.err(), Some(want), "{answer}");
            assert!(near.metadata().instance_id().is_err());
        }
        // Whoever does not say that it is the metadata server is not.
        let other = serve(None, |_| Reply::new(200, "4242"));
        let near = Cloud::loopback(other.addr, far.front.addr.into(), &[&far.root], SECOND);
        let refused = near.unwrap().metadata().instance_id();
        assert_eq!(refused.err(), Some("metadata_unreachable"));
    }

    /// Everything is asked for once, and each credential turns up at its own server only.
    #[test]
    fn a_credential_goes_only_where_it_belongs() {
        let asked = Arc::new(Mutex::new(vec![]));
        let seen = Arc::clone(&asked);
        let broker = serve(None, move |request| {
            seen.lock().unwrap().push(request.clone());
            Reply::new(200, "evidence")
        });
        let (far, near) = cloud(Box::new(|_| Reply::new(200, "{}")));
        far.put("bucket/a/b", "content");
        let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
        let folder = GcsClient::new(&near, "gs://bucket/a/").unwrap();
        let url = format!("http://{}", broker.addr);
        let direct = DirectBrokerClient::new(&near, &url, token("relay")).unwrap();

        assert_eq!(folder.read("b").unwrap().as_slice(), b"content");
        folder.write("c d", Body::Bytes(b"more")).unwrap();
        assert_eq!(far.object("bucket/a/c d").unwrap(), b"more");
        scheduler.call("register", &Obj::default()).unwrap();
        let url = format!("{SCHEDULER_URL}/part");
        scheduler.put(&url, "attempt-1", Body::Bytes(b"x")).unwrap();
        direct.send("GET", "/attest?nonce=00", &[]).unwrap();

        let secrets = [ACCESS_TOKEN, IDENTITY_TOKEN, "relay"];
        let holds = |requests: &[cloud::Asked], own: Option<&str>| {
            assert!(!requests.is_empty());
            for request in requests {
                let all = format!("{request:?}");
                for secret in secrets {
                    assert_eq!(all.contains(secret), own == Some(secret), "{all}");
                }
            }
        };
        holds(&far.asked("metadata"), None);
        holds(&far.asked(STORAGE), Some(ACCESS_TOKEN));
        holds(&far.asked(SCHEDULER), Some(IDENTITY_TOKEN));
        holds(&asked.lock().unwrap(), Some("relay"));
        let put = &far.asked(SCHEDULER)[1];
        assert_eq!(
            (put.method.as_str(), put.header("x-attempt-id")),
            ("PUT", "attempt-1")
        );
    }

    /// The claim's URLs come from outside. One that leads elsewhere gets no token, not even a made one.
    #[test]
    fn a_url_outside_the_scheduler_is_refused_before_there_is_a_token() {
        let (far, near) = cloud(nowhere());
        let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
        for url in [
            "https://scheduler.test.evil.example/x",
            "https://scheduler.test@evil.example/x",
            "https://scheduler.test:444/x",
            "https://scheduler.test",
            "http://scheduler.test/x",
            "https://storage.googleapis.com/x",
            "/x",
            "",
        ] {
            let refused = Err("foreign_url".to_string());
            assert_eq!(scheduler.send("GET", url, &[]).map(drop), refused, "{url}");
            assert_eq!(scheduler.put(url, "a", Body::NONE), refused, "{url}");
            let file = scheduler.file(url, Path::new("/nowhere"));
            assert_eq!(file.map(drop), refused, "{url}");
        }
        assert!(far.asked("metadata").is_empty() && far.asked(SCHEDULER).is_empty());

        for (url, worker) in [
            ("http://scheduler.test", "w"),
            ("https://scheduler.test/path", "w"),
            ("https://scheduler.test/", "w"),
            ("https://scheduler.test:443", "w"),
            ("https://user@scheduler.test", "w"),
            ("https://", "w"),
            (SCHEDULER_URL, "w/../x"),
            (SCHEDULER_URL, ""),
        ] {
            let refused = SchedulerClient::new(&near, url, worker).err();
            assert_eq!(refused, Some("bad_scheduler_metadata"), "{url} {worker}");
        }
        for url in [
            "https://127.0.0.1:1",
            "http://broker.example:80",
            "http://127.0.0.1",
            "http://127.0.0.1:80/path",
            "http://127.0.0.1:80/",
            "http://127.0.0.1:80@8.8.8.8:80",
            "http://169.254.169.254:80",
        ] {
            let refused = DirectBrokerClient::new(&near, url, token("relay"));
            assert_eq!(refused.err(), Some("bad_job_spec"), "{url}");
        }
    }

    #[test]
    fn only_a_404_says_that_an_attribute_is_missing() {
        let (far, near) = cloud(nowhere());
        far.set_attribute("tl-job", "{}");
        let job = near.metadata().attribute("tl-job").unwrap().unwrap();
        assert_eq!(*job, "{}");
        assert_eq!(near.metadata().attribute("tl-worker-id"), Ok(None));
        let unknown = near.metadata().attribute("ssh-keys");
        assert_eq!(unknown.err(), Some("metadata_unknown_attribute"));
        assert!(far
            .asked("metadata")
            .iter()
            .all(|a| !a.target.contains("ssh")));
        assert_eq!(near.metadata().instance_id().unwrap(), "4242424242");

        for (status, want) in [(403, "metadata_refused"), (503, "metadata_refused")] {
            let broken = serve(None, move |_| Reply::new(status, "private words"));
            let near = Cloud::loopback(broken.addr, far.front.addr.into(), &[&far.root], SECOND);
            let near = near.unwrap();
            assert_eq!(near.metadata().attribute("tl-job").err(), Some(want));
            // Without a token nothing is asked of anybody else.
            let folder = GcsClient::new(&near, "gs://bucket").unwrap();
            assert_eq!(folder.read("x").err(), Some(want.into()));
        }
        assert!(far.asked(STORAGE).is_empty());
    }

    #[test]
    fn a_bucket_says_what_it_refused_without_its_own_words() {
        let (far, near) = cloud(nowhere());
        let folder = GcsClient::new(&near, "gs://bucket/job").unwrap();
        assert_eq!(folder.read("none").err(), Some("download_404".into()));
        far.close("bucket/job/out");
        let refused = folder.write("out", Body::Bytes(b"x"));
        assert_eq!(refused, Err("upload_403".into()));
        for prefix in [
            "bucket",
            "gs://",
            "gs:///x",
            "gs://B",
            "gs://b/x?y",
            "gs://b/a b",
            "gs://b/ü",
            "gs://b/../a",
            "gs://b/a/..",
            "gs://b/./a",
            "gs://b/a//c",
            "gs://b//",
            "gs://b/a\r\n",
            "gs://..",
            "s3://b",
        ] {
            let refused = GcsClient::new(&near, prefix).err();
            assert_eq!(refused, Some("bad_gcs_prefix"), "{prefix}");
        }
    }

    /// A bundle ends up in a file that has no name any more and that can be read from its start.
    #[test]
    fn a_bundle_is_kept_whole_and_leaves_no_name() {
        let (far, near) = cloud(nowhere());
        let scratch = std::env::temp_dir().join(format!("tl-gcp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        fs::create_dir(&scratch).unwrap();
        let bundle = vec![7; 300_000];
        far.put("bucket/b0.bin", bundle.clone());
        far.cut("bucket/b0.bin", &[100_000]);
        let folder = GcsClient::new(&near, "gs://bucket").unwrap();
        let mut kept = folder.file("b0.bin", &scratch).unwrap();
        let mut read = vec![];
        kept.read_to_end(&mut read).unwrap();
        assert!(read == bundle, "a broken answer is asked for again");
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
        fs::remove_dir(&scratch).unwrap();
        let refused = folder.file("b0.bin", &scratch);
        assert_eq!(refused.err(), Some("scratch_file".into()));
    }

    const SPEC: &str = r#"{"job_id":"job-1","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"http://10.0.0.2:8080","job_gcs_prefix":"gs://bucket/jobs/job-1","artifacts_gcs_prefix":"gs://bucket/pinned","bundle_names":["b0"],"deadline_secs":60,"min_policy_version":5,"min_broker_release_version":0}"#;

    #[test]
    fn a_job_is_taken_only_exactly_as_it_must_be() {
        let spec = JobSpec::parse(SPEC.as_bytes()).unwrap();
        assert_eq!(
            (spec.bundle_names, spec.deadline_secs),
            (vec!["b0".into()], 60)
        );
        let many = |n: usize| {
            let names: Vec<_> = (0..n).map(|i| format!(r#""b{i}""#)).collect();
            format!("[{}]", names.join(","))
        };
        let (most, too_many) = (many(MAX_BUNDLES), many(MAX_BUNDLES + 1));
        let longest = MAX_JOB_SECS.to_string();
        let too_long = (MAX_JOB_SECS + 1).to_string();
        let changed = |from: &str, to: &str| {
            assert_eq!(SPEC.matches(from).count(), 1, "{from}");
            JobSpec::parse(SPEC.replace(from, to).as_bytes())
        };
        assert!(changed(r#"["b0"]"#, &most).is_ok());
        assert!(changed(":60", &format!(":{longest}")).is_ok());
        for (from, to) in [
            (r#""job_id":"job-1","#, ""),
            (r#""min_policy_version":5,"#, ""),
            (r#"{"job_id""#, r#"{"extra":1,"job_id""#),
            (r#""job-1","#, "7,"),
            (r#""job-1","#, r#""../x","#),
            (r#""batch-1""#, r#""a b""#),
            (r#""attempt-1""#, r#""""#),
            (r#"["b0"]"#, "[]"),
            (r#"["b0"]"#, r#"["a/b"]"#),
            (r#"["b0"]"#, r#""b0""#),
            (r#"["b0"]"#, &too_many),
            (":60", ":0"),
            (":60", &format!(":{too_long}")),
            (":60", ":60.0"),
            (":60", r#":"60""#),
            (":5,", ":-1,"),
            ("gs://bucket/pinned", "https://bucket"),
            ("gs://bucket/jobs/job-1", "gs://bucket/?x"),
        ] {
            assert_eq!(changed(from, to), Err(BAD_SPEC), "{from} -> {to}");
        }
        assert_eq!(JobSpec::parse(b"[]"), Err(BAD_SPEC));
        assert_eq!(JobSpec::parse(b""), Err(BAD_SPEC));
    }

    #[test]
    fn a_claim_may_say_more_but_never_less() {
        let (_far, near) = cloud(nowhere());
        let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
        let read = |raw: &str| {
            let claim = Obj::parse(raw.as_bytes(), PROFILE_SCHEDULER).unwrap();
            JobSpec::of_claim(claim, &scheduler)
        };
        let claim = cloud::claim(r#"["b0"]"#);
        assert_eq!(read(&claim).unwrap().job_id, "job-1");
        // DC-12: it may take larger parts, and gets the same ones.
        assert!(read(&claim.replace(":16777216", ":67108864")).is_ok());
        for (from, to) in [
            ("/jobs/job-1/worker", "/jobs/job-2/worker"),
            ("/jobs/job-1/worker", "/jobs/job-1/worker/"),
            ("/jobs/job-1/worker", "/jobs/job-1/worker?a"),
            ("/batches/batch-1/worker/v4", "/batches/batch-1/worker"),
            ("https://scheduler.test/", "https://evil.example/"),
        ] {
            let refused = read(&claim.replace(from, to));
            assert_eq!(refused, Err("foreign_url"), "{to}");
        }
        for (from, to) in [
            (r#""max_part_bytes":16777216"#, r#""max_part_bytes":0"#),
            (
                r#""max_part_bytes":16777216"#,
                r#""max_part_bytes":16777215"#,
            ),
            (r#""job_url""#, r#""other_url""#),
            (r#""deadline_secs":60"#, r#""deadline_secs":1.5"#),
        ] {
            assert_eq!(read(&claim.replace(from, to)), Err(BAD_SPEC), "{to}");
        }
    }

    #[test]
    fn a_lost_heartbeat_cancels_nothing() {
        for (answer, cancelled) in [
            (Reply::new(200, r#"{"cancelled":true,"x":1.5}"#), true),
            (Reply::new(200, r#"{"cancelled":false}"#), false),
            (Reply::new(200, r#"{"cancelled":1}"#), false),
            (Reply::new(200, "not json"), false),
            (Reply::new(503, r#"{"cancelled":true}"#), false),
        ] {
            let (far, near) = cloud(Box::new(move |_| answer.clone()));
            let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
            assert_eq!(scheduler.is_cancelled(&Obj::default()), cancelled);
            assert_eq!(far.asked(SCHEDULER).len(), 1, "it is not tried again");
        }
    }

    /// M1: with the usual patience a heartbeat without a token held the end of the VM for ten minutes.
    #[test]
    fn a_heartbeat_asks_for_its_token_once_and_not_for_long() {
        assert!(BEAT.total <= Duration::from_secs(6));
        let (far, _) = cloud(nowhere());
        let beat = |metadata: SocketAddrV4, limits: &Limits| {
            let front = far.front.addr.into();
            // Seconds as they are: a pause between two tries would be seen.
            let near = Cloud::loopback(metadata, front, &[&far.root], Duration::from_secs(1));
            let near = near.unwrap();
            let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
            let started = Instant::now();
            assert!(!scheduler.beat(&Obj::default(), limits));
            started.elapsed()
        };
        let asked = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&asked);
        let broken = serve(None, move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Reply::new(503, "")
        });
        assert!(beat(broken.addr, &BEAT) < BEAT.total);
        assert_eq!(asked.load(Ordering::SeqCst), 1, "it is not tried again");

        // One that takes the connection and never answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = silent.local_addr().unwrap() else {
            panic!("an IPv4 address")
        };
        let short = Limits {
            total: Duration::from_millis(200),
            ..BEAT
        };
        assert!(beat(addr, &short) < Duration::from_secs(5));
        assert!(
            far.asked(SCHEDULER).is_empty(),
            "nothing is sent without a token"
        );
    }

    /// BU-03: a small answer of Cloud Storage, the metadata server or Cloud Run may come in chunks, and an
    /// encrypted bundle may not.
    #[test]
    fn small_answers_in_chunks_are_understood_from_everybody() {
        let token = "t".repeat(3000);
        let answer = move |asked: &cloud::Asked| {
            let body = match asked.header("metadata-flavor") {
                "" => r#"{"cancelled":true}"#.to_string(),
                _ if asked.target.contains("/token") => format!(r#"{{"access_token":"{token}"}}"#),
                _ => token.clone(),
            };
            let mut reply = Reply::new(200, body);
            let flavor = ("Metadata-Flavor", "Google".into());
            reply.headers.push(flavor);
            reply.chunks = Some(1000);
            reply
        };
        let (root, tls) = cloud::authority(&[cloud::STORAGE, SCHEDULER]);
        let (metadata, front) = (serve(None, answer.clone()), serve(Some(tls), answer));
        let near = Cloud::loopback(metadata.addr, front.addr.into(), &[&root], SECOND).unwrap();
        let folder = GcsClient::new(&near, "gs://bucket").unwrap();
        assert_eq!(folder.write("a", Body::Bytes(b"x")), Ok(()));
        let read = folder.read("a").unwrap();
        assert_eq!(read.as_slice(), br#"{"cancelled":true}"#);
        let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
        assert!(scheduler.is_cancelled(&Obj::default()));
        let refused = folder.file("a", &std::env::temp_dir()).err();
        assert_eq!(refused, Some("download_answer_in_chunks".into()));
    }

    #[test]
    fn release_send_until_bounds_token_fetch_http_timeout_and_retry_backoff() {
        // 1. Stalled metadata server during `SchedulerClient::send_until` must abort at
        //    `deadline - min_attempt` (not hang for SMALL's 120 s) and never reach `/release`.
        let (far, _) = cloud(nowhere());
        let silent_meta = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(meta_addr) = silent_meta.local_addr().unwrap() else {
            panic!("an IPv4 address")
        };
        let near = Cloud::loopback(
            meta_addr,
            far.front.addr.into(),
            &[&far.root],
            Duration::from_secs(1),
        )
        .unwrap();
        let scheduler = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
        let url = format!("{}/release", scheduler.broker_url("batch-1"));
        let started = Instant::now();
        let err = scheduler
            .send_until(
                "POST",
                &url,
                b"req",
                started + Duration::from_millis(200),
                Duration::from_millis(100),
                "attest_claim_expired",
            )
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            err == "metadata_unreachable" || err == "attest_claim_expired",
            "unexpected err: {err}"
        );
        assert!(far.asked(SCHEDULER).is_empty());

        // 2. Slow metadata server that returns a valid token only after `< min_attempt` remains
        //    must NEVER open a connection or send `/release`.
        let slow_meta = serve(None, |_| {
            std::thread::sleep(Duration::from_millis(120));
            let mut reply = Reply::new(200, IDENTITY_TOKEN);
            reply.headers.push(("Metadata-Flavor", "Google".into()));
            reply
        });
        let near_slow = Cloud::loopback(
            slow_meta.addr,
            far.front.addr.into(),
            &[&far.root],
            Duration::from_secs(1),
        )
        .unwrap();
        let scheduler_slow = SchedulerClient::new(&near_slow, SCHEDULER_URL, "worker-1").unwrap();
        let started = Instant::now();
        let err = scheduler_slow
            .send_until(
                "POST",
                &url,
                b"req",
                started + Duration::from_millis(180),
                Duration::from_millis(100),
                "attest_claim_expired",
            )
            .unwrap_err();
        assert!(
            err == "metadata_unreachable" || err == "attest_claim_expired",
            "unexpected err: {err}"
        );
        assert!(
            far.asked(SCHEDULER).is_empty(),
            "must not send /release once remaining budget drops below min_attempt"
        );

        // 3. Retryable 503 on SchedulerClient::send_until where `remaining > pause` (60 ms) but
        //    `remaining < pause + min_attempt` (60 ms + 200 ms) stops after 1 attempt instead of
        //    sleeping into a doomed retry.
        let seen_sched = Arc::new(AtomicU64::new(0));
        let seen_sched_c = Arc::clone(&seen_sched);
        let (far2, _) = cloud(Box::new(move |_| {
            seen_sched_c.fetch_add(1, Ordering::SeqCst);
            Reply::new(503, "")
        }));
        let near2 = Cloud::loopback(
            far2.metadata.addr,
            far2.front.addr.into(),
            &[&far2.root],
            Duration::from_millis(30),
        )
        .unwrap();
        let scheduler2 = SchedulerClient::new(&near2, SCHEDULER_URL, "worker-1").unwrap();
        let started = Instant::now();
        let err = scheduler2
            .send_until(
                "POST",
                &url,
                b"req",
                started + Duration::from_millis(240),
                Duration::from_millis(200),
                "attest_claim_expired",
            )
            .unwrap_err();
        assert_eq!(err, "scheduler_503");
        assert_eq!(seen_sched.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_millis(180));

        // 4. DirectBrokerClient::send_until likewise requires `pause + min_attempt` to retry and
        //    issues zero HTTP calls when remaining < min_attempt or already expired.
        let seen_direct = Arc::new(AtomicU64::new(0));
        let seen_direct_c = Arc::clone(&seen_direct);
        let flaky_broker = serve(None, move |_| {
            seen_direct_c.fetch_add(1, Ordering::SeqCst);
            Reply::new(503, "")
        });
        let direct = DirectBrokerClient::new(
            &near2,
            &format!("http://{}", flaky_broker.addr),
            token("relay"),
        )
        .unwrap();
        let started = Instant::now();
        let err = direct
            .send_until(
                "POST",
                "/release",
                b"req",
                started + Duration::from_millis(240),
                Duration::from_millis(200),
                "attest_claim_expired",
            )
            .unwrap_err();
        assert_eq!(err, "broker_503");
        assert_eq!(seen_direct.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_millis(180));

        // 5. Remaining < min_attempt and already-expired deadlines issue zero HTTP calls.
        let too_short = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            direct.send_until(
                "POST",
                "/release",
                b"req",
                too_short,
                Duration::from_millis(200),
                "attest_claim_expired",
            ),
            Err("attest_claim_expired".into())
        );
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(
            direct.send_until(
                "POST",
                "/release",
                b"req",
                past,
                Duration::from_millis(200),
                "attest_claim_expired",
            ),
            Err("attest_claim_expired".into())
        );
        assert_eq!(seen_direct.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn job_spec_rejects_reserved_and_case_colliding_bundle_names() {
        let spec_json = |names: &[&str]| {
            let arr = names
                .iter()
                .map(|n| format!(r#""{n}""#))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                r#"{{"job_id":"job-1","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"https://b.test","job_gcs_prefix":"gs://bucket/j","artifacts_gcs_prefix":"gs://bucket/a","bundle_names":[{arr}],"deadline_secs":60,"min_policy_version":1,"min_broker_release_version":1}}"#
            )
        };
        assert!(JobSpec::parse(spec_json(&["b0", "b1"]).as_bytes()).is_ok());
        for bad in [
            &["manifest"][..],
            &["manifest.bin"][..],
            &["Manifest.BIN"][..],
            &["wrapped_keys.bin"][..],
            &["receipt.bin"][..],
            &["worker.jwt"][..],
            &["job.json"][..],
            &["../x"][..],
            &["Bundle1", "bundle1"][..],
        ] {
            assert_eq!(
                JobSpec::parse(spec_json(bad).as_bytes()).err(),
                Some(BAD_SPEC),
                "{bad:?}"
            );
        }
    }
}
