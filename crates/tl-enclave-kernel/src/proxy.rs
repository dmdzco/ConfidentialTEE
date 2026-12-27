//! The only way out of the box: an HTTP proxy in front of vLLM. It serves the socket pairs that
//! `model_link` makes, forwards two routes, rebuilds every request from allowed fields only, and
//! bounds memory, time and request count.
//! `stop` cuts every open connection, so nothing outlives the job.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tl_tee_core::json::{JsonObject, JsonProfile, JsonValue, Obj, PROFILE_STRICT};
use zeroize::Zeroizing;

use crate::http1::{answer, check, error_body, read_head, refuse, serve_pool, Refusal};
use crate::jail::{GID_VLLM_SOCK, UID_VLLM};
use crate::json_out::JsonOut;
use crate::uds_connect::{self, CONNECT_LIMIT};
use crate::uds_peer::{self, Peer, VLLM_PEER};

const _: () = assert!(VLLM_PEER.0 == UID_VLLM && VLLM_PEER.1 == GID_VLLM_SOCK);

const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// What vLLM and the box say to each other.
pub const PROFILE_VLLM: JsonProfile = JsonProfile {
    max_bytes: MAX_BODY_BYTES,
    allow_floats: true,
    ..PROFILE_STRICT
};
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// The most that vLLM may answer, head and body.
const MAX_ANSWER_BYTES: usize = MAX_BODY_BYTES + MAX_HEADER_BYTES;
const MAX_IN_FLIGHT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CONCURRENT_REQUESTS: usize = 96;
const MAX_JOB_REQUESTS: u64 = 500_000;
/// How long to wait for the system when it has no socket to give.
const SOCKET_PAUSE: Duration = Duration::from_millis(5);
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(120);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(900);

const ALLOWED_CHAT_BODY_FIELDS: &[&str] = &[
    "model",
    "messages",
    "temperature",
    "max_tokens",
    "max_completion_tokens",
    "top_p",
    "top_k",
    "min_p",
    "stop",
    "seed",
    "response_format",
    "structured_outputs",
    "guided_json",
    "guided_regex",
    "guided_choice",
    "guided_grammar",
    "extra_body",
    "chat_template_kwargs",
    "repetition_penalty",
    "presence_penalty",
    "frequency_penalty",
    "stream",
    "logprobs",
    "top_logprobs",
    "n",
    "logit_bias",
    "tools",
    "tool_choice",
];
const ALLOWED_EXTRA_BODY_FIELDS: &[&str] = &[
    "chat_template_kwargs",
    "repetition_penalty",
    "top_k",
    "min_p",
    "structured_outputs",
    "guided_json",
    "guided_regex",
    "guided_choice",
    "guided_grammar",
];
/// What an answer must look like. vLLM reads more from here, such as its own `_backend`.
const ALLOWED_STRUCTURED_FIELDS: &[&str] = &[
    "json",
    "regex",
    "choice",
    "grammar",
    "json_object",
    "structural_tag",
    "disable_any_whitespace",
    "disable_additional_properties",
    "whitespace_pattern",
];
const ALLOWED_MESSAGE_FIELDS: &[&str] = &[
    "role",
    "content",
    "name",
    "reasoning_content",
    "reasoning",
    "tool_calls",
    "tool_call_id",
];
const SCHEMA_FIELDS: &[&str] = &[
    "json",
    "guided_json",
    "schema",
    "parameters",
    "structural_tag",
    "json_schema",
    "response_format",
    "structured_outputs",
    "tools",
    "function",
];
/// Where a request can carry a schema.
const SCHEMA_HOLDERS: &[&str] = &[
    "tools",
    "tool_choice",
    "response_format",
    "structured_outputs",
    "guided_json",
    "extra_body",
];
const FORBIDDEN_SCHEMA_KEYS: &[&str] = &["$dynamicRef", "$recursiveRef", "$schema", "$id"];

const MEMORY_CAP: Refusal = refuse(503, "proxy_memory_cap_exceeded");

/// Refuses a request that asks for something the box may not do.
fn permit(ok: bool, code: &'static str) -> Result<(), Refusal> {
    check(ok, 403, code)
}

/// Drops every field that is not in `allowed`, here and inside `structured_outputs`.
fn keep(obj: &mut JsonObject, allowed: &[&str]) {
    obj.retain(|k, _| allowed.contains(&k.as_str()));
    if let Some(JsonValue::Object(inner)) = obj.get_mut("structured_outputs") {
        inner.retain(|k, _| ALLOWED_STRUCTURED_FIELDS.contains(&k.as_str()));
    }
}

/// A present, non-null field.
fn given<'a>(obj: &'a JsonObject, key: &str) -> Option<&'a JsonValue> {
    obj.get(key).filter(|v| !matches!(v, JsonValue::Null))
}

/// Rebuilds a chat request from its allowed fields, refuses any that could make vLLM fetch or
/// load something, and adds this job's cache salt.
pub fn sanitize_chat_payload(raw: &[u8], salt: &str) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let invalid = |_| refuse(400, "invalid_json");
    let mut body = Obj::parse(raw, PROFILE_VLLM).map_err(invalid)?.0;
    keep(&mut body, ALLOWED_CHAT_BODY_FIELDS);
    match body.remove("extra_body") {
        None | Some(JsonValue::Null) => {}
        Some(JsonValue::Object(mut extra)) => {
            require_single_whole_answer(&extra)?;
            keep(&mut extra, ALLOWED_EXTRA_BODY_FIELDS);
            require_plain_options(&extra)?;
            if !extra.is_empty() {
                body.insert("extra_body".into(), JsonValue::Object(extra));
            }
        }
        Some(_) => return Err(refuse(403, "extra_body_not_object")),
    }
    require_single_whole_answer(&body)?;
    require_plain_options(&body)?;
    if let Some(messages) = body.get("messages") {
        require_text_messages(messages)?;
    }
    let model_ok = matches!(body.get("model"), None | Some(JsonValue::Str(_)));
    permit(model_ok, "model_not_string")?;
    let tools_ok = match given(&body, "tools") {
        None => true,
        Some(JsonValue::Array(tools)) => tools.iter().all(|t| matches!(t, JsonValue::Object(_))),
        Some(_) => false,
    };
    permit(tools_ok, "invalid_tools")?;
    let choice_ok = match given(&body, "tool_choice") {
        None | Some(JsonValue::Object(_)) => true,
        Some(JsonValue::Str(s)) => matches!(s.as_str(), "none" | "auto" | "required"),
        Some(_) => false,
    };
    permit(choice_ok, "invalid_tool_choice")?;
    for key in SCHEMA_HOLDERS {
        body.get(*key).map_or(Ok(()), require_local_schema)?;
    }
    body.insert("cache_salt".into(), JsonValue::str(salt));
    Ok(Obj(body).encode())
}

fn require_text_messages(messages: &JsonValue) -> Result<(), Refusal> {
    let is_text_part = |part: &JsonValue| {
        let JsonValue::Object(o) = part else {
            return false;
        };
        let kind = o.get("type");
        o.len() == 2
            && matches!(kind, Some(JsonValue::Str(s)) if s.as_str() == "text")
            && matches!(o.get("text"), Some(JsonValue::Str(_)))
    };
    let JsonValue::Array(messages) = messages else {
        return Err(refuse(403, "messages_not_list"));
    };
    for message in messages {
        let JsonValue::Object(message) = message else {
            return Err(refuse(403, "message_not_object"));
        };
        let mut keys = message.keys();
        let keys_ok = keys.all(|k| ALLOWED_MESSAGE_FIELDS.contains(&k.as_str()));
        permit(keys_ok, "disallowed_message_field")?;
        let content_ok = match given(message, "content") {
            None | Some(JsonValue::Str(_)) => true,
            Some(JsonValue::Array(parts)) => parts.iter().all(is_text_part),
            Some(_) => false,
        };
        permit(content_ok, "content_not_text")?;
    }
    Ok(())
}

fn require_single_whole_answer(obj: &JsonObject) -> Result<(), Refusal> {
    let whole = matches!(given(obj, "stream"), None | Some(JsonValue::Bool(false)));
    permit(whole, "stream_forbidden")?;
    let single = matches!(given(obj, "n"), None | Some(JsonValue::Int(1)));
    permit(single, "n_must_be_1")
}

/// Schemas must be objects, and the chat template takes only two harmless options.
fn require_plain_options(obj: &JsonObject) -> Result<(), Refusal> {
    for key in ["response_format", "structured_outputs", "guided_json"] {
        let ok = matches!(given(obj, key), None | Some(JsonValue::Object(_)));
        permit(ok, "schema_written_as_string")?;
    }
    let plain = |(key, value): (&String, &JsonValue)| match (key.as_str(), value) {
        ("enable_thinking", JsonValue::Bool(_)) => true,
        ("reasoning_effort", JsonValue::Str(s)) => s.len() <= 32,
        _ => false,
    };
    let ok = match given(obj, "chat_template_kwargs") {
        None => true,
        Some(JsonValue::Object(options)) => options.iter().all(plain),
        Some(_) => false,
    };
    permit(ok, "chat_template_option")
}

/// Refuses schemas that refer to anything outside themselves. The parser bounds the depth.
fn require_local_schema(node: &JsonValue) -> Result<(), Refusal> {
    match node {
        JsonValue::Object(o) => {
            let ref_ok = match o.get("$ref") {
                None => true,
                Some(JsonValue::Str(s)) => s.starts_with('#'),
                Some(_) => false,
            };
            permit(ref_ok, "remote_schema_ref")?;
            let meta_ok = !FORBIDDEN_SCHEMA_KEYS.iter().any(|k| o.contains_key(*k));
            permit(meta_ok, "forbidden_schema_meta_key")?;
            let remote_id =
                matches!(o.get("id"), Some(JsonValue::Str(s)) if s.contains([':', '/']));
            permit(!remote_id, "remote_schema_id")?;
            let is_text = |k: &&str| matches!(o.get(*k), Some(JsonValue::Str(_)));
            let written_out = !SCHEMA_FIELDS.iter().any(is_text);
            permit(written_out, "schema_written_as_string")?;
            o.values().try_for_each(require_local_schema)
        }
        JsonValue::Array(items) => items.iter().try_for_each(require_local_schema),
        _ => Ok(()),
    }
}

/// Bytes of request and response bodies held in memory across all connections.
struct ByteBudget {
    held: AtomicUsize,
    max: usize,
}

impl ByteBudget {
    fn new(max: usize) -> Self {
        let held = AtomicUsize::new(0);
        Self { held, max }
    }

    fn reserve(&self, bytes: usize) -> Result<(), Refusal> {
        let relaxed = Ordering::Relaxed;
        let more = |held: usize| held.checked_add(bytes).filter(|&total| total <= self.max);
        let reserved = self.held.try_update(relaxed, relaxed, more);
        reserved.map(drop).map_err(|_| MEMORY_CAP)
    }

    fn acquire(&self, bytes: usize) -> Result<ByteGuard<'_>, Refusal> {
        self.reserve(bytes)?;
        let budget = self;
        Ok(ByteGuard { budget, bytes })
    }
}

struct ByteGuard<'a> {
    budget: &'a ByteBudget,
    bytes: usize,
}

impl ByteGuard<'_> {
    fn grow(&mut self, extra: usize) -> Result<(), Refusal> {
        self.budget.reserve(extra)?;
        self.bytes += extra;
        Ok(())
    }
}

impl Drop for ByteGuard<'_> {
    fn drop(&mut self) {
        self.budget.held.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Every open socket, so that `stop` can cut them all.
#[derive(Default)]
struct ConnTable {
    closed: bool,
    next_id: u64,
    conns: BTreeMap<u64, UnixStream>,
}

struct ConnReg<'a> {
    proxy: &'a SingleTenantProxy,
    id: u64,
}

impl Drop for ConnReg<'_> {
    fn drop(&mut self) {
        self.proxy.table().conns.remove(&self.id);
    }
}

pub struct SingleTenantProxy {
    upstream: PathBuf,
    /// Who must listen on `upstream`: vLLM's user and group wherever PID 1 is root.
    expected_peer: Option<Peer>,
    api_key: Zeroizing<String>,
    cache_salt: String,
    requests: AtomicU64,
    bytes: ByteBudget,
    parse_gate: Mutex<()>,
    table: Mutex<ConnTable>,
}

impl SingleTenantProxy {
    pub fn new(upstream: PathBuf, api_key: Zeroizing<String>, cache_salt: String) -> Self {
        Self {
            upstream,
            expected_peer: uds_peer::vllm_peer(),
            api_key,
            cache_salt,
            requests: AtomicU64::new(0),
            bytes: ByteBudget::new(MAX_IN_FLIGHT_BYTES),
            parse_gate: Mutex::new(()),
            table: Mutex::default(),
        }
    }

    fn table(&self) -> MutexGuard<'_, ConnTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers a socket, or refuses if `stop` came first; the two cannot miss each other.
    fn register(&self, socket: &UnixStream) -> Result<ConnReg<'_>, Refusal> {
        let copy = socket.try_clone();
        let copy = copy.map_err(|_| refuse(502, "proxy_closed"))?;
        let mut table = self.table();
        check(!table.closed, 502, "proxy_closed")?;
        let id = table.next_id;
        table.next_id += 1;
        table.conns.insert(id, copy);
        Ok(ConnReg { proxy: self, id })
    }

    /// Cuts every client and upstream socket, and serves no new one. Nothing here can wait.
    pub fn stop(&self) {
        let open = {
            let mut table = self.table();
            table.closed = true;
            std::mem::take(&mut table.conns)
        };
        for socket in open.values() {
            // Fails only for a socket the peer has already closed.
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Serves every connection that `next` gives until it gives `None`, and returns only after every
    /// worker thread has ended. After `stop` that takes no time.
    pub fn serve(&self, next: impl FnMut() -> Option<io::Result<UnixStream>>) {
        let threads = MAX_CONCURRENT_REQUESTS;
        serve_pool(threads, threads * 2, SOCKET_PAUSE, next, |client| {
            self.handle(client);
        });
    }

    fn handle(&self, mut client: UnixStream) {
        let Ok(_registered) = self.register(&client) else {
            return;
        };
        let answer = self.forward(&client).unwrap_or_else(|e| {
            let refusal = answer(e.status, &error_body("error", e.code));
            (Zeroizing::new(refusal), None)
        });
        // The answer stays counted until it is written. A box that is gone needs none.
        let _ = client.write_all(&answer.0);
    }

    /// Reads one request, sends it to vLLM and returns the whole answer with its memory guard.
    fn forward(&self, client: &UnixStream) -> Result<Answer<'_>, Refusal> {
        let timeouts = |socket: &UnixStream, read| {
            let set = socket.set_read_timeout(Some(read));
            let set = set.and_then(|()| socket.set_write_timeout(Some(UPSTREAM_TIMEOUT)));
            set.map_err(|_| refuse(502, "socket_timeout"))
        };
        timeouts(client, CLIENT_READ_TIMEOUT)?;
        let mut br = BufReader::new(client);
        let head = read_head(&mut br, MAX_HEADER_BYTES, MAX_BODY_BYTES);
        let head = head.map_err(|code| refuse(400, code))?;
        let route = (head.method.as_str(), head.target.as_str());
        let allowed = [("GET", "/v1/models"), ("POST", "/v1/chat/completions")];
        permit(allowed.contains(&route), "route_not_allowed")?;
        let in_budget = self.requests.fetch_add(1, Ordering::Relaxed) < MAX_JOB_REQUESTS;
        check(in_budget, 429, "job_request_budget_exhausted")?;
        let request_guard = self.bytes.acquire(head.content_len)?;
        let mut raw = Zeroizing::new(vec![0; head.content_len]);
        let read = br.read_exact(&mut raw);
        read.map_err(|_| refuse(400, "truncated_body"))?;
        let body = if head.method == "POST" {
            // A parsed tree can be far larger than its bytes, so only one exists at a time.
            let gate = self.parse_gate.lock();
            let _one_tree = gate.unwrap_or_else(PoisonError::into_inner);
            sanitize_chat_payload(&raw, &self.cache_salt)?
        } else {
            Zeroizing::default()
        };
        drop(raw);

        // Neither the key nor a prompt is written before it is known that vLLM is there. `stop` knows
        // of the socket before it can wait for anything, and the connect itself has a limit.
        let mut upstream =
            uds_connect::socket(CONNECT_LIMIT).map_err(|_| refuse(502, "upstream_connect"))?;
        let _registered = self.register(&upstream)?;
        let connected = uds_connect::connect(&upstream, &self.upstream, self.expected_peer);
        connected.map_err(|_| refuse(502, "upstream_connect"))?;
        // A `stop` in the middle of the connect may have found nothing to cut yet.
        check(!self.table().closed, 502, "proxy_closed")?;
        timeouts(&upstream, UPSTREAM_TIMEOUT)?;
        let head = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            head.method, head.target, *self.api_key, body.len()
        );
        let head = Zeroizing::new(head);
        let sent = upstream.write_all(head.as_bytes());
        let sent = sent.and_then(|()| upstream.write_all(&body));
        sent.map_err(|_| refuse(502, "upstream_write"))?;
        drop(body);
        drop(request_guard); // held until here: it accounts for `body` too

        // Each piece is counted before it is kept, so 96 large answers cannot use up the memory.
        let mut guard = self.bytes.acquire(0)?;
        let mut answer = Zeroizing::new(Vec::new());
        let mut piece = Zeroizing::new([0; 64 * 1024]);
        loop {
            let read = upstream.read(&mut *piece);
            let n = read.map_err(|_| refuse(502, "upstream_read"))?;
            if n == 0 {
                return Ok((answer, Some(guard)));
            }
            guard.grow(n)?;
            append_wiped(&mut answer, &piece[..n], MAX_ANSWER_BYTES)?;
        }
    }
}

/// Appends `more` to `kept`, which never holds or reserves more than `max` bytes. A `Vec` that grows
/// by itself frees its old memory with the model's words still in it; here every buffer that is
/// outgrown is wiped.
fn append_wiped(kept: &mut Zeroizing<Vec<u8>>, more: &[u8], max: usize) -> Result<(), Refusal> {
    let len = kept.len().checked_add(more.len()).filter(|len| *len <= max);
    let len = len.ok_or(refuse(502, "upstream_response_too_large"))?;
    if len > kept.capacity() {
        let room = kept.capacity().saturating_mul(2).clamp(len, max);
        let mut grown = Zeroizing::new(Vec::with_capacity(room));
        grown.extend_from_slice(kept);
        *kept = grown; // the old buffer is wiped as it is dropped
    }
    kept.extend_from_slice(more); // fits, so it does not move
    Ok(())
}

type Answer<'a> = (Zeroizing<Vec<u8>>, Option<ByteGuard<'a>>);

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::{mpsc, Arc};

    fn text(raw: &[u8]) -> &str {
        std::str::from_utf8(raw).unwrap()
    }

    #[test]
    fn chat_sanitizer_preserves_floats_and_blocks_ssrf_and_smuggling() {
        let good = br#"{"model":"qwen4","temperature":0.15,"top_p":0.95,"stream":false,"n":1,"messages":[{"role":"user","content":"hi"}],"extra_body":{"chat_template_kwargs":{"enable_thinking":false}},"unknown_secret":"strip"}"#;
        let out = sanitize_chat_payload(good, "salt-99").unwrap();
        assert!(text(&out).contains("\"temperature\":0.15"));
        assert!(text(&out).contains("\"cache_salt\":\"salt-99\""));
        assert!(!text(&out).contains("unknown_secret"));

        for bad in [
            br#"{"model":"qwen4","stream":true,"messages":[]}"#.as_slice(),
            br#"{"model":"qwen4","n":2,"messages":[]}"#.as_slice(),
            br#"{"model":"qwen4","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"http://169.254.169.254/"}}]}]}"#.as_slice(),
            br#"{"model":"qwen4","response_format":{"json_schema":{"schema":{"$ref":"http://evil/x"}}}}"#.as_slice(),
            br#"{"model":"qwen4","guided_json":"{\"$ref\":\"http://evil\"}"}"#.as_slice(),
            br#"{"model":"qwen4","extra_body":{"chat_template_kwargs":{"chat_template":"{{evil}}"}}}"#.as_slice(),
        ] {
            assert!(
                sanitize_chat_payload(bad, "s").is_err(),
                "expected reject for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }

    /// S16: neither field was looked into before.
    #[test]
    fn stream_options_and_unknown_structured_output_keys_never_reach_vllm() {
        let inner = r#"{"json":{"type":"object"},"disable_any_whitespace":true,"_backend":"outlines","backend":"x"}"#;
        let raw = format!(
            r#"{{"messages":[],"stream_options":{{"include_usage":true}},"structured_outputs":{inner},"extra_body":{{"structured_outputs":{inner}}}}}"#
        );
        let out = sanitize_chat_payload(raw.as_bytes(), "s").unwrap();
        let kept = r#"{"disable_any_whitespace":true,"json":{"type":"object"}}"#;
        let want = format!(
            r#"{{"cache_salt":"s","extra_body":{{"structured_outputs":{kept}}},"messages":[],"structured_outputs":{kept}}}"#
        );
        assert_eq!(text(&out), want);
        // A schema written as text is still refused, not dropped.
        let tag = br#"{"messages":[],"structured_outputs":{"structural_tag":"{}"}}"#;
        let refused = sanitize_chat_payload(tag, "s").err();
        assert_eq!(refused, Some(refuse(403, "schema_written_as_string")));
    }

    #[test]
    fn an_answer_grows_to_its_limit_and_not_past_it() {
        let too_large = Err(refuse(502, "upstream_response_too_large"));
        let mut kept = Zeroizing::new(Vec::new());
        let mut want = Vec::new();
        // Uneven pieces, so that the buffer is outgrown in the middle of one.
        for (i, len) in [0, 1, 6, 100, 1, 300, 92].into_iter().enumerate() {
            let piece = vec![i as u8 + 1; len];
            append_wiped(&mut kept, &piece, 500).unwrap();
            want.extend(piece);
            assert_eq!(*kept, want);
            assert!(kept.capacity() <= 500);
        }
        // Exactly full: nothing more fits, and a refusal changes nothing.
        assert_eq!(kept.len(), 500);
        assert_eq!(append_wiped(&mut kept, b"x", 500), too_large);
        assert_eq!(append_wiped(&mut kept, b"", 500), Ok(()));
        assert_eq!(*kept, want);
        let mut fresh = Zeroizing::new(Vec::new());
        assert_eq!(append_wiped(&mut fresh, &[0; 501], 500), too_large);
        assert!(fresh.is_empty());

        // Room for more is taken without moving: only then is there no old copy to wipe.
        let mut roomy = Zeroizing::new(Vec::with_capacity(64));
        let at = roomy.as_ptr();
        append_wiped(&mut roomy, &[7; 64], 500).unwrap();
        assert_eq!(roomy.as_ptr(), at);
    }

    #[test]
    fn byte_budget_prevents_aggregate_oom() {
        let b = ByteBudget::new(1024);
        let mut g1 = b.acquire(600).unwrap();
        assert_eq!(b.acquire(500).err(), Some(MEMORY_CAP));
        assert_eq!(g1.grow(500).err(), Some(MEMORY_CAP));
        g1.grow(400).unwrap();
        drop(g1);
        let _g2 = b.acquire(1000).unwrap();
    }

    struct Rig {
        dir: PathBuf,
        /// Gives the proxy a connection, as the model link does.
        connections: mpsc::Sender<UnixStream>,
        upstream: UnixListener,
        proxy: Arc<SingleTenantProxy>,
        /// Signals once `serve` has returned, i.e. once every worker is joined.
        served: mpsc::Receiver<()>,
    }

    impl Rig {
        fn start(tag: &str, budget: usize) -> Self {
            Self::with(tag, |proxy| proxy.bytes = ByteBudget::new(budget))
        }

        fn with(tag: &str, edit: impl FnOnce(&mut SingleTenantProxy)) -> Self {
            let dir = std::env::temp_dir().join(format!("tl-px-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let up_path = dir.join("up.sock");
            let upstream = UnixListener::bind(&up_path).unwrap();
            let key = Zeroizing::new("secret-key".into());
            let mut proxy = SingleTenantProxy::new(up_path, key, "salt-7".into());
            edit(&mut proxy);
            let proxy = Arc::new(proxy);
            let (done, served) = mpsc::channel();
            let (connections, next) = mpsc::channel();
            let bg = Arc::clone(&proxy);
            std::thread::spawn(move || {
                bg.serve(|| next.recv().ok().map(Ok));
                let _ = done.send(());
            });
            Self {
                dir,
                connections,
                upstream,
                proxy,
                served,
            }
        }

        fn connect(&self) -> UnixStream {
            let (ours, theirs) = UnixStream::pair().unwrap();
            ours.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            self.connections.send(theirs).unwrap();
            ours
        }

        fn post_chat(&self, content_len: usize) -> UnixStream {
            let body = format!(
                r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}]}}"#,
                "x".repeat(content_len)
            );
            let mut c = self.connect();
            write!(
                c,
                "POST /v1/chat/completions HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            c
        }

        fn in_flight(&self) -> usize {
            self.proxy.bytes.held.load(Ordering::Relaxed)
        }

        fn stop_and_join(self) {
            self.proxy.stop();
            let (proxy, served) = (Arc::clone(&self.proxy), self.served);
            drop(self.connections);
            let joined = served.recv_timeout(Duration::from_secs(10));
            assert!(joined.is_ok(), "stop() left a worker running");
            assert_eq!(proxy.bytes.held.load(Ordering::Relaxed), 0);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn budget_covers_forwarded_body_and_stops_response_while_it_streams() {
        const BODY: usize = 1024 * 1024;
        let rig = Rig::start("budget", BODY + 128 * 1024);
        let mut client = rig.post_chat(BODY);
        // The upstream has accepted but read nothing: the sanitized body is still in proxy memory.
        let (mut up, _) = rig.upstream.accept().unwrap();
        assert!(
            rig.in_flight() >= BODY,
            "forwarded body is not accounted for"
        );

        let head = read_head(&mut BufReader::new(&up), MAX_HEADER_BYTES, 2 * BODY);
        drop(head);
        let mut sink = up.try_clone().unwrap();
        let drain = std::thread::spawn(move || std::io::copy(&mut sink, &mut std::io::sink()));
        // Over budget, under the 8 MiB response cap, and never closed: only a check that runs
        // while the response streams in can answer the client.
        let _ = up.write_all(&vec![b'r'; BODY + 512 * 1024]);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 503"), "{reply:.80}");
        assert!(reply.ends_with(r#"{"error":"proxy_memory_cap_exceeded"}"#));
        drop(up);
        let _ = drain.join().unwrap();
        rig.stop_and_join();
    }

    #[test]
    fn stop_revokes_in_flight_upstream_socket_and_refuses_late_registration() {
        let rig = Rig::start("stop", MAX_IN_FLIGHT_BYTES);
        let mut client = rig.post_chat(2);
        let (up, _) = rig.upstream.accept().unwrap();
        let mut br = BufReader::new(&up);
        let head = read_head(&mut br, MAX_HEADER_BYTES, 4096).unwrap();
        br.read_exact(&mut vec![0u8; head.content_len]).unwrap();

        // The model never answers; without revocation the worker would wait UPSTREAM_TIMEOUT.
        let proxy = Arc::clone(&rig.proxy);
        rig.stop_and_join();
        assert_eq!(br.read(&mut [0u8; 1]).unwrap(), 0, "upstream still open");
        let mut reply = Vec::new();
        let _ = client.read_to_end(&mut reply);
        assert!(reply.is_empty(), "revoked client received data");

        // A worker that lost the race against stop() cannot register a socket afterwards.
        let (late, _peer) = UnixStream::pair().unwrap();
        assert!(proxy.register(&late).is_err());
        assert!(proxy.table.lock().unwrap().conns.is_empty());
    }

    #[test]
    fn a_stopped_proxy_serves_no_connection_that_was_still_waiting() {
        let key = Zeroizing::new("k".into());
        let proxy = SingleTenantProxy::new("/nowhere".into(), key, "s".into());
        proxy.stop();
        // Neither client ever sends anything: serving one would take `CLIENT_READ_TIMEOUT`.
        let (mut clients, mut waiting) = (vec![], vec![]);
        for _ in 0..2 {
            let (ours, theirs) = UnixStream::pair().unwrap();
            clients.push(ours);
            waiting.push(theirs);
        }
        proxy.serve(|| waiting.pop().map(Ok));
        for mut client in clients {
            assert_eq!(client.read(&mut [0]).unwrap(), 0);
        }
    }

    /// RT1-09: a model server that accepts nobody held every worker, and with them the end of the job.
    #[test]
    fn a_model_server_that_accepts_nobody_cannot_hold_the_end_of_the_job() {
        let rig = Rig::start("full", MAX_IN_FLIGHT_BYTES);
        let _queued = uds_connect::fill_queue(&rig.upstream, &rig.proxy.upstream);
        let started = std::time::Instant::now();
        let mut reply = String::new();
        rig.post_chat(2).read_to_string(&mut reply).unwrap();
        assert!(
            reply.ends_with(r#"{"error":"upstream_connect"}"#),
            "{reply}"
        );
        rig.stop_and_join();
        assert!(started.elapsed() < CONNECT_LIMIT * 2);
    }

    /// B-M1: whoever could exchange vLLM's socket got the key and every prompt of the job.
    #[test]
    fn nothing_is_written_to_a_link_or_to_another_process() {
        let (uid, gid) = uds_peer::me();
        let refused = |rig: &Rig| {
            let mut reply = String::new();
            rig.post_chat(2).read_to_string(&mut reply).unwrap();
            assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
            assert!(reply.ends_with(r#"{"error":"upstream_connect"}"#));
        };
        for wrong in [(uid + 1, gid), (uid, gid + 1)] {
            let rig = Rig::with("peer", |proxy| proxy.expected_peer = Some(wrong));
            refused(&rig);
            let (mut up, _) = rig.upstream.accept().unwrap();
            assert_eq!(up.read(&mut [0; 1]).unwrap(), 0, "it was sent something");
            rig.stop_and_join();
        }

        let rig = Rig::with("link", |proxy| {
            proxy.expected_peer = Some((uid, gid));
            let link = proxy.upstream.with_file_name("link.sock");
            std::os::unix::fs::symlink(&proxy.upstream, &link).unwrap();
            proxy.upstream = link;
        });
        refused(&rig);
        rig.upstream.set_nonblocking(true).unwrap();
        let nobody = rig.upstream.accept().unwrap_err();
        assert_eq!(nobody.kind(), io::ErrorKind::WouldBlock);
        rig.stop_and_join();

        let rig = Rig::with("me", |proxy| proxy.expected_peer = Some((uid, gid)));
        let mut client = rig.post_chat(2);
        let (mut up, _) = rig.upstream.accept().unwrap();
        let mut br = BufReader::new(&up);
        let head = read_head(&mut br, MAX_HEADER_BYTES, 4096).unwrap();
        br.read_exact(&mut vec![0; head.content_len]).unwrap();
        assert_eq!(head.headers["authorization"], "Bearer secret-key");
        up.write_all(&answer(200, b"{}")).unwrap();
        crate::testkit::end_answer(up);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        rig.stop_and_join();
    }

    #[test]
    fn forwards_sanitized_chat_and_blocks_metrics() {
        let rig = Rig::start("forward", MAX_IN_FLIGHT_BYTES);
        let mut refused = rig.connect();
        refused.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
        let mut reply = String::new();
        refused.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");

        let mut client = rig.post_chat(2);
        let (mut up, _) = rig.upstream.accept().unwrap();
        let mut br = BufReader::new(&up);
        let head = read_head(&mut br, 4096, 65536).unwrap();
        let mut body = vec![0; head.content_len];
        br.read_exact(&mut body).unwrap();
        assert_eq!(head.headers["authorization"], "Bearer secret-key");
        assert!(text(&body).contains(r#""cache_salt":"salt-7""#));
        let answer = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        up.write_all(answer.as_bytes()).unwrap();
        drop(up);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, answer);
        assert_eq!(rig.proxy.requests.load(Ordering::Relaxed), 1);
        rig.stop_and_join();
    }
}
