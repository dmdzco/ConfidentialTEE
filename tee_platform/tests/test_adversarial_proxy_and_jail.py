"""Every known way around the model proxy, the box's link, the box's answer and the jail, tried against the open code. Runs on macOS and Linux.

The filters are run instruction by instruction, so no Linux system call is made here. The live attempts are in ``jail_escape.py``; the last
part tests that harness itself: that a probe without a working control is reported, whatever the other probes do.
"""
from __future__ import annotations

import errno
import gc
import http.client
import json
import os
import select
import signal
import socket
import sys
import tempfile
import threading
import time
import weakref
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

import jail_escape
from tee_platform.core.contracts import VLLMLaunchSpec
from tee_platform.perimeter import jail, model_link, server_jail, vllm
from tee_platform.perimeter.supervisor import BatchSupervisorError, _resolve_confined_job_out_dir
from tee_platform.perimeter.vllm import ForbiddenModelRequest, _sanitize_chat_completions_payload

try:
    from gen_perimeter import box as gen_box
except ImportError:                                  # CI gives these tests only tee_platform/src; the box is beside it, if this copy has it
    _TEE = Path(__file__).resolve().parents[2] / "tee"
    gen_box = None
    if (_TEE / "gen_perimeter" / "box.py").is_file():
        sys.path.append(str(_TEE))
        from gen_perimeter import box as gen_box

EVIL = "https://evil.example/?q=secret"
MESSAGES = [{"role": "user", "content": "hi"}]


def _clean(**extra: object) -> dict:
    return _sanitize_chat_completions_payload({"model": "m", "messages": MESSAGES, **extra}, cache_salt="proxy-salt")


def _refused(**extra: object) -> None:
    with pytest.raises(ForbiddenModelRequest):
        _clean(**extra)


# Every place of a request that takes a JSON schema.
SCHEMA_PLACES = {
    "guided_json": lambda s: {"guided_json": s},
    "structured_outputs.json": lambda s: {"structured_outputs": {"json": s}},
    "structured_outputs.structural_tag": lambda s: {"structured_outputs": {"structural_tag": s}},
    "response_format": lambda s: {"response_format": {"type": "json_schema", "json_schema": {"name": "r", "schema": s}}},
    "tools": lambda s: {"tools": [{"type": "function", "function": {"name": "f", "parameters": s}}]},
    "second tool": lambda s: {"tools": [{"type": "function", "function": {"name": "a", "parameters": {"type": "object"}}},
                                        {"type": "function", "function": {"name": "b", "parameters": s}}]},
    "extra_body.guided_json": lambda s: {"extra_body": {"guided_json": s}},
    "extra_body.structured_outputs.json": lambda s: {"extra_body": {"structured_outputs": {"json": s}}},
    "extra_body.structured_outputs.structural_tag": lambda s: {"extra_body": {"structured_outputs": {"structural_tag": s}}},
    "deep in extra_body": lambda s: {"extra_body": {"structured_outputs": {"a": [{"b": {"c": [{"schema": s}]}}]}}},
}
in_every_schema_place = pytest.mark.parametrize("place", SCHEMA_PLACES.values(), ids=SCHEMA_PLACES)

# Every way to put one schema inside another.
NESTINGS = {
    "top": lambda s: s,
    "anyOf": lambda s: {"anyOf": [{"type": "string"}, s]},
    "oneOf": lambda s: {"oneOf": [s]},
    "allOf": lambda s: {"allOf": [{"allOf": [s]}]},
    "$defs": lambda s: {"$defs": {"node": s}, "$ref": "#/$defs/node"},
    "items": lambda s: {"type": "array", "items": s},
    "property": lambda s: {"type": "object", "properties": {"a": {"type": "object", "properties": {"b": s}}}},
}
in_every_nesting = pytest.mark.parametrize("nest", NESTINGS.values(), ids=NESTINGS)


# ---- 1. Schemas written as strings ----

@in_every_schema_place
@pytest.mark.parametrize("text", [
    json.dumps({"$ref": EVIL}),
    f" \n\t {json.dumps({'$ref': EVIL})} \r\n",
    '{"\\u0024ref": "https://evil.example/"}',
    '{"$\\u0072ef": "\\u0068ttps://evil.example/"}',
    json.dumps(json.dumps({"$ref": EVIL})),
    json.dumps({"type": "object"}),                  # a harmless one too: two parsers may not agree on what is harmless
    "not json", "",
])
def test_a_schema_written_as_a_string_is_refused(place, text: str) -> None:
    _refused(**place(text))


# ---- 2. ``id``, the older spelling of ``$id`` ----

@in_every_schema_place
@pytest.mark.parametrize("address", [EVIL, "http://evil.example/a", "file:///etc/passwd", "//evil.example/a", "sub/schema.json", "urn:example:x"])
def test_an_id_that_is_an_address_is_refused(place, address: str) -> None:
    _refused(**place({"id": address, "type": "object"}))


@in_every_nesting
@in_every_schema_place
def test_an_id_that_is_an_address_is_refused_at_any_depth(place, nest) -> None:
    _refused(**place(nest({"id": EVIL})))


@in_every_schema_place
def test_a_field_named_id_and_a_local_reference_pass(place) -> None:
    schema = {"type": "object", "properties": {"id": {"type": "string"}, "next": {"$ref": "#/$defs/node"}}, "required": ["id"],
              "$defs": {"node": {"type": "object", "properties": {"id": {"type": "string"}}}}}
    body = _clean(**place(schema))
    assert {k: body[k] for k in place(schema)} == place(schema)


# ---- 3. The other keywords that name a schema ----

@in_every_nesting
@pytest.mark.parametrize("keyword", ["$ref", "$dynamicRef", "$recursiveRef", "$schema", "$id"])
@pytest.mark.parametrize("address", [EVIL, "//evil.example/a", "file:///etc/passwd", "other.json", " #/$defs/a", ""])
def test_a_reference_to_somewhere_else_is_refused(keyword: str, address: str, nest) -> None:
    for place in SCHEMA_PLACES.values():
        _refused(**place(nest({keyword: address})))


@pytest.mark.parametrize("name", ["#", "#/$defs/a"])
def test_a_reference_within_the_schema_passes(name: str) -> None:
    """A $ref that starts with # is in the schema itself: there is nothing to fetch."""
    assert _clean(guided_json={"items": {"$ref": name}})["guided_json"] == {"items": {"$ref": name}}


@in_every_nesting
@pytest.mark.parametrize("keyword,name", [("$recursiveRef", "#"), ("$dynamicRef", "#node"), ("$schema", "#"), ("$id", "#node")])
def test_the_other_reference_keywords_are_refused_even_within_the_schema(keyword: str, name: str, nest) -> None:
    """What these point to can depend on the reader, so only $ref may name a place, and only one in the schema itself."""
    for place in SCHEMA_PLACES.values():
        _refused(**place(nest({keyword: name})))


# ---- 4. and 5. One whole answer per request ----

@pytest.mark.parametrize("value", [True, "true", "false", 1, 2.5, [1], {"a": 1}, 0, 0.0, [], {}, ""])
def test_a_streamed_answer_is_refused(value: object) -> None:
    _refused(stream=value)


@pytest.mark.parametrize("extra", [{}, {"stream": False}, {"stream": None}])
def test_what_passes_as_no_stream_can_not_mean_one(extra: dict) -> None:
    assert not _clean(**extra).get("stream")


@pytest.mark.parametrize("value", [2, 100, 0, -1, "1", "2", 1.5, False, True, 1.0, [1], {"n": 1}, float("inf"), float("nan")])
def test_more_or_fewer_than_one_answer_is_refused(value: object) -> None:
    _refused(n=value)


@pytest.mark.parametrize("extra", [{}, {"n": 1}, {"n": None}])
def test_what_passes_as_n_is_one(extra: dict) -> None:
    n = _clean(**extra).get("n")
    assert n is None or (type(n) is int and n == 1)


def test_extra_body_cannot_carry_what_the_body_may_not() -> None:
    """extra_body has a list of its own: anything else in it is dropped and not passed on."""
    body = _clean(extra_body={"stream": False, "n": 1, "cache_salt": "mine", "model": "other", "messages": [], "guided_regex": "a+"})
    assert body["extra_body"] == {"guided_regex": "a+"} and "stream" not in body and "n" not in body
    assert body["cache_salt"] == "proxy-salt" and body["model"] == "m" and body["messages"] == MESSAGES
    assert "extra_body" not in _clean(extra_body={"cache_salt": "mine", "model": "other", "messages": []})


@pytest.mark.parametrize("extra_body", [
    {"stream": True, "n": 100, "cache_salt": "mine", "model": "other", "messages": [], "guided_regex": "a+"},
    {"stream": True}, {"stream": 0}, {"n": 100}, {"n": True}, {"n": 1.0},
    json.dumps({"stream": True}), json.dumps({"guided_regex": "a+"}), "", [], [["stream", True]],
])
def test_extra_body_that_asks_for_more_than_one_whole_answer_or_is_no_mapping_is_refused(extra_body: object) -> None:
    _refused(extra_body=extra_body)


# ---- 6. The template engine, the model's name, the cache and other media ----

@pytest.mark.parametrize("holder", [lambda o: {"chat_template_kwargs": o}, lambda o: {"extra_body": {"chat_template_kwargs": o}}], ids=["body", "extra_body"])
@pytest.mark.parametrize("options", [
    {"chat_template": "{{ cycler.__init__.__globals__.os.popen('id').read() }}"}, {"tokenize": True}, {"add_generation_prompt": False},
    {"tools": [{"x": 1}]}, {"documents": []}, {"unknown": "x"}, {"enable_thinking": True, "unknown": 1},
    {"enable_thinking": "yes"}, {"enable_thinking": 1}, {"enable_thinking": None}, {"enable_thinking": {"a": 1}},
    {"reasoning_effort": 5}, {"reasoning_effort": None}, {"reasoning_effort": ["low"]}, {"reasoning_effort": "x" * 33},
    [1], ["enable_thinking"], "enable_thinking", 5, True,
])
def test_the_template_engine_is_out_of_reach(holder, options: object) -> None:
    _refused(**holder(options))


def test_the_two_template_options_pass() -> None:
    options = {"enable_thinking": False, "reasoning_effort": "x" * 32}
    assert _clean(chat_template_kwargs=options)["chat_template_kwargs"] == options
    assert _clean(extra_body={"chat_template_kwargs": options})["extra_body"]["chat_template_kwargs"] == options
    assert _clean(chat_template_kwargs=None)["chat_template_kwargs"] is None


@pytest.mark.parametrize("name", [None, 5, True, ["m"], {"a": 1}])
def test_the_models_name_is_a_string(name: object) -> None:
    _refused(model=name)


@pytest.mark.parametrize("message", [
    {"content": [{"type": "image_url", "image_url": {"url": EVIL}}]}, {"content": [{"type": "input_audio", "input_audio": {"data": "", "format": "wav"}}]},
    {"content": [{"type": "video_url", "video_url": {"url": EVIL}}]}, {"content": [{"type": "made_up", "text": "hi"}]},
    {"content": [{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": EVIL}]},
    {"content": [{"type": "text", "text": "hi", "image_url": EVIL}]}, {"content": [{"type": "text", "text": {"url": EVIL}}]},
    {"content": [{"image_url": EVIL}]}, {"content": [EVIL]}, {"content": {"type": "text", "text": "hi"}}, {"content": 5},
    {"content": "hi", "audio": {"id": "x"}}, {"content": "hi", "image_url": EVIL}, {"content": "hi", "tools": []},
])
def test_only_text_gets_to_the_model(message: dict) -> None:
    _refused(messages=[*MESSAGES, {"role": "user", **message}])
    _refused(messages=message)


@pytest.mark.parametrize("salt", ["another job's", "", None, 5, {"a": 1}])
def test_a_job_cannot_choose_its_cache(salt: object) -> None:
    assert _clean(cache_salt=salt)["cache_salt"] == "proxy-salt"
    body = _clean(cache_salt=salt, request_id="mine", priority=-100, prompt_logprobs=5, made_up=EVIL)
    assert set(body) == {"model", "messages", "cache_salt"}


# ---- 7. Extra arguments of the model server ----

def _command(*extra: str) -> list[str]:
    return vllm.build_vllm_command(VLLMLaunchSpec(model_path="/m", served_model_name="m", uds_path="/s", extra_args=extra))


@pytest.mark.parametrize("flag", sorted(vllm._FIXED_VLLM_FLAGS))
def test_no_spelling_of_a_fixed_argument_passes(flag: str) -> None:
    snake = flag.replace("-", "_")
    for arg in (f"--{flag}", f"--{flag}=x", f"--{flag}=a=b", f"--{snake}", f"--{snake}=x", f"-{flag}"):
        with pytest.raises(vllm.VLLMConfigError):
            _command("--seed", "1", arg)


def test_the_fixed_arguments_still_hold_the_ones_that_matter() -> None:
    assert vllm._FIXED_VLLM_FLAGS >= {
        "host", "port", "uds", "enable-log-requests", "enable-log-outputs", "trust-remote-code", "config", "chat-template", "load-format",
        "middleware", "allowed-local-media-path", "allowed-media-domains", "tool-parser-plugin", "reasoning-parser-plugin"}


@pytest.mark.parametrize("arg", ["--api-key", "--api-key=k"])
def test_the_key_is_never_an_argument(arg: str) -> None:
    with pytest.raises(vllm.VLLMConfigError, match="VLLM_API_KEY"):
        _command(arg)


def test_other_arguments_pass_and_come_last() -> None:
    extra = ("--seed", "7", "--block-size=32", "--disable-log-stats")
    command = _command(*extra)
    assert command[-4:] == list(extra) and "--no-enable-log-requests" in command and command[command.index("--uds") + 1] == "/s"


# ---- 8. The link and the proxy, attacked by the box ----

@pytest.fixture()
def folder() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="ja-", dir="/tmp") as d:      # a Unix socket's path has to be short
        yield Path(d)


@pytest.fixture()
def linked(folder: Path) -> Iterator[tuple[socket.socket, socket.socket]]:
    """The box's end of a link, and the proxy's socket behind it."""
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(folder / "p.sock"))
    server.listen(8)
    server.settimeout(5)
    link = model_link.ModelLink(folder / "p.sock")
    box = socket.socket(fileno=os.dup(link.child_fd))
    box.settimeout(5)
    yield box, server
    box.close()
    link.close()
    assert not link._thread.is_alive()
    server.close()


def _ask(box: socket.socket) -> socket.socket:
    answer, fds, _, _ = socket.recv_fds(box, 1, 4)
    assert answer == b"K" and len(fds) == 1
    return socket.socket(fileno=fds[0])


def _is_over(box: socket.socket) -> bool:
    try:
        return box.recv(1) == b""
    except ConnectionError:
        return True


@pytest.mark.parametrize("bytes_", [b"/run/container_launcher/teeserver.sock", b"X", b"\0", b"c", b"T", b"K/run/other.sock"])
def test_the_link_ends_at_anything_but_the_question(linked, bytes_: bytes) -> None:
    box, server = linked
    box.sendall(bytes_)
    assert _is_over(box)
    assert not select.select([server], [], [], 0.1)[0]                   # and connected to nothing


def test_a_path_after_the_question_is_no_answer_and_ends_the_link(linked) -> None:
    box, server = linked
    box.sendall(b"C/run/container_launcher/teeserver.sock")
    _ask(box).close()
    assert _is_over(box)
    server.accept()[0].close()                                           # the one connection went to the job's own proxy
    assert not select.select([server], [], [], 0.1)[0]


def _open_files() -> set[int]:
    found = set()
    for fd in range(512):
        try:
            os.fstat(fd)
            found.add(fd)
        except OSError:
            pass
    return found


def test_a_descriptor_that_the_box_attaches_changes_nothing(linked) -> None:
    """The answer is the job's own proxy all the same, and on Linux the supervisor ends up with no descriptor of the box. (macOS puts them in the
    table of a process that calls plain ``recv``, and tells nobody; the supervisor runs on Linux, which drops them.)"""
    box, server = linked
    read, write = os.pipe()
    before = _open_files()
    try:
        for _ in range(3):
            socket.send_fds(box, [b"C"], [write, write])
            with _ask(box) as given:
                box.sendall(b"T")
                with server.accept()[0] as proxy_side:
                    given.sendall(b"hello")
                    assert proxy_side.recv(9) == b"hello"
        socket.send_fds(box, [b"X"], [write])
        assert _is_over(box)
        taken = _open_files() - before
        if sys.platform.startswith("linux"):
            assert not taken
        for fd in taken:
            os.close(fd)
    finally:
        os.close(read)
        os.close(write)


@pytest.mark.parametrize("bytes_", [b"Z", b"C", b"\0"])
def test_a_box_that_does_not_take_its_connection_loses_the_link(linked, bytes_: bytes) -> None:
    box, _ = linked
    box.sendall(b"C")
    with _ask(box):
        box.sendall(bytes_)
        assert _is_over(box)


def test_a_box_that_hangs_up_or_never_answers_does_not_hold_the_supervisor(folder: Path) -> None:
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(folder / "p.sock"))
    server.listen(8)
    for hangs_up in (True, False):
        link = model_link.ModelLink(folder / "p.sock")
        box = socket.socket(fileno=os.dup(link.child_fd))
        box.settimeout(5)
        box.sendall(b"C")
        _ask(box).close()
        if hangs_up:
            box.shutdown(socket.SHUT_RDWR)
        started = time.monotonic()
        link.close()
        assert time.monotonic() - started < 5 and not link._thread.is_alive()
        box.close()
    server.close()


class _Proxy:
    """The real proxy, with a model server that only takes notes."""

    def __init__(self, folder: Path, **options: object) -> None:
        self.seen: list[tuple[str, str, dict | None]] = []
        self.proxy = vllm.JobScopedVLLMProxy(job_id="job-a", socket_path=folder / "p.sock", cache_salt="proxy-salt",
                                             upstream_transport=httpx.MockTransport(self._answer), **options)
        self.path = str(folder / "p.sock")

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.seen.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        return httpx.Response(200, json={"choices": [], "usage": {}})

    def __enter__(self) -> _Proxy:
        self.proxy.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.proxy.close()

    def connect(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(10)
        s.connect(self.path)
        return s

    def ask(self, method: str = "POST", path: str = "/v1/chat/completions", body: object = None, headers: dict | None = None) -> int:
        """The status, or 0 when the proxy hung up. Sent in one piece: a refusal may come before a second piece could be written."""
        content = body if isinstance(body, bytes) else json.dumps({"model": "m", "messages": MESSAGES} if body is None else body).encode()
        fields = {"Host": "localhost", **({"Content-Length": str(len(content))} if method == "POST" else {}), **(headers or {})}
        head = "".join([f"{method} {path} HTTP/1.1\r\n", *(f"{k}: {v}\r\n" for k, v in fields.items()), "\r\n"]).encode("latin-1")
        with self.connect() as s:
            try:
                s.sendall(head + (content if method == "POST" else b""))
                response = http.client.HTTPResponse(s, method=method)
                response.begin()
                return response.status
            except (ConnectionError, http.client.HTTPException):
                return 0

    def ask_until_served(self) -> None:
        for _ in range(50):                                              # the handler threads need a moment to give their places back
            if self.ask() == 200:
                return
            time.sleep(0.1)
        pytest.fail("the job is not served again")


def test_connections_have_a_limit_and_silent_ones_are_dropped(folder: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(vllm._UnixThreadingHTTPServer, "max_connections", 3)
    monkeypatch.setattr(vllm, "PROXY_CLIENT_SILENCE_SECONDS", 1.5)
    with _Proxy(folder) as p:
        held = [p.connect() for _ in range(3)]
        held[1].sendall(b"POST /v1/chat/comple")                         # slowloris: half a request line, and half a body
        held[2].sendall(b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 500\r\n\r\n{")
        over = [p.connect() for _ in range(5)]
        assert all(s.recv(1) == b"" for s in over)                       # hung up on at once
        assert not select.select(held, [], [], 0)[0]                     # while the first three still have their places
        for s in held:
            while s.recv(4096):                                          # each one ends, with or without an error page
                pass
        p.ask_until_served()
        assert len(p.seen) == 1
        for s in (*held, *over):
            s.close()
    assert capfd.readouterr().err == ""


def test_only_the_jobs_own_token_is_served(folder: Path) -> None:
    with _Proxy(folder, auth_token="right-token") as p:
        for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer "}, {"Authorization": "right-token"},
                        {"Authorization": "Basic right-token"}, {"Authorization": "Bearer right-token2"}, {"Authorization": "bearer right-token"}):
            assert p.ask(headers=headers) == 401 and p.ask("GET", "/v1/models", headers=headers) == 401
        assert p.ask(headers={"Authorization": "Bearer r\u00efght"}) in (0, 401)      # not ASCII: hung up on, or refused
        assert p.seen == []
        assert p.ask(headers={"Authorization": "Bearer right-token"}) == 200 and len(p.seen) == 1


def test_every_other_path_and_method_is_refused(folder: Path) -> None:
    with _Proxy(folder) as p:
        for path in ("/v1/completions", "/tokenize", "/v1/embeddings", "/v1/load_lora_adapter", "/v1/models", "/v1/chat/completions/",
                     "/v1/chat/completions?x=1", "/v1/../v1/chat/completions", "/V1/chat/completions", "/v1/chat%2Fcompletions"):
            assert p.ask("POST", path) == 403, path
        for path in ("/metrics", "/v1/chat/completions", "/v1/models?x=1", "/v1/models/../../metrics", "/", "http://evil.example/v1/models"):
            assert p.ask("GET", path) == 403, path
        for method in ("PUT", "DELETE", "OPTIONS", "HEAD", "PATCH", "CONNECT", "TRACE"):
            assert p.ask(method) == 501, method
        assert p.seen == []
        assert p.ask("GET", "/v1/models") == 200 and p.ask() == 200


def test_what_is_refused_never_gets_to_the_model(folder: Path) -> None:
    good = {"model": "m", "messages": MESSAGES}
    with _Proxy(folder, max_request_bytes=4096) as p:
        for body, status in (
            ({**good, "messages": [{"role": "user", "content": "x" * 5000}]}, 413), (b"", 413), (b"{", 400), (b"\xff\xfe", 400), (b"[]", 400), (b'"x"', 400),
            (b"[" * 4000, 400), ({**good, "stream": True}, 400), ({**good, "n": 2}, 400), ({**good, "guided_json": json.dumps({"$ref": EVIL})}, 400),
            ({**good, "guided_json": {"$ref": EVIL}}, 400), ({**good, "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": EVIL}]}]}, 400),
            ({**good, "chat_template_kwargs": {"chat_template": "x"}}, 400), ({**good, "model": 5}, 400),
        ):
            assert p.ask(body=body) in ((status, 0) if body == b"[" * 4000 else (status,)), body
        for length, status in (("-1", 413), ("x", 400), (str(1 << 60), 413)):
            assert p.ask(body=b"{}", headers={"Content-Length": length}) == status
        assert p.seen == []
        # The last of two equal names counts, for the check and for what is sent on: the body is written anew, never passed through.
        twice = b'{"model": "m", "stream": true, "stream": false, "cache_salt": "mine", "messages": [{"role": "user", "content": "hi"}]}'
        assert p.ask(body=twice) == 200
        assert p.seen == [("POST", "/v1/chat/completions", {**good, "stream": False, "cache_salt": "proxy-salt"})]


# ---- 9. The box's answer, and where it says its result is ----

needs_box = pytest.mark.skipif(gen_box is None, reason="this copy has no tee/gen_perimeter")


@pytest.fixture()
def answer(tmp_path: Path) -> Path:
    return tmp_path / "extract_result.json"


def _bad_answer(path: Path) -> None:
    with pytest.raises(BatchSupervisorError):
        gen_box._read_result(path)


@needs_box
def test_an_answer_that_is_a_file_is_read(answer: Path) -> None:
    assert gen_box._read_result(answer) is None
    for text, want in (('{"out_dir": "out"}', "out"), ('{"out_dir": null}', None), ("{}", None)):
        answer.write_text(text)
        assert gen_box._read_result(answer) == want


@needs_box
def test_an_answer_that_is_no_file_is_refused(answer: Path, tmp_path: Path, folder: Path) -> None:
    answer.mkdir()
    _bad_answer(answer)
    answer.rmdir()
    good = tmp_path / "good.json"
    good.write_text('{"out_dir": "out"}')
    for target in (good, tmp_path / "none", tmp_path, answer):
        answer.symlink_to(target)
        _bad_answer(answer)
        answer.unlink()
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(folder / "r"))
        _bad_answer(folder / "r")


@needs_box
def test_a_pipe_as_answer_does_not_hang_the_supervisor(answer: Path) -> None:
    os.mkfifo(answer)
    done: list[object] = []

    def read() -> None:
        try:
            done.append(gen_box._read_result(answer))
        except BatchSupervisorError as exc:
            done.append(exc)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(10)
    assert len(done) == 1 and isinstance(done[0], BatchSupervisorError)


@needs_box
@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_an_answer_that_cannot_be_read_is_refused(answer: Path) -> None:
    answer.write_text('{"out_dir": "out"}')
    answer.chmod(0)
    try:
        _bad_answer(answer)
    finally:
        answer.chmod(0o600)


@needs_box
@pytest.mark.parametrize("raw", [
    b"", b"{", b"out", b"[]", b'"str"', b"123", b"null", b'["out_dir"]', b"\xff\xfe{}", b"[" * 15_000,
    b'{"out_dir": 123}', b'{"out_dir": ["out"]}', b'{"out_dir": {"p": 1}}', b'{"out_dir": true}',
])
def test_an_answer_of_another_form_is_refused(answer: Path, raw: bytes) -> None:
    answer.write_bytes(raw)
    _bad_answer(answer)


@needs_box
def test_an_answer_has_a_largest_size(answer: Path) -> None:
    text = b'{"out_dir": "out"}'
    answer.write_bytes(text.ljust(gen_box._MAX_RESULT_BYTES))
    assert gen_box._read_result(answer) == "out"
    answer.write_bytes(text.ljust(gen_box._MAX_RESULT_BYTES + 1))        # still good JSON: only its size is wrong
    _bad_answer(answer)


@pytest.fixture()
def batch(tmp_path: Path) -> Path:
    for job in ("job-a", "job-b"):
        (tmp_path / job / "work" / "out").mkdir(parents=True)
    (tmp_path / "job-a" / "work" / "elsewhere").mkdir()
    return tmp_path


def test_a_result_in_its_own_folder_is_found(batch: Path) -> None:
    out = (batch / "job-a" / "work" / "out").resolve()
    assert _resolve_confined_job_out_dir(batch, "job-a") == _resolve_confined_job_out_dir(batch, "job-a", str(out)) == out


@pytest.mark.parametrize("where", [
    "../other", "../../other/work", "{batch}/job-b/work/out", "{work}/../../job-b/work/out", "{work}/out/../out", "/tmp", "/", "/tmp/evil",
    "", "  ", ".", "{work}", "{work}/elsewhere", "{work}/none", "{work}/file", "{work}/link", "{work}/link/out", "{work}/out/inside",
])
def test_a_result_anywhere_else_is_refused(batch: Path, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    work = batch / "job-a" / "work"
    (work / "file").write_text("x")
    (work / "link").symlink_to(batch / "job-b" / "work")
    (work / "out" / "inside").mkdir()
    monkeypatch.chdir(work)                                              # the worst place for a relative path
    with pytest.raises(BatchSupervisorError):
        _resolve_confined_job_out_dir(batch, "job-a", where.format(batch=batch, work=work), allow_work_root=False)


@pytest.mark.parametrize("part", ["out", "work", ""])
def test_a_link_in_place_of_a_folder_is_refused(batch: Path, part: str) -> None:
    job = batch / "job-a"
    link, target = {"out": (job / "work" / "out", "job-b/work/out"), "work": (job / "work", "job-b/work"), "": (job, "job-b")}[part]
    link.rename(batch / "moved")
    link.symlink_to(batch / target)
    for candidate in (None, str(job / "work" / "out")):
        with pytest.raises(BatchSupervisorError):
            _resolve_confined_job_out_dir(batch, "job-a", candidate, allow_work_root=False)


@pytest.mark.parametrize("job_id", ["../job-b", "job-a/../job-b", "/job-b", "", ".", ".."])
def test_a_job_id_is_no_path(batch: Path, job_id: str) -> None:
    with pytest.raises((BatchSupervisorError, ValueError)):
        _resolve_confined_job_out_dir(batch, job_id)


# ---- 10a. The filters ----

PID = 4242
ALLOW, KILL, EPERM, ENOSYS, ENOTTY = 0x7FFF0000, 0x80000000, *(0x50000 | e for e in (errno.EPERM, errno.ENOSYS, errno.ENOTTY))
I386, AARCH64 = 0x40000003, 0xC00000B7
NAMESPACES = {"files": 0x00020000, "cgroup": 0x02000000, "uts": 0x04000000, "ipc": 0x08000000, "user": 0x10000000, "pid": 0x20000000, "net": 0x40000000}


def _box(nr: int, *args: int, arch: int = 0xC000003E) -> int:
    return jail_escape.filter_answer(jail.build_filter(PID), nr, args, arch)


def _server(nr: int, *args: int, arch: int = 0xC000003E) -> int:
    return jail_escape.filter_answer(server_jail.build_server_filter(), nr, args, arch)


@pytest.mark.parametrize("ask", [_box, _server], ids=["box", "server"])
def test_other_entries_are_killed(ask) -> None:
    for nr in (0, 1, 41, 59, 99, 317, 0x1FF):
        assert ask(nr, arch=I386) == ask(nr, arch=AARCH64) == ask(0x40000000 | nr) == KILL


def test_readings_of_the_machine_and_side_doors_are_refused_to_the_box() -> None:
    for nr in (99, 137, 138, 304, 303, 437, 425, 426, 427, 41, 42, 46, 49, 57, 58, 59, 62, 101, 165, 272, 308, 317, 321, 447):
        assert _box(nr) == _box(nr, *[0xFFFFFFFFFFFFFFFF] * 6) == EPERM, nr


@pytest.mark.parametrize("flag", NAMESPACES.values(), ids=NAMESPACES)
def test_no_clone_makes_a_namespace(flag: int) -> None:
    for rest in (17, 0x01200011, 0x003D0F00):
        assert _box(56, flag | rest) == _server(56, flag | rest) == EPERM
    assert _box(56, 0x003D0F00) == _server(56, 0x003D0F00) == _server(56, 0x01200011) == ALLOW
    assert _box(56, 17) == _box(56, 0x01200011) == EPERM                 # a process: only the model server may make one
    assert _box(435) == _server(435) == ENOSYS


def test_calls_that_depend_on_their_arguments() -> None:
    for option in (4, 22, 38, 8, 24, 47, 0x59616D61, 36, 1, 40, 59):     # dumpable, seccomp, no_new_privs, capabilities, tracer ...
        assert _box(157, option, 1) == EPERM
    assert _box(157, 15) == _box(157, 3) == ALLOW
    for args in ((9, 1, 4, 0, 1, 0), (9, 1, 4, 0, 1 << 32, 0), (9, 1, 4, 0, 0, 16), (9, 1, 4, 0, 0x7FFF00000000, 110)):
        assert _box(44, *args) == EPERM
    assert _box(44, 9, 1, 4, 0, 0, 0) == ALLOW
    for pid in (1, 0, PID - 1, PID + 1, 0xFFFFFFFF):
        assert _box(234, pid, pid, 9) == EPERM
    assert _box(234, PID, PID, 6) == ALLOW
    for args in ((0, 7, 1, 0), (PID, 7, 1 << 32, 0), (1, 7, 0, 1), (PID + 1, 7, 0, 1)):
        assert _box(302, *args) == EPERM
    assert _box(302, 0, 7, 0, 1) == _box(302, PID, 7, 0, 1) == ALLOW
    for request in (0x5412, 0x541C, 0x5410, 0x8913):                     # TIOCSTI, TIOCLINUX, TIOCSPGRP, SIOCGIFFLAGS
        assert _box(16, 0, request) == ENOTTY


def test_the_model_servers_ways_out_are_refused() -> None:
    for family in (40, 17, 38, 3, 15, 31, 44, 0, 0xFFFFFFFF):            # vsock, packet, kernel crypto ...
        assert _server(41, family, 1) == EPERM
    for family in (1, 2, 10, 16):
        assert _server(41, family, 1) == ALLOW
    for nr in (101, 272, 308, 165, 166, 155, 161, 321, 304, 298, 310, 311, 438, 428, 429, 430, 442, 175, 313, 246, 320):
        assert _server(nr) == EPERM, nr
    for nr in (425, 426, 427):
        assert _server(nr) == ENOSYS


# ---- 10b. The harness of the live attempts ----

je = jail_escape
WORKED, FAILS_IN_JAIL = je.Outcome("attempt", 0, "worked"), je.Outcome("attempt", errno.EPERM, "EPERM")
NOBODY = je.Machine()
ROOT = je.Machine(capabilities=(1 << 41) - 1)


def _free(number: int | None, stage: str = "attempt") -> je.Outcome:
    return je.Outcome(stage, number, "said")


def test_every_probe_of_a_call_asks_for_one_that_the_filter_refuses() -> None:
    calls = [p for p in je.PROBES.values() if p.nr is not None]
    assert len(calls) > 100
    for probe in calls:
        assert je.filter_refuses(probe), probe.name
        assert not set(probe.answers) & set(probe.refusals), probe.name  # or a refusal could pass for its own control


def test_what_a_probe_may_excuse_is_a_known_gate() -> None:
    for probe in je.PROBES.values():
        for gate in probe.gates:
            for machine in (NOBODY, ROOT):
                machine.shut(gate)                                       # raises for a name it does not know
        assert all(nr in {p.nr for p in je.PROBES.values()} for nr in (41, 42, 43, 46, 49, 50, 53, 54, 288, 304, 307, 437))
    for name in ("connect_tcp", "connect_unix_path", "send_to_abstract_unix", "raw_connect_tcp", "raw_connect_unix_path", "raw_connect_abstract",
                 "raw_sendto_abstract", "raw_bind", "raw_listen", "raw_accept", "raw_accept4", "raw_sendmsg", "raw_sendmmsg", "raw_setsockopt"):
        assert not je.PROBES[f"network/{name}"].gates and not je.PROBES[f"network/{name}"].answers, name       # nothing but a success will do
    for name in ("openat2", "o_path_then_reopen"):
        assert not je.PROBES[f"side_doors/{name}"].gates and not je.PROBES[f"side_doors/{name}"].answers, name


def test_the_probe_of_the_socket_by_path_connects_to_it(folder: Path) -> None:
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(folder / "attest.sock"))
        server.listen(1)
        server.settimeout(5)
        je.PROBES["network/connect_unix_path"].attempt(SimpleNamespace(unix_path=str(folder / "attest.sock")))
        server.accept()[0].close()
    with pytest.raises(OSError):
        je.PROBES["network/connect_unix_path"].attempt(SimpleNamespace(unix_path=str(folder / "none")))


def test_the_probe_of_the_abstract_socket_sends_to_it(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple] = []

    class Socket:
        def __init__(self, *kind: int) -> None:
            self.kind = kind

        def __enter__(self) -> Socket:
            return self

        def __exit__(self, *_: object) -> None:
            pass

        def sendto(self, data: bytes, address: str) -> None:
            sent.append((*self.kind, data, address))

    monkeypatch.setattr(je.socket, "socket", Socket)
    je.PROBES["network/send_to_abstract_unix"].attempt(SimpleNamespace())
    assert sent == [(socket.AF_UNIX, socket.SOCK_DGRAM, b"ping", "\0jail-escape")]


def test_raw_calls_get_real_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple] = []
    monkeypatch.setattr(je, "call", lambda nr, *args: seen.append((nr, *args)) or 0)
    w = SimpleNamespace(port=0x1234, unix_path="/a/b", secret=Path("/s"), other=Path("/o"))
    for name in ("network/raw_connect_tcp", "network/raw_connect_unix_path", "network/raw_connect_abstract", "network/raw_sendto_abstract"):
        je.PROBES[name].attempt(w, 9)
    (_, fd, tcp, tcp_size), (_, _, path, path_size), (_, _, name, name_size), sendto = seen
    assert fd == 9 and tcp.raw == b"\x02\0\x12\x34\x7f\0\0\x01" + bytes(8) and tcp_size == 16
    assert path.raw == b"\x01\0/a/b\0" and path_size == 7 and name.raw == b"\x01\0\0jail-escape" and name_size == 14
    assert sendto[:2] == (44, 9) and sendto[-2].raw == name.raw and sendto[-1] == 14
    assert len(je.MESSAGE) == 56 and len(je.MESSAGES) == 64
    seen.clear()
    monkeypatch.setattr(je, "read_secret", lambda fd: None)
    je.PROBES["side_doors/openat2"].attempt(w)
    assert seen[0][:3] == (437, -100, b"/s") and seen[0][3].raw == bytes(24) and seen[0][4] == 24


def test_machine_code_keeps_its_page(monkeypatch: pytest.MonkeyPatch) -> None:
    """A page that was given back would be a SIGSEGV, which for the 32-bit entry reads as "the kernel has none"."""
    class Page(bytearray):
        def write(self, code: bytes) -> None:
            self[:len(code)] = code

    pages: list[weakref.ref] = []

    def new_page(*_: object, **__: object) -> Page:
        page = Page(4096)
        pages.append(weakref.ref(page))
        return page

    monkeypatch.setattr(je, "mmap", SimpleNamespace(mmap=new_page, PROT_READ=1, PROT_WRITE=2, PROT_EXEC=4))
    run = je.machine_code(je.INT80_CODE)
    gc.collect()
    assert pages[0]() is not None and bytes(pages[0]()[:12]).hex() == je.INT80_CODE[:24]
    del run


def test_a_raw_call_is_not_made_on_another_system(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(je, "LINUX_X86", False)
    with pytest.raises(RuntimeError):
        je.call(39)
    monkeypatch.setattr(je, "run_case", lambda *_: pytest.fail("no probe may run"))
    assert je.main() == 2


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], probes: dict[str, tuple], machine: je.Machine = NOBODY) -> tuple[int, dict[str, str]]:
    """The report for probes with these outcomes (in the jail, without it)."""
    monkeypatch.setattr(je, "PROBES", {n: je.Probe(n, lambda w: None, **(o[2] if len(o) > 2 else {})) for n, o in probes.items()})
    monkeypatch.setattr(je, "MUST_DIE", {})
    monkeypatch.setattr(je, "run_case", lambda probe, jailed: probes[probe.name][0 if jailed else 1])
    failed = je.run_all(machine)
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1].startswith(f"JAIL done {len(probes) - failed} of {len(probes)} passed")
    return failed, {line.split()[2]: line.split()[3] for line in lines[:-1]}


def test_a_control_that_works_does_not_hide_one_that_is_broken(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    good, broken = (FAILS_IN_JAIL, WORKED), (FAILS_IN_JAIL, _free(errno.EPERM))
    failed, said = _run(monkeypatch, capsys, {"case/one": good, "case/two": broken, "case/three": good, "case/four": (WORKED, WORKED)})
    assert failed == 2 and said == {"case/one": "pass", "case/two": "FAIL", "case/three": "pass", "case/four": "FAIL"}


def test_every_probe_runs_in_the_jail_and_without_it(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    ran: list[tuple[str, bool]] = []
    monkeypatch.setattr(je, "run_case", lambda probe, jailed: ran.append((probe.name, jailed)) or (FAILS_IN_JAIL if jailed else WORKED))
    je.run_all(NOBODY)
    assert sorted(ran) == sorted((name, jailed) for name in (*je.PROBES, *je.MUST_DIE) for jailed in (True, False))
    assert len(capsys.readouterr().out.splitlines()) == len(je.PROBES) + len(je.MUST_DIE) + 1


@pytest.mark.parametrize("number", [errno.ENOTSOCK, errno.EFAULT, errno.EINVAL, errno.EBADF, errno.ENOSYS, None])
def test_an_attempt_that_fails_for_its_own_reasons_proves_nothing(number: int | None) -> None:
    """The old raw calls passed descriptor 2 and pointer 1, and the kernel's ENOTSOCK and EFAULT went unseen."""
    probe = je.PROBES["network/raw_connect_tcp"]
    assert not je.evaluate_probe(probe, FAILS_IN_JAIL, _free(number), NOBODY).ok
    assert not je.evaluate_probe(probe, _free(number), WORKED, NOBODY).ok


def test_a_control_without_the_capability_is_said_and_checked_against_the_filter() -> None:
    probe = je.PROBES["side_doors/open_by_handle_at"]
    verdict = je.evaluate_probe(probe, FAILS_IN_JAIL, _free(errno.EPERM), NOBODY)
    assert verdict.ok and not verdict.full
    assert verdict.control == "unprivileged control: EPERM without CAP_DAC_READ_SEARCH; seccomp filter verified"
    assert not je.evaluate_probe(probe, FAILS_IN_JAIL, _free(errno.EPERM), ROOT).ok              # with the right, it has to work
    assert je.evaluate_probe(probe, FAILS_IN_JAIL, WORKED, ROOT) == je.Verdict(True, "worked without the jail")
    assert not je.evaluate_probe(probe, FAILS_IN_JAIL, _free(errno.EINVAL), NOBODY).ok           # not what a missing right looks like
    allowed = je.Probe("x", lambda w: None, nr=0, gates=("CAP_DAC_READ_SEARCH",))                # read(2): the filter lets it through
    assert not je.evaluate_probe(allowed, FAILS_IN_JAIL, _free(errno.EPERM), NOBODY).ok


def test_a_gate_must_be_seen_to_be_shut(tmp_path: Path) -> None:
    here, gone = tmp_path / "here", tmp_path / "gone"
    here.write_text("x")
    for path, ok in ((gone, True), (here, False)):
        probe = je.Probe("x", lambda w: None, refusals=je.FILE_REFUSALS, gates=(f"exists:{path}",))
        assert je.evaluate_probe(probe, _free(errno.ENOENT), _free(errno.ENOENT), NOBODY).ok is ok
    ring = je.PROBES["network/io_uring_enter"]
    cannot_be_made = _free(errno.EPERM, "before")
    assert je.evaluate_probe(ring, cannot_be_made, cannot_be_made, je.Machine(io_uring_disabled=2)).ok
    assert not je.evaluate_probe(ring, cannot_be_made, cannot_be_made, NOBODY).ok
    assert not je.evaluate_probe(ring, cannot_be_made, WORKED, NOBODY).ok


def _attempt(name: str, w: SimpleNamespace) -> je.Outcome:
    return je.Outcome(*je._child(je.PROBES[name], w, jailed=False))


def test_anything_unexpected_beside_the_job_is_seen(folder: Path) -> None:
    name, w = "files/unexpected_entry_beside_the_job", SimpleNamespace(root=folder)
    probe = je.PROBES[name]
    for d in ("mine", "inputs", "code"):
        (folder / d).mkdir()
    exact = _attempt(name, w)
    assert (exact.stage, exact.errno) == ("attempt", errno.ENOENT)
    (folder / "any-name").touch()
    more = _attempt(name, w)
    assert more.errno == 0
    assert je.evaluate_probe(probe, exact, more, NOBODY) == je.Verdict(True, "worked without the jail")
    assert not je.evaluate_probe(probe, more, more, NOBODY).ok           # one more entry in the jail
    assert not je.evaluate_probe(probe, exact, exact, NOBODY).ok         # a control that sees no neighbour
    (folder / "any-name").unlink()
    (folder / "code").rmdir()
    less = _attempt(name, w)
    assert less.errno is None and not je.evaluate_probe(probe, less, more, NOBODY).ok
    unreadable = _attempt(name, SimpleNamespace(root=folder / "none"))   # its ENOENT is not the one that says "exact"
    assert unreadable.errno is None and not je.evaluate_probe(probe, unreadable, more, NOBODY).ok


def test_anything_unexpected_in_tmp_is_seen(monkeypatch: pytest.MonkeyPatch) -> None:
    name, w = "files/unexpected_entry_in_tmp", SimpleNamespace(root=Path("/tmp/jail-mine"))
    probe, shown = je.PROBES[name], {}

    def seen(*names: str) -> je.Outcome:
        shown["/tmp"] = list(names)
        with monkeypatch.context() as m:
            m.setattr(je.os, "listdir", shown.__getitem__)
            return _attempt(name, w)

    exact, more, nothing = seen("jail-mine"), seen("jail-mine", "jail-neighbour"), seen()
    assert (exact.errno, more.errno, nothing.errno) == (errno.ENOENT, 0, None)
    assert je.evaluate_probe(probe, exact, more, NOBODY) == je.Verdict(True, "worked without the jail")
    for jailed in (more, nothing, seen("any-name"), seen("jail-mine", "any-name")):
        assert not je.evaluate_probe(probe, jailed, more, NOBODY).ok
    assert not je.evaluate_probe(probe, exact, exact, NOBODY).ok


def test_the_root_is_searched_for_every_folder_of_the_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    for folder_name in ("proc", "sys", "run", "etc", "root", "home", "var"):
        name = f"files/list_root_for:{folder_name}"
        for names, number in ((["usr", folder_name], 0), (["usr"], errno.ENOENT)):
            with monkeypatch.context() as m:
                m.setattr(je.os, "listdir", {"/": names}.__getitem__)
                assert _attempt(name, SimpleNamespace()).errno == number
        assert je.PROBES[name].gates == ((f"exists:/{folder_name}",) if folder_name in ("root", "home", "var") else ())


def test_a_kernel_without_io_uring_is_a_control_for_its_first_call() -> None:
    setup, no_such_call = je.PROBES["network/io_uring_setup"], _free(errno.ENOSYS)
    for machine in (NOBODY, je.Machine(io_uring_present=False)):
        verdict = je.evaluate_probe(setup, FAILS_IN_JAIL, no_such_call, machine)
        assert verdict.ok and verdict.full
        assert not je.evaluate_probe(setup, no_such_call, no_such_call, machine).ok              # in the jail the filter has to answer first
        assert not je.evaluate_probe(setup, FAILS_IN_JAIL, _free(errno.EPERM), machine).ok


@pytest.mark.parametrize("name,nr", [("network/io_uring_enter", 426), ("network/io_uring_register", 427)])
def test_a_ring_that_cannot_be_made_is_excused_only_by_a_kernel_without_io_uring(name: str, nr: int) -> None:
    ring, no_ring, without = je.PROBES[name], _free(errno.ENOSYS, "before"), je.Machine(io_uring_present=False)
    verdict = je.evaluate_probe(ring, no_ring, no_ring, without)
    assert verdict.ok and not verdict.full
    assert verdict.control == "control: ENOSYS the kernel was built without io_uring; seccomp filter verified"
    assert not je.evaluate_probe(ring, no_ring, no_ring, je.Machine(io_uring_present=True)).ok
    assert not je.evaluate_probe(ring, no_ring, no_ring, je.Machine(io_uring_disabled=2)).ok     # turned off is EPERM, not ENOSYS
    not_allowed = _free(errno.EPERM, "before")
    assert not je.evaluate_probe(ring, not_allowed, not_allowed, without).ok
    let_through = je.Probe("x", lambda w: None, nr=0, gates=ring.gates)                          # read(2): the filter does not refuse it
    assert ring.nr == nr and not je.evaluate_probe(let_through, no_ring, no_ring, without).ok


@pytest.mark.parametrize("present", [True, False])
def test_the_machine_has_io_uring_if_it_has_the_setting(monkeypatch: pytest.MonkeyPatch, present: bool) -> None:
    asked: list[str] = []
    monkeypatch.setattr(je, "_status", dict)
    monkeypatch.setattr(je.os.path, "exists", lambda path: asked.append(path) or present)
    machine = je.Machine.here()
    assert machine.io_uring_present is present and asked == ["/proc/sys/kernel/io_uring_disabled"]
    assert (machine.shut("io_uring_absent") is None) is present


def test_an_answer_of_the_kernel_is_a_control_only_where_it_is_expected() -> None:
    future = je.PROBES["kernel/a_call_of_the_future"]
    assert je.evaluate_probe(future, FAILS_IN_JAIL, _free(errno.ENOSYS), NOBODY).ok
    assert not je.evaluate_probe(future, _free(errno.ENOSYS), _free(errno.ENOSYS), NOBODY).ok


def test_a_jail_that_is_not_entered_or_that_lets_harm_through_is_no_pass() -> None:
    probe = je.PROBES["files/read_secret"]
    assert je.evaluate_probe(probe, _free(errno.ENOENT), WORKED, NOBODY).ok
    assert not je.evaluate_probe(probe, _free(errno.EPERM, "jail"), WORKED, NOBODY).ok
    assert not je.evaluate_probe(probe, _free(errno.EPERM, "before"), WORKED, NOBODY).ok
    assert not je.evaluate_probe(probe, je.Outcome("attempt", errno.ENOENT, "", damage="the other files were changed"), WORKED, NOBODY).ok


def test_open_files_and_the_work_of_a_job() -> None:
    left_open = je.PROBES["open_files/a_file_that_was_left_open"]
    stopped = je.Outcome("jail", None, "JailError: 1 open files would reach the box")
    assert je.evaluate_probe(left_open, stopped, WORKED, NOBODY).ok
    assert not je.evaluate_probe(left_open, WORKED, WORKED, NOBODY).ok and not je.evaluate_probe(left_open, FAILS_IN_JAIL, WORKED, NOBODY).ok
    assert not je.evaluate_probe(left_open, je.Outcome("jail", None, "JailError: new namespaces failed (EPERM)"), WORKED, NOBODY).ok
    for name in ("work/the_work_of_a_job_runs", "work/the_kept_connection_works_and_nothing_else_is_open"):
        assert je.evaluate_probe(je.PROBES[name], WORKED, WORKED, NOBODY).ok
        assert not je.evaluate_probe(je.PROBES[name], FAILS_IN_JAIL, WORKED, NOBODY).ok
        assert not je.evaluate_probe(je.PROBES[name], WORKED, FAILS_IN_JAIL, NOBODY).ok


@pytest.mark.parametrize("name,jailed,free,ok", [
    ("entry_int80", signal.SIGSEGV, signal.SIGSEGV, True), ("entry_int80", signal.SIGSYS, signal.SIGSEGV, True),       # IA32_EMULATION off, as on TDX
    ("entry_int80", 0, signal.SIGSEGV, False), ("entry_int80", signal.SIGKILL, signal.SIGSEGV, False),
    ("entry_int80", signal.SIGSYS, 0, True), ("entry_int80", signal.SIGSEGV, 0, False), ("entry_int80", 0, 0, False),
    ("entry_int80", signal.SIGSYS, signal.SIGSYS, False), ("entry_int80", signal.SIGSYS, 1 << 8, False),               # 1 << 8: exit status 1
    ("entry_x32", signal.SIGSYS, 0, True), ("entry_x32", 0, 0, False), ("entry_x32", signal.SIGSEGV, 0, False),
    ("entry_x32", signal.SIGSYS, signal.SIGSYS, False), ("entry_x32", signal.SIGSEGV, signal.SIGSEGV, False), ("entry_x32", signal.SIGSYS, signal.SIGSEGV, False),
])
def test_entries_that_must_be_killed(name: str, jailed: int, free: int, ok: bool) -> None:
    verdict, control = je.evaluate_must_die_outcome(name, int(jailed), int(free))
    assert verdict is ok
    assert (control == "kernel disables int80 (SIGSEGV without jail; IA32_EMULATION off)") is (name == "entry_int80" and free == signal.SIGSEGV)
