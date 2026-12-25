"""End-to-end and security invariant tests for the reusable TEE batch platform.

Needs ``tee_platform/src`` on ``PYTHONPATH``, and ``tee/`` for the shipped key broker that the attestation tests drive.
"""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from key_broker.app import create_broker_app
from key_broker.verifier import BrokerPolicyStore as KeyBrokerPolicyStore
from tee_platform.client import TEEBatchClient
from tee_platform.core.attestation import (
    CONFIDENTIAL_SPACE_ISSUER,
    BrokerPolicyStore,
)
from tee_platform.contracts import (
    PROTOCOL_VERSION,
    ArtifactSchema,
    JobExecutionContext,
    ModelSpec,
    VLLMLaunchSpec,
    WorkloadPlugin,
)
from tee_platform.crypto import (
    DEFAULT_DOMAIN_SPEC,
    THREADLINE_COMPAT_DOMAIN,
    artifact_member_aad,
    build_signed_broker_release,
    build_signed_policy_bundle,
    compute_batch_worker_eat_nonces,
    compute_broker_eat_nonces,
    compute_direct_eat_nonces,
    decrypt_sealed_outputs,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    seal_job_outputs,
)
from tee_platform.supervisor import (
    BatchSupervisorError,
    _assert_local_vllm_uds_only,
    discover_batch_target,
    resolve_model_spec,
)
from tee_platform.vllm import (
    JobScopedVLLMProxy,
    build_vllm_command,
    scrape_vllm_prefix_cache_metrics,
)

PLATFORM_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PLATFORM_ROOT / "src" / "tee_platform"

NOW = 1_800_000_000
IMAGE_DIGEST = "sha256:" + "aa" * 32
_MOCK_GCE_INSTANCE_ID_SEQ = itertools.count(1_000_000_000_000_000_001)


def _next_mock_instance_id() -> str:
    return str(next(_MOCK_GCE_INSTANCE_ID_SEQ))


class _StubModelSpec:
    """Minimal isolated ``ModelSpec`` stub, so these tests depend on no real model package."""

    model_family = "stub-llama"
    served_model_name = "meta-llama/Llama-3.1-8B-Instruct"
    weights_hash: str | None = None

    def launch_spec(
        self,
        weights_dir: Path,
        *,
        uds_path: str | None,
        loopback_host: str | None = None,
        loopback_port: int = 8000,
        enable_prefix_caching: bool = True,
        max_num_seqs: int = 64,
    ) -> VLLMLaunchSpec:
        return VLLMLaunchSpec(
            model_path=str(weights_dir),
            served_model_name=self.served_model_name,
            uds_path=uds_path,
            loopback_host=loopback_host,
            loopback_port=loopback_port,
            enable_prefix_caching=enable_prefix_caching,
            prefix_caching_hash_algo="sha256",
            max_num_seqs=max_num_seqs,
        )

    def smoke_model_names(self, weights_dir: Path) -> tuple[str, ...]:
        return (self.served_model_name,)

    def build_chat_body(
        self,
        request: dict[str, Any] | Any,
        *,
        max_tokens_override: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.served_model_name,
            "messages": list(request.get("messages", [])),
            "max_tokens": max_tokens_override or int(request.get("max_tokens", 256)),
            "temperature": 0.0,
            "stream": False,
        }
        if isinstance(request.get("json_schema"), dict):
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": str(request.get("schema_name") or "response"),
                    "strict": True,
                    "schema": dict(request["json_schema"]),
                },
            }
        return body

    def post_process_response(
        self,
        request: dict[str, Any] | Any,
        response: dict[str, Any],
        *,
        transport_post: Any,
    ) -> dict[str, Any]:
        return response


BROKER_IMAGE_DIGEST = "sha256:" + "bb" * 32
PROJECT_ID = "oss-batch-e2e"
WORKER_SA = "tee-batch-worker@oss-batch-e2e.iam.gserviceaccount.com"
BROKER_SA = "tee-key-broker@oss-batch-e2e.iam.gserviceaccount.com"
# The only broker that ships is tee/key_broker; it speaks the Threadline wire domain, so the client under
# test is pointed at that domain (the platform's own default domain has no broker behind it any more).
BROKER_DOMAIN = THREADLINE_COMPAT_DOMAIN


def _make_rsa_signer(kid: str = "cs-e2e-kid") -> tuple[bytes, dict[str, Any], str]:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    pem = rsa_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return pem, {"keys": [jwk]}, kid


def _broker_claims(nonces: list[str], **overrides: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "iss": CONFIDENTIAL_SPACE_ISSUER,
        "aud": BROKER_DOMAIN.broker_audience_v2,
        "iat": NOW - 5,
        "nbf": NOW - 5,
        "exp": NOW + 600,
        "hwmodel": "GCP_INTEL_TDX",
        "swname": "CONFIDENTIAL_SPACE",
        "swversion": ["261100"],
        "dbgstat": "disabled-since-boot",
        "secboot": True,
        "eat_nonce": nonces,
        "google_service_accounts": [BROKER_SA],
        "submods": {
            "container": {"image_digest": BROKER_IMAGE_DIGEST, "cmd_override": [], "env_override": {}},
            "confidential_space": {"support_attributes": ["STABLE"], "monitoring_enabled": {"memory": False}},
            "gce": {"project_id": PROJECT_ID, "zone": "us-central1-a", "instance_id": "1000000000000000000"},
        },
    }
    claims.update(overrides)
    return claims


def _sign_jwt(claims: dict[str, Any], pem: bytes, kid: str) -> str:
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid})


def _make_broker_release(
    trust: Any,
    *,
    cobatch_mode: str = "opt_in_shared_tee_v1",
    release_version: int = 1,
    **overrides: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    default_mt = [IMAGE_DIGEST] if cobatch_mode == "opt_in_shared_tee_v1" else []
    release = {
        "schema": "tl.broker-release/v1",
        "release_version": release_version,
        "issued_at": NOW - 100,
        "expires_at": NOW + 86_400,
        "allowed_image_digests": [BROKER_IMAGE_DIGEST],
        "hwmodel": "GCP_INTEL_TDX",
        "min_swversion": 261100,
        "require_support_attribute": "STABLE",
        "project_id": PROJECT_ID,
        "service_account": BROKER_SA,
        "audience": BROKER_DOMAIN.broker_audience_v2,
        "cobatch_mode": cobatch_mode,
        "multi_tenant_worker_digests": default_mt,
        "min_worker_policy_version": 1,
        "max_grant_ttl_seconds": 86_400,
    }
    release.update(overrides)
    return build_signed_broker_release(
        root_signers=trust.root_signers,
        release=release,
        signature_threshold=2,
        rekor_log_id_hex=trust.log_id_hex,
        rekor_origin=trust.origin,
        rekor_priv=trust.rekor_priv,
    )


def _make_policy_store(
    tmp_path: Path, *, img_digest: str, weights_hash: str
) -> tuple[BrokerPolicyStore, dict[str, Any], SimpleNamespace]:
    rk1_priv, _ = generate_ed25519_keypair()
    rk2_priv, _ = generate_ed25519_keypair()
    rk3_priv, _ = generate_ed25519_keypair()
    rekor_priv, rekor_pub = generate_ed25519_keypair()
    log_id_hex = hashlib.sha256(rekor_pub).hexdigest()
    policy = {
        "policy_version": 1,
        "issued_at": NOW - 100,
        "expires_at": NOW + 86_400,
        "min_swversion": 261100,
        "allowed_zone_prefixes": ["us-"],
        "project_id": PROJECT_ID,
        "service_account": WORKER_SA,
        "allowed_image_digests": [img_digest],
        "allowed_weights_hashes": [weights_hash],
    }
    signers = [("root-1", rk1_priv), ("root-2", rk2_priv), ("root-3", rk3_priv)]
    roots_doc, signed_policy, rekor_bundle = build_signed_policy_bundle(
        root_signers=signers,
        rekor_log_id_hex=log_id_hex,
        rekor_origin="rekor.test.local - 1",
        rekor_priv=rekor_priv,
        rekor_pub_32b=rekor_pub,
        policy=policy,
        min_policy_version=1,
        signature_threshold=2,
    )
    store = BrokerPolicyStore(
        roots_doc=roots_doc,
        initial_signed_policy=signed_policy,
        initial_rekor_bundle=rekor_bundle,
        clock=lambda: float(NOW),
    )
    trust = SimpleNamespace(
        roots_doc=roots_doc,
        root_signers=signers,
        rekor_priv=rekor_priv,
        log_id_hex=log_id_hex,
        origin="rekor.test.local - 1",
        rekor_bundle=rekor_bundle,
    )
    return store, signed_policy, trust


def _attest(
    sdk: TEEBatchClient,
    trust: Any,
    signed_policy: dict[str, Any],
    *,
    release: tuple[dict[str, Any], dict[str, Any]] | None = None,
    expected_policy_sha256: str | None = None,
) -> Any:
    envelope, bundle = release if release is not None else _make_broker_release(trust)
    return sdk.attest_key_broker(
        roots_doc=trust.roots_doc,
        broker_release_envelope=envelope,
        broker_release_rekor_bundle=bundle,
        expected_policy_sha256=expected_policy_sha256 or signed_policy["policy_sha256_hex"],
    )


class _TamperTransport(httpx.BaseTransport):
    """Wraps a transport and lets a test rewrite the ``/result`` JSON document."""

    def __init__(self, inner: httpx.BaseTransport, mutate: Any) -> None:
        self._inner = inner
        self._mutate = mutate

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._inner.handle_request(request)
        if request.url.path.endswith("/result") and resp.status_code == 200:
            doc = json.loads(resp.read().decode("utf-8"))
            self._mutate(doc)
            return httpx.Response(200, json=doc)
        return resp


def test_salted_vllm_proxy_kv_isolation_and_allowlist(tmp_path: Path) -> None:
    """JobScopedVLLMProxy overwrites spoofed cache_salt, blocks /metrics, and isolates salts."""
    seen_salts: list[str] = []
    seen_req_ids: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "meta-llama/Llama-3.1-8B-Instruct"}]})
        if request.url.path == "/metrics":
            return httpx.Response(
                200,
                text=(
                    "# TYPE vllm:prefix_cache_hits counter\n"
                    'vllm:prefix_cache_hits{model="llama3"} 250.0\n'
                    'vllm:prefix_cache_queries{model="llama3"} 1000.0\n'
                ),
            )
        if request.url.path == "/v1/chat/completions":
            seen_req_ids.append(request.headers.get("x-request-id", ""))
            body = json.loads(request.content.decode("utf-8"))
            seen_salts.append(body.get("cache_salt", ""))
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {
                        "prompt_tokens": 400,
                        "completion_tokens": 50,
                        "prompt_tokens_details": {"cached_tokens": 200},
                    },
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    p1 = JobScopedVLLMProxy(
        job_id="job-t1",
        socket_path=tmp_path / "t1.sock",
        upstream_transport=transport,
        max_request_bytes=256,
        max_total_requests=3,
    )
    p2 = JobScopedVLLMProxy(
        job_id="job-t2",
        socket_path=tmp_path / "t2.sock",
        upstream_transport=transport,
    )
    p1.start()
    p2.start()
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(p1.socket_path)), base_url="http://localhost") as c1:
            assert c1.get("/v1/models").status_code == 200
            assert c1.get("/metrics").status_code == 403
            assert c1.post("/v1/completions", json={"prompt": "x"}).status_code == 403
            assert c1.post("/v1/chat/completions", content=b"{bad-json").status_code == 400
            chat_resp = c1.post("/v1/chat/completions", json={"model": "x", "cache_salt": "attacker-spoof"})
            assert chat_resp.status_code == 200
            # Cache-hit telemetry is stripped from the response returned to the box so the shared
            # prefix cache is not a noiseless bit oracle (proxy still counts it in usage_snapshot()).
            chat_usage = chat_resp.json().get("usage") or {}
            assert "prompt_tokens_details" not in chat_usage
            assert "cached_tokens" not in chat_usage
            assert chat_usage.get("prompt_tokens") == 400
            assert chat_usage.get("completion_tokens") == 50
            assert c1.post("/v1/chat/completions", content=b"x" * 300).status_code == 413
            assert c1.post("/v1/chat/completions", json={"model": "x"}).status_code == 429

        with httpx.Client(transport=httpx.HTTPTransport(uds=str(p2.socket_path)), base_url="http://localhost") as c2:
            assert (
                c2.post("/v1/chat/completions", json={"model": "x", "cache_salt": p1.cache_salt}).status_code
                == 200
            )

        assert seen_salts == [p1.cache_salt, p2.cache_salt]
        assert p1.cache_salt != p2.cache_salt
        assert "attacker-spoof" not in seen_salts
        assert seen_req_ids[0].startswith("tee-job-t1-")
        assert seen_req_ids[1].startswith("tee-job-t2-")
        assert p1.usage_snapshot() == {
            "proxy_requests": 1,
            "proxy_429_errors": 1,
            "proxy_upstream_errors": 0,
            "prompt_tokens": 400,
            "cached_tokens": 200,
            "completion_tokens": 50,
            "prompt_cache_hit_rate": 0.5,
        }
    finally:
        p1.close()
        p2.close()

    assert scrape_vllm_prefix_cache_metrics(None, upstream_transport=transport) == {
        "hits": 250.0,
        "queries": 1000.0,
        "hit_rate": 0.25,
    }


def test_generic_vllm_model_spec_command_and_metadata_discovery() -> None:
    model_spec = _StubModelSpec()
    launch = model_spec.launch_spec(Path("/opt/weights"), uds_path="/dev/shm/vllm.sock")
    cmd = build_vllm_command(launch)
    assert "--served-model-name" in cmd
    assert "meta-llama/Llama-3.1-8B-Instruct" in cmd
    assert "--enable-prefix-caching" in cmd
    assert "--prefix-caching-hash-algo" in cmd
    assert "--uds" in cmd

    def meta_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/computeMetadata/v1/instance/attributes/tee-batch-id":
            return httpx.Response(200, text="batch-42")
        if request.url.path == "/computeMetadata/v1/instance/attributes/tee-scheduler-url":
            return httpx.Response(200, text="https://sched.example.run.app")
        return httpx.Response(404)

    assert discover_batch_target(metadata_transport=httpx.MockTransport(meta_handler)) == (
        "batch-42",
        "https://sched.example.run.app",
    )


def test_threadline_compat_domain_and_artifact_schema_parity(tmp_path: Path) -> None:
    """THREADLINE_COMPAT_DOMAIN + ArtifactSchema reproduces exact Threadline AAD, EAT nonces, and member sealing."""
    client_nonce = b"\x11" * 32
    x_pub = b"\x22" * 32
    ed_pub = b"\x33" * 32
    manifest_hash = b"\x44" * 32
    batch_commit = "55" * 32
    rm_hash = "66" * 32
    weights_hash = "sha256:" + "77" * 32

    assert THREADLINE_COMPAT_DOMAIN.broker_audience == "https://byblio.ai/threadline/attestation/key-broker/v1"
    assert THREADLINE_COMPAT_DOMAIN.batch_worker_audience == "https://byblio.ai/threadline/attestation/tee-gen-batch/v1"
    assert THREADLINE_COMPAT_DOMAIN.direct_worker_audience == "https://byblio.ai/threadline/attestation/tee-gen/v1"

    broker_nonces = compute_broker_eat_nonces(
        client_nonce_32b=client_nonce,
        broker_x25519_pub_32b=x_pub,
        broker_ed25519_pub_32b=ed_pub,
        broker_boot_id="brk-1",
        domain_spec=THREADLINE_COMPAT_DOMAIN,
    )
    assert broker_nonces == [
        hashlib.sha256(b"threadline-gcp-broker-x25519-v1\x00" + client_nonce + x_pub).hexdigest(),
        hashlib.sha256(b"threadline-gcp-broker-identity-v1\x00" + client_nonce + ed_pub + b"brk-1").hexdigest(),
    ]

    direct_nonces = compute_direct_eat_nonces(
        client_nonce_32b=client_nonce,
        eph_x25519_pub_32b=x_pub,
        eph_ed25519_pub_32b=ed_pub,
        job_id="job-1",
        manifest_hash_32b=manifest_hash,
        domain_spec=THREADLINE_COMPAT_DOMAIN,
    )
    assert direct_nonces == [
        hashlib.sha256(b"threadline-gcp-teegen-x25519-v1\x00" + client_nonce + x_pub).hexdigest(),
        hashlib.sha256(
            b"threadline-gcp-teegen-job-v1\x00" + client_nonce + ed_pub + b"job-1" + manifest_hash
        ).hexdigest(),
    ]

    batch_nonces = compute_batch_worker_eat_nonces(
        broker_nonce_32b=client_nonce,
        broker_boot_id="brk-1",
        worker_x25519_pub_32b=x_pub,
        worker_ed25519_pub_32b=ed_pub,
        batch_id="batch-1",
        attempt_id="att-1",
        batch_commitment_hex=batch_commit,
        runtime_manifest_hash_hex=rm_hash,
        domain_spec=THREADLINE_COMPAT_DOMAIN,
    )
    assert len(batch_nonces) == 2

    tl_schema = ArtifactSchema(
        required_members=("graph.db", "graph-state.json"),
        optional_members=("graph.html", "telemetry.json"),
        state_member="graph-state.json",
        manifest_schema_version="threadline-teegen-manifest-v1",
        telemetry_schema_version="threadline-teegen-telemetry-v1",
    )
    aad = artifact_member_aad(
        image_digest=IMAGE_DIGEST,
        job_id="job-1",
        member="graph-state.json",
        prev_manifest_hash=None,
        seq=1,
        tenant_id="tenant-1",
        weights_hash=weights_hash,
        schema=tl_schema,
    )
    assert aad == (
        f'{{"image_digest":"{IMAGE_DIGEST}","job_id":"job-1","member":"graph-state.json",'
        f'"prev_manifest_hash":null,"seq":1,"tenant_id":"tenant-1","weights_hash":"{weights_hash}"}}'
    ).encode("utf-8")

    # Seal and decrypt using Threadline ArtifactSchema (graph.db under K_graph, graph-state.json under S_next).
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "graph.db").write_bytes(b"SQLITE_BYTES")
    (out_dir / "graph-state.json").write_bytes(b'{"seq":1}')
    (out_dir / "telemetry.json").write_bytes(b'{"schema_version":"threadline-teegen-telemetry-v1"}')

    export_priv, export_pub = generate_x25519_keypair()
    ed_priv, ed_pub_raw = generate_ed25519_keypair()
    from tee_platform.crypto import ed25519_private_seed

    ctx = {
        "job_id": "job-1",
        "tenant_id": "tenant-1",
        "seq": 1,
        "prev_manifest_hash": None,
        "image_digest": IMAGE_DIGEST,
        "weights_hash": weights_hash,
        "runtime_manifest_sha256": rm_hash,
        "input_manifest_sha256": "88" * 32,
        "client_export_pubkey_b64": base64.b64encode(export_pub).decode("ascii"),
        "eph_ed25519_pub_b64": base64.b64encode(ed_pub_raw).decode("ascii"),
    }
    attempt_dir = tmp_path / "attempt"
    bundle = seal_job_outputs(
        out_dir=out_dir,
        sealer_context=ctx,
        sealer_sign_key=ed25519_private_seed(ed_priv),
        attempt_dir=attempt_dir,
        schema=tl_schema,
        domain_spec=THREADLINE_COMPAT_DOMAIN,
    )
    result_doc = {
        "wrapped_artifact_keys_b64": base64.b64encode((attempt_dir / "wrapped_keys.bin").read_bytes()).decode("ascii"),
        "manifest_json_b64": base64.b64encode(bundle.manifest_bytes).decode("ascii"),
        "manifest_signature_b64": bundle.manifest_sig_b64,
        "sealed_members": {
            m: base64.b64encode((attempt_dir / f"{m}.enc").read_bytes()).decode("ascii")
            for m in ("graph.db", "graph-state.json", "manifest.json", "telemetry.json")
        },
    }
    dec = decrypt_sealed_outputs(
        result_doc=result_doc,
        client_export_priv=export_priv,
        job_id="job-1",
        tenant_id="tenant-1",
        seq=1,
        prev_manifest_hash=None,
        image_digest=IMAGE_DIGEST,
        weights_hash=weights_hash,
        schema=tl_schema,
        worker_ed25519_pub_32b=ed_pub_raw,
        domain_spec=THREADLINE_COMPAT_DOMAIN,
    )
    assert dec.manifest["schema_version"] == "threadline-teegen-manifest-v1"
    assert dec.members["graph.db"] == b"SQLITE_BYTES"
    assert dec.members["graph-state.json"] == b'{"seq":1}'
    assert json.loads(dec.members["telemetry.json"])["schema_version"] == "threadline-teegen-telemetry-v1"


def test_contracts_protocol_version_and_uds_only(monkeypatch) -> None:
    """Pin PROTOCOL_VERSION, the contract dataclass fields and the UDS-only check."""
    from dataclasses import fields

    assert PROTOCOL_VERSION == "tee-batch-platform/v1"
    assert [f.name for f in fields(ArtifactSchema)] == [
        "required_members",
        "optional_members",
        "state_member",
        "manifest_schema_version",
        "telemetry_schema_version",
    ]
    assert [f.name for f in fields(JobExecutionContext)] == [
        "job_id",
        "tenant_id",
        "seq",
        "prev_manifest_hash",
        "workers",
        "in_dir",
        "work_dir",
        "out_dir",
        "vllm_uds_path",
        "model_spec",
        "weights_dir",
    ]

    _assert_local_vllm_uds_only("/dev/shm/vllm.sock")
    with pytest.raises(BatchSupervisorError):
        _assert_local_vllm_uds_only("https://external.example/v1")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:3128")
    with pytest.raises(BatchSupervisorError):
        _assert_local_vllm_uds_only("/dev/shm/vllm.sock")
    monkeypatch.delenv("HTTP_PROXY", raising=False)



# ---------------------------------------------------------------------------
# Key-Broker v2 hardening tests
# ---------------------------------------------------------------------------

from dataclasses import replace as _dc_replace  # noqa: E402

from tee_platform import crypto as _crypto  # noqa: E402
from tee_platform.client import TEEClientError  # noqa: E402
from tee_platform.crypto import (  # noqa: E402
    BROKER_PARK_INFO_V2_PREFIX,
    CryptoProtocolError,
    EAT_NONCE_CHALLENGE_DOMAIN_V2,
    EAT_NONCE_IDENTITY_DOMAIN_V2,
    ParkGrantPayload,
    SIG_DOMAIN_BATCH_RELEASE_V2,
    batch_leaf_doc,
    batch_leaf_hash,
    batch_merkle_proof,
    batch_merkle_root,
    broker_identity_doc,
    broker_identity_sha256_hex,
    canonical_json,
    compute_broker_eat_nonces_v2,
    normalize_cobatch,
    open_park_grant,
    park_grant_aad,
    park_grant_info,
    seal_park_grant,
    sign_broker_message,
    sign_park_grant,
    tenant_id_from_pub,
    verify_batch_merkle_proof,
    verify_broker_release,
    verify_rekor_inclusion_bundle,
    verify_release_receipt_v2,
)


def _rekor_bundle_for_entry(trust: Any, entry_obj: dict[str, Any]) -> dict[str, Any]:
    from tee_platform.crypto import rfc6962_leaf_hash, rfc6962_merkle_root

    entry_bytes = canonical_json(entry_obj)
    root = rfc6962_merkle_root([rfc6962_leaf_hash(entry_bytes)])
    body = f"{trust.origin}\n1\n{base64.b64encode(root).decode('ascii')}\n"
    return {
        "log_id_hex": trust.log_id_hex,
        "log_index": 0,
        "tree_size": 1,
        "entry_bytes_b64": base64.b64encode(entry_bytes).decode("ascii"),
        "inclusion_proof_hashes_b64": [],
        "checkpoint_body": body,
        "checkpoint_signature_b64": base64.b64encode(trust.rekor_priv.sign(body.encode("utf-8"))).decode("ascii"),
    }


def test_rekor_inclusion_is_strict_hashedrekord_policy_sha_only(tmp_path: Path) -> None:
    _store, signed_policy, trust = _make_policy_store(tmp_path, img_digest=IMAGE_DIGEST, weights_hash="cc" * 32)
    policy_sha = signed_policy["policy_sha256_hex"]
    good = trust.rekor_bundle
    assert verify_rekor_inclusion_bundle(trust.roots_doc, good, expected_sha256_hex=policy_sha)["log_index"] == 0
    # deprecated alias is accepted but has identical STRICT semantics
    verify_rekor_inclusion_bundle(trust.roots_doc, good, expected_subject_substring=policy_sha)
    verify_rekor_inclusion_bundle(trust.roots_doc, good, expected_sha256_hex=policy_sha.upper())
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(
            trust.roots_doc, good, expected_sha256_hex="00" * 32, expected_subject_substring=policy_sha
        )

    # image-digest-instead-of-policy substitution: the digest hex appears in the entry bytes
    # (substring match would pass) but is NOT the hashedrekord subject.
    for wrong in (IMAGE_DIGEST, "aa" * 32, IMAGE_DIGEST.split(":", 1)[1]):
        with pytest.raises(CryptoProtocolError):
            verify_rekor_inclusion_bundle(trust.roots_doc, good, expected_subject_substring=wrong)
    # wrong hash / malformed expected subject
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(trust.roots_doc, good, expected_sha256_hex="11" * 32)
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(trust.roots_doc, good, expected_sha256_hex=policy_sha[:10])

    # substring smuggling: policy sha present only in a non-subject field of the entry
    smuggled = _rekor_bundle_for_entry(trust, {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {"data": {"hash": {"algorithm": "sha256", "value": "22" * 32}}, "note": policy_sha},
    })
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(trust.roots_doc, smuggled, expected_sha256_hex=policy_sha)
    # wrong kind (even with the right hash value)
    wrong_kind = _rekor_bundle_for_entry(trust, {
        "apiVersion": "0.0.1",
        "kind": "intoto",
        "spec": {"data": {"hash": {"algorithm": "sha256", "value": policy_sha}}},
    })
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(trust.roots_doc, wrong_kind, expected_sha256_hex=policy_sha)
    # wrong hash algorithm
    wrong_alg = _rekor_bundle_for_entry(trust, {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {"data": {"hash": {"algorithm": "sha512", "value": policy_sha}}},
    })
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(trust.roots_doc, wrong_alg, expected_sha256_hex=policy_sha)
    # non-JSON raw entry containing the sha is rejected
    raw_text = dict(good)
    raw_text["entry_bytes_b64"] = base64.b64encode(policy_sha.encode()).decode()
    with pytest.raises(CryptoProtocolError):
        verify_rekor_inclusion_bundle(trust.roots_doc, raw_text, expected_sha256_hex=policy_sha)


def test_broker_release_verification_and_key_broker_v2_protocol_vectors() -> None:
    # eat_nonce binding + HPKE info / AAD byte layout (must match tee/key_broker/protocol.py)
    x_pub, ed_pub = b"\x01" * 32, b"\x02" * 32
    identity = broker_identity_doc(
        boot_id="ab" * 32,
        hpke_pub_32b=x_pub,
        sign_pub_32b=ed_pub,
        active_policy_sha256="cd" * 32,
        active_policy_version=7,
        cobatch_mode="opt_in_shared_tee_v1",
    )
    client_nonce = b"\x11" * 32
    assert compute_broker_eat_nonces_v2(client_nonce_32b=client_nonce, identity_doc=identity) == [
        hashlib.sha256(b"threadline-gcp-broker-challenge-v2\x00" + client_nonce).hexdigest(),
        hashlib.sha256(b"threadline-gcp-broker-identity-v2\x00" + canonical_json(identity)).hexdigest(),
    ]
    assert EAT_NONCE_CHALLENGE_DOMAIN_V2 == b"threadline-gcp-broker-challenge-v2\x00"
    assert EAT_NONCE_IDENTITY_DOMAIN_V2 == b"threadline-gcp-broker-identity-v2\x00"
    assert THREADLINE_COMPAT_DOMAIN.broker_audience_v2 == "https://byblio.ai/threadline/attestation/key-broker/v2"
    assert identity["schema"] == "tl.broker-identity/v2"
    id_sha = broker_identity_sha256_hex(identity)
    assert park_grant_info(broker_identity_sha256=id_sha, approved_worker_policy_sha256="ef" * 32) == (
        b"threadline-broker-park-v2\x00" + bytes.fromhex(id_sha) + bytes.fromhex("ef" * 32)
    )
    assert BROKER_PARK_INFO_V2_PREFIX == b"threadline-broker-park-v2\x00"
    tenant_id = "01" * 32
    aad = park_grant_aad(
        grant_id="g1",
        broker_boot_id="ab" * 32,
        broker_identity_sha256=id_sha,
        challenge_id="chk-unit-1",
        tenant_id=tenant_id,
        job_id="j1",
        approved_worker_policy_sha256="ef" * 32,
    )
    assert aad == canonical_json({
        "aad_version": "tl.park-aad/v2",
        "approved_worker_policy_sha256": "ef" * 32,
        "broker_boot_id": "ab" * 32,
        "broker_identity_sha256": id_sha,
        "challenge_id": "chk-unit-1",
        "cobatch": {"mode": "none", "max_tenants": 1},
        "grant_id": "g1",
        "job_id": "j1",
        "tenant_id": tenant_id,
    })
    assert normalize_cobatch(None) == {"mode": "none", "max_tenants": 1}
    for bad in ({"mode": "none", "max_tenants": 2}, {"mode": "x", "max_tenants": 1}, {"mode": "none"}, {"mode": "shared_tee_v1", "max_tenants": 0}):
        with pytest.raises(CryptoProtocolError):
            normalize_cobatch(bad)


def _unit_grant(*, tenant_priv: Any, tenant_pub: bytes, broker_priv: Any, broker_pub: bytes, boot_id: str = "ab" * 32) -> tuple[Any, Any, str, bytes, bytes]:
    identity = broker_identity_doc(
        boot_id=boot_id,
        hpke_pub_32b=broker_pub,
        sign_pub_32b=b"\x02" * 32,
        active_policy_sha256="cd" * 32,
        active_policy_version=1,
    )
    id_sha = broker_identity_sha256_hex(identity)
    payload = ParkGrantPayload(
        grant_id="g1",
        tenant_id=tenant_id_from_pub(tenant_pub),
        job_id="j1",
        seq=1,
        prev_manifest_hash=None,
        input_manifest_sha256="aa" * 32,
        bundle_keys={"doc0": b"k" * 32},
        prior_state_key=None,
        client_export_pubkey=b"e" * 32,
        broker_boot_id=boot_id,
        approved_worker_policy_sha256="cd" * 32,
        allowed_worker_image_digests=(IMAGE_DIGEST,),
        allowed_worker_weights_hashes=("cc" * 32,),
        tenant_pub=tenant_pub,
        broker_identity_sha256=id_sha,
        challenge_id="chk-unit-1",
    )
    grant = sign_park_grant(payload, tenant_priv)
    aad = park_grant_aad(
        grant_id="g1",
        broker_boot_id=boot_id,
        broker_identity_sha256=id_sha,
        challenge_id="chk-unit-1",
        tenant_id=payload.tenant_id,
        job_id="j1",
        approved_worker_policy_sha256="cd" * 32,
    )
    sealed = seal_park_grant(broker_hpke_pub_32b=broker_pub, aad=aad, payload=grant)
    return grant, identity, id_sha, aad, sealed


def test_grant_v2_roundtrip_forgery_and_binding_negatives() -> None:
    broker_priv, broker_pub = generate_x25519_keypair()
    tenant_priv, tenant_pub = generate_ed25519_keypair()
    grant, _identity, id_sha, aad, sealed = _unit_grant(
        tenant_priv=tenant_priv, tenant_pub=tenant_pub, broker_priv=broker_priv, broker_pub=broker_pub
    )
    opened, digest = open_park_grant(
        sealed=sealed, broker_hpke_priv=broker_priv, broker_identity_sha256=id_sha, aad=aad
    )
    assert opened.tenant_id == tenant_id_from_pub(tenant_pub) == hashlib.sha256(tenant_pub).hexdigest()
    assert opened.max_attempts == 1 and opened.cobatch == {"mode": "none", "max_tenants": 1}
    assert len(digest) == 64

    # wrong broker identity (HPKE info + AAD binding)
    with pytest.raises(CryptoProtocolError):
        open_park_grant(sealed=sealed, broker_hpke_priv=broker_priv, broker_identity_sha256="00" * 32, aad=aad)
    # tampered AAD
    bad_aad = aad.replace(b'"j1"', b'"j2"')
    with pytest.raises(CryptoProtocolError):
        open_park_grant(sealed=sealed, broker_hpke_priv=broker_priv, broker_identity_sha256=id_sha, aad=bad_aad)

    # tenant signature made by a DIFFERENT key than tenant_pub -> rejected
    other_priv, _ = generate_ed25519_keypair()
    forged = sign_park_grant(_dc_replace(grant, tenant_sig_b64=""), other_priv)
    with pytest.raises(CryptoProtocolError, match="signature"):
        _crypto.parse_park_grant_plaintext(_crypto.encode_park_grant_plaintext(forged))

    # tenant_id != SHA256(tenant_pub) (forged tenant identity) -> rejected both at build and parse
    with pytest.raises(CryptoProtocolError, match="tenant_id"):
        sign_park_grant(_dc_replace(grant, tenant_id="02" * 32), tenant_priv)
    doc = json.loads(_crypto.encode_park_grant_plaintext(grant))
    doc["tenant_id"] = "02" * 32
    with pytest.raises(CryptoProtocolError, match="tenant_id"):
        _crypto.parse_park_grant_plaintext(canonical_json(doc))
    # max_attempts must be 1
    with pytest.raises(CryptoProtocolError, match="max_attempts"):
        sign_park_grant(_dc_replace(grant, max_attempts=2), tenant_priv)


def test_batch_merkle_and_release_receipt_v2_negatives() -> None:
    leaves = [
        batch_leaf_hash(batch_leaf_doc(
            job_id=f"job-{i}", tenant_id=f"{i:064x}", grant_id=f"g-{i}",
            grant_digest="aa" * 32, released_envelope_sha256="bb" * 32,
        ))
        for i in range(9)
    ]
    for n in range(1, 10):
        sub = leaves[:n]
        root = batch_merkle_root(sub).hex()
        for idx in range(n):
            doc = batch_leaf_doc(
                job_id=f"job-{idx}", tenant_id=f"{idx:064x}", grant_id=f"g-{idx}",
                grant_digest="aa" * 32, released_envelope_sha256="bb" * 32,
            )
            proof = batch_merkle_proof(sub, idx)
            verify_batch_merkle_proof(leaf_doc=doc, proof=proof, root_hex=root)
            if proof:
                flipped = [dict(proof[0], hash_hex="00" * 32), *proof[1:]]
                with pytest.raises(CryptoProtocolError):
                    verify_batch_merkle_proof(leaf_doc=doc, proof=flipped, root_hex=root)
                swapped = [dict(proof[0], side="left" if proof[0]["side"] == "right" else "right"), *proof[1:]]
                with pytest.raises(CryptoProtocolError):
                    verify_batch_merkle_proof(leaf_doc=doc, proof=swapped, root_hex=root)

    # signed receipt with an invalid proof is rejected even though the signature is valid
    sign_priv, sign_pub = generate_ed25519_keypair()
    doc0 = batch_leaf_doc(job_id="job-0", tenant_id=f"{0:064x}", grant_id="g-0", grant_digest="aa" * 32, released_envelope_sha256="bb" * 32)
    root2 = batch_merkle_root(leaves[:2]).hex()
    receipt = {
        "schema": "tl.broker-release-receipt/v2",
        "job_id": "job-0", "tenant_id": f"{0:064x}", "grant_id": "g-0", "grant_digest": "aa" * 32,
        "released_envelope_sha256": "bb" * 32,
        "batch_merkle_root": root2,
        "batch_merkle_proof": batch_merkle_proof(leaves[:2], 0),
    }
    verify_release_receipt_v2(receipt, sign_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, receipt, sign_priv), sign_pub)
    bad = dict(receipt, batch_merkle_proof=[{"side": "right", "hash_hex": "00" * 32}])
    with pytest.raises(CryptoProtocolError, match="merkle"):
        verify_release_receipt_v2(bad, sign_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, bad, sign_priv), sign_pub)
    with pytest.raises(CryptoProtocolError):
        verify_release_receipt_v2(receipt, sign_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, bad, sign_priv), sign_pub)
    # v1 domain signature is not accepted as a v2 receipt
    with pytest.raises(CryptoProtocolError):
        verify_release_receipt_v2(receipt, sign_broker_message(DEFAULT_DOMAIN_SPEC.sig_domain_release_receipt, receipt, sign_priv), sign_pub)
    assert doc0["job_id"] == "job-0"


class _DirectBrokerTransport(httpx.BaseTransport):
    """Bridges the client SDK straight to a broker ASGI app (attestation negative tests)."""

    def __init__(self, broker_tc: TestClient) -> None:
        self._tc = broker_tc

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        r = self._tc.request(
            method=request.method,
            url=str(request.url.raw_path.decode("ascii")),
            headers=dict(request.headers),
            content=request.read(),
        )
        return httpx.Response(r.status_code, headers=list(r.headers.multi_items()), content=r.content)


def _direct_broker_env(
    tmp_path: Path, *, mint: Any = None, broker_jwks: dict[str, Any] | None = None
) -> SimpleNamespace:
    """The shipped key broker (``tee/key_broker``) behind an ASGI test client, plus a client factory."""
    store, signed_policy, trust = _make_policy_store(tmp_path, img_digest=IMAGE_DIGEST, weights_hash="cc" * 32)
    pem, jwks, kid = _make_rsa_signer("broker-kid")
    mint_fn = mint or (lambda nonces: _sign_jwt(_broker_claims(nonces), pem, kid))
    app = create_broker_app(
        policy_store=KeyBrokerPolicyStore(
            roots_doc=trust.roots_doc,
            initial_signed_policy=signed_policy,
            initial_rekor_bundle=trust.rekor_bundle,
            clock=lambda: float(NOW),
        ),
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=mint_fn,
        relay_bearer_token="relay-tok",
        multi_tenant_worker_digests=[IMAGE_DIGEST],
        wall_clock=lambda: float(NOW),
    )
    tc = TestClient(app)

    def make_sdk(**kw: Any) -> TEEBatchClient:
        return TEEBatchClient(
            "https://broker.local",
            bearer_token="relay-tok",
            scheduler_transport=_DirectBrokerTransport(tc),
            jwks_fetcher=lambda: broker_jwks or jwks,
            wall_clock=lambda: float(NOW),
            domain_spec=BROKER_DOMAIN,
            **kw,
        )

    return SimpleNamespace(store=store, signed_policy=signed_policy, trust=trust, pem=pem, jwks=jwks, kid=kid, tc=tc, app=app, make_sdk=make_sdk)


def test_attest_key_broker_accepts_valid_v2_and_pins_come_from_release(tmp_path: Path) -> None:
    env = _direct_broker_env(tmp_path)
    sess = _attest(env.make_sdk(), env.trust, env.signed_policy)
    assert sess.pins.project_id == PROJECT_ID and sess.pins.service_account == BROKER_SA
    assert sess.pins.allowed_image_digests == (BROKER_IMAGE_DIGEST,)
    assert sess.identity_doc["cobatch_mode"] == "opt_in_shared_tee_v1"
    assert sess.active_policy_sha256_hex == env.signed_policy["policy_sha256_hex"]
    raw = env.tc.get(
        "/v1/broker/attestation",
        params={"client_nonce_b64": base64.b64encode(b"\x00" * 32).decode()},
        headers={"Authorization": "Bearer relay-tok"},
    ).json()
    # no unattested plain flags leak next to the attested identity_doc
    assert set(raw) == {"challenge_id", "identity_doc", "oidc_jwt", "broker_epoch_id"}


@pytest.mark.parametrize(
    "label,claim_over,match",
    [
        ("wrong_aud", {"aud": BROKER_DOMAIN.broker_audience}, "audience"),
        ("wrong_iss", {"iss": "https://evil.example"}, "issuer"),
        ("debug_enabled", {"dbgstat": "enabled"}, "debug"),
        ("secboot_false", {"secboot": False}, "debug"),
        ("expired", {"exp": NOW - 1}, "expired"),
        ("old_swversion", {"swversion": ["100"]}, "swversion"),
        ("wrong_sa", {"google_service_accounts": ["evil@x.iam.gserviceaccount.com"]}, "service account"),
        ("wrong_hwmodel", {"hwmodel": "GCP_AMD_SEV"}, "GCP_INTEL_TDX"),
    ],
)
def test_attest_key_broker_rejects_bad_claims(tmp_path: Path, label: str, claim_over: dict[str, Any], match: str) -> None:
    pem, _jwks, kid = _make_rsa_signer("broker-kid")
    env = _direct_broker_env(tmp_path, mint=lambda nonces: _sign_jwt(_broker_claims(nonces, **claim_over), pem, kid), broker_jwks=_jwks_of(pem, kid))
    with pytest.raises(TEEClientError, match=match):
        _attest(env.make_sdk(), env.trust, env.signed_policy)


def _jwks_of(pem: bytes, kid: str) -> dict[str, Any]:
    pub = serialization.load_pem_private_key(pem, None).public_key()
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(pub))
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    return {"keys": [jwk]}


def _container_override(**kw: Any) -> dict[str, Any]:
    base = _broker_claims([])["submods"]
    base["container"].update(kw.get("container", {}))
    base["confidential_space"].update(kw.get("cs", {}))
    base["gce"].update(kw.get("gce", {}))
    return base


@pytest.mark.parametrize(
    "label,submods,match",
    [
        ("unpinned_image", {"container": {"image_digest": "sha256:" + "ee" * 32}}, "image_digest"),
        ("cmd_override", {"container": {"cmd_override": ["/bin/sh"]}}, "cmd_override"),
        ("env_override", {"container": {"env_override": {"A": "1"}}}, "env_override"),
        ("debug_attr", {"cs": {"support_attributes": ["STABLE", "DEBUG_ONLY"]}}, "DEBUG"),
        ("no_stable", {"cs": {"support_attributes": ["LATEST"]}}, "STABLE"),
        ("memory_monitoring", {"cs": {"monitoring_enabled": {"memory": True}}}, "monitoring"),
        ("wrong_project", {"gce": {"project_id": "other-project"}}, "project_id"),
    ],
)
def test_attest_key_broker_rejects_bad_submods(tmp_path: Path, label: str, submods: dict[str, Any], match: str) -> None:
    pem, _jwks, kid = _make_rsa_signer("broker-kid")
    env = _direct_broker_env(
        tmp_path,
        mint=lambda nonces: _sign_jwt(_broker_claims(nonces, submods=_container_override(**submods)), pem, kid),
        broker_jwks=_jwks_of(pem, kid),
    )
    with pytest.raises(TEEClientError, match=match):
        _attest(env.make_sdk(), env.trust, env.signed_policy)


def test_attest_key_broker_rejects_forged_unsigned_and_wrong_nonce_jwts(tmp_path: Path) -> None:
    attacker_pem, _aj, _ak = _make_rsa_signer("broker-kid")  # same kid, different key
    env = _direct_broker_env(tmp_path, mint=lambda nonces: _sign_jwt(_broker_claims(nonces), attacker_pem, "broker-kid"))
    # JWKS (trusted) holds the REAL key; JWT was signed by the attacker key
    with pytest.raises(TEEClientError, match="signature"):
        _attest(env.make_sdk(), env.trust, env.signed_policy)

    unsigned = _direct_broker_env(
        tmp_path / "u",
        mint=lambda nonces: jwt.encode(_broker_claims(nonces), key=None, algorithm="none", headers={"kid": "broker-kid"}),
    )
    with pytest.raises(TEEClientError, match="header"):
        _attest(unsigned.make_sdk(), unsigned.trust, unsigned.signed_policy)

    wrong_nonce = _direct_broker_env(tmp_path / "n")
    wrong_nonce_pem, wrong_nonce_kid = wrong_nonce.pem, wrong_nonce.kid
    bad = _direct_broker_env(
        tmp_path / "n2",
        mint=lambda nonces: _sign_jwt(_broker_claims(["00" * 32, nonces[1]]), wrong_nonce_pem, wrong_nonce_kid),
        broker_jwks=_jwks_of(wrong_nonce_pem, wrong_nonce_kid),
    )
    with pytest.raises(TEEClientError, match="eat_nonce"):
        _attest(bad.make_sdk(), bad.trust, bad.signed_policy)
    swapped = _direct_broker_env(
        tmp_path / "n3",
        mint=lambda nonces: _sign_jwt(_broker_claims([nonces[1], nonces[0]]), wrong_nonce_pem, wrong_nonce_kid),
        broker_jwks=_jwks_of(wrong_nonce_pem, wrong_nonce_kid),
    )
    with pytest.raises(TEEClientError, match="eat_nonce"):
        _attest(swapped.make_sdk(), swapped.trust, swapped.signed_policy)


def test_attest_key_broker_pins_only_from_verified_release(tmp_path: Path) -> None:
    env = _direct_broker_env(tmp_path)
    sdk = env.make_sdk()
    envelope, bundle = _make_broker_release(env.trust)

    def go(env_: dict[str, Any], bun: dict[str, Any], **kw: Any) -> Any:
        return sdk.attest_key_broker(
            roots_doc=env.trust.roots_doc,
            broker_release_envelope=env_,
            broker_release_rekor_bundle=bun,
            expected_policy_sha256=kw.pop("sha", env.signed_policy["policy_sha256_hex"]),
            **kw,
        )

    go(envelope, bundle)
    # tampered release payload (signature + sha no longer valid)
    tampered = dict(envelope)
    payload = json.loads(base64.b64decode(envelope["canonical_payload_b64"]))
    payload["allowed_image_digests"] = ["sha256:" + "ee" * 32]
    tampered["canonical_payload_b64"] = base64.b64encode(canonical_json(payload)).decode()
    with pytest.raises(TEEClientError, match="release"):
        go(tampered, bundle)
    # Rekor bundle for a DIFFERENT release (different subject sha) is rejected
    other_env, other_bundle = _make_broker_release(env.trust, release_version=2)
    with pytest.raises(TEEClientError, match="release"):
        go(envelope, other_bundle)
    # worker-policy signature domain cannot be replayed as a broker release
    with pytest.raises(TEEClientError, match="release"):
        go(env.signed_policy, env.trust.rekor_bundle)
    # fewer than threshold signatures
    one_sig = dict(envelope, signatures=envelope["signatures"][:1])
    with pytest.raises(TEEClientError, match="release"):
        go(one_sig, bundle)
    # rollback floor, expiry
    with pytest.raises(TEEClientError, match="release"):
        go(envelope, bundle, stored_min_release_version=5)
    expired = _make_broker_release(env.trust, expires_at=NOW - 1)
    with pytest.raises(TEEClientError, match="release"):
        go(*expired)
    # wrong audience inside the signed release
    wrong_aud = _make_broker_release(env.trust, audience=BROKER_DOMAIN.broker_audience)
    with pytest.raises(TEEClientError, match="release"):
        go(*wrong_aud)
    # attested identity must carry the client's verified worker policy sha (reboot rollback defence)
    with pytest.raises(TEEClientError, match="active_policy_sha256"):
        go(envelope, bundle, sha="12" * 32)
    # attested cobatch mode must equal the release's cobatch mode
    single = _make_broker_release(env.trust, cobatch_mode="single_tenant")
    with pytest.raises(TEEClientError, match="cobatch_mode"):
        go(*single)
    # pins are required keyword args (no optional broker_* overrides, no signature bypass flag)
    with pytest.raises(TypeError):
        sdk.attest_key_broker(expected_policy_sha256=env.signed_policy["policy_sha256_hex"])  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        sdk.attest_key_broker(  # type: ignore[call-arg]
            roots_doc=env.trust.roots_doc, broker_release_envelope=envelope,
            broker_release_rekor_bundle=bundle, expected_policy_sha256="00" * 32, verify_oidc_signature=False,
        )


def test_zero_signature_verification_bypass_in_production_sources() -> None:
    pat = re.compile(r"verify_signature\"?'?\s*[:=]\s*False")
    sources = sorted(SRC_DIR.rglob("*.py"))
    assert SRC_DIR / "tools" / "client.py" in sources
    for py_file in sources:
        assert not pat.search(py_file.read_text(encoding="utf-8")), py_file.relative_to(SRC_DIR)
    for client_file in (SRC_DIR / "client.py", SRC_DIR / "tools" / "client.py"):
        client_src = client_file.read_text(encoding="utf-8")
        assert "verify_oidc_signature" not in client_src and "verify_worker_oidc" not in client_src


# -- fetch_and_decrypt_result negatives (against a real completed 2-tenant batch) -----------


def test_client_tenant_key_is_persistent_and_tenant_id_is_pubkey_hash(tmp_path: Path) -> None:
    key_path = tmp_path / "keys" / "tenant.key"
    a = TEEBatchClient("https://x.local", tenant_key_path=key_path, jwks_fetcher=lambda: {"keys": []})
    b = TEEBatchClient("https://x.local", tenant_key_path=key_path, jwks_fetcher=lambda: {"keys": []})
    assert a.tenant_id == b.tenant_id == hashlib.sha256(a.tenant_pub).hexdigest()
    assert oct(key_path.stat().st_mode & 0o777) == "0o600"
    c = TEEBatchClient("https://x.local", jwks_fetcher=lambda: {"keys": []})
    assert c.tenant_id != a.tenant_id
    # default JWKS fetcher is Google's CS fetcher (no bypass flag exists)
    from tee_platform.core.attestation import _default_cs_jwks_fetcher

    assert TEEBatchClient("https://x.local")._jwks_fetcher is _default_cs_jwks_fetcher


def test_roots_only_policy_store_fails_closed_until_policy_pushed(tmp_path: Path) -> None:
    """Roots-only boot (no baked policy): no active policy until a signed+Rekor policy is pushed."""
    from tee_platform.core.attestation import BrokerAttestationError

    full, signed_policy, trust = _make_policy_store(tmp_path, img_digest=IMG_DIGEST_FOR_ROOTS_ONLY, weights_hash=WEIGHTS_FOR_ROOTS_ONLY)
    store = BrokerPolicyStore(roots_doc=trust.roots_doc, clock=lambda: float(NOW))
    with pytest.raises(BrokerAttestationError, match="no active"):
        _ = store.current
    store.update_policy(signed_policy=signed_policy, rekor_bundle=trust.rekor_bundle)
    assert store.current.policy_sha256_hex == signed_policy["policy_sha256_hex"]


IMG_DIGEST_FOR_ROOTS_ONLY = "sha256:" + "ab" * 32
WEIGHTS_FOR_ROOTS_ONLY = "sha256:" + "cd" * 32


def _resolve_import_targets(node: Any, pkg_parts: tuple[str, ...]) -> list[str]:
    import ast

    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        if node.level > 0:
            up = node.level - 1
            base_parts = pkg_parts[: len(pkg_parts) - up] if up > 0 else pkg_parts
            mod_parts = tuple(node.module.split(".")) if node.module else ()
            resolved_base = ".".join((*base_parts, *mod_parts))
        else:
            resolved_base = node.module or ""
        targets: list[str] = []
        if resolved_base:
            targets.append(resolved_base)
        for alias in node.names:
            if alias.name != "*":
                targets.append(f"{resolved_base}.{alias.name}" if resolved_base else alias.name)
        return targets
    return []


def _top_level_import_nodes(tree: Any) -> list[Any]:
    import ast

    nodes: list[Any] = []
    stack = list(tree.body)
    while stack:
        stmt = stack.pop(0)
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            nodes.append(stmt)
        elif isinstance(stmt, (ast.If, ast.Try, ast.With)):
            for attr in ("body", "orelse", "handlers", "finalbody"):
                branch = getattr(stmt, attr, None)
                if isinstance(branch, list):
                    for item in branch:
                        if isinstance(item, ast.ExceptHandler):
                            stack.extend(item.body)
                        else:
                            stack.append(item)
    return nodes


def _matches_forbidden(target: str, forbidden: set[str]) -> bool:
    for bad in forbidden:
        if "." in bad:
            if target == bad or target.startswith(bad + "."):
                return True
        else:
            if target == bad or target.startswith(bad + "."):
                return True
            if target == f"tee_platform.{bad}" or target.startswith(f"tee_platform.{bad}."):
                return True
    return False


def test_ast_trust_boundary_import_linter() -> None:
    """Enforce strict AST import trust boundaries across all subpackages."""
    import ast

    subpkg_rules: dict[str, set[str]] = {
        "core": {
            "fastapi",
            "uvicorn",
            "pydantic",
            "google",
            "broker",
            "scheduler",
            "perimeter",
            "tools",
            "vllm",
            "supervisor",
            "client",
        },
        "perimeter": {
            "broker",
            "scheduler",
            "tools",
            "fastapi",
            "uvicorn",
            "pydantic",
            "google",
            "jwt",
            "client",
        },
        "tools": {
            "broker",
            "scheduler",
            "perimeter",
            "fastapi",
            "uvicorn",
            "pydantic",
            "google",
            "vllm",
            "supervisor",
        },
    }

    for subpkg, forbidden in subpkg_rules.items():
        sub_dir = SRC_DIR / subpkg
        py_files = sorted(sub_dir.rglob("*.py"))
        assert py_files, f"missing files under {sub_dir}"
        for py_file in py_files:
            rel = py_file.relative_to(SRC_DIR.parent).with_suffix("")
            pkg_parts = rel.parts[:-1]
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                for target in _resolve_import_targets(node, pkg_parts):
                    assert not _matches_forbidden(target, forbidden), (
                        f"Trust-boundary violation in {py_file.relative_to(SRC_DIR)}: "
                        f"imported {target!r}"
                    )

    for core_mod in ("contracts.py", "hardening.py", "crypto.py"):
        py_file = SRC_DIR / "core" / core_mod
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in _top_level_import_nodes(tree):
            for target in _resolve_import_targets(node, ("tee_platform", "core")):
                assert not _matches_forbidden(target, {"httpx", "jwt"}), (
                    f"Top-level httpx/jwt violation in core/{core_mod}: {target!r}"
                )


def test_subpackage_imports_and_backward_compat_shims() -> None:
    """Verify the trust-boundary subpackages (core, perimeter, tools) and legacy shim import paths."""
    from tee_platform.client import TEEBatchClient as ShimClient
    from tee_platform.contracts import PROTOCOL_VERSION as SHIM_PROTO
    from tee_platform.core.attestation import (
        BrokerPolicyStore as CorePolicyStore,
        ConfidentialSpaceVerifier as CoreVerifier,
        load_policy_from_json_strings,
    )
    from tee_platform.core.contracts import PROTOCOL_VERSION as CORE_PROTO
    from tee_platform.core.crypto import DEFAULT_DOMAIN_SPEC as CORE_DOM
    from tee_platform.core.hardening import harden_process as core_harden
    from tee_platform.crypto import DEFAULT_DOMAIN_SPEC as SHIM_DOM
    from tee_platform.hardening import harden_process as shim_harden
    from tee_platform.perimeter.supervisor import run_batch_supervisor as perim_sup
    from tee_platform.perimeter.vllm import JobScopedVLLMProxy as PerimProxy
    from tee_platform.supervisor import run_batch_supervisor as shim_sup
    from tee_platform.tools.client import TEEBatchClient as ToolsClient
    from tee_platform.vllm import JobScopedVLLMProxy as ShimProxy

    assert SHIM_PROTO == CORE_PROTO
    assert SHIM_DOM is CORE_DOM
    assert shim_harden is core_harden
    assert PerimProxy is ShimProxy
    assert perim_sup is shim_sup
    assert ToolsClient is ShimClient
    assert CorePolicyStore is not None and CoreVerifier is not None and load_policy_from_json_strings is not None


def test_swversion_parsing_policy_loading_and_proxy_prefixes(tmp_path: Path) -> None:
    """Verify swversion list validation, load_policy_from_json_strings and the perimeter proxy's parameterized prefixes."""
    from tee_platform.core.attestation import (
        BrokerAttestationError,
        _parse_swversion,
        load_policy_from_json_strings,
    )
    from tee_platform.perimeter.vllm import JobScopedVLLMProxy

    # 1. _parse_swversion validates every element in a list.
    assert _parse_swversion([261100, "261200"]) == 261100
    assert _parse_swversion("261100") == 261100
    for bad in ([], [261100, "bad"], [261100, True], [261100, 0], [261100, -5], True):
        with pytest.raises(BrokerAttestationError):
            _parse_swversion(bad)

    # 2. load_policy_from_json_strings works with and without rekor_bundle_json.
    rk1_priv, _ = generate_ed25519_keypair()
    rk2_priv, _ = generate_ed25519_keypair()
    rekor_priv, rekor_pub = generate_ed25519_keypair()
    roots_doc, signed_policy, rekor_bundle = build_signed_policy_bundle(
        root_signers=[("r1", rk1_priv), ("r2", rk2_priv)],
        rekor_log_id_hex=hashlib.sha256(rekor_pub).hexdigest(),
        rekor_origin="rekor.test.local - 1",
        rekor_priv=rekor_priv,
        rekor_pub_32b=rekor_pub,
        policy={
            "policy_version": 1,
            "issued_at": NOW - 10,
            "expires_at": NOW + 3600,
            "min_swversion": 261100,
            "allowed_zone_prefixes": ["us-"],
            "project_id": "p",
            "service_account": "sa@p.iam.gserviceaccount.com",
            "allowed_image_digests": [IMAGE_DIGEST],
            "allowed_weights_hashes": ["sha256:" + "ab" * 32],
        },
        signature_threshold=2,
    )
    ps_rekor = load_policy_from_json_strings(
        roots_json=json.dumps(roots_doc),
        signed_policy_json=json.dumps(signed_policy),
        rekor_bundle_json=json.dumps(rekor_bundle),
        clock=lambda: float(NOW),
    )
    assert ps_rekor.current.policy_version == 1
    ps_norekor = load_policy_from_json_strings(
        json.dumps(roots_doc),
        json.dumps(signed_policy),
        clock=lambda: float(NOW),
        enforce_rekor=False,
    )
    assert ps_norekor.current.policy_version == 1

    # 3. JobScopedVLLMProxy parameterized request_id_prefix & temp_sock_prefix.
    seen_rids: list[str] = []
    proxy_custom = JobScopedVLLMProxy(
        job_id="j9",
        socket_path=tmp_path / ("x" * 100) / "p.sock",
        upstream_transport=httpx.MockTransport(
            lambda req: (
                seen_rids.append(req.headers.get("x-request-id", "")),
                httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]}),
            )[1]
        ),
        request_id_prefix="tl-teegen",
        temp_sock_prefix="tl-uds-",
    )
    assert proxy_custom.socket_path.parent.name.startswith("tl-uds-")
    proxy_custom.start()
    try:
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=str(proxy_custom.socket_path)),
            base_url="http://localhost",
        ) as c:
            assert c.post("/v1/chat/completions", json={"model": "m"}).status_code == 200
        assert seen_rids and seen_rids[0].startswith("tl-teegen-j9-")
    finally:
        proxy_custom.close()


def test_perimeter_supervisor_fails_closed_before_phase1_without_jailed_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """Generic unjailed orchestrate_batch / run_batch_supervisor / main fail closed BEFORE Phase 1 so no grants burn."""
    from tee_platform.perimeter import supervisor as psup

    monkeypatch.setattr(psup, "run_batch_phase1", lambda **_kw: pytest.fail("Phase 1 must never run unjailed"))
    with pytest.raises(BatchSupervisorError, match="unjailed_phase2_removed_use_jailed_runner"):
        psup.orchestrate_batch()
    with pytest.raises(BatchSupervisorError, match="unjailed_phase2_removed_use_jailed_runner"):
        psup.run_batch_supervisor(batch_id="b1", scheduler_url="https://sched.local")
    with pytest.raises(BatchSupervisorError, match="unjailed_phase2_removed_use_jailed_runner"):
        psup.main(["--batch-id", "b1", "--scheduler-url", "https://sched.local"])


def test_broker_release_with_empty_multi_tenant_digests_still_loads(tmp_path: Path) -> None:
    """``verify_broker_release`` (client side) stays tolerant of an empty ``multi_tenant_worker_digests``.

    The broker itself fails closed on an empty allowlist (tee/key_broker/tests/test_key_broker.py); a signed
    release that lists none must still parse, so existing releases keep loading for single-tenant runs.
    """
    _store, _signed_policy, trust = _make_policy_store(tmp_path, img_digest=IMAGE_DIGEST, weights_hash="cc" * 32)
    env_legacy_mt, _ = _make_broker_release(trust, cobatch_mode="opt_in_shared_tee_v1", multi_tenant_worker_digests=[])
    parsed_legacy = verify_broker_release(
        trust.roots_doc,
        env_legacy_mt,
        now=NOW,
        expected_audience=BROKER_DOMAIN.broker_audience_v2,
    )
    assert parsed_legacy["multi_tenant_worker_digests"] == []


def test_p256_root_keys_and_duplicate_rejection() -> None:
    """tee_platform.core.crypto supports PIV P-256 root keys and rejects duplicate key_ids."""
    from tee_platform.core.crypto import (
        CryptoProtocolError,
        parse_root_keys,
        verify_broker_release,
        verify_threshold_release_policy,
    )

    fixture_path = Path(__file__).resolve().parents[2] / "tee" / "verify" / "tests" / "fixtures" / "p256_roots_vector_v1.json"
    vec = json.loads(fixture_path.read_text(encoding="utf-8"))
    roots, now = vec["roots_doc"], vec["now"]
    pol = verify_threshold_release_policy(roots, vec["worker_policy_envelope"], now=now)
    assert pol["policy_version"] == 1
    rel = verify_broker_release(
        roots,
        vec["broker_release_envelope"],
        now=now,
        expected_audience="https://byblio.ai/threadline/attestation/key-broker/v2",
    )
    assert rel["release_version"] == 1
    for neg in vec["negative"]:
        with pytest.raises(CryptoProtocolError):
            verify_broker_release(
                roots,
                neg["envelope"],
                now=now,
                expected_audience="https://byblio.ai/threadline/attestation/key-broker/v2",
            )
    dup_roots = {**roots, "root_keys": [roots["root_keys"][0], roots["root_keys"][0]]}
    with pytest.raises(CryptoProtocolError, match="duplicate"):
        parse_root_keys(dup_roots)
    # Dual-key entry and duplicate decoded pubkey under different key_id rejected
    dual_entry = {**roots["root_keys"][0], "ed25519_pubkey_b64": base64.b64encode(b"x" * 32).decode("ascii")}
    with pytest.raises(CryptoProtocolError, match="dual-key"):
        parse_root_keys({**roots, "root_keys": [dual_entry]})
    dup_pk_entry = {**roots["root_keys"][0], "key_id": "alias-same-pubkey"}
    with pytest.raises(CryptoProtocolError, match="duplicate root public key"):
        parse_root_keys({**roots, "root_keys": [roots["root_keys"][0], dup_pk_entry]})


class _StubAdapterModelSpec(_StubModelSpec):
    """A spec with optional extra adapters in the weights folder (``resolve_model_spec`` calls its ``_discover_loras`` hook)."""

    discovered: tuple[str, ...] = ()

    def _discover_loras(self, weights_dir: Path) -> tuple[str, ...]:
        self.discovered = tuple(name for name in ("adapter-a", "adapter-b", "adapter-c") if (weights_dir / "adapters" / name).is_dir())
        return self.discovered

    def smoke_model_names(self, weights_dir: Path) -> tuple[str, ...]:
        return self._discover_loras(weights_dir)


def test_adapter_smoke_member_stripping_policy_floor_and_id_validation(tmp_path: Path) -> None:
    """Smoke covers every adapter; signed members cannot be stripped; the policy version floor and ID rules hold."""
    from tee_platform.core.crypto import (
        CryptoProtocolError,
        decrypt_sealed_outputs,
        seal_job_outputs,
    )
    from tee_platform.perimeter.supervisor import resolve_model_spec
    from tee_platform.perimeter.vllm import run_vllm_structured_smoke
    from tee_platform.tools.client import TEEClientError

    # resolve_model_spec shows the spec its weights folder, and the smoke check asks every adapter found there.
    adapters = ("adapter-a", "adapter-b", "adapter-c")
    wdir = tmp_path / "adapter_weights"
    (wdir / "base").mkdir(parents=True)
    for name in adapters:
        (wdir / "adapters" / name).mkdir(parents=True)
    resolved = resolve_model_spec(
        model_profile=f"{__name__}:_StubAdapterModelSpec",
        weights_dir=wdir,
    )
    assert isinstance(resolved, _StubAdapterModelSpec)
    assert resolved.discovered == adapters

    seen_models: list[str] = []

    def _smoke_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": name} for name in adapters]})
        body = json.loads(request.content.decode("utf-8"))
        seen_models.append(body["model"])
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"ok": true}'}}]})

    run_vllm_structured_smoke(
        resolved,
        wdir,
        loopback_url="http://127.0.0.1:8000",
        http_transport=httpx.MockTransport(_smoke_handler),
    )
    assert seen_models == list(adapters)

    # decrypt_sealed_outputs rejects optional-member stripping & manifest hash/pubkey mismatch
    schema = ArtifactSchema(required_members=("out.json", "state.json"), optional_members=("telemetry.json",), state_member="state.json")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "out.json").write_bytes(b'{"a":1}')
    (out_dir / "state.json").write_bytes(b'{"s":1}')
    (out_dir / "telemetry.json").write_bytes(b'{"t":1}')
    ed_priv, ed_pub = generate_ed25519_keypair()
    exp_priv, exp_pub = generate_x25519_keypair()
    seed = _crypto.ed25519_private_seed(ed_priv)
    ctx = {
        "job_id": "j-t8", "tenant_id": "t-t8", "seq": 1, "prev_manifest_hash": None,
        "image_digest": IMAGE_DIGEST, "weights_hash": "cc" * 32,
        "runtime_manifest_sha256": "11" * 32, "input_manifest_sha256": "22" * 32,
        "client_export_pubkey_b64": base64.b64encode(exp_pub).decode("ascii"),
        "eph_ed25519_pub_b64": base64.b64encode(ed_pub).decode("ascii"),
    }
    att_dir = tmp_path / "att"
    bundle = seal_job_outputs(out_dir=out_dir, sealer_context=ctx, sealer_sign_key=seed, attempt_dir=att_dir, schema=schema)
    res_doc = {
        "wrapped_artifact_keys_b64": base64.b64encode((att_dir / "wrapped_keys.bin").read_bytes()).decode("ascii"),
        "manifest_json_b64": base64.b64encode(bundle.manifest_bytes).decode("ascii"),
        "manifest_signature_b64": bundle.manifest_sig_b64,
        "sealed_members": {
            m: base64.b64encode((att_dir / f"{m}.enc").read_bytes()).decode("ascii")
            for m in ("out.json", "state.json", "telemetry.json", "manifest.json")
        },
    }
    ok_dec = decrypt_sealed_outputs(
        result_doc=res_doc, client_export_priv=exp_priv, job_id="j-t8", tenant_id="t-t8", seq=1,
        prev_manifest_hash=None, image_digest=IMAGE_DIGEST, weights_hash="cc" * 32,
        schema=schema, worker_ed25519_pub_32b=ed_pub,
        expected_input_manifest_sha256="22" * 32, expected_runtime_manifest_sha256="11" * 32,
    )
    assert "telemetry.json" in ok_dec.members
    # Stripping signed optional member telemetry.json MUST fail
    stripped = {**res_doc, "sealed_members": {k: v for k, v in res_doc["sealed_members"].items() if k != "telemetry.json"}}
    with pytest.raises(CryptoProtocolError, match="manifest members"):
        decrypt_sealed_outputs(
            result_doc=stripped, client_export_priv=exp_priv, job_id="j-t8", tenant_id="t-t8", seq=1,
            prev_manifest_hash=None, image_digest=IMAGE_DIGEST, weights_hash="cc" * 32,
            schema=schema, worker_ed25519_pub_32b=ed_pub,
        )
    # Wrong expected_input_manifest_sha256 / expected_runtime_manifest_sha256 MUST fail
    with pytest.raises(CryptoProtocolError, match="input_manifest_sha256"):
        decrypt_sealed_outputs(
            result_doc=res_doc, client_export_priv=exp_priv, job_id="j-t8", tenant_id="t-t8", seq=1,
            prev_manifest_hash=None, image_digest=IMAGE_DIGEST, weights_hash="cc" * 32,
            schema=schema, worker_ed25519_pub_32b=ed_pub, expected_input_manifest_sha256="ff" * 32,
        )
    with pytest.raises(CryptoProtocolError, match="runtime_manifest_sha256"):
        decrypt_sealed_outputs(
            result_doc=res_doc, client_export_priv=exp_priv, job_id="j-t8", tenant_id="t-t8", seq=1,
            prev_manifest_hash=None, image_digest=IMAGE_DIGEST, weights_hash="cc" * 32,
            schema=schema, worker_ed25519_pub_32b=ed_pub, expected_runtime_manifest_sha256="ee" * 32,
        )

    # TEEBatchClient.attest_key_broker enforces min_worker_policy_version
    env_b = _direct_broker_env(tmp_path / "t8c")
    rel_hi_floor = _make_broker_release(env_b.trust, min_worker_policy_version=5)
    with pytest.raises(TEEClientError, match="active_policy_version"):
        _attest(env_b.make_sdk(), env_b.trust, env_b.signed_policy, release=rel_hi_floor)

    # Strict ID validation rejects traversal, leading punctuation, newlines, and >128 chars
    from tee_platform.core.crypto import _require_id

    for bad_id in ("", ".", "..", ".hidden", "-dash", "a/b", "a\\b", "id\n", "a" * 129):
        with pytest.raises(CryptoProtocolError):
            _require_id(bad_id, "id")
    assert _require_id("job-1_a.b:c", "id") == "job-1_a.b:c"


def test_global_fair_queue_floor_burst_unregister_drain_and_proxy(tmp_path: Path) -> None:
    """GlobalFairQueue guarantees fair-share floor, elastic burst, immediate unregister cancel, and wait timeout."""
    import threading
    import time
    from tee_platform.perimeter.vllm import (
        FairQueueTimeoutError,
        FairQueueUnavailableError,
        GlobalFairQueue,
    )

    fq = GlobalFairQueue(max_global_in_flight=4, min_floor=1)
    fq.register("job-a")
    fq.register("job-b")

    # 1) Elastic burst: job-a alone can acquire all 4 slots when job-b is idle.
    entered_a: list[threading.Event] = []
    release_a: list[threading.Event] = []
    threads: list[threading.Thread] = []

    def _hold(jid: str, ent: threading.Event, rel: threading.Event) -> None:
        with fq.slot(jid):
            ent.set()
            rel.wait(timeout=5.0)

    for _ in range(4):
        ent, rel = threading.Event(), threading.Event()
        t = threading.Thread(target=_hold, args=("job-a", ent, rel))
        t.start()
        assert ent.wait(timeout=2.0)
        entered_a.append(ent)
        release_a.append(rel)
        threads.append(t)

    # 2) Queue both an extra job-a waiter AND a job-b waiter while full; releasing 1 slot must wake job-b first!
    woke_order: list[str] = []
    woke_lock = threading.Lock()
    a5_errors: list[Exception] = []
    ent_a5, rel_a5 = threading.Event(), threading.Event()
    ent_b1, rel_b1 = threading.Event(), threading.Event()

    def _wait_and_record(
        jid: str, ent: threading.Event, rel: threading.Event, err_sink: list[Exception] | None = None
    ) -> None:
        try:
            with fq.slot(jid):
                with woke_lock:
                    woke_order.append(jid)
                ent.set()
                rel.wait(timeout=5.0)
        except Exception as exc:
            if err_sink is not None:
                err_sink.append(exc)
            ent.set()

    ta5 = threading.Thread(target=_wait_and_record, args=("job-a", ent_a5, rel_a5, a5_errors))
    tb1 = threading.Thread(target=_wait_and_record, args=("job-b", ent_b1, rel_b1))
    ta5.start()
    time.sleep(0.05)
    tb1.start()
    time.sleep(0.05)

    # Release one job-a holder -> job-b is under floor (0 < 2) so job-b MUST beat queued job-a!
    release_a[0].set()
    assert ent_b1.wait(timeout=2.0)
    assert woke_order == ["job-b"]

    # 3) Unregister job-a while it still has in-flight + queued waiter -> queued waiter MUST cancel immediately
    #    with FairQueueUnavailableError instead of dispatching upstream; in-flight holders drain cleanly.
    fq.unregister("job-a")
    assert ent_a5.wait(timeout=2.0)
    assert len(a5_errors) == 1 and isinstance(a5_errors[0], FairQueueUnavailableError)
    assert woke_order == ["job-b"]  # job-a waiter never acquired slot after unregister

    # Late slot() call for unregistered job-a is rejected fail-closed.
    with pytest.raises(FairQueueUnavailableError, match="fair_queue_job_unregistered"):
        with fq.slot("job-a"):
            pass

    for rel in release_a[1:]:
        rel.set()
    rel_b1.set()
    for t in (*threads, ta5, tb1):
        t.join(timeout=3.0)
        assert not t.is_alive()
    fq.unregister("job-b")
    assert fq._total_in_flight == 0
    assert fq._in_flight == {}
    assert fq._waiters == {}

    # 4) Bounded wait timeout raises FairQueueTimeoutError and leaves counters clean.
    fq_to = GlobalFairQueue(max_global_in_flight=1, min_floor=1)
    fq_to.register("hold")
    fq_to.register("waiter")
    ent_h, rel_h = threading.Event(), threading.Event()
    th = threading.Thread(target=lambda: _hold_custom(fq_to, "hold", ent_h, rel_h))

    def _hold_custom(q: GlobalFairQueue, jid: str, ent: threading.Event, rel: threading.Event) -> None:
        with q.slot(jid):
            ent.set()
            rel.wait(timeout=5.0)

    th.start()
    assert ent_h.wait(timeout=2.0)
    with pytest.raises(FairQueueTimeoutError, match="fair_queue_wait_expired"):
        with fq_to.slot("waiter", timeout_seconds=0.05):
            pass
    rel_h.set()
    th.join(timeout=2.0)
    assert fq_to._total_in_flight == 0
    assert not fq_to._waiters.get("waiter")

    # 5) Proxy integration with shared GlobalFairQueue (including 503 when unregistered)
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 10, "completion_tokens": 2}},
            )
        return httpx.Response(200, json={"data": []})

    tp = httpx.MockTransport(handler)
    shared_fq = GlobalFairQueue(max_global_in_flight=4, min_floor=2)
    p1 = JobScopedVLLMProxy(job_id="p1", socket_path=tmp_path / "p1.sock", upstream_transport=tp, global_fair_queue=shared_fq)
    p2 = JobScopedVLLMProxy(job_id="p2", socket_path=tmp_path / "p2.sock", upstream_transport=tp, global_fair_queue=shared_fq)
    p1.start()
    p2.start()
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(p1.socket_path)), base_url="http://localhost") as c1:
            assert c1.post("/v1/chat/completions", json={"model": "x"}).status_code == 200
            shared_fq.unregister("p1")
            r_unreg = c1.post("/v1/chat/completions", json={"model": "x"})
            assert r_unreg.status_code == 503
            assert r_unreg.json() == {"error": "fair_queue_unavailable"}
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(p2.socket_path)), base_url="http://localhost") as c2:
            assert c2.post("/v1/chat/completions", json={"model": "x"}).status_code == 200
    finally:
        p1.close()
        p2.close()
    assert shared_fq._in_flight == {}


def test_shared_gpu_isolation_hardening_proxy_fairqueue_and_phase2(tmp_path: Path) -> None:
    """Verify proxy GET error isolation, fair-queue unregister race, and multi-tenant subprocess guard."""
    from tee_platform.core.contracts import ArtifactSchema, WorkloadPlugin
    from tee_platform.perimeter.supervisor import BatchSupervisorError, _write_batch_state, run_batch_phase2
    from tee_platform.perimeter.vllm import FairQueueUnavailableError, GlobalFairQueue, JobScopedVLLMProxy

    # 1) GET /v1/models upstream error returns 502 cleanly and increments proxy_upstream_errors.
    def _failing_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            raise httpx.ConnectError("vllm down", request=request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    proxy = JobScopedVLLMProxy(
        job_id="j-iso",
        socket_path=tmp_path / "iso.sock",
        upstream_transport=httpx.MockTransport(_failing_handler),
        max_total_requests=2,
    )
    proxy.start()
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(proxy.socket_path)), base_url="http://localhost") as c:
            r_models = c.get("/v1/models")
            assert r_models.status_code == 502
            assert r_models.json()["error"] == "upstream_vllm_error"
            assert c.post("/v1/chat/completions", json={"model": "m"}).status_code == 200
            assert c.post("/v1/chat/completions", json={"model": "m"}).status_code == 200
            assert c.post("/v1/chat/completions", json={"model": "m"}).status_code == 429
        snap = proxy.usage_snapshot()
        assert snap["proxy_upstream_errors"] == 1
        assert snap["proxy_429_errors"] == 1
    finally:
        proxy.close()

    # 2) GlobalFairQueue rejects a waiter that was dispatched right before unregister().
    import threading
    import time

    fq = GlobalFairQueue(max_global_in_flight=1, min_floor=1)
    fq.register("hold")
    fq.register("victim")
    hold_entered, hold_release = threading.Event(), threading.Event()
    victim_started, victim_done = threading.Event(), threading.Event()
    victim_err: list[BaseException] = []

    def _hold() -> None:
        with fq.slot("hold"):
            hold_entered.set()
            hold_release.wait(timeout=3.0)

    def _wait_victim() -> None:
        victim_started.set()
        try:
            with fq.slot("victim"):
                pass
        except BaseException as exc:  # noqa: BLE001
            victim_err.append(exc)
        finally:
            victim_done.set()

    th = threading.Thread(target=_hold)
    tv = threading.Thread(target=_wait_victim)
    th.start()
    assert hold_entered.wait(timeout=2.0)
    tv.start()
    assert victim_started.wait(timeout=2.0)
    # Wait until victim waiter is queued, simulate _dispatch_locked() popping ev right before unregister().
    popped_ev: threading.Event | None = None
    for _ in range(50):
        with fq._lock:
            if fq._waiters.get("victim"):
                popped_ev = fq._waiters["victim"].popleft()
                fq._total_in_flight += 1
                fq._in_flight["victim"] = fq._in_flight.get("victim", 0) + 1
                break
        time.sleep(0.01)
    assert popped_ev is not None
    fq.unregister("victim")
    popped_ev.set()
    hold_release.set()
    th.join(timeout=2.0)
    tv.join(timeout=2.0)
    assert victim_done.is_set()
    assert len(victim_err) == 1 and isinstance(victim_err[0], FairQueueUnavailableError)
    assert fq._total_in_flight == 0

    # 3) Multi-tenant Phase 2 fails closed if an explicit plugin disables subprocess isolation with real vLLM UDS.
    from tee_platform.core.contracts import ModelSpec

    class _DummyModel:
        model_family = "dummy"
        served_model_name = "dummy"
        weights_hash = None

        def launch_spec(self, weights_dir, *, uds_path, loopback_host=None, loopback_port=8000, enable_prefix_caching=True, max_num_seqs=64):
            raise AssertionError("should not launch")

        def smoke_model_names(self, weights_dir):
            return ("dummy",)

        def build_chat_body(self, request, *, max_tokens_override=None):
            return {}

        def post_process_response(self, request, response, *, transport_post):
            return response

    class _DummyPlugin:
        name = "dummy"
        artifact_schema = ArtifactSchema(required_members=("graph.db",), optional_members=("telemetry.json",))

        def run_job(self, ctx):
            return ctx.out_dir

    assert isinstance(_DummyModel(), ModelSpec)
    assert isinstance(_DummyPlugin(), WorkloadPlugin)
    w_dir = tmp_path / "w"
    w_dir.mkdir()
    batch_dir = tmp_path / "mt_fail"
    batch_dir.mkdir()
    _write_batch_state(batch_dir, {"batch_id": "b1", "jobs": [{"job_id": "j1"}, {"job_id": "j2"}]})
    saved_umask = os.umask(0o022)
    os.umask(saved_umask)
    try:
        with pytest.raises(BatchSupervisorError, match="unjailed_phase2_removed_use_jailed_runner"):
            run_batch_phase2(
                batch_root_dir=batch_dir,
                model_spec=_DummyModel(),
                workload_plugin=_DummyPlugin(),
                weights_dir=w_dir,
            )
    finally:
        os.umask(saved_umask)


def test_supervisor_cli_is_batch_only_and_hardening_has_no_env_bypass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify the CLI takes batch flags only, harden_process has no env bypass, smoke is strict, and proxy closes retired clients."""
    import inspect

    from tee_platform.core.hardening import ProcessHardeningError, harden_process
    from tee_platform.perimeter import supervisor as psup
    from tee_platform.perimeter.vllm import (
        VLLMRuntimeError,
        build_vllm_env,
        run_vllm_structured_smoke,
    )

    # 1. The unjailed per-job CLI path and its helpers are gone: the parser knows the batch flags and no other.
    assert not hasattr(psup, "_run_job_subprocess")
    assert not hasattr(psup, "_extract_child_main")
    with pytest.raises(SystemExit) as exc_info:
        psup.main(["--help"])
    assert exc_info.value.code == 0
    assert set(re.findall(r"--[a-z][a-z-]*", capsys.readouterr().out)) == {
        "--help", "--batch-id", "--scheduler-url", "--phase", "--single-tenant-only",
        "--no-fail-closed-hardening", "--seed-out-fd", "--seed-in-fd",
    }

    # 2. harden_process fails closed on Linux, reads no env var that could switch that off, and returns False on non-Linux.
    class _FailingLibc:
        def prctl(self, *_args: object) -> int:
            return -1

    source = inspect.getsource(harden_process)
    assert "environ" not in source and "getenv" not in source
    with pytest.raises(ProcessHardeningError):
        harden_process(fail_closed=True, platform="linux", libc=_FailingLibc())
    assert harden_process(fail_closed=True, platform="darwin", libc=_FailingLibc()) is False

    # 3. build_vllm_env strips THREADLINE_* vars.
    cleaned = build_vllm_env({"PATH": "/usr/bin", "THREADLINE_TEST_A": "a", "THREADLINE_TEST_B": "b"})
    assert "THREADLINE_TEST_A" not in cleaned
    assert "THREADLINE_TEST_B" not in cleaned

    # 4. run_vllm_structured_smoke enforces exact {"ok": bool} shape.
    model = _StubModelSpec()
    for bad_content in ('{"ok": "yes"}', '{"ok": true, "extra": 1}', '{"other": true}'):
        bad_transport = httpx.MockTransport(
            lambda req, c=bad_content: httpx.Response(200, json={"data": [{"id": model.served_model_name}]})
            if req.url.path == "/v1/models"
            else httpx.Response(200, json={"choices": [{"message": {"content": c}}]})
        )
        with pytest.raises(VLLMRuntimeError):
            run_vllm_structured_smoke(model, tmp_path, http_transport=bad_transport)

    # 5. JobScopedVLLMProxy.close() closes retired upstream clients as well as the current one.
    closed_ids: list[int] = []

    class _TrackClient:
        def __init__(self, cid: int) -> None:
            self.cid = cid

        def close(self) -> None:
            closed_ids.append(self.cid)

    proxy = JobScopedVLLMProxy(
        job_id="j-ret",
        socket_path=tmp_path / "ret.sock",
        upstream_transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})),
    )
    proxy._retired.extend([_TrackClient(1), _TrackClient(2)])  # type: ignore[list-item]
    proxy.close()
    assert closed_ids == [1, 2]
    assert proxy._retired == []


@pytest.mark.parametrize("failure", ["undelivered", "malformed", "expired"])
def test_unresolved_park_requires_explicit_discard(failure: str) -> None:
    from tee_platform.tools.client import SubmittedJobHandle, TEEParkUnresolved

    calls = 0
    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if failure == "undelivered" or (failure == "expired" and calls == 1):
            raise httpx.ConnectError("synthetic connection failure", request=request)
        if failure == "expired":
            return httpx.Response(409, json={"detail": "park_request_conflict"})
        return httpx.Response(200, json={"park_ack": {"ack": {}, "signature_b64": "bad"}})

    sdk = TEEBatchClient("https://sched.local", scheduler_transport=httpx.MockTransport(respond))
    handle = SubmittedJobHandle(job_id="job-1", tenant_id=sdk.tenant_id, seq=1,
                                prev_manifest_hash=None, input_manifest_sha256="a" * 64,
                                grant_id="grant-1", export_priv=None, export_pub=b"",
                                broker_ed25519_pub=b"x" * 32)
    key = b"synthetic request"
    sdk._pending_parks[key] = ({}, handle, (), "synthetic-token")
    with pytest.raises(TEEParkUnresolved) as failure_info:
        sdk._finish_pending_park(key)
    assert failure_info.value.recovery_token == "synthetic-token"
    assert key in sdk._pending_parks
    with pytest.raises(TEEClientError, match="unknown recovery token"):
        sdk.discard_pending_park("wrong-token")
    sdk.discard_pending_park(failure_info.value.recovery_token)
    assert key not in sdk._pending_parks
