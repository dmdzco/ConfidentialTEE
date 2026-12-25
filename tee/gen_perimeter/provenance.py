"""Self-contained TEE H100 CC graph provenance stamping.

Implements canonical Schema v2 hashing (``canon_v=1``) and Ed25519 ``tl_gv1``
attestation token stamping with zero external server/pipeline dependencies so
the confidential worker keeps its minimal TCB. Covered by
``test_decryptor_and_sealer.py``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import sqlite3
import struct
import time
import urllib.parse
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOKEN_PREFIX = "tl_gv1"
SIGN_CONTEXT = b"tl-graph-attest-v1\x00"
CANON_DOMAIN = b"tl-canon-graph-v1\x00"
MANIFEST_PROVENANCE_ROW_ID = 2
MAX_TOKEN_BYTES = 16_384

# Frozen Canonical Schema v1 — allowlisted Schema v2 tables and columns for `canon_v=1`.
CANON_V1_SCHEMA: dict[str, tuple[str, ...]] = {
    "central_compact_kg": (
        "algorithm_version", "ego_entity_id", "entity_limit", "generated_at",
        "graph_json", "schema_version", "singleton_id", "source_signature",
    ),
    "claims": (
        "claim_state", "derivation", "id", "object_entity_id", "observed_at",
        "predicate", "qualifier", "subject_entity_id", "transition", "valid_from",
    ),
    "conflict_log": (
        "claim_ids", "created_at", "entities", "explanation", "id",
        "kind", "resolution", "severity", "status",
    ),
    "edges_with_status": (
        "anchor_doy", "anchor_month", "anchor_year", "date_precision", "derivation",
        "ended_at", "event_date", "evidence_messages", "first_seen", "inferred_first",
        "inferred_last", "inferred_months", "is_episodic", "is_stale_plan", "last_seen",
        "model_agreement", "months_seen", "object_entity_id", "object_name", "predicate",
        "qualifier", "qualifier_inverse", "raw_claim_count", "seen_count", "stage_timeline",
        "started_at", "status", "status_changed_at", "status_reason", "subject_entity_id",
        "subject_name", "work_item_count",
    ),
    "entities": (
        "created_at", "derivation_context", "id", "identity_kind", "is_global",
        "note", "origin_thread_id", "preferred_name", "status", "type",
    ),
    "entity_attributes": (
        "entity_id", "expires_after_days", "id", "kind", "observed_ym", "status", "value",
    ),
    "entity_bios": (
        "entity_id", "generated_at_ym", "long_description", "milestones_json",
    ),
    "entity_embeddings": (
        "entity_id", "model", "vector",
    ),
    "entity_metrics": (
        "active_1on1_months", "active_1on1_years", "active_mutual_count", "closeness_score",
        "dormant_months", "ego_seen_count", "entity_id", "entity_type", "first_1on1_ym",
        "friend_pr_pct", "is_global", "last_1on1_ym", "last_direct_ym", "last_orbit_ym",
        "last_shared_event_date", "mutual_friend_count", "pagerank", "reconnect_score",
        "shared_event_count", "span_1on1_months", "tenure_factor", "trip_closeness_score",
    ),
    "entity_names": (
        "entity_id", "kind", "name", "normalized", "scope_thread_id",
    ),
    "entity_resolution": (
        "canonical_id", "created_at", "decided_by", "provisional_id", "reason",
    ),
    "episode_participants": (
        "episode_id", "pagerank_pct", "person_entity_id", "person_name", "role_to_ego",
    ),
    "episode_places": (
        "canonical_city", "episode_id", "place_entity_id", "place_name",
    ),
    "episodes": (
        "away_from_home", "cast_pr_sum", "date_precision", "day_of_year", "episode_id",
        "event_kind", "ex_dominated", "merged_node_count", "month", "owner_attended",
        "participant_count", "primary_place_id", "primary_place_name", "quarter",
        "snippet", "source_event_ids", "start_date", "status", "title",
        "total_mentions", "valence", "vividness_score", "year",
    ),
    "graph_manifest": (
        "id", "manifest_json",
    ),
    "life_milestones": (
        "kind", "milestone_id", "month", "period", "snippet", "source_summary_id",
        "title", "valence", "year",
    ),
    "owner_corrections": (
        "applied", "at", "digest", "id", "op", "target_entity_id",
    ),
    "person_cards": (
        "active_mutuals_json", "allergies_json", "birthday_label", "birthday_mmdd",
        "compact_card_md", "current_city", "current_partner", "current_partner_status",
        "current_school", "current_work", "diet_json", "ego_rel_roles", "entity_id",
        "facets_json", "family_qualifier", "has_active_romantic",
        "has_ended_romantic_with_ego", "identity_kind", "is_coworker", "is_family",
        "is_friend", "is_global", "is_unresolved_handle", "lately_as_of_ym",
        "lately_text", "preferred_name", "short_bio", "top_interests_json",
    ),
    "person_peer_affinity": (
        "direct_tie", "person_a_id", "person_b_id", "shared_address", "shared_events_json",
        "shared_groups_json", "shared_orgs_json", "top_reason", "weight",
    ),
    "person_places": (
        "canonical_city_id", "display_place", "first_seen", "last_seen", "metro_id",
        "moved_to_city", "person_id", "recovery_basis", "role", "visit_count",
    ),
    "place_aliases": (
        "alias_norm", "match_kind", "metro_id", "place_id",
    ),
    "places_geo": (
        "canonical_city_id", "canonical_city_name", "display_name", "granularity",
        "is_parent_region", "metro_id", "metro_name", "parent_place_id", "place_id",
        "preferred_name", "resolution_source",
    ),
    "rel_summaries": (
        "created_at", "id", "month", "object_entity_id", "period",
        "source", "subject_entity_id", "summary", "thread_id", "year",
    ),
    "relationship_transitions": (
        "date_basis", "derivation", "effective_date", "facet", "id",
        "object_entity_id", "predicate", "state", "subject_entity_id", "transition",
    ),
}

_CANON_V1_TABLES_ORDERED: tuple[str, ...] = tuple(sorted(CANON_V1_SCHEMA))


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _canon_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _encode_typed_cell(cell_type_b: bytes, value: Any) -> bytes:
    cell_type = cell_type_b.decode("ascii") if isinstance(cell_type_b, bytes) else str(cell_type_b)
    if cell_type == "null":
        return b"\x00"
    if cell_type == "integer":
        return b"\x01" + struct.pack(">q", int(value))
    if cell_type == "real":
        f = float(value)
        if math.isnan(f):
            raise ValueError("NaN value forbidden in canonical graph digest")
        if f == 0.0:
            f = 0.0
        return b"\x02" + struct.pack(">d", f)
    if cell_type == "text":
        raw = value if isinstance(value, bytes) else str(value).encode("utf-8")
        return b"\x03" + struct.pack(">I", len(raw)) + raw
    if cell_type == "blob":
        raw = bytes(value)
        return b"\x04" + struct.pack(">I", len(raw)) + raw
    raise ValueError(f"unsupported SQLite storage class: {cell_type!r}")


def canonical_digest_serving_tables(db_path: Path) -> str:
    """Compute `canon_v=1` SHA-256 over the allowlisted serving tables of a Schema v2 `graph.db`.

    Ignores FTS5 virtual/shadow tables (`entity_search*`, `episode_search*`) and non-allowlisted
    columns so the digest stays stable across serving exports.
    """
    resolved = Path(db_path).resolve()
    uri = "file:" + urllib.parse.quote(str(resolved)) + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA cell_size_check = ON")
        present_tables = {
            str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        table_cols: dict[str, list[str]] = {}
        for table in _CANON_V1_TABLES_ORDERED:
            if table in present_tables:
                table_cols[table] = [str(r[1]) for r in conn.execute(f'PRAGMA table_info("{table}")').fetchall()]

        conn.text_factory = bytes
        overall = hashlib.sha256(CANON_DOMAIN)
        for table in _CANON_V1_TABLES_ORDERED:
            if table not in table_cols:
                continue
            actual_map = {(c.lower() if c.isascii() else c): c for c in table_cols[table]}
            cols = tuple(c for c in CANON_V1_SCHEMA[table] if c in actual_map)
            if not cols:
                continue
            if table == "graph_manifest":
                id_rows = conn.execute("SELECT typeof(id), id FROM graph_manifest").fetchall()
                seen_ids: list[int] = []
                for id_type, id_val in id_rows:
                    if id_type in (b"integer", "integer") and id_val in (1, 2):
                        seen_ids.append(int(id_val))
                    else:
                        raise ValueError("graph_manifest contains unexpected row ids outside {1, 2}")
                if len(seen_ids) != len(set(seen_ids)):
                    raise ValueError("graph_manifest contains duplicate row ids")
            select_exprs = ", ".join(f'typeof("{actual_map[c]}"), "{actual_map[c]}"' for c in cols)
            where_clause = " WHERE id = 1" if table == "graph_manifest" else ""
            cursor = conn.execute(f'SELECT {select_exprs} FROM "{table}"{where_clause}')
            row_hashes: list[bytes] = []
            for row in cursor:
                rh = hashlib.sha256(b"\x00")
                for i in range(len(cols)):
                    rh.update(_encode_typed_cell(row[2 * i], row[2 * i + 1]))
                row_hashes.append(rh.digest())
            if table == "graph_manifest" and not row_hashes:
                continue
            row_hashes.sort()
            rows_digest = hashlib.sha256()
            for digest_bytes in row_hashes:
                rows_digest.update(digest_bytes)
            t_hash = hashlib.sha256(b"\x01")
            t_name_b = table.encode("utf-8")
            cols_b = ",".join(cols).encode("utf-8")
            t_hash.update(struct.pack(">I", len(t_name_b)) + t_name_b)
            t_hash.update(struct.pack(">I", len(cols_b)) + cols_b)
            t_hash.update(struct.pack(">Q", len(row_hashes)))
            t_hash.update(rows_digest.digest())
            overall.update(t_hash.digest())
        return overall.hexdigest()


def stamp_tee_graph_db(
    db_path: Path,
    *,
    eph_signing_key: Ed25519PrivateKey,
    client_export_pubkey_raw: bytes,
    job_id: str,
    attestation_jwt: str,
    client_nonce_raw: bytes,
    runtime_manifest_hash: str,
    issued_at: int | None = None,
) -> str:
    """Compute canonical digest, sign `tl_gv1` TEE attestation token, and embed in `graph_manifest` row `id=2`."""
    if len(client_export_pubkey_raw) != 32 or len(client_nonce_raw) != 32:
        raise ValueError("client_export_pubkey and client_nonce must be 32 raw bytes")
    digest = canonical_digest_serving_tables(db_path)
    eph_pub_raw = eph_signing_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    eph_kid = hashlib.sha256(eph_pub_raw).hexdigest()[:16]
    subject = "devkey:" + hashlib.sha256(client_export_pubkey_raw).hexdigest()
    ts = int(time.time()) if issued_at is None else int(issued_at)

    statement_obj = {
        "v": 1,
        "canon_v": 1,
        "artifact": "graph.db",
        "digest": digest,
        "subject": subject,
        "generator": "tee-h100",
        "job_id": job_id,
        "stamp_id": secrets.token_hex(16),
        "issued_at": ts,
        "leaf_key_id": eph_kid,
    }
    statement_bytes = _canon_json(statement_obj)
    sig = eph_signing_key.sign(SIGN_CONTEXT + statement_bytes)
    evidence_bytes = _canon_json({
        "kind": "tee_attestation",
        "eph_pub_b64": _b64u(eph_pub_raw),
        "attestation_jwt": attestation_jwt,
        "client_nonce_b64": _b64u(client_nonce_raw),
        "runtime_manifest_hash": runtime_manifest_hash,
        "client_export_pubkey_b64": _b64u(client_export_pubkey_raw),
    })
    token = f"{TOKEN_PREFIX}.{_b64u(statement_bytes)}.{_b64u(sig)}.{_b64u(evidence_bytes)}"
    if len(token.encode("ascii")) > MAX_TOKEN_BYTES:
        raise ValueError("generated TEE provenance token exceeds 16 KiB cap")

    payload = _canon_json({"v": 1, "verification_code": token}).decode("utf-8")
    with closing(sqlite3.connect(str(Path(db_path)))) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS graph_manifest(id INTEGER PRIMARY KEY, manifest_json TEXT)")
        conn.execute(
            "INSERT OR REPLACE INTO graph_manifest(id, manifest_json) VALUES (?, ?)",
            (MANIFEST_PROVENANCE_ROW_ID, payload),
        )
        conn.commit()
    return token
