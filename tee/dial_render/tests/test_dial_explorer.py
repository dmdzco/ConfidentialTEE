"""The "Decade as a Dial" explorer (`tee/dial_render/dial_pkg/dial_explorer.py` + `dial_explorer_ui.py`) on invented Schema v2 databases only: no network, no model,
no real person, no real message.

Invented personas, chiefly an international short-span one (Sora Takahashi, Osaka / Tokyo / Kyoto, an accented contact, 2023-01..2024-12 = 24 months), a
multi-year one (Imani Okafor, 2019-06..2024-05 = 60 months) and one for the cards of places and groups (Mara Quinn, 2022-01..2024-12 = 36 months), plus
small one-off databases built inside single tests. They show that the dial's span, chapters and years come from the database, that the page is
a private offline document whatever the data holds, that nothing hidden or romantic leaks, and that any optional table may be missing.
"""
from __future__ import annotations

from contextlib import closing
import json
import os
import pathlib
import re
import shutil
import sqlite3
import stat
import subprocess

import sys
import pytest

_DIAL_RENDER_ROOT = str(pathlib.Path(__file__).resolve().parents[1])
_TESTS_ROOT = str(pathlib.Path(__file__).resolve().parent)
for _p in (_DIAL_RENDER_ROOT, _TESTS_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dial_pkg import dial_explorer as DE, dial_explorer_ui as UI
from offline_html import dial_marker, network_loads, script_count

SCHEMA_V2_TABLES_SQL = """
CREATE TABLE entity_metrics (
    entity_id               TEXT PRIMARY KEY REFERENCES entities(id),
    entity_type             TEXT NOT NULL,
    is_global               INTEGER NOT NULL DEFAULT 1,
    pagerank                REAL NOT NULL DEFAULT 0.0,
    friend_pr_pct           INTEGER,
    ego_seen_count          INTEGER NOT NULL DEFAULT 0,
    first_1on1_ym           TEXT,
    last_1on1_ym            TEXT,
    active_1on1_months      INTEGER NOT NULL DEFAULT 0,
    active_1on1_years       INTEGER NOT NULL DEFAULT 0,
    span_1on1_months        INTEGER NOT NULL DEFAULT 0,
    last_shared_event_date  TEXT,
    last_direct_ym          TEXT,
    last_orbit_ym           TEXT,
    shared_event_count      INTEGER NOT NULL DEFAULT 0,
    mutual_friend_count     INTEGER NOT NULL DEFAULT 0,
    active_mutual_count     INTEGER NOT NULL DEFAULT 0,
    tenure_factor           REAL NOT NULL DEFAULT 0.25,
    closeness_score         REAL NOT NULL DEFAULT 0.0,
    dormant_months          INTEGER,
    reconnect_score         REAL NOT NULL DEFAULT 0.0
);
CREATE TABLE person_cards (
    entity_id                   TEXT PRIMARY KEY REFERENCES entities(id),
    preferred_name              TEXT NOT NULL,
    identity_kind               TEXT NOT NULL DEFAULT 'local',
    is_global                   INTEGER NOT NULL DEFAULT 1,
    ego_rel_roles               TEXT NOT NULL DEFAULT '',
    is_friend                   INTEGER NOT NULL DEFAULT 0,
    is_family                   INTEGER NOT NULL DEFAULT 0,
    family_qualifier            TEXT,
    is_coworker                 INTEGER NOT NULL DEFAULT 0,
    has_active_romantic         INTEGER NOT NULL DEFAULT 0,
    has_ended_romantic_with_ego INTEGER NOT NULL DEFAULT 0,
    is_unresolved_handle        INTEGER NOT NULL DEFAULT 0,
    current_city                TEXT,
    current_work                TEXT,
    current_school              TEXT,
    current_partner             TEXT,
    current_partner_status      TEXT,
    top_interests_json          TEXT,
    active_mutuals_json         TEXT,
    birthday_mmdd               TEXT,
    birthday_label              TEXT,
    allergies_json              TEXT,
    diet_json                   TEXT,
    short_bio                   TEXT,
    lately_text                 TEXT,
    lately_as_of_ym             TEXT,
    compact_card_md             TEXT NOT NULL,
    facets_json                 TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE entity_bios (
    entity_id               TEXT PRIMARY KEY REFERENCES entities(id),
    long_description        TEXT NOT NULL,
    generated_at_ym         TEXT,
    milestones_json         TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE entity_attributes (
    id                      TEXT PRIMARY KEY,
    entity_id               TEXT NOT NULL REFERENCES entities(id),
    kind                    TEXT NOT NULL,
    value                   TEXT NOT NULL,
    observed_ym             TEXT,
    expires_after_days      INTEGER,
    status                  TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE places_geo (
    place_id                TEXT PRIMARY KEY REFERENCES entities(id),
    preferred_name          TEXT NOT NULL,
    granularity             TEXT NOT NULL CHECK (granularity IN (
                                'address','venue','neighborhood','city','metro','state','country','region','unknown'
                            )),
    parent_place_id         TEXT REFERENCES entities(id),
    canonical_city_id       TEXT REFERENCES entities(id),
    canonical_city_name     TEXT,
    metro_id                TEXT REFERENCES entities(id),
    metro_name              TEXT,
    display_name            TEXT NOT NULL,
    is_parent_region        INTEGER NOT NULL DEFAULT 0,
    resolution_source       TEXT NOT NULL
);
CREATE TABLE place_aliases (
    alias_norm              TEXT NOT NULL,
    place_id                TEXT NOT NULL REFERENCES entities(id),
    metro_id                TEXT NOT NULL REFERENCES entities(id),
    match_kind              TEXT NOT NULL,
    PRIMARY KEY (alias_norm, place_id)
);
CREATE TABLE person_peer_affinity (
    person_a_id             TEXT NOT NULL REFERENCES entities(id),
    person_b_id             TEXT NOT NULL REFERENCES entities(id),
    weight                  REAL NOT NULL,
    direct_tie              TEXT,
    shared_address          INTEGER NOT NULL DEFAULT 0,
    shared_groups_json      TEXT,
    shared_orgs_json        TEXT,
    shared_events_json      TEXT,
    top_reason              TEXT NOT NULL,
    PRIMARY KEY (person_a_id, person_b_id)
);
CREATE TABLE episodes (
    episode_id              TEXT PRIMARY KEY,
    title                   TEXT NOT NULL,
    owner_attended          INTEGER NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('confirmed','planned','stale_plan')),
    event_kind              TEXT NOT NULL,
    valence                 TEXT NOT NULL CHECK (valence IN ('positive','neutral','negative')),
    ex_dominated            INTEGER NOT NULL DEFAULT 0,
    start_date              TEXT,
    year                    INTEGER,
    month                   INTEGER,
    day_of_year             INTEGER,
    quarter                 INTEGER,
    date_precision          TEXT NOT NULL CHECK (date_precision IN ('day','month','unknown')),
    primary_place_id        TEXT REFERENCES entities(id),
    primary_place_name      TEXT,
    away_from_home          INTEGER NOT NULL DEFAULT 0,
    participant_count       INTEGER NOT NULL DEFAULT 0,
    cast_pr_sum             REAL NOT NULL DEFAULT 0.0,
    total_mentions          INTEGER NOT NULL DEFAULT 1,
    snippet                 TEXT,
    source_event_ids        TEXT NOT NULL
);
CREATE TABLE episode_participants (
    episode_id              TEXT NOT NULL REFERENCES episodes(episode_id),
    person_entity_id        TEXT NOT NULL REFERENCES entities(id),
    person_name             TEXT NOT NULL,
    role_to_ego             TEXT,
    pagerank_pct            REAL NOT NULL DEFAULT 0.0,
    PRIMARY KEY (episode_id, person_entity_id)
);
CREATE TABLE episode_places (
    episode_id              TEXT NOT NULL REFERENCES episodes(episode_id),
    place_entity_id         TEXT NOT NULL REFERENCES entities(id),
    place_name              TEXT NOT NULL,
    canonical_city          TEXT,
    PRIMARY KEY (episode_id, place_entity_id)
);
CREATE TABLE life_milestones (
    milestone_id            TEXT PRIMARY KEY,
    year                    INTEGER NOT NULL,
    month                   INTEGER NOT NULL,
    period                  TEXT NOT NULL,
    kind                    TEXT NOT NULL,
    title                   TEXT NOT NULL,
    valence                 TEXT NOT NULL CHECK (valence IN ('positive','neutral','negative')),
    snippet                 TEXT NOT NULL,
    source_summary_id       TEXT REFERENCES rel_summaries(id)
);
"""

CORE_DDL = """
CREATE TABLE entities (id TEXT PRIMARY KEY, type TEXT NOT NULL, preferred_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'named',
                       identity_kind TEXT NOT NULL DEFAULT 'local', is_global INTEGER NOT NULL DEFAULT 1, note TEXT);
CREATE TABLE entity_names (entity_id TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE edges_with_status (subject_entity_id TEXT, subject_name TEXT, predicate TEXT, qualifier TEXT, qualifier_inverse TEXT,
                                object_entity_id TEXT, object_name TEXT, event_date TEXT, first_seen TEXT, last_seen TEXT,
                                seen_count INTEGER DEFAULT 1, status TEXT DEFAULT 'active', started_at TEXT, ended_at TEXT, is_stale_plan INTEGER DEFAULT 0,
                                months_seen INTEGER, evidence_messages INTEGER);
CREATE TABLE rel_summaries (id TEXT PRIMARY KEY, subject_entity_id TEXT, object_entity_id TEXT, period TEXT, source TEXT, summary TEXT);
"""
OPTIONAL_TABLES = ["entity_metrics", "places_geo", "place_aliases", "life_milestones", "episodes", "episode_participants", "rel_summaries", "person_cards",
                   "entity_bios", "person_peer_affinity", "entity_attributes", "entity_names"]
PHONE = "+81 90 1234 5678"
EMAIL = "sora.t@example.test"
STREET = "123 Oak Street"
HIDDEN_PERSON, HIDDEN_FIRST = "Harriet Lindqvist", "Harriet"
HIDDEN_ORG = "Quiet Harbor Clinic"
EX_PARTNER, EX_FIRST = "Daichi Nakamura", "Daichi"
HOSTILE = ['</script><script src="http://evil.example/x.js"></script>', "<img src=http://evil.example/p.png>", "<!--<script>",
           '"><link rel=stylesheet href=//evil.example/s.css>', "url(http://evil.example/u) @import 'http://evil.example/i.css'",
           "__DATA__ __TITLE__ __CSS__ __JS__ </style><style>body{background:url(//evil.example/b)}</style>"]


# ----------------------------------------------------------------------------- invented databases
class Fx:
    """Rows for a Schema v2 database, the canonical v2 tables plus the four core ones."""

    def __init__(self, path: pathlib.Path):
        self.path = path
        self.c = sqlite3.connect(str(path))
        self.c.executescript(CORE_DDL)
        self.c.executescript(SCHEMA_V2_TABLES_SQL)
        self.n = 0

    def ent(self, eid, etype, name, *, identity="contact", status="named", note=""):
        self.c.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES (?,?,?,?,?,1,?)", (eid, etype, name, status, identity, note))
        self.c.execute("INSERT INTO entity_names (entity_id, name) VALUES (?,?)", (eid, name))

    def alias(self, eid, name):
        self.c.execute("INSERT INTO entity_names (entity_id, name) VALUES (?,?)", (eid, name))

    def edge(self, s, sname, pred, o, oname, first, last, *, status="active", started=None, ended=None, cnt=4, qual=None,
             months_seen=None, evidence_messages=None):
        self.c.execute(
            "INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, qualifier, object_entity_id, object_name, first_seen, last_seen, seen_count, status, started_at, ended_at, months_seen, evidence_messages)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (s, sname, pred, qual, o, oname, first, last, cnt, status, started, ended, months_seen, evidence_messages))

    def summ(self, subj, obj, period, source, text):
        self.n += 1
        self.c.execute("INSERT INTO rel_summaries (id, subject_entity_id, object_entity_id, period, source, summary) VALUES (?,?,?,?,?,?)", (f"s{self.n}", subj, obj, period, source, text))

    def geo(self, pid, name, gran, *, parent=None, city=None, metro=None, display=None, region=0):
        metro = metro or pid
        self.c.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source)"
                       " VALUES (?,?,?,?,?,?,?,?,?,?,?)", (pid, name, gran, parent, city or pid, name if not city else None, metro, None, display or name, region, "test"))
        self.c.execute("UPDATE places_geo SET metro_name = (SELECT preferred_name FROM places_geo g WHERE g.place_id = ?), canonical_city_name = (SELECT preferred_name FROM places_geo g WHERE g.place_id = ?) WHERE place_id = ?", (metro, city or pid, pid))

    def metric(self, eid, pr, close, months, reconnect=0.0):
        self.c.execute("INSERT INTO entity_metrics (entity_id, entity_type, pagerank, closeness_score, active_1on1_months, reconnect_score) VALUES (?,?,?,?,?,?)", (eid, "PERSON", pr, close, months, reconnect))

    def card(self, eid, name, *, friend=0, family=0, cow=0, city=None, work=None, school=None, bio=None, interests=None, ended=0):
        self.c.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, has_ended_romantic_with_ego, current_city, current_work, current_school, short_bio, top_interests_json, compact_card_md)"
                       " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (eid, name, friend, family, cow, ended, city, work, school, bio, json.dumps(interests or []), ""))

    def bio(self, eid, text, milestones=()):
        self.c.execute("INSERT INTO entity_bios (entity_id, long_description, milestones_json) VALUES (?,?,?)", (eid, text, json.dumps(list(milestones))))

    def episode(self, eid, title, date, place_id, place, who, snippet, away=1):
        self.c.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids)"
                       " VALUES (?,?,1,'confirmed','trip','positive',?,?,?,'day',?,?,?,?,'[]')", (eid, title, date, int(date[:4]), int(date[5:7]), place_id, place, away, snippet))
        for pid, name in who:
            self.c.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES (?,?,?)", (eid, pid, name))

    def milestone(self, year, month, title, snippet):
        self.n += 1
        self.c.execute("INSERT INTO life_milestones (milestone_id, year, month, period, kind, title, valence, snippet) VALUES (?,?,?,?,?,?,?,?)", (f"m{self.n}", year, month, f"{year}-{month:02d}", "achievement", title, "positive", snippet))

    def close(self):
        self.c.commit()
        self.c.close()


def month_range(y0, m0, n):
    out = []
    for k in range(n):
        t = y0 * 12 + m0 - 1 + k
        out.append(f"{t // 12}-{t % 12 + 1:02d}")
    return out


def make_sora(path: pathlib.Path) -> pathlib.Path:
    """International persona: 24 months (2023-01..2024-12), an accented contact, a hidden person and place, a former partner, an address."""
    f = Fx(path)
    f.ent("owner", "PERSON", "Sora Takahashi", identity="owner")
    people = [("p-renee", "Renée Moreau"), ("p-kenji", "Kenji Mori"), ("p-aiko", "Aiko Takahashi"), ("p-marcus", "Marcus Webb"), ("p-noor", "Noor Haddad"), ("p-yuki", "Yuki Abe")]
    for pid, name in people:
        f.ent(pid, "PERSON", name)
    f.ent("p-hidden", "PERSON", HIDDEN_PERSON, status="hidden")
    f.ent("p-ex", "PERSON", EX_PARTNER)
    f.alias("p-ex", EX_FIRST)
    for pid, name, kind in (("pl-osaka", "Osaka", "PLACE"), ("pl-tokyo", "Tokyo", "PLACE"), ("pl-kyoto", "Kyoto", "PLACE"), ("pl-japan", "Japan", "PLACE"), ("pl-shibuya", "Shibuya", "PLACE"), ("pl-sakai", "Sakai", "PLACE"), ("pl-addr", STREET, "PLACE")):
        f.ent(pid, kind, name)
    f.ent("o-studio", "ORG", "Kansai Design Studio")
    f.ent("s-lang", "SCHOOL", "Osaka Language Academy")
    f.ent("g-run", "GROUP", "Midori Running Club")
    f.ent("a-clay", "ACTIVITY", "Pottery")
    f.ent("o-clinic", "ORG", HIDDEN_ORG, status="hidden")
    # geography: Shibuya (a neighbourhood) rolls up into Tokyo, Sakai (a city) is a satellite of the Osaka metro, Kyoto lies in Japan, the street address belongs to Osaka
    f.geo("pl-osaka", "Osaka", "city")
    f.geo("pl-tokyo", "Tokyo", "city")
    f.geo("pl-sakai", "Sakai", "city", parent="pl-osaka", metro="pl-osaka")
    f.geo("pl-japan", "Japan", "country", region=1)
    f.geo("pl-kyoto", "Kyoto", "city", parent="pl-japan")
    f.geo("pl-shibuya", "Shibuya", "neighborhood", parent="pl-tokyo", city="pl-tokyo", metro="pl-tokyo")
    f.geo("pl-addr", STREET, "address", parent="pl-osaka", city="pl-osaka", metro="pl-osaka", display="Osaka")
    f.edge("pl-kyoto", "Kyoto", "located_in", "pl-japan", "Japan", "2023-01", "2024-12")
    # the owner
    f.edge("owner", "Sora Takahashi", "lives_in", "pl-osaka", "Osaka", "2023-01", "2024-12", cnt=20)
    f.edge("owner", "Sora Takahashi", "lives_in", "pl-addr", STREET, "2023-01", "2023-06", status="ended", ended="2023-06")
    f.edge("owner", "Sora Takahashi", "works_at", "o-studio", "Kansai Design Studio", "2023-01", "2024-12")
    f.edge("owner", "Sora Takahashi", "studied_at", "s-lang", "Osaka Language Academy", "2023-02", "2023-11", status="ended", ended="2023-11")
    f.edge("owner", "Sora Takahashi", "member_of", "g-run", "Midori Running Club", "2023-03", "2024-12")
    f.edge("owner", "Sora Takahashi", "does_activity", "a-clay", "Pottery", "2023-05", "2024-12")
    for pid, name, pred in (("p-renee", "Renée Moreau", "friend_of"), ("p-kenji", "Kenji Mori", "friend_of"), ("p-noor", "Noor Haddad", "friend_of"), ("p-aiko", "Aiko Takahashi", "family_of"), ("p-marcus", "Marcus Webb", "works_with"), ("p-yuki", "Yuki Abe", "friend_of")):
        f.edge("owner", "Sora Takahashi", pred, pid, name, "2023-01", "2024-12")
    f.edge("owner", "Sora Takahashi", "romantic", "p-ex", EX_PARTNER, "2023-01", "2023-05", status="ended", ended="2023-05")
    f.edge("owner", "Sora Takahashi", "friend_of", "p-hidden", HIDDEN_PERSON, "2023-04", "2024-05")
    f.edge("p-hidden", HIDDEN_PERSON, "lives_in", "pl-kyoto", "Kyoto", "2023-04", "2024-05")
    f.edge("p-ex", EX_PARTNER, "member_of", "g-run", "Midori Running Club", "2023-03", "2023-05")
    # who is where
    for who, name, place, pname in (("p-renee", "Renée Moreau", "pl-kyoto", "Kyoto"), ("p-kenji", "Kenji Mori", "pl-shibuya", "Shibuya"), ("p-noor", "Noor Haddad", "pl-osaka", "Osaka"),
                                    ("p-marcus", "Marcus Webb", "pl-sakai", "Sakai"), ("p-aiko", "Aiko Takahashi", "pl-sakai", "Sakai"), ("p-yuki", "Yuki Abe", "pl-kyoto", "Kyoto")):
        f.edge(who, name, "lives_in", place, pname, "2023-01", "2024-12", cnt=8)
    f.edge("p-renee", "Renée Moreau", "works_at", "o-studio", "Kansai Design Studio", "2023-01", "2024-12")
    f.edge("p-marcus", "Marcus Webb", "works_at", "o-studio", "Kansai Design Studio", "2023-01", "2024-12")
    f.edge("p-noor", "Noor Haddad", "studied_at", "s-lang", "Osaka Language Academy", "2023-02", "2023-11")
    for who, name in (("p-renee", "Renée Moreau"), ("p-kenji", "Kenji Mori"), ("p-noor", "Noor Haddad"), ("p-yuki", "Yuki Abe")):
        f.edge(who, name, "member_of", "g-run", "Midori Running Club", "2023-03", "2024-12")
    f.edge("p-hidden", HIDDEN_PERSON, "member_of", "g-run", "Midori Running Club", "2023-03", "2024-12")
    # closeness: three people have metrics, the rest are scored from what they have
    f.metric("p-renee", 0.22, 3.1, 22, 0.1)
    f.metric("p-kenji", 0.14, 1.9, 12)
    f.metric("p-noor", 0.1, 1.2, 9)
    # cards and bios; the texts hold things that must not ship
    f.card("p-renee", "Renée Moreau", friend=1, city="Kyoto", work="Kansai Design Studio", bio=f"Renée is your friend in Kyoto. Reach her at renee.m@example.test or {PHONE}.", interests=["Calligraphy", "Cycling"])
    f.card("p-kenji", "Kenji Mori", friend=1, city="Tokyo", bio="Kenji is your friend in Tokyo.")
    f.card("p-aiko", "Aiko Takahashi", family=1, city="Osaka", bio="Aiko is your sister.")
    f.card("p-marcus", "Marcus Webb", cow=1, city="Osaka", work="Kansai Design Studio")
    f.card("p-noor", "Noor Haddad", friend=1, city="Osaka", school="Osaka Language Academy", interests=["Pottery"])
    f.card("p-yuki", "Yuki Abe", friend=1, city="Kyoto")
    f.card("p-hidden", HIDDEN_PERSON, friend=1, city="Kyoto", bio=f"{HIDDEN_PERSON} is your friend.")
    f.card("p-ex", EX_PARTNER, ended=1, city="Osaka", bio=f"{EX_PARTNER} is your former partner.")
    f.bio("owner", "Sora is a designer based in Osaka.\n\nContext: You moved to Osaka for work in 2023.\n\nOver time: 2023: Moved to Osaka and began a design apprenticeship.\n\n"
                   "Over time: 2024: Led the studio's first exhibition.\n\nLately: Planning a trip to Kyoto.")
    f.bio("p-renee", f"Renée Moreau is your friend in Kyoto. She lives at {STREET}, near the river, and you can call her on {PHONE}. She dated {EX_PARTNER} before you met.\n\nTogether: You and Renée joined the running club in March 2023.")
    f.bio("p-kenji", "Kenji Mori is your friend in Tokyo. Context: You met at the running club.")
    # the owner's own narrative, month by month and year by year, and the conversations with people
    f.summ("owner", "owner", "2023-01", "msum_ego", f"Sora moved to Osaka and started at Kansai Design Studio. Sora lives at {STREET}, close to the station. {EX_FIRST} Nakamura helped carry the boxes. Sora called Renée Moreau on {PHONE}.")
    f.summ("owner", "owner", "2023-04", "msum_ego", f"Sora joined Renée Moreau and Kenji Mori for hanami in Kyoto. {HIDDEN_PERSON} came along, and Sora emailed the group at {EMAIL} afterward.")
    f.summ("owner", "owner", "2023-09", "msum_ego", f"Sora spent a weekend in Tokyo with Kenji Mori. Sora also went to {HIDDEN_ORG} for a checkup.")
    f.summ("owner", "owner", "2024-12", "msum_ego", "Sora hosted a year-end dinner in Osaka. Sora thanked Aiko Takahashi and Noor Haddad for coming.")
    f.summ("owner", "owner", "2023", "ysum_ego", f"In 2023 Sora moved to Osaka and began a design apprenticeship. Sora joined a running club in March and spent the spring with Renée Moreau and Kenji Mori. {EX_PARTNER} and Sora ended their relationship in May.")
    f.summ("owner", "owner", "2024", "ysum_ego", "In 2024 Sora led the studio's first exhibition and ran a first race with the club. Sora hosted a year-end dinner for friends in Osaka.")
    months = month_range(2023, 1, 24)
    for k, ym in enumerate(months):
        f.summ("owner", "p-renee", ym, "msum_thread", "You and Renée made plans for the week and traded notes about the studio. " * (1 + k % 6))
        if k % 2 == 0:
            f.summ("owner", "p-kenji", ym, "msum_thread", "Kenji sent photos from Tokyo and asked about the next run. " * (1 + k % 3))
        if k % 4 == 1:
            f.summ("owner", "p-noor", ym, "msum_thread", "Noor and Sora talked about pottery class and a new glaze.")
        if k % 6 == 5:
            f.summ("owner", "p-aiko", ym, "msum_thread", "Aiko checked in about the weekend.")
        if k in (3, 9):
            f.summ("owner", "p-marcus", ym, "msum_thread", "Marcus shared a draft for the exhibition.")
        f.summ("owner", "p-hidden", ym, "msum_thread", f"{HIDDEN_PERSON} wrote about the weekend.")
        f.summ("owner", "p-ex", ym, "msum_thread", f"{EX_PARTNER} wrote once.") if k < 5 else None
    f.milestone(2023, 4, "Started a design apprenticeship", "Sora started a design apprenticeship at the studio in Osaka.")
    # legacy episodes: retired, so the page must never show these titles or dates, or count, list, search or draw them (kept in the fixture on purpose)
    f.episode("e1", "Kyoto Hanami", "2023-04-08", "pl-kyoto", "Kyoto", [("owner", "Sora Takahashi"), ("p-renee", "Renée Moreau"), ("p-kenji", "Kenji Mori"), ("p-noor", "Noor Haddad"), ("p-hidden", HIDDEN_PERSON)],
              "Sora and friends walked under the cherry trees in Kyoto and shared a picnic by the river.")
    f.episode("e2", "Tokyo Weekend", "2023-09-16", "pl-shibuya", "Shibuya", [("owner", "Sora Takahashi"), ("p-kenji", "Kenji Mori"), ("p-marcus", "Marcus Webb")],
              "A weekend in Tokyo with museum visits and late dinners in Shibuya.")
    f.episode("e3", "Year-End Dinner", "2024-12-20", "pl-osaka", "Osaka", [("owner", "Sora Takahashi"), ("p-renee", "Renée Moreau"), ("p-aiko", "Aiko Takahashi"), ("p-noor", "Noor Haddad")],
              "Sora cooked for friends and family at home in Osaka.", away=0)
    f.episode("e4", f"Anniversary with {EX_FIRST}", "2023-02-14", "pl-osaka", "Osaka", [("owner", "Sora Takahashi"), ("p-ex", EX_PARTNER)], f"Sora and {EX_PARTNER} had dinner.", away=0)
    f.close()
    return path


def make_imani(path: pathlib.Path) -> pathlib.Path:
    """Multi-year persona: 60 months (2019-06..2024-05), dated life chapters in the owner's bio, a mid-year start."""
    f = Fx(path)
    f.ent("owner", "PERSON", "Imani Okafor", identity="owner")
    for pid, name in (("p-ade", "Ade Bello"), ("p-lena", "Lena Fischer"), ("p-tomas", "Tomás Ribeiro"), ("p-sana", "Sana Qureshi")):
        f.ent(pid, "PERSON", name)
    for pid, name in (("pl-nairobi", "Nairobi"), ("pl-lisbon", "Lisbon")):
        f.ent(pid, "PLACE", name)
        f.geo(pid, name, "city")
    f.ent("o-lab", "ORG", "Harbor Data Lab")
    f.edge("owner", "Imani Okafor", "lives_in", "pl-nairobi", "Nairobi", "2019-06", "2021-08", status="ended", ended="2021-08")
    f.edge("owner", "Imani Okafor", "lives_in", "pl-lisbon", "Lisbon", "2021-09", "2024-05", cnt=30)
    for pid, name, place, pname in (("p-ade", "Ade Bello", "pl-nairobi", "Nairobi"), ("p-lena", "Lena Fischer", "pl-lisbon", "Lisbon"), ("p-tomas", "Tomás Ribeiro", "pl-lisbon", "Lisbon"), ("p-sana", "Sana Qureshi", "pl-lisbon", "Lisbon")):
        f.edge("owner", "Imani Okafor", "friend_of", pid, name, "2019-06", "2024-05")
        f.edge(pid, name, "lives_in", place, pname, "2019-06", "2024-05")
        f.edge(pid, name, "works_at", "o-lab", "Harbor Data Lab", "2020-01", "2024-05")
        f.card(pid, name, friend=1, city=pname)
    f.bio("owner", "Imani is a researcher who has lived on two continents.\n\nOver time: 2019–2021: Early career in Nairobi.\n\nOver time: 2022–2024: Moved to Lisbon and joined a data lab.")
    for k, ym in enumerate(month_range(2019, 6, 60)):
        f.summ("owner", "owner", ym, "msum_ego", f"Imani worked on a long project this month and met friends twice, number {k}.")
        for pid in ("p-ade", "p-lena", "p-tomas", "p-sana"):
            if (k + len(pid)) % 3 == 0:
                f.summ("owner", pid, ym, "msum_thread", "A short note about the week and the plans ahead for the next month together.")
    f.summ("owner", "owner", "2021", "ysum_ego", "In 2021 Imani moved to Lisbon and started again with a new team.")
    f.close()
    return path


def make_cards(path: pathlib.Path) -> pathlib.Path:
    """Persona for the cards of places, schools, workplaces, groups and interests (Mara Quinn, Lisbon / Porto / Faro, 2022-01..2024-12 = 36 months).

    Lisbon has a resident now, a former resident, a visitor and a person who is from there; the workplace has someone there now, an alumnus and a tie that
    was last noted in an earlier year; the school has a student and an alumna; a group has a current and a former member. Three small things have one
    person each (so no page in Places, only a card): a group whose description holds a phone and a booking number, a workplace whose description says
    nothing, and a school. Four legacy episodes sit in the database (at a city with a page, at one without, at nowhere): they are retired, so none of
    them may show."""
    f = Fx(path)
    f.ent("owner", "PERSON", "Mara Quinn", identity="owner")
    people = [("p-ines", "Inês Duarte"), ("p-tomas", "Tomás Rocha"), ("p-bea", "Beatriz Lopes"), ("p-rui", "Rui Faria"), ("p-sofia", "Sofia Mendes"), ("p-joana", "Joana Pires")]
    for pid, name in people:
        f.ent(pid, "PERSON", name)
    for pid, name in (("pl-lisbon", "Lisbon"), ("pl-porto", "Porto"), ("pl-faro", "Faro"), ("pl-coimbra", "Coimbra")):
        f.ent(pid, "PLACE", name)
        f.geo(pid, name, "city")
    f.ent("o-tagus", "ORG", "Tagus Analytics")
    f.ent("s-poly", "SCHOOL", "Lisbon Polytechnic")
    f.ent("g-choir", "GROUP", "Alfama Choir")
    f.ent("a-chess", "ACTIVITY", "Chess")
    f.ent("g-vol", "GROUP", "Mondego Volunteers", note=f"Mondego Volunteers plant trees along the river each spring. Call {PHONE} to join. Booking reference 4400123987.")
    f.ent("o-cafe", "ORG", "Riverside Cafe", note="A local business.")
    f.ent("s-sail", "SCHOOL", "Atlantic Sailing School")
    # you
    f.edge("owner", "Mara Quinn", "lives_in", "pl-lisbon", "Lisbon", "2022-01", "2024-12", cnt=20)
    f.edge("owner", "Mara Quinn", "traveled_to", "pl-porto", "Porto", "2022-06", "2022-06")
    for pid, name, pred in (("p-ines", "Inês Duarte", "friend_of"), ("p-tomas", "Tomás Rocha", "friend_of"), ("p-bea", "Beatriz Lopes", "friend_of"), ("p-rui", "Rui Faria", "works_with"),
                            ("p-sofia", "Sofia Mendes", "friend_of"), ("p-joana", "Joana Pires", "friend_of")):
        f.edge("owner", "Mara Quinn", pred, pid, name, "2022-01", "2024-12")
    # Lisbon: lives there now, lived there, is from there, visited
    f.edge("p-ines", "Inês Duarte", "lives_in", "pl-lisbon", "Lisbon", "2022-01", "2024-12", cnt=8)
    f.edge("p-sofia", "Sofia Mendes", "lives_in", "pl-lisbon", "Lisbon", "2022-03", "2024-12", cnt=8)
    f.edge("p-tomas", "Tomás Rocha", "lives_in", "pl-lisbon", "Lisbon", "2022-01", "2023-06", status="ended", ended="2023-06")
    f.edge("p-tomas", "Tomás Rocha", "lives_in", "pl-coimbra", "Coimbra", "2023-07", "2024-12")
    f.edge("p-joana", "Joana Pires", "from_place", "pl-lisbon", "Lisbon", "2022-01", "2024-12")
    f.edge("p-bea", "Beatriz Lopes", "traveled_to", "pl-lisbon", "Lisbon", "2023-05", "2023-05")
    # Porto: lives there now, a visit with dates, a visit that is only planned
    f.edge("p-bea", "Beatriz Lopes", "lives_in", "pl-porto", "Porto", "2022-01", "2024-12", cnt=8)
    f.edge("p-joana", "Joana Pires", "lives_in", "pl-porto", "Porto", "2022-01", "2024-12", cnt=6)
    f.edge("p-ines", "Inês Duarte", "traveled_to", "pl-porto", "Porto", "2022-06", "2022-06")
    f.edge("p-rui", "Rui Faria", "traveled_to", "pl-porto", "Porto", "2024-11", "2024-12", status="planned")
    # Faro: one visitor, so no page of its own
    f.edge("p-ines", "Inês Duarte", "traveled_to", "pl-faro", "Faro", "2023-08", "2023-08")
    # work: there now, worked there, and a tie last noted in an earlier year
    f.edge("p-ines", "Inês Duarte", "works_at", "o-tagus", "Tagus Analytics", "2022-01", "2024-12")
    f.edge("p-tomas", "Tomás Rocha", "works_at", "o-tagus", "Tagus Analytics", "2022-01", "2022-12", status="ended", ended="2022-12")
    f.edge("p-rui", "Rui Faria", "works_at", "o-tagus", "Tagus Analytics", "2022-01", "2022-06")
    # school: a student (their own card names it) and an alumna
    f.edge("p-sofia", "Sofia Mendes", "studied_at", "s-poly", "Lisbon Polytechnic", "2022-03", "2024-12")
    f.edge("p-ines", "Inês Duarte", "studied_at", "s-poly", "Lisbon Polytechnic", "2022-01", "2022-06", status="ended", ended="2022-06")
    # groups and an interest
    f.edge("p-ines", "Inês Duarte", "member_of", "g-choir", "Alfama Choir", "2022-02", "2024-12")
    f.edge("p-sofia", "Sofia Mendes", "member_of", "g-choir", "Alfama Choir", "2022-03", "2024-12")
    f.edge("p-tomas", "Tomás Rocha", "member_of", "g-choir", "Alfama Choir", "2022-02", "2022-10", status="ended", ended="2022-10")
    f.c.execute("CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT)")
    f.c.execute("INSERT INTO graph_manifest VALUES (1, ?)", (json.dumps({"source": "state"}),))
    f.edge("p-ines", "Inês Duarte", "does_activity", "a-chess", "Chess", "2022-01", "2024-12", months_seen=3, evidence_messages=4)
    f.edge("p-bea", "Beatriz Lopes", "does_activity", "a-chess", "Chess", "2022-01", "2024-12", months_seen=3, evidence_messages=4)
    # one person each: a card, never a page
    f.edge("p-tomas", "Tomás Rocha", "member_of", "g-vol", "Mondego Volunteers", "2023-01", "2024-12")
    f.edge("p-rui", "Rui Faria", "works_at", "o-cafe", "Riverside Cafe", "2023-01", "2023-12", status="ended", ended="2023-12")
    f.edge("p-bea", "Beatriz Lopes", "studied_at", "s-sail", "Atlantic Sailing School", "2022-01", "2022-05", status="ended", ended="2022-05")
    f.metric("p-ines", 0.2, 3.0, 24, 0.1)
    f.metric("p-sofia", 0.14, 2.0, 18)
    f.metric("p-bea", 0.12, 1.6, 12)
    f.metric("p-tomas", 0.1, 1.2, 10)
    f.card("p-ines", "Inês Duarte", friend=1, city="Lisbon", work="Tagus Analytics")
    f.card("p-tomas", "Tomás Rocha", friend=1, city="Coimbra")
    f.card("p-bea", "Beatriz Lopes", friend=1, city="Porto")
    f.card("p-rui", "Rui Faria", cow=1, work="Tagus Analytics")
    f.card("p-sofia", "Sofia Mendes", friend=1, city="Lisbon", school="Lisbon Polytechnic")
    f.card("p-joana", "Joana Pires", friend=1, city="Porto")
    for k, ym in enumerate(month_range(2022, 1, 36)):
        f.summ("owner", "owner", ym, "msum_ego", f"Mara spent the month between work and friends, number {k}.")
        for pid, name in people:
            if (k + len(pid)) % 3 == 0:
                f.summ("owner", pid, ym, "msum_thread", f"{name.split()[0]} and Mara traded notes about the week and the plans ahead for the next month together.")
    f.summ("owner", "owner", "2022", "ysum_ego", "In 2022 Mara settled in Lisbon and took a trip to Porto.")
    # legacy episodes (retired, never shown): a city with a page, the same city again, a city with no page, and nowhere; one attendee is only a number
    f.episode("e1", "Porto Weekend", "2022-06-10", "pl-porto", "Porto", [("owner", "Mara Quinn"), ("p-ines", "Inês Duarte"), ("p-bea", "Beatriz Lopes"), ("p-joana", "Joana Pires")], "A weekend of food and long walks in Porto.")
    f.episode("e2", "Choir Concert", "2023-03-18", "pl-lisbon", "Lisbon", [("owner", "Mara Quinn"), ("p-ines", "Inês Duarte"), ("p-sofia", "Sofia Mendes"), ("p-tomas", "Tomás Rocha")], "The choir sang to a full hall.", away=0)
    f.episode("e3", "Faro Getaway", "2023-08-05", "pl-faro", "Faro", [("owner", "Mara Quinn"), ("p-ines", "Inês Duarte")], "Two days by the sea in Faro.")
    f.episode("e4", "Quiet Dinner", "2024-02-02", "", "", [("owner", "Mara Quinn"), ("p-ines", "Inês Duarte"), ("p-num", "351912345678")], "A quiet dinner at home.", away=0)
    f.c.execute("UPDATE episodes SET event_kind = 'festival' WHERE episode_id = 'e2'")
    f.c.execute("UPDATE episodes SET event_kind = 'outing' WHERE episode_id = 'e4'")
    f.close()
    return path


@pytest.fixture(scope="module")
def cards(tmp_path_factory) -> pathlib.Path:
    return make_cards(tmp_path_factory.mktemp("dial") / "cards.db")


@pytest.fixture(scope="module")
def cards_render(cards):
    return DE.render_dial_html(cards)


@pytest.fixture(scope="module")
def sora(tmp_path_factory) -> pathlib.Path:
    return make_sora(tmp_path_factory.mktemp("dial") / "sora.db")


@pytest.fixture(scope="module")
def imani(tmp_path_factory) -> pathlib.Path:
    return make_imani(tmp_path_factory.mktemp("dial") / "imani.db")


@pytest.fixture(scope="module")
def sora_render(sora):
    return DE.render_dial_html(sora)


def embedded_data(doc: str) -> dict:
    raw = doc.split("window.__DIAL_DATA__=", 1)[1].split(";</script>", 1)[0]
    return json.loads(raw.replace("<\\/", "</").replace("<\\!--", "<!--"))


# ----------------------------------------------------------------------------- the dial's span comes from the data
def test_dial_navigation_has_accessible_names_on_mobile(cards_render):
    from html.parser import HTMLParser

    class NavButtons(HTMLParser):
        def __init__(self):
            super().__init__()
            self.labels = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "button" and "data-nav" in attrs:
                self.labels[attrs["data-nav"]] = attrs.get("aria-label")

    parser = NavButtons()
    parser.feed(cards_render[0])
    assert parser.labels == {name: name.title() for name in ("dial", "years", "people", "circles", "places")}


def test_people_list_has_narrow_screen_layout(cards_render):
    page = cards_render[0]
    narrow = page.split("@media (max-width:480px){", 1)[1].split("@media", 1)[0]
    assert "#pplRole{flex-wrap:wrap;overflow:visible}" in narrow
    assert "#v-people .listcol .strip-wrap{width:80px}" in narrow
    assert "#v-people .strip-ax{display:none}" in narrow
    assert "#v-people .row-main b{white-space:normal;overflow-wrap:anywhere}" in narrow


def test_the_span_is_read_from_the_months_the_record_covers(sora, imani):
    short = DE.build_dial_data(sora)["st"]
    long = DE.build_dial_data(imani)["st"]
    assert (short["y0"], short["m0"], short["nm"]) == (2023, 1, 24)
    assert (long["y0"], long["m0"], long["nm"]) == (2019, 6, 60)
    assert short["span"] == "Jan 2023 – Dec 2024" and short["asof"] == "Dec 2024"
    assert long["span"] == "Jun 2019 – May 2024" and long["asof"] == "May 2024"


@pytest.mark.parametrize("rows, expected", [
    ([], (2020, 1, 12)),                                                    # nothing dated: one empty year
    ([("2026-09",), ("2026-10",)], (2025, 11, 12)),                         # two months: a year, ending at the last month
    ([("2018-03",), ("2018-05",), ("2020-02",)], (2018, 3, 24)),
    ([("1999-12",), ("2021-03",), ("2021-04",), ("2021-11",)], (2020, 12, 12)),    # a stray old month is dropped; nine months become a year ending at the last one
])
def test_span_edge_cases(tmp_path, rows, expected):
    f = Fx(tmp_path / "span.db")
    for k, (ym,) in enumerate(rows):
        f.summ("owner", "p", ym, "msum_thread", "x")
    f.close()
    st = DE.build_dial_data(tmp_path / "span.db")["st"]
    assert (st["y0"], st["m0"], st["nm"]) == expected


def test_span_maximum_and_year_only_summaries(tmp_path):
    f = Fx(tmp_path / "wide.db")
    for ym in month_range(1990, 1, 700):
        f.summ("owner", "p", ym, "msum_thread", "x")
    f.close()
    st = DE.build_dial_data(tmp_path / "wide.db")["st"]
    assert st["nm"] == DE.MAX_MONTHS == 600 and (st["y0"] * 12 + st["m0"] - 1) + st["nm"] - 1 == 1990 * 12 + 699
    g = Fx(tmp_path / "years.db")
    g.summ("owner", "owner", "2015", "ysum_ego", "A year.")
    g.summ("owner", "owner", "2017", "ysum_ego", "Another year.")
    g.close()
    st = DE.build_dial_data(tmp_path / "years.db")["st"]
    assert (st["y0"], st["m0"], st["nm"]) == (2015, 1, 36)


def test_the_page_carries_the_span_and_the_script_holds_no_fixed_date():
    for src in (UI.JS_CORE, UI.JS_VIEWS, UI.HTML):
        assert not re.search(r"\b20[12]\d\b", re.sub(r"decade-theme", "", src)), "a year is written into the page template"
        assert "Dec 2011" not in src and "December 2011" not in src and "DEC 2011" not in src
    for token in ("Y0 = D.st.y0", "M0 = D.st.m0", "NM = D.st.nm", "p.pm.length - 1 - (m >> 2)"):
        assert token in UI.JS_CORE
    assert not re.search(r"\b(?:131|132|133)\b", UI.JS_CORE + UI.JS_VIEWS), "the month count is not written into the script"


# ----------------------------------------------------------------------------- the document is private and offline
def test_the_document_starts_with_the_exact_csp_and_loads_nothing(sora_render):
    doc, data = sora_render
    assert doc.startswith("<!doctype html>" + UI.CSP_META)
    assert doc.count("Content-Security-Policy") == 1
    assert "default-src 'none'" in UI.CSP_META and "connect-src 'none'" in UI.CSP_META
    assert network_loads(doc, scripts=True) == []
    assert script_count(doc) == 3                       # the theme, the data and the page: nothing added
    assert "url(" not in doc.split("</style>", 1)[0] and "<link" not in doc.lower()
    assert "'http:' + '//www.w3.org/2000/svg'" in doc
    assert data["st"]["nm"] == 24


def test_the_page_script_is_valid_javascript(sora_render, tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    doc, _ = sora_render
    scripts = re.findall(r"<script>(.*?)</script>", doc, re.S)
    assert len(scripts) == 3
    for k, text in enumerate(scripts):
        path = tmp_path / f"page{k}.js"
        path.write_text(text, encoding="utf-8")
        done = subprocess.run([node, "--check", str(path)], capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr[:400]


def test_the_data_round_trips_through_the_page(sora_render):
    doc, data = sora_render
    assert embedded_data(doc) == json.loads(json.dumps(dict(data)))
    assert "<!--" not in doc.split("<script>", 1)[1]


def test_the_dial_marker_is_what_a_real_dial_page_carries_near_its_top(sora_render, cards_render):
    """An embedding viewer tells a Dial page from other HTML pages by `marker` within the first `scan_limit` bytes. Pinned to the pages `build_page` really writes, not to the template's source: a build-time asset ahead of the
    data script, or a change to how the page is put together, would show here."""
    marker, limit = dial_marker()
    assert marker == "\n<script>window.__DIAL_DATA__=" and limit >= 4 * 256 * 1024
    for doc, data in (sora_render, cards_render):
        assert doc.count(marker) == 1
        at = doc.index(marker)
        assert len(doc[:at].encode("utf-8")) + len(marker.encode("utf-8")) < 256 * 1024, "the marker is a quarter of the limit or less from the top"
        assert doc[at + len(marker):].startswith(UI.embed(dict(data)) + ";</script>\n<script>"), "the data slot follows the marker straight away"
    # whatever the data and the title say, the Dial's own marker is the only one: text in a page's data is JSON (no raw line feed) or escaped
    tag = marker.lstrip("\n")
    page = UI.build_page({"P": [{"n": "Avery " + tag + "\n" + tag}], "me": {"n": "\n" + tag}}, "Title " + tag + "\n" + tag)
    assert page.count(marker) == 1 and page.count(tag) >= 3
    assert page.index(marker) < page.index("Avery"), "and it comes ahead of every word of the data"


def test_write_creates_a_0600_file_whatever_the_umask(sora, tmp_path):
    out = tmp_path / "out" / "dial.html"
    old = os.umask(0o022)
    try:
        info = DE.write_dial_html(sora, out)
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        loose = tmp_path / "loose.html"
        loose.write_text("old")
        loose.chmod(0o644)
        DE.write_dial_html(sora, loose)                          # an existing wider file is replaced by a 0600 one
        assert stat.S_IMODE(loose.stat().st_mode) == 0o600 and loose.read_text().startswith("<!doctype html>")
        assert os.umask(0o022) == 0o022                           # the caller's umask is back
    finally:
        os.umask(old)
    assert info["months"] == 24 and info["audit"] and not any(v for k, v in info["audit"].items() if k != "html")
    assert not list(out.parent.glob(".*.tmp")), "no temporary file is left"
    assert network_loads(out.read_text(), scripts=True) == []


def test_write_does_not_follow_a_symlink(sora, tmp_path):
    target = tmp_path / "elsewhere.html"
    target.write_text("keep me")
    link = tmp_path / "dial.html"
    link.symlink_to(target)
    DE.write_dial_html(sora, link)
    assert target.read_text() == "keep me" and not link.is_symlink()


def test_cli_writes_the_page_and_counts_only(sora, tmp_path, capsys):
    out = tmp_path / "cli.html"
    assert DE.main(["--db", str(sora), "--out", str(out), "--title", "Sora's dial"]) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    printed = json.loads(capsys.readouterr().out)
    assert printed["months"] == 24 and printed["people"] >= 5
    text = out.read_text()
    assert "<title>Sora&#x27;s dial</title>" in text
    for private in ("Renée", "Takahashi", "Osaka", STREET):
        assert private not in json.dumps(printed), "the summary holds counts only"


def test_cli_refuses_abbreviated_options_and_bad_input(sora, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        DE.main(["--d", str(sora), "--out", str(tmp_path / "x.html")])
    assert exc.value.code == 2
    assert DE.main(["--db", str(tmp_path / "missing.db"), "--out", str(tmp_path / "x.html")]) == 2
    junk = tmp_path / "junk.db"
    junk.write_text("this is not a database at all, only text " * 50)
    assert DE.main(["--db", str(junk), "--out", str(tmp_path / "y.html")]) == 2
    assert not (tmp_path / "x.html").exists() and not (tmp_path / "y.html").exists()
    assert "dial_explorer:" in capsys.readouterr().err


# ----------------------------------------------------------------------------- hostile data stays data
def hostile_copy(src: pathlib.Path, dst: pathlib.Path) -> pathlib.Path:
    dst.write_bytes(src.read_bytes())
    c = sqlite3.connect(str(dst))
    n = [0]

    def evil():
        n[0] += 1
        return HOSTILE[n[0] % len(HOSTILE)]

    for pid in ("p-renee", "p-kenji", "p-aiko", "p-marcus", "p-noor", "p-yuki"):
        e = evil()
        c.execute("UPDATE entities SET preferred_name = ? || ' ' || preferred_name WHERE id = ?", (e, pid))
        c.execute("UPDATE person_cards SET preferred_name = (SELECT preferred_name FROM entities WHERE id = ?), short_bio = ? WHERE entity_id = ?", (pid, evil(), pid))
        c.execute("UPDATE entity_bios SET long_description = ? || ' ' || long_description WHERE entity_id = ?", (evil(), pid))
    for oid in ("o-studio", "g-run", "s-lang", "a-clay"):
        c.execute("UPDATE entities SET preferred_name = ? WHERE id = ?", (evil() + " club", oid))
    c.execute("UPDATE episodes SET title = ? || ' ' || title, snippet = ? || ' ' || snippet", (evil(), evil()))
    c.execute("UPDATE rel_summaries SET summary = ? || ' ' || summary WHERE source IN ('msum_ego', 'ysum_ego')", (evil(),))
    c.execute("UPDATE life_milestones SET title = ?, snippet = ?", (evil(), evil()))
    c.commit()
    c.close()
    return dst


def test_hostile_strings_in_every_field_stay_inside_the_data(sora, sora_render, tmp_path):
    clean_doc, _ = sora_render
    doc, data = DE.render_dial_html(hostile_copy(sora, tmp_path / "hostile.db"))
    assert network_loads(doc, scripts=False) == []                  # no element, attribute or style loads
    assert script_count(doc) == script_count(clean_doc)             # no script was ended early or added
    assert doc.startswith("<!doctype html>" + UI.CSP_META) and doc.count("Content-Security-Policy") == 1
    assert "evil.example" in doc                                    # (it is there, as text)
    assert "<!--" not in doc.split("<script>", 1)[1] and "</script><script src" not in doc
    for slot in ("__DATA__", "__CSS__", "__JS__", "__TITLE__"):
        assert doc.count(slot) <= len(re.findall(re.escape(slot), json.dumps(dict(data), ensure_ascii=False))) + 1   # a marker in data is never filled in again
    assert embedded_data(doc) == json.loads(json.dumps(dict(data)))
    hits = DE.audit(data)
    assert hits["html"] > 0 and not any(v for k, v in hits.items() if k != "html")      # reported, escaped by the page, never a leak


def test_a_hostile_title_is_text_in_the_page(sora, tmp_path):
    title = '</title><script src="http://evil.example/t.js"></script>&"\''
    doc, _ = DE.render_dial_html(sora, title=title)
    assert network_loads(doc, scripts=False) == [] and script_count(doc) == 3
    assert html_escaped(title) in doc and doc.count("<title>") == 1
    out = tmp_path / "t.html"
    assert DE.main(["--db", str(sora), "--out", str(out), "--title", title]) == 0
    assert network_loads(out.read_text(), scripts=False) == []


def html_escaped(text: str) -> str:
    import html
    return html.escape(text, quote=True)


# ----------------------------------------------------------------------------- privacy
def test_nothing_private_or_hidden_ships(sora_render):
    doc, data = sora_render
    blob = doc + json.dumps(dict(data), ensure_ascii=False)
    for secret in (PHONE, "1234 5678", EMAIL, "renee.m@example.test", STREET, "Oak Street", HIDDEN_PERSON, HIDDEN_FIRST, HIDDEN_ORG, "Quiet Harbor",
                   EX_PARTNER, EX_FIRST, "Nakamura"):
        assert secret not in blob, secret
    names = {p["n"] for p in data["P"]}
    assert {"Renée Moreau", "Kenji Mori", "Aiko Takahashi", "Marcus Webb", "Noor Haddad"} <= names
    assert HIDDEN_PERSON not in names and EX_PARTNER not in names
    assert not any(HIDDEN_PERSON in json.dumps(x) for x in data["X"] + data["C"])
    assert DE.audit(data) == {k: 0 for k in DE.audit(data)}


def test_the_audit_catches_what_the_build_would_refuse(sora_render):
    _, data = sora_render
    dirty = json.loads(json.dumps(dict(data)))
    dirty["P"][0]["lat"] = f"Call me on {PHONE} or at {EMAIL}, I live at {STREET}. {EX_PARTNER} knows (it."
    dirty["P"][1]["pv"] = "1" * 23                                       # one bar short
    dirty["me"]["mo"] = dirty["me"]["mo"][:-1]
    dirty["me"]["yf"]["1850"] = ["x", "y"]
    hits = DE.audit(dirty, ex_terms=[EX_PARTNER], hidden=frozenset())
    assert hits["phone"] and hits["email"] and hits["address"] and hits["ex"] and hits["parens"] and hits["levels"] and hits["index"] >= 2
    assert DE.audit(dirty, ex_terms=[], hidden=frozenset({"renée moreau"}))["hidden"] >= 1


def test_render_refuses_a_leak(sora, tmp_path, monkeypatch):
    monkeypatch.setattr(DE, "audit", lambda data, *a, **k: {"phone": 1, "html": 3, "ex": 0})
    with pytest.raises(DE.AuditError) as exc:
        DE.render_dial_html(sora)
    assert exc.value.hits == {"phone": 1}
    out = tmp_path / "never.html"
    assert DE.main(["--db", str(sora), "--out", str(out)]) == 1 and not out.exists()


@pytest.mark.parametrize("text, gone, kept", [
    (f"Call +1 555 010 1234 or (555) 010-1234 or {PHONE}.", ["555 010 1234", "010-1234", "1234 5678"], ["Call"]),
    (f"Write to {EMAIL} or to her cousin a.b@mail.example.org.", ["@"], ["Write to"]),
    ("Lives at 123 Oak Street, Apt 4B, near the park.", ["123 Oak", "4B"], ["near the park"]),
    ("Dinner at 45 N. 5th Ave and 12 Rue de Rivoli, Paris.", ["45 N.", "Rivoli"], ["Paris"]),
    ("She lives at Hauptstraße 5 and he at Calle Mayor 7.", ["Hauptstra", "Mayor"], ["lives"]),
    ("They live near Elm and 5th, then moved.", ["Elm and 5th"], ["moved"]),
    ("Sora lived at Pine Street and Cedar Avenue before.", ["Pine Street"], ["before"]),
    ("Her house on East 13th Street was sold; she lived on Maple Lane in Osaka.", ["13th Street", "Maple Lane"], ["Osaka", "sold"]),
    ("The meeting is in Room 307 at noon, on 2024-01-15 at 10:30.", ["Room 307"], ["2024-01-15", "10:30"]),
])
def test_scrub_prose_removes_contacts_and_addresses_and_nothing_else(text, gone, kept):
    out = DE.scrub_prose(text)
    for g in gone:
        assert g not in out, (g, out)
    for k in kept:
        assert k in out, (k, out)
    assert not DE.has_malformed_parens(out)


def test_scrub_prose_names_and_the_second_person(sora):
    db = DE._connect(sora)
    privacy = DE.Privacy(db, "owner", "Sora Takahashi", ["a few lowercase words"])
    out = privacy.scrub_prose(f"{EX_PARTNER} and {EX_FIRST} met {HIDDEN_PERSON}; {HIDDEN_FIRST} left. {HIDDEN_ORG} called.")
    assert "a former partner" in out and "someone" in out.lower() and EX_FIRST not in out and HIDDEN_FIRST not in out and "Quiet Harbor" not in out
    voiced = privacy.scrub_prose("Sora Takahashi lives in Osaka. Sora also works at the studio and thanked Renée. Sora's friends met Sora Takahashi's sister.", owner_second_person=True)
    assert voiced == "You live in Osaka. You also work at the studio and thanked Renée. Your friends met your sister."
    other = privacy.scrub_prose("Sora Lindgren and Sora came by; the cousin Sora left.", owner_second_person=True)
    assert "Sora Lindgren" in other and "cousin Sora" in other           # another person with the same first name is not turned into "you"
    assert DE.scrub_prose("") == "" and DE.scrub_prose(None) == ""
    db.conn.close()


def test_a_name_that_is_also_a_word_is_removed_only_where_it_is_about_romance(tmp_path):
    f = Fx(tmp_path / "amb.db")
    f.ent("owner", "PERSON", "Rin Okada", identity="owner")
    f.ent("p-ex", "PERSON", "Grace Holloway")
    f.edge("owner", "Rin Okada", "romantic", "p-ex", "Grace Holloway", "2023-01", "2023-03", status="ended", ended="2023-03")
    f.summ("owner", "owner", "2023-02", "msum_ego", "Rin showed grace under pressure. Rin and Grace Holloway dated for a while.")
    f.close()
    db = DE._connect(tmp_path / "amb.db")
    text = DE.Privacy(db, "owner", "Rin Okada", ["she walked with grace and humility"]).scrub_prose("She showed grace. Grace was her girlfriend. Grace Holloway left.")
    db.conn.close()
    assert "Holloway" not in text and "grace." in text.lower().replace("a former partner", "") and "former partner" in text


# ----------------------------------------------------------------------------- what the dial shows
def test_the_dial_of_a_short_international_persona(sora_render):
    doc, data = sora_render
    st, me = data["st"], data["me"]
    assert (st["nm"], st["y0"], st["m0"]) == (24, 2023, 1)
    assert len(me["mo"]) == 24 and sum(1 for m in me["mo"] if m[0] or m[1]) == 4
    assert set(me["yf"]) == {"2023", "2024"} and set(me["ys"]) <= {"2023", "2024"}
    january = " ".join(me["mo"][0])
    assert january.startswith("You moved to Osaka") and "a residence" in january and "Sora" not in january
    assert "a former partner" in january.lower() or "Nakamura" not in january
    people = {p["n"]: p for p in data["P"]}
    renee = people["Renée Moreau"]
    assert len(renee["pv"]) == 24 and renee["pv"].isdigit() and len(renee["pm"]) == 6 and renee["fm"] == 0
    assert all(len(p["pv"]) == 24 for p in data["P"] if p.get("pv"))
    assert sum(1 for d in renee["pv"] if d != "0") >= 20 and max(renee["pv"]) > "3"      # more passed with the close friend, and it shows
    assert renee["r"] == 0 and renee["q"] in ("Close friend", "Friend") and people["Aiko Takahashi"]["r"] == 1 and people["Marcus Webb"]["r"] == 2
    assert 0 <= renee["x"] ** 2 + renee["y"] ** 2 <= 410 ** 2 and renee["sz"] > 5
    kinds = {n[0] for n in data["N"]}
    assert {DE.SAT_PLACE, DE.SAT_SCHOOL, DE.SAT_WORK, DE.SAT_GROUP} <= kinds        # places, a school, a workplace and a group bloom around people
    named = {n[1] for n in data["N"]}
    assert {"Kyoto", "Osaka Language Academy", "Kansai Design Studio", "Midori Running Club"} <= named
    assert all(DE.city_level(n[1]) for n in data["N"] if n[0] == DE.SAT_PLACE)
    # the four legacy episodes in the database are retired: no list of them, no tie to one from a person or a place, not a word of them in the page
    assert "E" not in data and not any(k in p for p in data["P"] for k in ("ep", "sm")) and not any("ep" in x for x in data["X"])
    assert not any(t in doc for t in ("Kyoto Hanami", "Tokyo Weekend", "Year-End Dinner", "Anniversary with", "2023-04-08", "2023-09-16", "2024-12-20", "2023-02-14"))
    assert any(c["n"] == "Midori Running Club" and len(c["m"]) >= 3 for c in data["C"])
    kyoto = next(x for x in data["X"] if x["n"] == "Kyoto")
    assert kyoto["k"] == 0 and kyoto["tp"] >= 2 and "gr" in kyoto
    osaka = next(x for x in data["X"] if x["n"] == "Osaka")
    sakai = next(x for x in data["X"] if x["n"] == "Sakai")
    assert "Sakai" in osaka["ch"] and data["X"][sakai["mp"]]["n"] == "Osaka"                  # a satellite city is a child of its metro, and points back to it
    assert not any(x["n"] == "Shibuya" for x in data["X"])                                    # a neighbourhood is shown as its metro, never by itself
    assert not any("Oak" in x["n"] for x in data["X"])
    assert [c[0] for c in me["ch"]] == ["2023", "2024"] and all(0 <= c[1] <= c[2] < 24 for c in me["ch"])
    assert me["ch"][0][1] == 0 and me["ch"][0][2] == 11 and me["ch"][1][1] == 12 and me["ch"][1][2] == 23
    assert me["n"] == "Sora Takahashi" and me["c"] == "Osaka"
    assert DE.audit(data) == {k: 0 for k in DE.audit(data)}


def test_a_multi_year_persona_keeps_its_own_months_and_chapters(imani):
    doc, data = DE.render_dial_html(imani)
    st = data["st"]
    assert (st["nm"], st["y0"], st["m0"]) == (60, 2019, 6)
    assert [c[0] for c in data["me"]["ch"]] == ["2019–2021", "2022–2024"]
    assert data["me"]["ch"][0][1] == 0 and data["me"]["ch"][1][2] == 59
    assert len(data["me"]["mo"]) == 60 and sum(1 for m in data["me"]["mo"] if m[0] or m[1]) == 60
    assert all(len(p["pv"]) == 60 and len(p["pm"]) == 15 for p in data["P"] if p.get("pv"))
    assert set(data["me"]["yf"]) == {"2021"} and "2011" not in doc
    assert network_loads(doc, scripts=True) == [] and DE.audit(data) == {k: 0 for k in DE.audit(data)}


def test_chapters_fall_back_to_where_the_owner_lived_then_to_eras(tmp_path):
    span = DE.Span(2019, 6, 60)
    homes = [{"n": "Nairobi", "f": "2019-06", "l": "2021-08", "st": "ended"}, {"n": "Lisbon", "f": "2021-09", "l": "2024-05", "st": "active"}]
    ch = DE.derive_chapters([["l", "", "Lead."]], homes, [], span)
    assert [c[0] for c in ch] == ["Nairobi", "Lisbon"] and ch[0][1:3] == [0, 26] and ch[1][1:3] == [27, 59]
    assert "lived in Nairobi" in ch[0][3] and "live in Lisbon" in ch[1][3]
    eras = DE.derive_chapters([], [], [{"_fm": 5}], span)
    assert eras and eras[0][1] == 0 and eras[-1][2] == 59 and all(a[2] < b[1] for a, b in zip(eras, eras[1:]))
    assert all(re.match(r"^\d{4}(–\d{4})?$", e[0]) for e in eras)
    assert [e[3] for e in eras] == ["1 new face.", "A quiet stretch on record."]               # an era is told by the new faces it holds, never by moments or places
    outside = DE.derive_chapters([["b", "1990–1992", "Long ago."]], [], [], span)
    assert all(c[0] != "1990–1992" for c in outside)


# ----------------------------------------------------------------------------- optional tables
def test_an_empty_database_and_a_minimal_one_still_make_a_page(tmp_path):
    empty = tmp_path / "empty.db"
    sqlite3.connect(str(empty)).close()
    doc, data = DE.render_dial_html(empty)
    assert (data["st"]["y0"], data["st"]["m0"], data["st"]["nm"]) == (2020, 1, 12) and data["P"] == [] and "E" not in data
    assert len(data["me"]["mo"]) == 12 and network_loads(doc, scripts=True) == []
    bare = tmp_path / "bare.db"
    c = sqlite3.connect(str(bare))
    c.executescript(CORE_DDL)
    c.execute("INSERT INTO entities VALUES ('owner','PERSON','Mina Aoki','named','owner',1,NULL)")
    c.execute("INSERT INTO entities VALUES ('p1','PERSON','Joel Sato','named','contact',1,NULL)")
    c.commit()
    c.close()
    doc, data = DE.render_dial_html(bare)
    assert [p["n"] for p in data["P"]] == ["Joel Sato"] and "x" not in data["P"][0] and data["P"][0]["fm"] == -1
    assert DE.audit(data) == {k: 0 for k in DE.audit(data)} and network_loads(doc, scripts=True) == []
    zero = tmp_path / "zero.db"
    z = Fx(zero)
    z.close()
    assert DE.render_dial_html(zero)[1]["st"]["nm"] == 12


@pytest.mark.parametrize("table", OPTIONAL_TABLES)
def test_any_optional_table_may_be_missing(sora, tmp_path, table):
    dst = tmp_path / f"no_{table}.db"
    dst.write_bytes(sora.read_bytes())
    c = sqlite3.connect(str(dst))
    c.execute(f"DROP TABLE {table}")
    c.commit()
    c.close()
    doc, data = DE.render_dial_html(dst)
    assert data["st"]["nm"] >= 12 and network_loads(doc, scripts=True) == []
    assert DE.audit(data) == {k: 0 for k in DE.audit(data)}
    if table == "rel_summaries":
        assert not any(m[0] or m[1] for m in data["me"]["mo"])


def test_a_missing_column_reads_as_null(sora, tmp_path):
    dst = tmp_path / "cols.db"
    dst.write_bytes(sora.read_bytes())
    c = sqlite3.connect(str(dst))
    for ddl in ("ALTER TABLE entity_metrics DROP COLUMN closeness_score", "ALTER TABLE places_geo DROP COLUMN metro_name",
                "ALTER TABLE person_cards DROP COLUMN short_bio", "ALTER TABLE entities DROP COLUMN is_global"):
        c.execute(ddl)
    c.commit()
    c.close()
    _, data = DE.render_dial_html(dst)
    assert len(data["P"]) >= 5 and DE.audit(data) == {k: 0 for k in DE.audit(data)}


# ----------------------------------------------------------------------------- retired episodes
LEGACY_TITLE, LEGACY_DATE = "Zephyr Lantern Picnic", "2023-05-17"


def seed_legacy_episode(path: pathlib.Path) -> None:
    """An old database: an episode with a title, a date, a place and participants, and old peer rows that name it as a reason and as a shared event."""
    c = sqlite3.connect(str(path))
    c.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids)"
              " VALUES ('ep-zephyr', ?, 1, 'confirmed', 'trip', 'positive', ?, 2023, 5, 'day', 'pl-kyoto', 'Kyoto', 1, 'Everyone carried paper lanterns up the Zephyr hill.', '[\"ev-zephyr\"]')",
              (LEGACY_TITLE, LEGACY_DATE))
    for pid, nm in (("p-renee", "Renée Moreau"), ("p-kenji", "Kenji Mori"), ("p-noor", "Noor Haddad")):
        c.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-zephyr', ?, ?)", (pid, nm))
    cols = "(person_a_id, person_b_id, weight, direct_tie, shared_address, shared_groups_json, shared_orgs_json, shared_events_json, top_reason)"
    shared = json.dumps([f"{LEGACY_TITLE} (2023-05)"])
    c.execute(f"INSERT INTO person_peer_affinity {cols} VALUES ('p-renee', 'p-kenji', 4.0, 'friend_of', 0, NULL, NULL, ?, ?)", (shared, f"episode:{LEGACY_TITLE}"))
    c.execute(f"INSERT INTO person_peer_affinity {cols} VALUES ('p-renee', 'p-noor', 3.0, NULL, 0, NULL, NULL, ?, ?)", (shared, f"episode:{LEGACY_TITLE}"))
    c.commit()
    c.close()


@pytest.mark.parametrize("strict", [False, True])
def test_a_legacy_episode_title_and_date_never_show_and_every_other_view_stands(sora, tmp_path, strict):
    seeded = tmp_path / "legacy.db"
    shutil.copy(sora, seeded)
    seed_legacy_episode(seeded)
    independent = tmp_path / "independent-peer.db"
    shutil.copy(sora, independent)
    with closing(sqlite3.connect(independent)) as db, db:
        db.execute(
            "INSERT INTO person_peer_affinity (person_a_id, person_b_id, weight, direct_tie, top_reason) "
            "VALUES ('p-renee', 'p-kenji', 2.5, 'friend_of', 'direct:friend_of')"
        )
    doc, data = DE.render_dial_html(seeded, strict_privacy=strict)
    blob = doc + json.dumps(dict(data), ensure_ascii=False)
    assert LEGACY_TITLE not in blob and LEGACY_DATE not in blob and "paper lanterns" not in blob and "Zephyr" not in blob
    assert "E" not in data and not any(k in p for p in data["P"] for k in ("ep", "sm")) and not any("ep" in x for x in data["X"])
    # what stands on its own: people with their profiles, places, circles, chapters, the owner's milestones and narratives, and the hidden and former-partner rules
    people = {p["n"]: p for p in data["P"]}
    assert {"Renée Moreau", "Kenji Mori", "Aiko Takahashi", "Marcus Webb", "Noor Haddad"} <= set(people) and HIDDEN_PERSON not in people
    assert people["Renée Moreau"]["c"] == "Kyoto" and people["Renée Moreau"]["b"]                    # a profile: where they live, and their story
    places = {x["n"]: x for x in data["X"]}
    assert "Kyoto" in places
    club_members = {data["P"][row[0]]["n"] for row in places["Midori Running Club"]["pp"] if isinstance(row[0], int)}
    assert club_members == {"Renée Moreau", "Kenji Mori", "Noor Haddad", "Yuki Abe"}
    assert data["C"] == DE.build_dial_data(independent, strict_privacy=strict)["C"]
    assert [c[0] for c in data["me"]["ch"]] == ["2023", "2024"] and any("apprenticeship" in m[1] for m in data["me"]["ms"])
    assert sum(1 for m in data["me"]["mo"] if m[0] or m[1]) == 4 and set(data["me"]["yf"]) == {"2023", "2024"}
    assert DE.audit(data) == {k: 0 for k in DE.audit(data)}
    if not strict:                                           # the old peer rows: friend proximity stays, the retired reason and the shared event do not
        renee = people["Renée Moreau"]
        near = {data["P"][n[0]]["n"]: n for n in renee.get("nb", [])}
        assert "Kenji Mori" in near and near["Kenji Mori"][2] == "Friends" and near["Kenji Mori"][1] == 2.5
        assert "Noor Haddad" not in near                       # a pair held together only by the retired episode is not kept


@pytest.mark.parametrize("strict", [False, True])
def test_old_episode_rows_change_nothing_in_what_the_page_carries_or_in_what_it_hides(sora, tmp_path, strict):
    # Stored closeness and reconnect scores are set aside when old episode rows exist (they may count episodes), so the comparison is made without stored scores.
    base = tmp_path / "base.db"
    shutil.copy(sora, base)
    c = sqlite3.connect(str(base))
    c.execute("DROP TABLE entity_metrics")
    c.commit()
    c.close()
    emptied = tmp_path / "emptied.db"                        # the same database, both episode tables emptied: what v2 now writes
    shutil.copy(base, emptied)
    c = sqlite3.connect(str(emptied))
    c.execute("DELETE FROM episode_participants")
    c.execute("DELETE FROM episodes")
    c.commit()
    c.close()
    with_rows, without = DE.build_dial_data(base, strict_privacy=strict), DE.build_dial_data(emptied, strict_privacy=strict)
    assert json.loads(json.dumps(dict(with_rows))) == json.loads(json.dumps(dict(without)))
    for attr in ("hidden_names", "hidden_person_terms", "hidden_other_terms", "hidden_short_exact", "ex_terms", "ex_short_exact", "residence_terms"):
        assert getattr(with_rows, attr) == getattr(without, attr), attr


def test_a_hidden_legacy_row_still_has_its_title_scrubbed_and_never_hides_an_entity_by_its_key(sora, tmp_path):
    db_path = tmp_path / "hidden-legacy.db"
    shutil.copy(sora, db_path)
    c = sqlite3.connect(str(db_path))
    c.execute("CREATE TABLE episode_flags (episode_id INTEGER, title TEXT, is_hidden INTEGER)")
    c.execute("INSERT INTO episode_flags VALUES (0, 'Moonlit Ferry Crossing', 1)")
    c.execute("CREATE TABLE visibility (id INTEGER PRIMARY KEY, episode_id INTEGER, is_hidden INTEGER)")
    c.execute("INSERT INTO visibility VALUES (0, 0, 1)")
    c.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES (0, 'PERSON', 'Zero Numeral', 'active', 'local', 1)")
    c.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, compact_card_md) VALUES (0, 'Zero Numeral', 1, 0, 0, 1, 0, '')")
    c.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'friend_of', 0, 'Zero Numeral', 'active', '2023-01', '2023-06', 2, 0)")
    c.commit()
    c.close()
    for strict in (False, True):
        data = DE.build_dial_data(db_path, strict_privacy=strict)
        assert "Moonlit Ferry Crossing" in data.hidden_names or "moonlit ferry crossing" in data.hidden_names     # a row someone hid: its title is still kept out of other prose
        assert any(p["n"] == "Zero Numeral" for p in data["P"])                                                 # integer episode key 0 never hides entity 0
        assert DE.audit(data) == {k: 0 for k in DE.audit(data)}


# ----------------------------------------------------------------------------- scores and layout
def test_personalized_pagerank_restarts_at_the_owner():
    edges = [("me", "a", 2.0), ("me", "b", 1.0), ("a", "c", 1.0), ("c", "d", 1.0), ("x", "y", 5.0)]
    ppr = DE.personalized_pagerank_to_ego(edges, "me")
    assert abs(sum(ppr.values()) - 1.0) < 1e-9 and ppr["a"] > ppr["b"] > ppr["d"] > 0 and "x" not in ppr
    assert DE.personalized_pagerank_to_ego(edges, "nobody") == {} and DE.personalized_pagerank_to_ego([], "me") == {}


def test_person_scores_reward_depth_and_recency_on_one_scale():
    span = DE.Span(2020, 1, 36)
    months = {
        "deep_now": {m: 900 for m in range(20, 36)},          # in touch 16 months, up to the last one
        "deep_then": {m: 900 for m in range(0, 16)},          # the same depth, ended twenty months before the end
        "light_now": {34: 150, 35: 150},
    }
    metrics = {"deep_now": {"pagerank": 0.2}, "deep_then": {"pagerank": 0.2}, "light_now": {"pagerank": 0.01}, "metrics_only": {"closeness_score": 2.0, "pagerank": 0.05, "last_1on1_ym": "2022-12", "active_1on1_months": 0}}
    ids = ["deep_now", "deep_then", "light_now", "metrics_only", "nothing"]
    s = DE.person_scores(ids, metrics, months, {"deep_now": 400, "deep_then": 400, "light_now": 10}, {}, span, observed=36)
    assert all(0.0 <= v["combined"] <= 1.0 and 0.0 <= v["contact"] <= 1.0 and 0.0 <= v["pagerank"] <= 1.0 for v in s.values())
    assert s["deep_now"]["contact"] > s["deep_then"]["contact"] > 0               # the same depth counts for less once it is long ago (a 12-month half-life)
    assert abs(s["deep_then"]["contact"] / s["deep_now"]["contact"] - 2 ** (-19 / 12)) < 0.1 or s["deep_then"]["contact"] < s["deep_now"]["contact"] / 2
    assert s["deep_now"]["combined"] > s["light_now"]["combined"] > s["nothing"]["combined"] == 0.0
    assert s["deep_now"]["active_months"] == 16 and s["deep_now"]["total_chars"] == 16 * 900
    assert s["deep_now"]["first_active_ym"] == "Sep 2021" and s["deep_now"]["last_active_ym"] == "2022-12"
    assert s["deep_then"]["reconnect"] > 0 and s["deep_now"]["reconnect"] == 0     # deep and quiet for a while is someone to reconnect with
    assert s["metrics_only"]["contact"] > 0                                      # no month-by-month record: the metrics' closeness stands in
    assert DE.person_scores([], {}, {}, {}, {}, span) == {}


def test_circles_are_communities_named_by_what_their_members_share(sora_render):
    _, data = sora_render
    adj = [{1: 3.0, 2: 3.0}, {0: 3.0, 2: 3.0}, {0: 3.0, 1: 3.0, 3: 0.2}, {2: 0.2, 4: 3.0, 5: 3.0}, {3: 3.0, 5: 3.0}, {3: 3.0, 4: 3.0}, {}]
    comm = DE._communities(adj)
    assert comm[0] == comm[1] == comm[2] and comm[3] == comm[4] == comm[5] and comm[0] != comm[3] and comm[6] == 6
    assert DE._communities([{}, {}]) == [0, 1] and DE._communities([]) == []
    assert comm == DE._communities(adj)                                                # deterministic
    runners = next(c for c in data["C"] if c["n"] == "Midori Running Club")
    names = {data["P"][i]["n"] for i in runners["m"]}
    assert {"Renée Moreau", "Kenji Mori", "Noor Haddad", "Yuki Abe"} <= names and HIDDEN_PERSON not in names and EX_PARTNER not in names
    assert all(0 <= i < len(data["P"]) for c in data["C"] for i in c["m"]) and all(len(c["m"]) >= 3 for c in data["C"])
    assert all(0 <= b[0] < len(data["P"]) and 0 <= b[1] < len(data["C"]) for c in data["C"] for b in c["br"])
    assert all(data["P"][i].get("ci") is not None for i in runners["m"])


def test_a_street_the_database_knows_is_removed_even_without_its_kind(sora):
    db = DE._connect(sora)
    privacy = DE.Privacy(db, "owner", "Sora Takahashi", [])
    out = privacy.scrub_prose("Sora lived on Oak near the station and later lives on Oak Street in Osaka. The oak tree stayed.")
    db.conn.close()
    assert "Oak" not in out.replace("The oak", "") and "locally" in out and "Osaka" in out and "oak tree" in out


def test_coarse_city_beats_address_alias_and_bidirectional_hyphen_and_overlap_guards(sora, tmp_path):
    db_path = tmp_path / "overlap-privacy.db"
    shutil.copy(sora, db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS place_aliases (alias_norm TEXT, place_id TEXT, metro_id TEXT, match_kind TEXT)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-west', 'Westport', 'city', NULL, 'pl-west', 'Westport', 'pl-west', 'Westport', 'Westport', 0, 'self')")
        conn.execute("INSERT INTO place_aliases VALUES ('osaka', 'pl-addr', 'pl-osaka', 'entity_name')")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-ex2', 'PERSON', '王林', 'active', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'romantic', 'p-ex2', '王林', 'ended', '2023-02', '2023-04', 2, 0)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-h-hyph', 'PERSON', 'Chris-Ann Vale', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-h-ovl', 'PERSON', '王明山', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-h-ovl', 'PLACE', '王明山', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-vis-ovl', 'PERSON', '小王明山子', 'active', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'lives_in', 'home-willow', 'Willow Cabin', 'active', '2023-05', '2023-06', 2, 0)")
        conn.commit()
    finally:
        conn.close()
    db = DE._connect(db_path)
    try:
        privacy = DE.Privacy(db, "owner", "Sora Takahashi", [])
        places = DE.Places(db, privacy)
        assert places.project("Osaka") == "Osaka"
        assert privacy.scrub_prose("昨天见了王林。") == "昨天见了a former partner。"
        assert privacy.scrub_prose("Saw Chris\u2011Ann Vale at Willow Cabin.") == "Saw someone at a residence."
        assert privacy.scrub_prose("见小王明山子，去王明山。") == "见小王明山子，去someone。"
    finally:
        db.conn.close()
    data = DE.build_dial_data(db_path)
    assert all(v == 0 for v in DE.audit(data).values())
    dirty = DE.DialData(dict(data))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "term_guards", "person_guards", "other_guards"):
        setattr(dirty, attr, getattr(data, attr))
    dirty["me"]["yf"]["2023"] = "Saw 小王明山子 and 王林 and Chris\u2011Ann Vale at Willow Cabin."
    hits = DE.audit(dirty)
    assert hits["ex"] == 1 and hits["hidden"] == 1 and hits["address"] == 1

    # Additional hardening checks: empty places_geo strict mode + building geo row + place_aliases address +
    # 2-char ex-partner sharing first name with visible multi-word person + overlapping unspaced hidden names + bare located_in city lookup.
    edge_db = tmp_path / "edge-hardening.db"
    shutil.copy(sora, edge_db)
    conn = sqlite3.connect(str(edge_db))
    try:
        conn.execute("DELETE FROM places_geo")
        conn.execute("CREATE TABLE IF NOT EXISTS place_aliases (alias_norm TEXT, place_id TEXT, metro_id TEXT, match_kind TEXT)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-west', 'Westport', 'city', NULL, 'pl-west', 'Westport', 'pl-west', 'Westport', 'Westport', 0, 'self')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-bld', 'Maple Tower', 'venue', 'pl-west', 'pl-west', 'Westport', 'pl-west', 'Westport', 'Maple Tower', 0, 'edge')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-jun-addr', '44 Juniper Way', 'address', 'pl-west', 'pl-west', 'Westport', 'pl-west', 'Westport', '44 Juniper Way', 0, 'edge')")
        conn.execute("INSERT INTO place_aliases VALUES ('juniper cottage', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('ivy', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('枫林 小屋', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('ko', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-bo-ex', 'PERSON', 'Bo', 'active', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-bo-vis', 'PERSON', 'Bo Green', 'active', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-bo-mid', 'PERSON', 'Bo Rae Green', 'active', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'romantic', 'p-bo-ex', 'Bo', 'ended', '2023-01', '2023-03', 2, 0)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-ovl-1', 'PERSON', '王明', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-ovl-2', 'PERSON', '明山', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-ovl-vis', 'PERSON', '小王明', 'active', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'lives_in', 'pl-bld', 'Maple Tower', 'active', '2023-01', '2023-04', 2, 0)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('home-cabin', 'Willow Cabin', 'located_in', 'pl-west', 'Westport', 'active', '2023-01', '2023-04', 2, 0)")
        conn.commit()
    finally:
        conn.close()
    db_e = DE._connect(edge_db)
    try:
        pr_e = DE.Privacy(db_e, "owner", "Sora Takahashi", ["poison ivy grew on the wall"])
        pl_e = DE.Places(db_e, pr_e)
        assert pl_e.project("Willow Cabin") == "Westport"
        assert pl_e.project("Willow Cabin (Westport)") == "Westport"
        assert pl_e.project("Willow Cabin, Westport") == "Westport"
        assert pr_e.blocked("Bo") and not pr_e.blocked("Bo Green") and not pr_e.blocked("Bo Rae Green")
        assert pr_e.scrub_prose("Bo called yesterday.") == "A former partner called yesterday."
        assert pr_e.scrub_prose("Bo Green called yesterday.") == "Bo Green called yesterday."
        assert pr_e.scrub_prose("Bo Rae Green called.") == "Bo Rae Green called."
        assert pr_e.scrub_prose("Visited Maple Tower, Juniper & Cottage, Juniper—Cottage, Juniper: Cottage, 枫林—小屋, and Ivy; poison ivy remained.") == "Visited a residence, a residence, a residence, a residence, a residence, and a residence; poison ivy remained."
        assert pr_e.scrub_prose("小王明") == "小王明"
        assert pr_e.scrub_prose("小王明山来了") == "小王someone来了"
    finally:
        db_e.conn.close()
    # life_milestones and allergies_json feed the lowercase vocabulary too, so "poison ivy" stays intact while a capitalized hidden name "Ivy" is scrubbed.
    vocab_ivy_db = tmp_path / "vocab-ivy.db"
    shutil.copy(sora, vocab_ivy_db)
    conn = sqlite3.connect(str(vocab_ivy_db))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS place_aliases (alias_norm TEXT, place_id TEXT, metro_id TEXT, match_kind TEXT)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-west', 'Westport', 'city', NULL, 'pl-west', 'Westport', 'pl-west', 'Westport', 'Westport', 0, 'self')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-jun-addr', '44 Juniper Way', 'address', 'pl-west', 'pl-west', 'Westport', 'pl-west', 'Westport', '44 Juniper Way', 0, 'edge')")
        conn.execute("INSERT INTO place_aliases VALUES ('juniper cottage', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('ivy', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('枫林 小屋', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('bo', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO place_aliases VALUES ('ko', 'pl-jun-addr', 'pl-west', 'entity_name')")
        conn.execute("INSERT INTO life_milestones (milestone_id, year, month, period, kind, title, valence, snippet) VALUES ('ms-ivy', 2023, 5, '2023-05', 'achievement', 'Botanical', 'neutral', 'Saw poison ivy near Ivy, bo, ko, and Juniper—Cottage and 枫林—小屋.')")
        cols_pc = {r[1] for r in conn.execute("PRAGMA table_info(person_cards)").fetchall()}
        if "allergies_json" not in cols_pc:
            conn.execute("ALTER TABLE person_cards ADD COLUMN allergies_json TEXT")
        conn.execute("UPDATE person_cards SET allergies_json = '[\"poison ivy\"]' WHERE rowid = (SELECT MIN(rowid) FROM person_cards)")
        conn.commit()
    finally:
        conn.close()
    d_vocab = DE.build_dial_data(vocab_ivy_db, strict_privacy=True)
    ms_text = [json.dumps(ms, ensure_ascii=False) for ms in d_vocab["me"].get("ms", [])]
    assert any("poison ivy" in t for t in ms_text)
    assert not any("Juniper—Cottage" in t for t in ms_text)
    assert not any(re.search(r"\b(?:bo|ko)\b", t, re.I) for t in ms_text)
    assert not any("枫林—小屋" in t for t in ms_text)
    assert DE.audit(d_vocab) == {k: 0 for k in DE.audit(d_vocab)}
    # 2-char residence alias 'bo' scrubs 'Visited Bo.' while preserving 'Bo Green'.
    db_bo_res = tmp_path / "bo-res.db"
    shutil.copy(sora, db_bo_res)
    conn = sqlite3.connect(str(db_bo_res))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS place_aliases (alias_norm TEXT, place_id TEXT, metro_id TEXT, match_kind TEXT)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-bo-addr', '9 Bo Lane', 'address', 'pl-osaka', 'pl-osaka', 'Osaka', 'pl-osaka', 'Osaka', '9 Bo Lane', 0, 'edge')")
        conn.execute("INSERT INTO place_aliases VALUES ('bo', 'pl-bo-addr', 'pl-osaka', 'entity_name')")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-bg', 'PERSON', 'Bo Green', 'active', 'local', 1)")
        conn.commit()
    finally:
        conn.close()
    db_bo_conn = DE._connect(db_bo_res)
    try:
        pr_bo_res = DE.Privacy(db_bo_conn, "owner", "Sora Takahashi", [])
        assert pr_bo_res.scrub_prose("Visited bo, Bo, and BO with Bo Green.") == "Visited a residence, a residence, and a residence with Bo Green."
    finally:
        db_bo_conn.conn.close()
    # Current partner 'Bo Green' also leaves bare 'Bo' scrubbed when 'Bo' is a former partner.
    cur_partner_db = tmp_path / "cur-partner-bo.db"
    shutil.copy(edge_db, cur_partner_db)
    conn = sqlite3.connect(str(cur_partner_db))
    try:
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'romantic', 'p-bo-vis', 'Bo Green', 'active', '2024-01', '2024-06', 2, 0)")
        conn.commit()
    finally:
        conn.close()
    db_cp = DE._connect(cur_partner_db)
    try:
        pr_cp = DE.Privacy(db_cp, "owner", "Sora Takahashi", [])
        assert pr_cp.scrub_prose("Bo called yesterday.") == "A former partner called yesterday."
        assert pr_cp.scrub_prose("Bo Green called yesterday.") == "Bo Green called yesterday."
        assert not pr_cp.blocked("Bo Green")
    finally:
        db_cp.conn.close()
    # Lowercase mention of an unusual hidden name in target text must not move it to ambiguous.
    zav_db = tmp_path / "hidden-lowercase.db"
    shutil.copy(sora, zav_db)
    conn = sqlite3.connect(str(zav_db))
    try:
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-zav', 'PERSON', 'Zavrina North', 'hidden', 'local', 1)")
        conn.execute("UPDATE person_cards SET lately_text = 'zavrina called yesterday. Zavrina visited last week.' WHERE entity_id != 'owner'")
        conn.execute("INSERT INTO rel_summaries (id, subject_entity_id, object_entity_id, period, source, summary) VALUES ('zav-privacy', 'owner', 'p-renee', '2024-12', 'msum_thread', 'zavrina called yesterday. Zavrina visited last week.')")
        conn.commit()
    finally:
        conn.close()
    d_zav = DE.build_dial_data(zav_db, strict_privacy=True)
    person_blob = json.dumps(d_zav["P"], ensure_ascii=False)
    assert "zavrina" not in person_blob.lower() and "someone called yesterday" in person_blob.lower()
    assert not any(p.get("lat") for p in d_zav["P"])
    assert DE.audit(d_zav) == {k: 0 for k in DE.audit(d_zav)}
    dirty_zav = DE.DialData(dict(d_zav))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "residence_short_exact",
                 "term_guards", "person_guards", "other_guards"):
        setattr(dirty_zav, attr, getattr(d_zav, attr))
    dirty_zav["me"]["yf"]["2023"] = "Zavrina called."
    assert DE.audit(dirty_zav)["hidden"] >= 1
    dirty_zav["me"]["yf"]["2023"] = "zavrina called."
    assert DE.audit(dirty_zav)["hidden"] >= 1

    # Self-referential address row naming itself as canonical_city_name / metro_name cannot exempt itself from residence scrubbing.
    self_res_db = tmp_path / "self-res-city.db"
    shutil.copy(sora, self_res_db)
    conn = sqlite3.connect(str(self_res_db))
    try:
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-cedar-self', 'PLACE', 'Cedar Nook', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-cedar-self', 'Cedar Nook', 'address', NULL, 'pl-cedar-self', 'Cedar Nook', 'pl-cedar-self', 'Cedar Nook', 'Cedar Nook', 0, 'self')")
        conn.execute("INSERT INTO life_milestones (milestone_id, year, month, period, kind, title, valence, snippet) VALUES ('ms-cedar', 2023, 6, '2023-06', 'achievement', 'Evening Meet', 'neutral', 'We met at Cedar Nook.')")
        conn.commit()
    finally:
        conn.close()
    d_self = DE.build_dial_data(self_res_db, strict_privacy=False)
    assert not any(n[1] == "Cedar Nook" for n in d_self["N"])
    assert any("We met at a residence." in json.dumps(ms, ensure_ascii=False) for ms in d_self["me"].get("ms", []))
    assert DE.audit(d_self) == {k: 0 for k in DE.audit(d_self)}
    dirty_self = DE.DialData(dict(d_self))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "residence_short_exact",
                 "term_guards", "person_guards", "other_guards"):
        setattr(dirty_self, attr, getattr(d_self, attr))
    dirty_self["me"]["yf"]["2023"] = "We met at Cedar Nook."
    assert DE.audit(dirty_self)["address"] >= 1

    # A legacy name-only episode_participants row (empty person_entity_id) is never read: not in standalone renders, not in hosted strict renders.
    part_noid_db = tmp_path / "part-noid.db"
    shutil.copy(sora, part_noid_db)
    conn = sqlite3.connect(str(part_noid_db))
    try:
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) SELECT episode_id, '', 'Elena Vance' FROM episodes LIMIT 1")
        conn.commit()
    finally:
        conn.close()
    for strict in (False, True):
        d_noid = DE.build_dial_data(part_noid_db, strict_privacy=strict)
        assert "Elena Vance" not in json.dumps(dict(d_noid), ensure_ascii=False)
        assert DE.audit(d_noid) == {k: 0 for k in DE.audit(d_noid)}

    empty_geo_db = tmp_path / "empty-geo-strict.db"
    shutil.copy(edge_db, empty_geo_db)
    conn = sqlite3.connect(str(empty_geo_db))
    try:
        conn.execute("DELETE FROM places_geo")
        conn.execute("DELETE FROM edges_with_status WHERE predicate = 'lives_in' AND object_name = 'Osaka'")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'lives_in', 'home-cabin', 'Willow Cabin', 'active', '2023-01', '2023-04', 2, 0)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('owner', 'Sora Takahashi', 'lives_in', 'pl-jun-addr', '44 Juniper Way', 'active', '2023-01', '2023-04', 2, 0)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-cafe', 'PLACE', 'Harbor Cafe', 'active', 'local', 1)")
        conn.execute("INSERT INTO place_aliases VALUES ('harbor spot', 'pl-cafe', 'pl-west', 'entity_name')")
        conn.commit()
    finally:
        conn.close()
    d_empty = DE.build_dial_data(empty_geo_db, strict_privacy=True)
    assert DE.audit(d_empty) == {k: 0 for k in DE.audit(d_empty)}
    dirty_empty = DE.DialData(dict(d_empty))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "residence_short_exact",
                 "term_guards", "person_guards", "other_guards"):
        setattr(dirty_empty, attr, getattr(d_empty, attr))
    dirty_empty["me"]["yf"]["2023"] = "Visited Harbor Spot."
    assert DE.audit(dirty_empty)["address"] == 0
    for bad_addr in ("Visited Juniper & Cottage.", "Visited Juniper—Cottage.", "Visited Juniper: Cottage.", "Visited 枫林—小屋.", "Visited Ivy.", "Visited Ko.", "Visited ko.", "Visited KO."):
        dirty_empty["me"]["yf"]["2023"] = bad_addr
        assert DE.audit(dirty_empty)["address"] >= 1
    dirty_empty["me"]["yf"]["2023"] = "Visited Juniper & Cottage and Ivy. Bo called. 小王明山来了"
    h_empty = DE.audit(dirty_empty)
    assert h_empty["address"] >= 1 and h_empty["ex"] >= 1 and h_empty["hidden"] >= 1

    # places_geo.display_name on fine residential rows enters the residence leak terms; a real coarse city row stays clean;
    # a building row repeating its own name in canonical_city_name with NULL city ID stays scrubbed.
    disp_geo_db = tmp_path / "disp-geo.db"
    shutil.copy(sora, disp_geo_db)
    conn = sqlite3.connect(str(disp_geo_db))
    try:
        conn.execute(
            "INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) "
            "VALUES ('pl-harbor', 'Harborview', 'city', NULL, 'pl-harbor', 'Harborview', 'pl-harbor', 'Harborview', 'Harborview', 0, 'self')"
        )
        conn.execute(
            "INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) "
            "VALUES ('addr-fine', 'Cedar Nook', 'address', NULL, 'pl-harbor', 'Harborview', 'pl-harbor', 'Harborview', '742 Cedar Nook Apt 4B', 0, 'self')"
        )
        conn.execute(
            "INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) "
            "VALUES ('pl-bay', 'Bayport', 'city', NULL, 'pl-bay', 'Bayport', 'pl-bay', 'Bayport', 'Bayport', 0, 'self')"
        )
        conn.execute(
            "INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) "
            "VALUES ('addr-fine-city', '19 Pine Row', 'address', 'pl-bay', 'pl-bay', 'Bayport', 'pl-bay', 'Bayport', 'Bayport', 0, 'self')"
        )
        conn.execute(
            "INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) "
            "VALUES ('bldg-self-null', 'Willow Annex', 'address', NULL, NULL, 'Willow Annex', NULL, NULL, 'Willow Annex', 0, 'self')"
        )
        conn.commit()
    finally:
        conn.close()
    d_disp_geo = DE.build_dial_data(disp_geo_db, strict_privacy=True)
    assert DE.audit(d_disp_geo) == {k: 0 for k in DE.audit(d_disp_geo)}
    dirty_disp = DE.DialData(dict(d_disp_geo))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "residence_short_exact",
                 "term_guards", "person_guards", "other_guards"):
        setattr(dirty_disp, attr, getattr(d_disp_geo, attr))
    dirty_disp["me"]["yf"]["2023"] = "Moved into 742 Cedar Nook Apt 4B."
    assert DE.audit(dirty_disp)["address"] >= 1
    dirty_disp["me"]["yf"]["2023"] = "Moved into 19 Pine Row."
    assert DE.audit(dirty_disp)["address"] >= 1
    dirty_disp["me"]["yf"]["2023"] = "Moved into Willow Annex."
    assert DE.audit(dirty_disp)["address"] >= 1
    dirty_disp["me"]["yf"]["2023"] = "Visited Harborview."
    assert DE.audit(dirty_disp)["address"] == 0
    dirty_disp["me"]["yf"]["2023"] = "Visited Bayport."
    assert DE.audit(dirty_disp)["address"] == 0

    # Hidden nonresidential place_aliases, curly/straight apostrophe variants, and granularity='unknown' rejected in strict_privacy.
    # Two legacy episodes (one whose only source is a hidden person, one at the unknown-granularity place) are seeded and must never show.
    priv_hard_db = tmp_path / "priv-hard.db"
    shutil.copy(sora, priv_hard_db)
    conn = sqlite3.connect(str(priv_hard_db))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS place_aliases (alias_norm TEXT, place_id TEXT, metro_id TEXT, match_kind TEXT)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-hid-apo', 'PERSON', 'D''Arcy Vale', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-hid-cafe', 'PLACE', 'Hidden Roastery', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO place_aliases VALUES ('secretroast', 'pl-hid-cafe', 'pl-osaka', 'entity_name')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-unk', 'UnknownVenue', 'unknown', NULL, 'pl-unk', 'UnknownVenue', NULL, NULL, 'UnknownVenue', 0, 'self')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES (NULL, 'Hidden Unkeyed Brunch', 1, 'confirmed', 'outing', 'neutral', '2023-05-01', 2023, 5, 'day', NULL, NULL, 0, 'Met up quietly.', '[\"p-hid-apo\"]')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-unk-place', 'Venue Walk', 1, 'confirmed', 'outing', 'neutral', '2023-05-02', 2023, 5, 'day', 'pl-unk', 'UnknownVenue', 0, 'Walked outside.', '[\"ev-unk\"]')")
        conn.commit()
    finally:
        conn.close()
    d_ph = DE.build_dial_data(priv_hard_db, strict_privacy=True)
    assert DE.audit(d_ph) == {k: 0 for k in DE.audit(d_ph)}
    assert not any(x["n"] == "UnknownVenue" for x in d_ph["X"])
    assert not any(t in json.dumps(dict(d_ph), ensure_ascii=False) for t in ("Hidden Unkeyed Brunch", "Venue Walk", "UnknownVenue"))
    dirty_ph = DE.DialData(dict(d_ph))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "residence_short_exact",
                 "term_guards", "person_guards", "other_guards"):
        setattr(dirty_ph, attr, getattr(d_ph, attr))
    dirty_ph["me"]["yf"]["2023"] = "Stopped by SecretRoast."
    assert DE.audit(dirty_ph)["hidden"] >= 1
    dirty_ph["me"]["yf"]["2023"] = "D\u2019Arcy called."
    assert DE.audit(dirty_ph)["hidden"] >= 1

    # A database that still holds old episodes (unkeyed, a literal __anon_ep_0 key, a crowd, duplicate names, month precision)
    # shows none of them, standalone or hosted, and strict peer scoring checks full group size (>80) before MAX_PEOPLE cutoff.
    legacy_db = tmp_path / "legacy-episodes.db"
    shutil.copy(sora, legacy_db)
    conn = sqlite3.connect(str(legacy_db))
    try:
        shown_row = conn.execute("SELECT entity_id, preferred_name FROM person_cards WHERE entity_id != 'owner' ORDER BY entity_id LIMIT 1").fetchone()
        shown_id, other_name = shown_row[0], shown_row[1]
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES (NULL, 'Unkeyed Walk', 1, 'confirmed', 'outing', 'neutral', '2023-04-12', 2023, 4, 'day', NULL, NULL, 0, 'Walked by the river alone.', '[\"ev-unkeyed\"]')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('__anon_ep_0', 'Literal Keyed Episode', 1, 'confirmed', 'outing', 'neutral', '2023-04-13', 2023, 4, 'day', NULL, NULL, 0, 'Walked across the bridge.', '[\"ev-lit\"]')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-crowd', 'Big Gathering', 1, 'confirmed', 'social', 'positive', '2023-04-14', 2023, 4, 'day', NULL, NULL, 0, 'Big dinner with friends.', '[\"ev-crowded\"]')")
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-crowd', 'zz-d1', 'Dup Name')")
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-crowd', 'zz-d2', 'Dup Name')")
        for idx in range(8):
            conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-crowd', ?, ?)", (f"zz-unindexed-{idx:02d}", f"Guest {idx:02d}"))
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-crowd', 'zz-unindexed-namesake', ?)", (other_name,))
        # duplicate display names among guests not on the dial, plus one person who is on it
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-dup', 'Duplicate Slot Gathering', 1, 'confirmed', 'social', 'positive', '2023-04-16', 2023, 4, 'day', NULL, NULL, 0, 'Another dinner gathering.', '[\"ev-dup\"]')")
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-dup', 'aa-d1', 'Same Guest')")
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-dup', 'aa-d2', 'Same Guest')")
        for idx in range(8):
            conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-dup', ?, ?)", (f"ab-g-{idx:02d}", f"Visitor {idx:02d}"))
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-dup', ?, ?)", (shown_id, other_name))
        # month-precision (YYYY-MM) episodes with the same snippet
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-ym-1', 'June Gathering A', 1, 'confirmed', 'social', 'positive', '2023-06', 2023, 6, 'month', NULL, NULL, 0, 'Shared dinner celebration together with teammates downtown.', '[\"ev-ym1\"]')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-ym-2', 'June Gathering B', 1, 'confirmed', 'social', 'positive', '2023-06', 2023, 6, 'month', NULL, NULL, 0, 'Shared dinner celebration together with teammates downtown.', '[\"ev-ym2\"]')")
        conn.commit()
    finally:
        conn.close()
    legacy_titles = ("Unkeyed Walk", "Literal Keyed Episode", "Big Gathering", "Duplicate Slot Gathering", "June Gathering A", "June Gathering B")
    legacy_dates = ("2023-04-12", "2023-04-13", "2023-04-14", "2023-04-16")
    for strict in (False, True):
        d_legacy = DE.build_dial_data(legacy_db, strict_privacy=strict)
        blob_legacy = json.dumps(dict(d_legacy), ensure_ascii=False)
        assert "E" not in d_legacy and not any(k in p for p in d_legacy["P"] for k in ("ep", "sm"))
        assert not any(t in blob_legacy for t in legacy_titles + legacy_dates + ("Dup Name", "Same Guest", "Guest 00", "Visitor 00"))
        assert DE.audit(d_legacy) == {k: 0 for k in DE.audit(d_legacy)}

    # Strict peer scoring measures the full club size (>80) before the MAX_PEOPLE display cutoff.
    huge_club_db = tmp_path / "huge-club.db"
    shutil.copy(sora, huge_club_db)
    conn = sqlite3.connect(str(huge_club_db))
    try:
        conn.execute("DELETE FROM edges_with_status WHERE subject_entity_id != 'owner' AND object_entity_id != 'owner'")
        top_two = conn.execute(
            "SELECT pc.entity_id, pc.preferred_name FROM person_cards pc "
            "JOIN entities e ON e.id = pc.entity_id "
            "WHERE pc.entity_id != 'owner' "
            "AND COALESCE(pc.has_ended_romantic_with_ego, 0) = 0 "
            "AND LOWER(COALESCE(e.status, 'active')) != 'hidden' "
            "ORDER BY pc.entity_id LIMIT 2"
        ).fetchall()
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('grp-huge', 'GROUP', 'Giant Guild', 'active', 'local', 1)")
        for pid_m, nm_m in top_two:
            conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'member_of', 'grp-huge', 'Giant Guild', 'active', '2023-01', '2023-06', 2, 0)", (pid_m, nm_m))
        for k in range(85):
            pid_extra = f"extra-m-{k:03d}"
            nm_extra = f"Clubber {k:03d}"
            conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES (?, 'PERSON', ?, 'active', 'local', 1)", (pid_extra, nm_extra))
            conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'member_of', 'grp-huge', 'Giant Guild', 'active', '2023-01', '2023-06', 2, 0)", (pid_extra, nm_extra))
        conn.commit()
    finally:
        conn.close()
    d_hc = DE.build_dial_data(huge_club_db, strict_privacy=True)
    p_by_n = {p["n"]: p for p in d_hc["P"]}
    assert len(top_two) == 2 and all(nm in p_by_n and not p_by_n[nm].get("nb") for _, nm in top_two)


def test_strict_privacy_hidden_data_cases(sora, tmp_path):
    # Forged or self-declared metros, a hidden place's display name, a three-letter hidden name, excluding the owner by ID rather than name, and
    # circle membership by ID. Legacy episodes (a crowd, month precision, a title whose only source is a hidden person) are seeded and never show.
    db = tmp_path / "strict-cases.db"
    shutil.copy(sora, db)
    conn = sqlite3.connect(str(db))
    try:
        owner_row = conn.execute("SELECT id, preferred_name FROM entities WHERE identity_kind='owner' LIMIT 1").fetchone()
        owner_id, owner_nm = owner_row[0], owner_row[1]
        # self-promoted bare metro without geo evidence + forged canonical_city_id + comma manor city + standalone known_metro + residence lives_in edge
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-sunset', 'PLACE', 'Sunset Gardens', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-sunset', 'Sunset Gardens', 'metro', NULL, 'pl-sunset', 'Sunset Gardens', 'pl-sunset', 'Sunset Gardens', 'Sunset Gardens', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-sunset', 'Sunset Gardens', 'active', '2023-01', '2023-06', 2, 0)", (owner_id, owner_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-manor-city', 'PLACE', 'Willows Manor, Springfield', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-manor-city', 'Willows Manor, Springfield', 'city', NULL, 'pl-manor-city', 'Willows Manor, Springfield', 'pl-manor-city', 'Willows Manor, Springfield', 'Willows Manor, Springfield', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-manor-city', 'Willows Manor, Springfield', 'active', '2023-01', '2023-06', 2, 0)", (owner_id, owner_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-boston', 'PLACE', 'Boston', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-boston', 'Boston', 'metro', NULL, 'pl-boston', 'Boston', 'pl-boston', 'Boston', 'Boston', 0, 'known_metro')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('addr-forged', 'Maple Villa', 'address', NULL, 'pl-forged-missing', 'Mapleforge', 'pl-forged-missing', 'Mapleforge', '742 Maple Villa Apt 1', 0, 'self')")
        # hidden geography, an 'active' romantic edge qualified broken_up, and a hidden located_in child
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-hid-geo', 'PLACE', 'Redacted Place', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-hid-geo', 'Redacted Place', 'venue', NULL, NULL, NULL, NULL, NULL, 'Velvet Cellar Lounge', 0, 'self')")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-hid-in-bos', 'PLACE', 'Hidden Attic', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('pl-hid-in-bos', 'Hidden Attic', 'located_in', 'pl-boston', 'Boston', 'active', '2023-01', '2023-06', 1, 0)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-ex-broken', 'PERSON', 'Clara Broken', 'active', 'local', 1)")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, has_ended_romantic_with_ego, compact_card_md) VALUES ('p-ex-broken', 'Clara Broken', 1, 0, 0, 1, 0, 1, '')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, qualifier, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'romantic', 'broken_up', 'p-ex-broken', 'Clara Broken', 'active', '2022-01', '2023-01', 2, 0)", (owner_id, owner_nm))
        # unambiguous three-letter hidden person
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-hid-ugo', 'PERSON', 'Ugo Vance', 'hidden', 'local', 1)")
        # distinct person sharing owner_name + >10 attendees + standalone Boston residence
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-twin-owner', 'PERSON', ?, 'active', 'local', 1)", (owner_nm,))
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, compact_card_md) VALUES ('p-twin-owner', ?, 1, 0, 0, 1, 0, '')", (owner_nm,))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-eleven', 'PERSON', 'Zara Eleventh', 'active', 'local', 1)")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, compact_card_md) VALUES ('p-eleven', 'Zara Eleventh', 1, 0, 0, 1, 0, '')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('p-eleven', 'Zara Eleventh', 'lives_in', 'pl-boston', 'Boston', 'active', '2023-01', '2023-07', 2, 0)")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-big-cast', 'Crowded Feast', 1, 'confirmed', 'social', 'positive', '2023-07-08', 2023, 7, 'day', 'pl-hid-in-bos', 'Hidden Attic', 0, 'Long table dinner.', '[\"ev-crowd\"]')")
        for k in range(11):
            pid_c = f"aa-cast-{k:02d}"
            nm_c = f"Guestcap {k:02d}"
            conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES (?, 'PERSON', ?, 'active', 'local', 1)", (pid_c, nm_c))
            conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-big-cast', ?, ?)", (pid_c, nm_c))
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-big-cast', 'p-twin-owner', ?)", (owner_nm,))
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('ep-big-cast', 'p-eleven', 'Zara Eleventh')")
        # month-precision legacy episodes on the 15th
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-m15-a', 'July Retreat A', 1, 'confirmed', 'trip', 'positive', '2023-07-15', 2023, 7, 'month', NULL, NULL, 0, 'Coastline retreat gathering with friends in summer.', '[\"ev-m15a\"]')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-m15-b', 'July Retreat B', 1, 'confirmed', 'trip', 'positive', '2023-07-15', 2023, 7, 'day', NULL, NULL, 0, 'Coastline retreat gathering with friends in summer.', '[\"ev-m15b\"]')")
        # a legacy episode whose only source is a hidden person
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-unkeyed-src', ?, 1, 'confirmed', 'outing', 'neutral', '2023-06-05', 2023, 6, 'day', NULL, NULL, 0, 'Quiet dinner.', '[\"p-hid-ugo\"]')", (f"{owner_nm}'s Lantern Supper (2023-06)",))
        # 82 local + 2 global members in one group must exceed the 80-member cutoff in strict mode
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('grp-mixed-84', 'GROUP', 'Mixed Guild', 'active', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('p-eleven', 'Zara Eleventh', 'member_of', 'grp-mixed-84', 'Mixed Guild', 'active', '2023-01', '2023-06', 2, 0)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('p-twin-owner', ?, 'member_of', 'grp-mixed-84', 'Mixed Guild', 'active', '2023-01', '2023-06', 2, 0)", (owner_nm,))
        for k in range(82):
            lid = f"loc-m-{k:02d}"
            lnm = f"Localmem {k:02d}"
            conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES (?, 'PERSON', ?, 'active', 'local', 0)", (lid, lnm))
            conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'member_of', 'grp-mixed-84', 'Mixed Guild', 'active', '2023-01', '2023-06', 2, 0)", (lid, lnm))
        conn.commit()
    finally:
        conn.close()

    d = DE.build_dial_data(db, strict_privacy=True)
    assert DE.audit(d) == {k: 0 for k in DE.audit(d)}
    assert not any(x["n"] in ("Sunset Gardens", "Willows Manor, Springfield", "Maple Villa", "Mapleforge") for x in d["X"])
    assert not any(p["n"] == "Clara Broken" for p in d["P"])
    assert "E" not in d and not any(k in p for p in d["P"] for k in ("ep", "sm"))
    assert not any(t in json.dumps(dict(d), ensure_ascii=False) for t in ("Crowded Feast", "July Retreat A", "July Retreat B", "Lantern Supper", "Guestcap 00", "2023-07-15", "2023-07-08"))
    zara = next(p for p in d["P"] if p["n"] == "Zara Eleventh")
    assert zara.get("c") == "Boston" and "ep" not in zara
    twin = next(p for p in d["P"] if p["n"] == owner_nm)
    assert not any("Mixed Guild" in nb[2] for nb in zara.get("nb", []))
    assert twin is not None

    dirty = DE.DialData(dict(d))
    for attr in ("ex_terms", "ex_only_terms", "ex_short_exact", "hidden_names", "hidden_short_exact",
                 "hidden_person_terms", "hidden_person_short_exact", "hidden_other_terms",
                 "hidden_other_short_exact", "residence_terms", "residence_short_exact",
                 "term_guards", "person_guards", "other_guards"):
        setattr(dirty, attr, getattr(d, attr))
    dirty["me"]["yf"]["2023"] = "Lives at Sunset Gardens."
    assert DE.audit(dirty)["address"] >= 1
    dirty["me"]["yf"]["2023"] = "Lives at Willows Manor, Springfield."
    assert DE.audit(dirty)["address"] >= 1
    dirty["me"]["yf"]["2023"] = "Met at Velvet Cellar Lounge."
    assert DE.audit(dirty)["hidden"] >= 1
    dirty["me"]["yf"]["2023"] = "Spoke with Ugo yesterday."
    assert DE.audit(dirty)["hidden"] >= 1
    dirty["me"]["yf"]["2023"] = "Talked to Clara Broken."
    assert DE.audit(dirty)["ex"] >= 1

    # legacy unkeyed and literal 'anon:0' episodes, with a participant who is a real person on the dial, leave nothing on that person's card
    anon_db = tmp_path / "anon-tuple.db"
    shutil.copy(sora, anon_db)
    conn = sqlite3.connect(str(anon_db))
    try:
        z_row = conn.execute("SELECT entity_id, preferred_name FROM person_cards WHERE entity_id != 'owner' ORDER BY entity_id LIMIT 1").fetchone()
        z_pid, z_nm = z_row[0], z_row[1]
        conn.execute("DELETE FROM episodes")
        conn.execute("DELETE FROM episode_participants")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES (NULL, 'First Unkeyed Walk', 1, 'confirmed', 'outing', 'neutral', '2023-08-02', 2023, 8, 'day', NULL, NULL, 0, 'Morning walk.', '[\"ev-u0\"]')")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('anon:0', 'Literal Keyed Picnic', 1, 'confirmed', 'social', 'positive', '2023-08-01', 2023, 8, 'day', NULL, NULL, 0, 'Afternoon picnic.', '[\"ev-l0\"]')")
        conn.execute("INSERT INTO episode_participants (episode_id, person_entity_id, person_name) VALUES ('anon:0', ?, ?)", (z_pid, z_nm))
        conn.commit()
    finally:
        conn.close()
    d_anon = DE.build_dial_data(anon_db, strict_privacy=False)
    z_card = next(p for p in d_anon["P"] if p["n"] == z_nm)
    assert "ep" not in z_card and "E" not in d_anon
    assert not any(t in json.dumps(dict(d_anon), ensure_ascii=False) for t in ("First Unkeyed Walk", "Literal Keyed Picnic", "Afternoon picnic", "2023-08-01", "2023-08-02"))

    # An unverified metro on a coarse city falls back, names like "Suites" count as fine-grained, name-only lookup stops at a blocked
    # ancestor, and a legacy ex_dominated episode shows nowhere.
    places_db = tmp_path / "strict-places.db"
    shutil.copy(sora, places_db)
    conn = sqlite3.connect(str(places_db))
    try:
        owner_row = conn.execute("SELECT id, preferred_name FROM entities WHERE identity_kind='owner' LIMIT 1").fetchone()
        me_id, me_nm = owner_row[0], owner_row[1]
        friend_row = conn.execute("SELECT entity_id, preferred_name FROM person_cards WHERE entity_id != 'owner' ORDER BY entity_id LIMIT 1").fetchone()
        pal_id, pal_nm = friend_row[0], friend_row[1]
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-suites', 'PLACE', 'Juniper Suites, Brighton', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-suites', 'Juniper Suites, Brighton', 'city', NULL, 'pl-suites', 'Juniper Suites, Brighton', 'pl-suites', 'Juniper Suites, Brighton', 'Juniper Suites, Brighton', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-suites', 'Juniper Suites, Brighton', 'active', '2023-01', '2023-06', 2, 0)", (me_id, me_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-cedar', 'PLACE', 'Cedar Nook, Merriton', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-cedar', 'Cedar Nook, Merriton', 'metro', NULL, 'pl-cedar', 'Cedar Nook, Merriton', 'pl-cedar', 'Cedar Nook, Merriton', 'Cedar Nook, Merriton', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-cedar', 'Cedar Nook, Merriton', 'active', '2023-01', '2023-06', 3, 0)", (pal_id, pal_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-cedar-me', 'PLACE', 'Cedar Nook, Fernvale, Maine', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-cedar-me', 'Cedar Nook, Fernvale, Maine', 'metro', NULL, 'pl-cedar-me', 'Cedar Nook, Fernvale, Maine', 'pl-cedar-me', 'Cedar Nook, Fernvale, Maine', 'Cedar Nook, Fernvale, Maine', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-cedar-me', 'Cedar Nook, Fernvale, Maine', 'active', '2023-01', '2023-06', 3, 0)", (pal_id, pal_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES ('pl-alder', 'PLACE', 'Alder Hollow', 'active', 'local', 1, 'A private residence in Fernvale, which is a city in Maine.')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-alder', 'Alder Hollow', 'metro', NULL, 'pl-alder', 'Alder Hollow', 'pl-alder', 'Alder Hollow', 'Alder Hollow', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-alder', 'Alder Hollow', 'active', '2023-01', '2023-06', 3, 0)", (pal_id, pal_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES ('pl-willow-glen', 'PLACE', 'Willow Glen', 'active', 'local', 1, 'Willow Glen is a city park in Fernvale.')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-willow-glen', 'Willow Glen', 'metro', NULL, 'pl-willow-glen', 'Willow Glen', 'pl-willow-glen', 'Willow Glen', 'Willow Glen', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'traveled_to', 'pl-willow-glen', 'Willow Glen', 'active', '2023-06', '2023-06', 2, 0)", (me_id, me_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES ('pl-stonevale', 'PLACE', 'Stonevale', 'active', 'local', 1, 'Stonevale is a city with historic buildings.')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-stonevale', 'Stonevale', 'metro', NULL, 'pl-stonevale', 'Stonevale', 'pl-stonevale', 'Stonevale', 'Stonevale', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'traveled_to', 'pl-stonevale', 'Stonevale', 'active', '2023-06', '2023-06', 2, 0)", (me_id, me_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES ('pl-oakton', 'PLACE', 'Oakton', 'active', 'local', 1, 'Oakton is a city with a park.')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-oakton', 'Oakton', 'metro', NULL, 'pl-oakton', 'Oakton', 'pl-oakton', 'Oakton', 'Oakton', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'traveled_to', 'pl-oakton', 'Oakton', 'active', '2023-06', '2023-06', 2, 0)", (me_id, me_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-spring', 'PLACE', 'Springdale, Maine', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-spring', 'Springdale, Maine', 'city', NULL, 'pl-spring', 'Springdale, Maine', 'pl-missing-metro', 'FakeUnverified', 'Springdale, Maine', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'traveled_to', 'pl-spring', 'Springdale, Maine', 'active', '2023-05', '2023-05', 2, 0)", (me_id, me_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-vis-child', 'PLACE', 'Sunny Room', 'active', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-hid-mid', 'PLACE', 'Secret Dorm', 'hidden', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('pl-vis-child', 'Sunny Room', 'located_in', 'pl-hid-mid', 'Secret Dorm', 'active', '2023-01', '2023-06', 1, 0)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('pl-hid-mid', 'Secret Dorm', 'located_in', 'pl-spring', 'Springdale, Maine', 'active', '2023-01', '2023-06', 1, 0)")
        conn.execute("INSERT INTO episodes (episode_id, title, owner_attended, status, event_kind, valence, ex_dominated, start_date, year, month, date_precision, primary_place_id, primary_place_name, away_from_home, snippet, source_event_ids) VALUES ('ep-exd', 'Garden Dinner', 1, 'confirmed', 'social', 'positive', 1, '2023-07-04', 2023, 7, 'day', NULL, 'Sunny Room', 0, 'Quiet dinner outside.', '[\"ev-exd\"]')")
        conn.commit()
    finally:
        conn.close()
    d_places = DE.build_dial_data(places_db, strict_privacy=True)
    assert DE.audit(d_places) == {k: 0 for k in DE.audit(d_places)}
    assert not any("Juniper Suites" in x["n"] for x in d_places["X"])
    assert not any("Cedar Nook" in x["n"] for x in d_places["X"])
    assert not any("Alder Hollow" in x["n"] for x in d_places["X"])
    assert not any("Willow Glen" in x["n"] for x in d_places["X"])
    pal_card = next(p for p in d_places["P"] if p["n"] == pal_nm)
    assert all("Cedar Nook" not in d_places["X"][f[7]]["n"] and "Alder Hollow" not in d_places["X"][f[7]]["n"] for f in pal_card.get("fx", []) if f[7] >= 0)
    assert any(x["n"] == "Oakton" for x in d_places["X"])
    assert any(x["n"] == "Stonevale" for x in d_places["X"])
    assert not any(x["n"] == "FakeUnverified" for x in d_places["X"])
    assert "E" not in d_places and "Garden Dinner" not in json.dumps(dict(d_places), ensure_ascii=False)


def test_the_layout_keeps_people_on_the_dial_and_apart():
    people = [{"n": f"Person {k}", "fm": k % 24, "cb": 90 - k} for k in range(60)]
    DE.layout_dial(people, 24)
    assert all(abs(p["x"]) < 460 and abs(p["y"]) < 460 and p["sz"] > 0 for p in people)
    close = sum(1 for i, a in enumerate(people) for b in people[i + 1:] if (a["x"] - b["x"]) ** 2 + (a["y"] - b["y"]) ** 2 < (a["sz"] + b["sz"] - 4) ** 2)
    assert close <= 3
    assert DE.mask_hex({0, 23}, 24) == "800001" and DE.mask_hex(set(), 120) == "0" * 30 and DE.month_level(0) == 0 and 1 <= DE.month_level(10) <= 9


# ----------------------------------------------------------------------------- cards: a page for every place, school, workplace, group and interest
INES, TOMAS, BEA, RUI, SOFIA, JOANA = "Inês Duarte", "Tomás Rocha", "Beatriz Lopes", "Rui Faria", "Sofia Mendes", "Joana Pires"
CARD_THINGS = {"Lisbon": "pl-lisbon", "Porto": "pl-porto", "Faro": "pl-faro", "Tagus Analytics": "o-tagus", "Lisbon Polytechnic": "s-poly", "Alfama Choir": "g-choir",
               "Chess": "a-chess", "Mondego Volunteers": "g-vol", "Riverside Cafe": "o-cafe", "Atlantic Sailing School": "s-sail", "Coimbra": "pl-coimbra"}


def node_ties(data: dict, name: str) -> dict[str, tuple]:
    """Everyone a thing's card lists, by person: (what they are to it, status, first, last), straight from the data the card reads."""
    node = next(n for n in data["N"] if n[1] == name)
    return {data["P"][r[0]]["n"]: (data["NR"][r[1]], r[2], r[3], r[4]) for r in node[5]}


def test_a_city_card_keeps_every_standing_dated_and_a_visit_never_blooms_around_a_person(cards_render):
    _, data = cards_render
    assert data["NR"] == DE.SAT_ALL and DE.SAT_ALL[:len(DE.SAT_REL)] == DE.SAT_REL and DE.SAT_ALL[-2:] == ["Visited", "Planning visit to"]
    assert node_ties(data, "Lisbon") == {                                       # lives here now, lived here before, is from here, visited
        INES: ("Lives in", 0, "2022-01", "2024-12"), SOFIA: ("Lives in", 0, "2022-03", "2024-12"), TOMAS: ("Lived in", 1, "2022-01", "2023-06"),
        JOANA: ("From", 0, "2022-01", "2024-12"), BEA: ("Visited", 0, "2023-05", "2023-05")}
    porto = node_ties(data, "Porto")
    assert porto[BEA][0] == "Lives in" and porto[JOANA][0] == "Lives in"
    assert porto[INES] == ("Visited", 0, "2022-06", "2022-06") and porto[RUI] == ("Planning visit to", 2, "2024-11", "2024-12")   # a visit, and a visit only planned
    pages = {x["n"]: x for x in data["X"]}
    assert pages["Lisbon"]["me"][0] == "Lives in" and pages["Porto"]["me"][0] == "Visited"                                           # your own tie
    assert all(r[1] < len(DE.SAT_REL) for p in data["P"] for r in p.get("sa", []))                                                 # visits are for the card alone


def test_school_work_group_and_interest_cards_tell_who_is_there_now_from_who_was(cards_render):
    _, data = cards_render
    work = node_ties(data, "Tagus Analytics")
    assert work[INES] == ("Works at", 0, "2022-01", "2024-12") and work[TOMAS] == ("Worked at", 1, "2022-01", "2022-12")
    assert work[RUI] == ("Works at", 0, "2022-01", "2022-06") and work[RUI][3][:4] < str(DE.Span(2022, 1, 36).year_of(35))        # not ended, but last noted in an earlier year
    assert node_ties(data, "Lisbon Polytechnic") == {SOFIA: ("Studied at", 0, "2022-03", "2024-12"), INES: ("Studied at", 1, "2022-01", "2022-06")}   # a student, an alumna
    assert node_ties(data, "Alfama Choir") == {INES: ("Member of", 0, "2022-02", "2024-12"), SOFIA: ("Member of", 0, "2022-03", "2024-12"), TOMAS: ("Former member", 1, "2022-02", "2022-10")}
    assert node_ties(data, "Chess") == {INES: ("Enjoys", 0, "", ""), BEA: ("Enjoys", 0, "", "")}
    for node in data["N"]:
        assert len(node) == 10 and node[0] in range(5) and isinstance(node[5], list)
        assert [r for r in node[5] if r[2] not in (0, 1, 2) or not 0 <= r[1] < len(data["NR"])] == []


def test_a_thing_with_one_person_has_a_card_and_no_page_and_its_description_is_cleaned(cards_render):
    doc, data = cards_render
    pages = {x["n"] for x in data["X"]}
    card_only = {n[1]: n for n in data["N"] if n[2] < 0}
    assert {"Faro", "Mondego Volunteers", "Riverside Cafe", "Atlantic Sailing School"} <= set(card_only) and not pages & set(card_only)
    assert {"Lisbon", "Porto", "Tagus Analytics", "Lisbon Polytechnic", "Alfama Choir", "Chess"} <= pages
    mondego = card_only["Mondego Volunteers"][7]
    assert mondego.startswith("Mondego Volunteers plant trees along the river each spring.") and "Booking" not in mondego     # the sentence with a booking number is left out
    assert card_only["Riverside Cafe"][7] == ""                                                                              # "A local business." says nothing
    assert card_only["Faro"][8] == "city" and card_only["Mondego Volunteers"][8] == ""                                       # how coarse a place is; nothing for a group
    blob = doc + json.dumps(dict(data), ensure_ascii=False)
    assert PHONE not in blob and "4400123987" not in blob


LEGACY_EPISODES = ("Porto Weekend", "Choir Concert", "Faro Getaway", "Quiet Dinner", "2022-06-10", "2023-03-18", "2023-08-05", "2024-02-02", "A weekend of food and long walks")


def test_the_four_legacy_episodes_in_the_cards_database_are_not_in_the_page_and_nothing_else_changes(cards_render, cards, tmp_path):
    doc, data = cards_render
    blob = doc + json.dumps(dict(data), ensure_ascii=False)
    assert not any(t in blob for t in LEGACY_EPISODES)
    assert "E" not in data and not any(k in p for p in data["P"] for k in ("ep", "sm")) and not any("ep" in x for x in data["X"])
    assert {"Porto", "Lisbon"} <= {x["n"] for x in data["X"]} and "Faro" in {n[1] for n in data["N"]}      # the places the old episodes named still stand, from their own ties
    # the same database with both episode tables emptied builds the same data (without stored scores, which are set aside when old episode rows exist)
    base, emptied = tmp_path / "cards-base.db", tmp_path / "no-episodes.db"
    base.write_bytes(cards.read_bytes())
    c = sqlite3.connect(str(base))
    c.execute("DROP TABLE entity_metrics")
    c.commit()
    c.close()
    emptied.write_bytes(base.read_bytes())
    c = sqlite3.connect(str(emptied))
    c.execute("DELETE FROM episode_participants")
    c.execute("DELETE FROM episodes")
    c.commit()
    c.close()
    assert json.loads(json.dumps(dict(DE.build_dial_data(emptied)))) == json.loads(json.dumps(dict(DE.build_dial_data(base))))


def test_a_name_that_holds_a_number_is_not_a_person(tmp_path):
    path = make_cards(tmp_path / "num.db")
    c = sqlite3.connect(str(path))
    c.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-num', 'PERSON', 'Ana 351912345678', 'named', 'contact', 1)")
    c.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, first_seen, last_seen) VALUES ('owner', 'Mara Quinn', 'friend_of', 'p-num', 'Ana 351912345678', '2022-01', '2024-12')")
    c.commit()
    c.close()
    data = DE.build_dial_data(path)
    assert len(data["P"]) == 6 and not any(DE.has_long_digits(p["n"]) for p in data["P"])
    assert DE.audit(data)["digits"] == 0


def test_the_audit_counts_a_run_of_digits_and_a_card_that_points_nowhere(cards_render):
    _, data = cards_render
    assert not any(DE.audit(data).values())

    def broken(edit) -> dict:
        d = json.loads(json.dumps(dict(data)))
        edit(d)
        return DE.audit(d, ex_terms=[], hidden=frozenset())

    assert broken(lambda d: d["P"][0].update(n=d["P"][0]["n"] + " 4155550123"))["digits"] >= 1
    assert broken(lambda d: d["N"][7].__setitem__(7, "Booking 20240011223344 is held."))["digits"] >= 1
    assert broken(lambda d: d["N"][0][5].append([999, 0, 0, "", "", 0]))["card_ref"] >= 1             # a tie to no one
    assert broken(lambda d: d["N"][0][5].append([0, 99, 0, "", "", 0]))["card_ref"] >= 1              # a tie that is nothing known
    assert broken(lambda d: d["N"][0].pop())["card_ref"] >= 1                                         # a card with no description fields
    assert broken(lambda d: d["P"][0]["fx"][0].append(999))["card_ref"] >= 1                          # a fact that leads to no card
    assert broken(lambda d: d["N"][0].__setitem__(9, "12 Elm Street"))["sat_place"] >= 1              # the metro a card names must be a city too


def test_everything_with_a_card_can_be_found_by_name_and_search_lists_no_moments(cards_render):
    _, data = cards_render
    findable = {x["n"] for x in data["X"]} | {n[1] for n in data["N"] if n[2] < 0}      # what the page's search lists: pages, and things with a card only
    assert set(CARD_THINGS) <= findable
    # one rule for the names of a place, a school, a workplace and a group (the same people are counted on its row and on its card)
    views = UI.JS_VIEWS
    assert views.count("""<span class="row-count">' + ent.ties.length + '</span></button>""") >= 2          # Places and search rows
    assert "things = X.map(" in views and "N.map((n, j) => n[2] < 0" in views
    assert "Places, schools, work, groups and interests" in views
    assert "A person, a place" in UI.HTML and "a moment" not in UI.HTML.split('id="searchQ"', 1)[1].split(">", 1)[0]      # the search box no longer invites a moment


# What the card of each thing says, run from the page's own source: the card model, the routing of a tap and the choice of hairlines, against the data of
# the invented persona. Everything is cut from JS_CORE, so a change to the page changes this test.
CARD_JS = r"""
const find = name => {
  for (let i = 0; i < X.length; i++) if (X[i].n === name) return {k: 'x', i};
  for (let j = 0; j < N.length; j++) if (N[j][1] === name && N[j][2] < 0) return {k: 'n', i: j};
  return null;
};
const nameOf = w => typeof w === 'number' ? P[w].n : w;
const out = {things: {}, route: {}, fan: {}};
__NAMES__.forEach(name => {
  const e = Ent.get(find(name)), groups = {};
  e.ties.forEach(t => { (groups[t.g] = groups[t.g] || []).push(nameOf(t.who)); });
  Object.keys(groups).forEach(g => groups[g].sort());
  out.things[name] = {kind: e.kind, badge: e.badge, key: e.key, total: e.ties.length, nowN: e.nowN, say: e.say, groups, dial: e.dial.map(nameOf), cur: Array.from(e.cur).map(nameOf).sort(),
    strong: Array.from(e.strong).map(nameOf).sort(), bio: e.bio, me: !!e.me, hasEvents: 'eps' in e || 'months' in e};
});
const S = {view: 'places', arg: '', sel: null, pd: 0}, calls = [];
const go = (...a) => { calls.push(JSON.parse(JSON.stringify(a))); };
const selKey = s => !s ? '' : s.k + s.i + (s.a != null ? '@' + s.a : '');
__ROUTE__
const idx = nm => P.findIndex(p => p.n === nm);
const run = (view, sel, to) => { S.view = view; S.arg = ''; S.sel = sel; calls.length = 0; openSel(to); return calls.slice(); };
const lisbon = find('Lisbon'), porto = find('Porto'), mondego = find('Mondego Volunteers'), ines = idx('Inês Duarte'), sofia = idx('Sofia Mendes'), tomas = idx('Tomás Rocha');
out.legacy = {eKeyIsACard: isEnt({k: 'e', i: 0})};
out.route = {
  fromPlaces: run('places', null, {k: 'x', i: lisbon.i}),
  fromYears: run('years', {k: 'm', i: 14}, {k: 'x', i: porto.i}),
  fromPeopleAround: run('people', {k: 'p', i: ines}, {k: 'x', i: lisbon.i}),
  fromPeopleNotAround: run('people', {k: 'p', i: sofia}, {k: 'x', i: porto.i}),
  fromPeopleCardOnly: run('people', {k: 'p', i: tomas}, {k: 'n', i: mondego.i}),
  fromCircles: run('circles', {k: 'c', i: 0}, {k: 'x', i: porto.i}),
  fromDial: run('dial', null, {k: 'x', i: lisbon.i}),
  fromDialBesidePerson: run('dial', {k: 'p', i: ines}, {k: 'x', i: lisbon.i}),
  fromDialCard: run('dial', {k: 'x', i: lisbon.i}, {k: 'x', i: porto.i}),
  samePlace: run('dial', {k: 'x', i: lisbon.i}, {k: 'x', i: lisbon.i}),
  aPersonStays: run('places', null, {k: 'p', i: ines}),
  aMonthStays: run('years', null, {k: 'm', i: 3}),
};
const FAN_MAX = 36;
__FAN__
const rng = (a, b) => Array.from({length: b - a}, (_, i) => a + i);
const pick = (n, strong, cur) => fanPick(rng(0, n), {strong: new Set(strong), cur: new Set(cur)});
out.fan = {few: pick(10, [], []), lasting: pick(54, rng(0, 20), []), now: pick(80, rng(0, 80), rng(0, 12)), nobodyNow: pick(54, rng(0, 54), []), tooManyNow: pick(80, rng(0, 80), rng(0, 50))};
return out;
"""


@pytest.fixture(scope="module")
def cards_js(cards_render, tmp_path_factory):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    _, data = cards_render
    core = UI.JS_CORE
    route = core[core.index("function beside(sel, toDial) {"):core.index("function closePane()")]
    fan = core[core.index("function fanPick(share, ent) {"):core.index("  const dots2")]
    body = CARD_JS.replace("__NAMES__", json.dumps(list(CARD_THINGS))).replace("__ROUTE__", route).replace("__FAN__", fan)
    work = tmp_path_factory.mktemp("cardjs")
    (work / "data.json").write_text(json.dumps(dict(data)), encoding="utf-8")
    script = (
        "const fs = require('node:fs');\n"
        "globalThis.window = {__DIAL_DATA__: JSON.parse(fs.readFileSync(process.argv[2], 'utf8')), matchMedia: () => ({matches: false})};\n"
        "globalThis.document = {querySelector: () => ({}), querySelectorAll: () => [], documentElement: {getAttribute: () => 'dark'}};\n"
        "const result = " + core[:core.index("/* ---------- where you are: view, argument, selection */")] + "\n" + body + "\n})();\n"
        "process.stdout.write(JSON.stringify(result));\n"
    )
    (work / "run.js").write_text(script, encoding="utf-8")
    done = subprocess.run([node, str(work / "run.js"), str(work / "data.json")], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[:600]
    return json.loads(done.stdout)


def test_a_citys_card_groups_its_ties_by_standing(cards_js):
    lisbon = cards_js["things"]["Lisbon"]
    assert lisbon["groups"] == {"now": [INES, SOFIA], "past": [TOMAS], "from": [JOANA], "visit": [BEA]}
    assert lisbon["nowN"] == 2 and lisbon["total"] == 5 and lisbon["badge"] == "City" and lisbon["me"]
    assert lisbon["say"] == "5 people connected · 2 live here now"
    assert sorted(lisbon["cur"]) == sorted([INES, SOFIA]) and BEA not in lisbon["strong"] and TOMAS in lisbon["strong"]        # a visit is no lasting tie
    porto = cards_js["things"]["Porto"]
    assert porto["groups"] == {"now": [BEA, JOANA], "visit": [INES], "plan": [RUI]} and porto["strong"] == sorted([BEA, JOANA])
    faro = cards_js["things"]["Faro"]
    assert faro["key"].startswith("n") and faro["groups"] == {"visit": [INES]} and faro["badge"] == "City" and faro["nowN"] == 0         # a card with no page of its own


def test_school_and_workplace_cards_separate_now_from_alumni_and_from_a_tie_not_noted_this_year(cards_js):
    work = cards_js["things"]["Tagus Analytics"]
    assert work["groups"] == {"now": [INES], "past": [TOMAS], "tie": [RUI]} and work["badge"] == "Workplace" and work["cur"] == [INES]
    assert work["say"] == "3 people connected · 1 works here now"
    school = cards_js["things"]["Lisbon Polytechnic"]
    assert school["groups"] == {"now": [SOFIA], "past": [INES]} and school["badge"] == "School" and school["cur"] == [SOFIA]       # the student their own card names, and an alumna
    assert cards_js["things"]["Atlantic Sailing School"]["groups"] == {"past": [BEA]}
    choir, chess = cards_js["things"]["Alfama Choir"], cards_js["things"]["Chess"]
    assert choir["groups"] == {"now": [INES, SOFIA], "past": [TOMAS]} and choir["badge"] == "Group"
    assert chess["groups"] == {"now": [BEA, INES]} and chess["badge"] == "Interest"
    assert cards_js["things"]["Riverside Cafe"]["groups"] == {"past": [RUI]} and cards_js["things"]["Mondego Volunteers"]["groups"] == {"now": [TOMAS]}


def test_places_list_search_and_card_count_the_same_people_the_database_ties_to_each_thing(cards, cards_js):
    conn = sqlite3.connect(str(cards))
    try:
        for name, oid in CARD_THINGS.items():
            expected = conn.execute("SELECT COUNT(DISTINCT subject_entity_id) FROM edges_with_status WHERE object_entity_id = ? AND subject_entity_id != 'owner'", (oid,)).fetchone()[0]
            assert cards_js["things"][name]["total"] == expected, name
    finally:
        conn.close()


def test_no_card_holds_a_moment_and_the_page_has_no_moment_surface(cards_js):
    assert cards_js["legacy"] == {"eKeyIsACard": False}                                  # an old "#dial~e3" address opens nothing: only places, schools, work, groups and interests have cards
    assert not any(t["hasEvents"] for t in cards_js["things"].values())                  # no card keeps a list of moments or the months of any
    script = UI.JS_CORE + UI.JS_VIEWS
    for retired in ("D.E", "E.map(", "const ep =", "epAt", "epMonth", "yearEps", "EVK", "momentRow", "momentLink", "eventRow", "renderEvent", "whoChips", "keyFirst",
                    "p.sm", "p.ep", "x.ep", "'Moments'", "Shared moment", "Moments this month", "Moments they shared", "moment's own card", "roMoments", "roMomLab", "roMo\""):
        assert retired not in script and retired not in UI.HTML, retired
    assert not re.search(r"\bmoments?\b", script + UI.HTML, re.I), "no surface of the page names a moment"
    assert "mo-wrap" not in UI.CSS and ".hit-m" not in UI.CSS and "@keyframes flash" not in UI.CSS                        # and no style is left for one


def test_a_tap_on_any_card_from_any_view_comes_to_the_dial(cards_js):
    route = cards_js["route"]
    lisbon_x = route["fromPlaces"][0][2]["i"]
    assert route["fromPlaces"] == [["dial", "", {"k": "x", "i": lisbon_x}]]                                          # Places → the dial
    assert [c[0] for c in route["fromYears"]] == ["dial"] and route["fromYears"][0][2]["k"] == "x"                     # Years (a month's place) → the dial
    assert route["fromCircles"][0][0] == "dial" and route["fromCircles"][0][2]["k"] == "x"
    ines = route["fromPeopleAround"][0][2].get("a")
    assert route["fromPeopleAround"][0][0] == "dial" and isinstance(ines, int)                                          # a person's page → the dial, beside them: it is one of their surroundings
    assert "a" not in route["fromPeopleNotAround"][0][2] and route["fromPeopleNotAround"][0][0] == "dial"               # …and on its own when it is not
    assert route["fromPeopleCardOnly"][0][0] == "dial" and route["fromPeopleCardOnly"][0][2]["k"] == "n" and "a" in route["fromPeopleCardOnly"][0][2]
    assert route["fromDial"] == [["dial", "", {"k": "x", "i": lisbon_x}]]                                              # on the dial already: the card opens in place
    assert route["fromDialBesidePerson"][0][2]["a"] == ines
    assert route["fromDialCard"][0][2]["k"] == "x" and "a" not in route["fromDialCard"][0][2]                           # from one card to another
    assert route["samePlace"] == []                                                                                     # the card already open is not opened again
    assert route["aPersonStays"][0][0] == "places" and route["aMonthStays"][0][0] == "years"                            # only the things on the dial come to it


def test_hairlines_never_leave_a_thing_with_people_bare(cards_js):
    fan = cards_js["fan"]
    assert fan["few"] == list(range(10))                                  # few enough to read: everyone
    assert fan["lasting"] == list(range(20))                              # too many, so the lasting ties
    assert fan["now"] == list(range(12))                                  # then only the ones that hold now
    assert fan["nobodyNow"] == list(range(36)) and fan["tooManyNow"] == list(range(36))      # then the closest few, never none


def test_the_cards_page_is_offline_dynamic_and_safe_whatever_the_names(cards, cards_render, tmp_path):
    doc, data = cards_render
    st = data["st"]
    assert (st["nm"], st["y0"], st["m0"]) == (36, 2022, 1) and len(data["me"]["mo"]) == 36 and sum(1 for m in data["me"]["mo"] if m[0] or m[1]) == 36
    assert doc.startswith("<!doctype html>" + UI.CSP_META) and doc.count("Content-Security-Policy") == 1
    assert network_loads(doc, scripts=True) == [] and script_count(doc) == 3 and "url(" not in doc.split("</style>", 1)[0]
    assert embedded_data(doc) == json.loads(json.dumps(dict(data)))
    hostile = tmp_path / "hostile-cards.db"
    hostile.write_bytes(cards.read_bytes())
    c = sqlite3.connect(str(hostile))
    for k, oid in enumerate(("o-tagus", "s-poly", "g-choir", "a-chess", "g-vol", "o-cafe", "s-sail")):
        c.execute("UPDATE entities SET preferred_name = ?, note = ? WHERE id = ?", (HOSTILE[k % len(HOSTILE)] + " Club", HOSTILE[(k + 1) % len(HOSTILE)] + " They meet on Thursdays.", oid))
    c.execute("UPDATE episodes SET title = ? || ' ' || title, snippet = ? || ' ' || snippet", (HOSTILE[0], HOSTILE[1]))
    c.commit()
    c.close()
    bad_doc, bad = DE.render_dial_html(hostile)
    assert network_loads(bad_doc, scripts=False) == [] and script_count(bad_doc) == script_count(doc)
    assert bad_doc.startswith("<!doctype html>" + UI.CSP_META) and "evil.example" in bad_doc
    assert "<!--" not in bad_doc.split("<script>", 1)[1] and "</script><script src" not in bad_doc
    assert embedded_data(bad_doc) == json.loads(json.dumps(dict(bad)))
    hits = DE.audit(bad)
    assert hits["html"] > 0 and not any(v for k, v in hits.items() if k != "html")


SOURCES = [pathlib.Path(DE.__file__), pathlib.Path(UI.__file__), pathlib.Path(__file__)]


# ----------------------------------------------------------------------------- generalizability: no corpus in the source
def test_the_sources_hold_no_local_path_no_foreign_import_and_no_corpus():
    for path in SOURCES:
        src = path.read_text(encoding="utf-8")
        assert "/User" + "s/" not in src, path.name
        if path.name != pathlib.Path(__file__).name:
            assert "sys.monitoring" not in src and "sys.path" not in src and "_getframe" not in src, path.name
            imports = re.findall(r"^\s*(?:from\s+(\S+)\s+import|import\s+(\S+))", src, re.M)
            allowed = {"__future__", "argparse", "collections", "contextlib", "contextvars", "functools", "hashlib", "json", "math", "os", "pathlib", "re", "sqlite3", "sys", "unicodedata", "html", ".", "dial_explorer_ui"}
            assert {a or b for a, b in imports} <= allowed, (path.name, imports)
    engine = pathlib.Path(DE.__file__).read_text(encoding="utf-8")
    assert not re.search(r"\b(?:Osaka|Tokyo|Kyoto|Sakai|Toronto|London|Paris|Nairobi|Lisbon)\b", engine)     # no city is known by name: not even this suite's own
    assert "(?:19|20)\\d{2}" not in engine and not re.search(r"\b(?:2011|2031)\b", engine) and "eleven years" not in engine.lower()
    assert not re.search(r"\b(?:BASE_YEAR|BASE_MONTH|N_MONTHS|END_YEAR)\b", engine)


def test_strict_privacy_guards_person_names_and_drops_residence_non_person_edges(sora, tmp_path):
    db = tmp_path / "res-edge-and-guards.db"
    shutil.copy(sora, db)
    conn = sqlite3.connect(str(db))
    try:
        owner_row = conn.execute("SELECT id, preferred_name FROM entities WHERE identity_kind='owner' LIMIT 1").fetchone()
        owner_id, owner_nm = owner_row[0], owner_row[1]
        # 1. A non-PERSON (GROUP) edge whose name matches a residence term must be dropped from fx and N.
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-birch', 'PLACE', '742 Birchwood Lane', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-birch', '742 Birchwood Lane', 'address', NULL, NULL, NULL, NULL, NULL, '742 Birchwood Lane', 0, 'self')")
        conn.execute("INSERT INTO place_aliases (alias_norm, place_id, metro_id, match_kind) VALUES ('birchwood', 'pl-birch', 'pl-birch', 'entity_name')")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('grp-birch', 'GROUP', 'Birchwood', 'active', 'local', 1)")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-friend-b', 'PERSON', 'Nina Birchwood', 'active', 'local', 1)")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, compact_card_md) VALUES ('p-friend-b', 'Nina Birchwood', 1, 0, 0, 1, 0, '')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'friend_of', 'p-friend-b', 'Nina Birchwood', 'active', '2023-01', '2023-06', 2, 0)", (owner_id, owner_nm))
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('p-friend-b', 'Nina Birchwood', 'member_of', 'grp-birch', 'Birchwood', 'active', '2023-01', '2023-06', 2, 0)")

        # 2. A non-streetish lives_in target sharing a visible 2-word PERSON's exact name must not poison res/lives_in_noncoarse.
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-twoname', 'PERSON', 'Samir Patel', 'active', 'local', 1)")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, compact_card_md) VALUES ('p-twoname', 'Samir Patel', 1, 0, 0, 1, 0, '')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'friend_of', 'p-twoname', 'Samir Patel', 'active', '2023-01', '2023-06', 2, 0)", (owner_id, owner_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-samir-typo', 'PLACE', 'Samir Patel', 'active', 'local', 1)")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('p-friend-b', 'Nina Birchwood', 'lives_in', 'pl-samir-typo', 'Samir Patel', 'active', '2023-01', '2023-06', 1, 0)")
        conn.commit()
    finally:
        conn.close()

    html, d = DE.render_dial_html(db, strict_privacy=True)
    assert html
    assert DE.audit(d) == {k: 0 for k in DE.audit(d)}
    nina = next(p for p in d["P"] if p["n"] == "Nina Birchwood")
    assert not any(f[2] == "Birchwood" for f in nina.get("fx", []))
    assert not any(n[1] == "Birchwood" for n in d["N"])
    assert any(p["n"] == "Samir Patel" for p in d["P"])
    # Bare single-token residence mention in prose must still be scrubbed.
    ro_conn = sqlite3.connect(str(db))
    ro_conn.row_factory = sqlite3.Row
    try:
        _, priv, _ = DE.build_payload(DE._DB(ro_conn, strict_privacy=True), DE.Span(2023, 1, 12))
    finally:
        ro_conn.close()
    assert "Birchwood" not in priv.scrub_prose("Met near Birchwood yesterday.")
    assert "Nina Birchwood" in priv.scrub_prose("Met Nina Birchwood yesterday.")


def test_strict_privacy_skips_visible_single_word_place_aliases_and_region_suffixes(sora, tmp_path):
    db = tmp_path / "alias-and-region-guards.db"
    shutil.copy(sora, db)
    conn = sqlite3.connect(str(db))
    try:
        owner_row = conn.execute("SELECT id, preferred_name FROM entities WHERE identity_kind='owner' LIMIT 1").fetchone()
        owner_id, owner_nm = owner_row[0], owner_row[1]
        # 1. Visible PERSON "Jordan" + non-explicit lives_in PLACE "Jordan Falls" with entity_names alias "Jordan".
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('p-jor', 'PERSON', 'Jordan', 'active', 'local', 1)")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, compact_card_md) VALUES ('p-jor', 'Jordan', 1, 0, 0, 1, 0, '')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'friend_of', 'p-jor', 'Jordan', 'active', '2023-01', '2023-06', 2, 0)", (owner_id, owner_nm))

        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-jf', 'PLACE', 'Jordan Falls', 'active', 'local', 1)")
        conn.execute("INSERT INTO entity_names (entity_id, name) VALUES ('pl-jf', 'Jordan Falls'), ('pl-jf', 'Jordan')")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-jf', 'Jordan Falls', 'unknown', NULL, 'pl-jf', 'Jordan Falls', NULL, NULL, 'Jordan Falls', 0, 'self')")
        conn.execute("INSERT INTO place_aliases (alias_norm, place_id, metro_id, match_kind) VALUES ('jordan', 'pl-jf', 'pl-jf', 'entity_name')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES ('p-jor', 'Jordan', 'lives_in', 'pl-jf', 'Jordan Falls', 'active', '2023-01', '2023-06', 1, 0)")

        # 2. Misclassified state row "Texas" with granularity='address' alongside "Austin, Texas" ('metro').
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-tx', 'PLACE', 'Texas', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-tx', 'Texas', 'address', NULL, 'pl-tx', 'Local area', NULL, NULL, 'Local area', 1, 'self')")
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global) VALUES ('pl-atx', 'PLACE', 'Austin, Texas', 'active', 'local', 1)")
        conn.execute("INSERT INTO places_geo (place_id, preferred_name, granularity, parent_place_id, canonical_city_id, canonical_city_name, metro_id, metro_name, display_name, is_parent_region, resolution_source) VALUES ('pl-atx', 'Austin, Texas', 'metro', NULL, 'pl-atx', 'Austin, Texas', 'pl-atx', 'Austin, Texas', 'Austin, Texas', 0, 'self')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'lives_in', 'pl-atx', 'Austin, Texas', 'active', '2023-01', '2023-06', 2, 0)", (owner_id, owner_nm))
        conn.commit()
    finally:
        conn.close()

    html, d = DE.render_dial_html(db, strict_privacy=True)
    assert html
    audit = DE.audit(d)
    assert len(audit) > 0 and all(v == 0 for v in audit.values())
    assert any(p["n"] == "Jordan" for p in d["P"])
    assert any(x.get("n") == "Austin, Texas" or "Austin, Texas" in x.get("d", "") for x in d["X"])

    ro_conn = sqlite3.connect(str(db))
    ro_conn.row_factory = sqlite3.Row
    try:
        _, priv, _ = DE.build_payload(DE._DB(ro_conn, strict_privacy=True), DE.Span(2023, 1, 12))
        _, priv_default, _ = DE.build_payload(DE._DB(ro_conn, strict_privacy=False), DE.Span(2023, 1, 12))
    finally:
        ro_conn.close()
    for p in (priv, priv_default):
        assert "Texas" not in p.residence_terms
        assert "Austin, Texas" in p.scrub_prose("Visited Austin, Texas.")
        assert "Jordan" in p.scrub_prose("Met Jordan yesterday.")
        assert "Jordan Falls" not in p.scrub_prose("Visited Jordan Falls last winter.")


def test_dial_side_pane_docks_above_680px_and_keeps_conversations_closed(sora, tmp_path):
    db = tmp_path / "short-bio-rs.db"
    shutil.copy(sora, db)
    conn = sqlite3.connect(str(db))
    try:
        owner_row = conn.execute("SELECT id, preferred_name FROM entities WHERE identity_kind='owner' LIMIT 1").fetchone()
        owner_id, owner_nm = owner_row[0], owner_row[1]
        conn.execute("CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT)")
        conn.execute("INSERT INTO graph_manifest VALUES (1, ?)", (json.dumps({"person_bio_version": 1}),))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES ('p-biolist', 'PERSON', 'Casey Mercer', 'active', 'local', 1, 'Friend from ski crew.')")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, short_bio, compact_card_md) VALUES ('p-biolist', 'Casey Mercer', 1, 0, 0, 1, 0, 'Friend from ski crew.', '')")
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'friend_of', 'p-biolist', 'Casey Mercer', 'active', '2023-01', '2023-10', 4, 0)", (owner_id, owner_nm))
        conn.execute("INSERT INTO entities (id, type, preferred_name, status, identity_kind, is_global, note) VALUES ('p-longbio', 'PERSON', 'Riley Sato', 'active', 'local', 1, 'Longtime college friend.')")
        conn.execute("INSERT INTO person_cards (entity_id, preferred_name, is_friend, is_family, is_coworker, is_global, is_unresolved_handle, short_bio, compact_card_md) VALUES ('p-longbio', 'Riley Sato', 1, 0, 0, 1, 0, 'Longtime college friend.', '')")
        conn.execute("INSERT INTO entity_bios (entity_id, long_description, generated_at_ym) VALUES ('p-longbio', ?, '2024-06')", ("Context: Riley Sato is a longtime friend from college who visits every fall and always plans bike rides around the city. " * 2,))
        conn.execute("INSERT INTO edges_with_status (subject_entity_id, subject_name, predicate, object_entity_id, object_name, status, first_seen, last_seen, seen_count, is_stale_plan) VALUES (?, ?, 'friend_of', 'p-longbio', 'Riley Sato', 'active', '2023-01', '2024-06', 4, 0)", (owner_id, owner_nm))
        for m_idx in range(1, 15):
            ym = f"2023-{m_idx:02d}" if m_idx <= 12 else f"2024-{m_idx - 12:02d}"
            conn.execute(
                "INSERT INTO rel_summaries (subject_entity_id, object_entity_id, period, source, summary) VALUES (?, 'p-biolist', ?, 'msum_thread', ?)",
                (owner_id, ym, f"You chatted with Casey in month {m_idx}."),
            )
            conn.execute(
                "INSERT INTO rel_summaries (subject_entity_id, object_entity_id, period, source, summary) VALUES (?, 'p-longbio', ?, 'msum_thread', ?)",
                (owner_id, ym, f"You chatted with Riley in month {m_idx}."),
            )
        conn.commit()
    finally:
        conn.close()

    html, d = DE.render_dial_html(db, strict_privacy=True)
    assert html
    assert "@media (min-width:681px)" in html
    assert "@media (max-width:680px)" in html
    assert "matchMedia('(min-width:681px)')" in html
    assert '<details class="fold"><summary>Conversation timeline</summary>' in html
    casey = next(p for p in d["P"] if p["n"] == "Casey Mercer")
    riley = next(p for p in d["P"] if p["n"] == "Riley Sato")
    assert len(casey["rs"]) == 12
    assert len(riley["rs"]) == 6


@pytest.mark.parametrize("strict_privacy", [False, True])
@pytest.mark.parametrize("bio_contract", [None, True, 1])
def test_friend_profile_keeps_owner_actions_in_the_conversation_timeline(tmp_path, strict_privacy, bio_contract):
    path = tmp_path / "friend-actors.db"
    f = Fx(path)
    owner, friend = "Avery Ramos", "Riley Vega"
    reported = f"{owner} told {friend} that he left Bluewave Foundry and watched a cycle race."
    recap = f"{reported} {friend} proposed a library meetup. {HIDDEN_PERSON} emailed {EMAIL}."
    owner_recap = f"{owner} left Bluewave Foundry and watched a cycle race."
    owner_recap_display = "You left Bluewave Foundry and watched a cycle race."
    third_person = f"{friend} is your friend and works at Beacon Press."
    long_bio = f"{friend} photographs local birds."
    sibling_bio = "Mira Adebayo is your sibling."
    sibling_context = sibling_bio + " Mira leads a book club."
    wrongly_centered = "You left Bluewave Foundry. What that means to you is a fresh start."
    latest = f"{friend} proposed a library meetup."
    approved = type(bio_contract) is int
    f.ent("owner", "PERSON", owner, identity="owner")
    f.ent("riley", "PERSON", friend, note=wrongly_centered)
    f.ent("mira", "PERSON", "Mira Adebayo")
    f.ent("hidden", "PERSON", HIDDEN_PERSON, status="hidden")
    f.ent("press", "ORG", "Beacon Press")
    f.card("riley", friend, work="Beacon Press", bio=third_person if approved else wrongly_centered)
    f.card("mira", "Mira Adebayo", family=1, bio=sibling_bio)
    f.edge("owner", owner, "friend_of", "riley", friend, "2024-01", "2024-06")
    f.edge("riley", friend, "works_at", "press", "Beacon Press", "2024-01", "2024-06")
    f.edge("mira", "Mira Adebayo", "family_of", "owner", owner, "2024-01", "2024-06", qual="sibling")
    f.bio("owner", "Context: " + owner_recap_display)
    f.bio("riley", long_bio if approved else wrongly_centered,
          [{"text": "Riley joined Beacon Press." if approved else "You watched a cycle race.", "period": "2024-06"}])
    f.bio("mira", "Context: " + sibling_context, [{"text": "Avery watched a cycle race.", "period": "2024-06"}])
    f.summ("owner", "riley", "2024-06", "msum_thread", recap)
    f.summ("owner", "owner", "2024-06", "msum_ego", owner_recap)
    f.summ("owner", "owner", "2024", "ysum_ego", owner_recap)
    f.c.execute("UPDATE person_cards SET lately_text = ?, lately_as_of_ym = '2024-06', compact_card_md = ? WHERE entity_id = 'riley'",
                (latest if approved else recap, recap))
    f.c.execute("INSERT INTO entity_attributes VALUES ('loop', 'riley', 'open_loop', 'Find a replacement for Bluewave Foundry.', '2024-06', 180, 'active')")
    f.c.execute("CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT)")
    # A describe stamp or a truthy value alone cannot establish friend-profile provenance.
    manifest = {"code": {"prompts": {"describe-lean": "prompt-describe-11:fixture"}}}
    if bio_contract is not None:
        manifest.update(person_bio_version=bio_contract, generated_friend_bio_eids=["riley"])
    f.c.execute("INSERT INTO graph_manifest VALUES (1, ?)", (json.dumps(manifest),))
    f.close()

    html, data = DE.render_dial_html(path, strict_privacy=strict_privacy)
    people = {p["n"]: p for p in data["P"]}
    riley, mira = people[friend], people["Mira Adebayo"]
    profile = json.dumps({k: v for k, v in riley.items() if k != "rs"})
    assert "Bluewave Foundry" not in profile and "cycle race" not in profile
    assert "What that means to you" not in html and "Find a replacement" not in html
    assert "Your story together" not in html
    assert riley["w"] == "Beacon Press"
    assert riley["rs"] == [["2024-06", f"{reported} {friend} proposed a library meetup. Someone emailed a contact."]]
    assert HIDDEN_PERSON not in html and EMAIL not in html
    assert data["me"]["b"] == [["c", "", owner_recap_display]]
    assert ["", owner_recap_display] in data["me"]["mo"]
    assert data["me"]["yf"]["2024"] == ["", owner_recap_display]
    assert "ms" not in mira
    if approved:
        assert riley["b"] == [["l", "", third_person], ["c", "", long_bio]]
        assert mira["b"] == [["c", "", sibling_context]]
        assert riley["lat"] == latest and riley["lym"] == "2024-06"
        assert riley["ms"] == [["2024-06", "Riley joined Beacon Press."]]
    else:
        assert riley["b"] == [["l", "", "Riley Vega is your friend."]]
        assert "lat" not in riley and "lym" not in riley and "ms" not in riley
    assert not any(DE.audit(data).values())

    rendered = _render_person_card(data, friend)
    if rendered is None:
        return
    card_html, search_row, timeline_open, timeline_scrolled = rendered
    assert "<h2>About</h2>" in card_html
    assert 'data-act="jump" data-to="s-timeline">Conversations' in card_html
    assert timeline_open and timeline_scrolled
    if approved:
        assert card_html.count(third_person) == 1
        assert "<p>" + long_bio + "</p>" in card_html
    assert "Bluewave Foundry" not in search_row
    fold = '<details class="fold"><summary>Conversation timeline</summary>'
    open_markup, timeline = card_html.split(fold)
    assert "Bluewave Foundry" not in open_markup
    recap_html, after_fold = timeline.split("</details>")
    assert reported in recap_html
    assert "Bluewave Foundry" not in after_fold


def _render_person_card(data, friend):
    node = shutil.which("node")
    if node is None:
        return None
    core, views = UI.JS_CORE, UI.JS_VIEWS
    logic = core[:core.index("/* ---------- where you are: view, argument, selection */")]
    render = views[views.index("function sectioned("):views.index("/* ---------- a month and a year")]
    actions = views[views.index("const ACT = {"):views.index("document.addEventListener('keydown'")]
    script = (
        "const fs = require('node:fs');\n"
        "const listeners = {}, details = {open: false}; let scrolled = false;\n"
        "const timeline = {id: 's-timeline', querySelector: key => key === 'details' ? details : null, scrollIntoView: () => { scrolled = true; }};\n"
        "const body = {querySelector: key => key === '#s-timeline' ? timeline : null};\n"
        "globalThis.window = {__DIAL_DATA__: JSON.parse(fs.readFileSync(0, 'utf8')), matchMedia: () => ({matches: false})};\n"
        "globalThis.document = {querySelector: key => key === '#paneBody' ? body : {}, querySelectorAll: () => [], documentElement: {getAttribute: () => 'dark'},"
        " addEventListener: (type, listener) => { listeners[type] = listener; }};\n"
        "const result = " + logic + render + "\nconst S = {view: 'people'}; let tapEl;\n"
        + actions +
        "const i = P.findIndex(p => p.n === " + json.dumps(friend) + ");\n"
        "const cardHtml = renderPerson(i);\n"
        "const button = {dataset: {act: 'jump', to: 's-timeline'}, closest: () => null};\n"
        "listeners.click({target: {closest: () => button}});\n"
        "return [cardHtml, personRow(i), details.open, scrolled];\n})();\nprocess.stdout.write(JSON.stringify(result));\n"
    )
    done = subprocess.run([node, "-e", script], input=json.dumps(data), text=True, capture_output=True, timeout=10)
    assert done.returncode == 0, done.stderr[:600]
    return json.loads(done.stdout)


@pytest.mark.parametrize("long_bio", ["Context: Riley Vega is your friend.", "Riley Vega is your friend"])
def test_person_bio_does_not_repeat_an_identical_lead(long_bio):
    assert DE._person_bio_segments("Riley Vega is your friend.", long_bio) == DE.parse_bio(long_bio)


@pytest.mark.parametrize("strict_privacy", [False, True])
@pytest.mark.parametrize(("version", "source"), [(1, "state"), (2, "state"), (2, "judged")])
def test_person_profile_keeps_long_bio_and_only_corroborated_activities(tmp_path, strict_privacy, version, source):
    path = tmp_path / "person-hobbies.db"
    f = Fx(path)
    owner, friend, sibling = "Avery Ramos", "Riley Vega", "Mira Adebayo"
    f.ent("owner", "PERSON", owner, identity="owner")
    f.ent("friend", "PERSON", friend)
    f.ent("sibling", "PERSON", sibling)
    f.ent("hidden", "PERSON", HIDDEN_PERSON, status="hidden")
    one_month, recurrent, one_message = "Sand Sculpting", "Bookbinding", "Glass Etching"
    f.ent("weak", "ACTIVITY", one_month)
    f.ent("strong", "ACTIVITY", recurrent)
    f.ent("low-count", "ACTIVITY", one_message)
    first = f"{friend} is your friend from an evening printmaking class."
    next_beat = (f"{friend} maintains a letterpress and volunteers with a neighborhood arts center that offers evening classes, "
                 "studio space and exhibitions for local printmakers.")
    details = f"{friend} teaches people to make their own illustrated books and restores worn equipment. {HIDDEN_PERSON} emailed {EMAIL}."
    lead = f"{first} {next_beat}"
    rich_bio = details if source == "state" else f"Context: {first}\n\n{next_beat}\n\n{details}"
    assert 210 < len(lead) < 260
    f.card("friend", friend, friend=1, bio=lead if version == 2 else f"{friend} enjoys {one_month}.",
           interests=[one_month, recurrent, one_message])
    f.bio("friend", rich_bio if version == 2 else f"{friend} spends many weekends doing {one_month}.")
    f.card("sibling", sibling, family=1, bio=f"{sibling} is your sibling.")
    f.bio("sibling", f"Context: {sibling} restores musical instruments.")
    f.edge("owner", owner, "friend_of", "friend", friend, "2020-01", "2024-08")
    f.edge("owner", owner, "family_of", "sibling", sibling, "2020-01", "2024-08", qual="sibling")
    f.edge("friend", friend, "does_activity", "weak", one_month, "2020-01", "2024-08", cnt=30, months_seen=1, evidence_messages=30)
    f.edge("friend", friend, "does_activity", "low-count", one_message, "2020-01", "2024-08", months_seen=3, evidence_messages=1)
    f.edge("friend", friend, "does_activity", "strong", recurrent, "2023-01", "2024-08", months_seen=3, evidence_messages=4)
    f.edge("sibling", sibling, "does_activity", "strong", recurrent, "2023-01", "2024-08", months_seen=3, evidence_messages=4)
    f.summ("owner", "friend", "2024-08", "msum_thread", f"{friend} invited {owner} to an art show.")
    f.c.execute("CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT)")
    f.c.execute("INSERT INTO graph_manifest VALUES (1, ?)", (json.dumps({"person_bio_version": version, "source": source}),))
    f.close()

    html, data = DE.render_dial_html(path, strict_privacy=strict_privacy)
    people = {p["n"]: p for p in data["P"]}
    profile = people[friend]
    assert all(term not in html for term in (one_month, one_message, HIDDEN_PERSON, EMAIL))
    assert profile["rs"] == [["2024-08", f"{friend} invited {owner} to an art show."]]
    if source == "state":
        assert profile["int"] == [recurrent]
        assert {n[1] for n in data["N"]} == {recurrent}
        assert any(x["n"] == recurrent for x in data["X"])
        assert any(data["N"][r[0]][1] == recurrent for r in profile["sa"])
    else:
        assert "int" not in profile and recurrent not in html
    if version == 2:
        opened = [lead] if source == "state" else [first, next_beat]
        assert [s[2] for s in profile["b"]] == opened + [
            f"{friend} teaches people to make their own illustrated books and restores worn equipment. Someone emailed a contact."]
        rendered = _render_person_card(data, friend)
        if rendered is not None:
            about = rendered[0].split('<section id="s-story"><h2>About</h2>', 1)[1].split("</section>", 1)[0]
            assert about.count(first) == 1 and about.count(next_beat) == 1
            assert "illustrated books" in about and "Someone emailed a contact." in about
    else:
        assert profile["b"] == [["l", "", f"{friend} is your friend."]]
        assert [s[2] for s in people[sibling]["b"]] == [f"{sibling} is your sibling.", f"{sibling} restores musical instruments."]
    assert not any(DE.audit(data).values())


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("strict_privacy", [False, True])
def test_saved_person_bio_omits_raw_group_identifiers(tmp_path, version, strict_privacy):
    path = tmp_path / "person-identifiers.db"
    f = Fx(path)
    group_id = "100000000100000001"
    friend = "Riley Vega"
    lead = f"{friend} is your friend."
    detail = f"{friend} repairs letterpress equipment."
    invalid = f"{friend} is a member of {group_id}."
    f.ent("owner", "PERSON", "Avery Ramos", identity="owner")
    f.ent("friend", "PERSON", friend)
    f.ent(group_id, "GROUP", "Paper Arts Collective")
    f.card("friend", friend, friend=1, bio=f"{lead} {invalid}")
    f.bio("friend", f"Context: {detail}\n\n{invalid}")
    f.c.execute("CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT)")
    f.c.execute("INSERT INTO graph_manifest VALUES (1, ?)", (json.dumps({"person_bio_version": version}),))
    f.close()

    html, data = DE.render_dial_html(path, strict_privacy=strict_privacy)

    assert data["P"][0]["b"] == [["l", "", lead], ["c", "", detail]]
    assert group_id not in html
    assert not any(DE.audit(data).values())


@pytest.mark.parametrize("family,friend,romantic,coworker", [
    (f, r, p, c) for f in (0, 1) for r in (0, 1) for p in (0, 1) for c in (0, 1)
])
def test_private_bio_role_precedence(tmp_path, family, friend, romantic, coworker):
    fx = Fx(tmp_path / "roles.db")
    fx.ent("owner", "PERSON", "Owner Example", identity="owner")
    fx.ent("person", "PERSON", "Alex Example")
    fx.card("person", "Alex Example", family=family, friend=friend, cow=coworker)
    fx.c.execute("UPDATE person_cards SET has_active_romantic = ? WHERE entity_id = 'person'", (romantic,))
    fx.c.commit()
    fx.c.close()
    payload, _, _ = DE.build_payload(DE._connect(fx.path), DE.Span(2023, 1, 12))
    person = next(p for p in payload["people"] if p["id"] == "person")
    expected = "family member" if family else "friend" if friend else "partner" if romantic else "coworker" if coworker else None
    assert person["bio"] == (f"Alex Example is your {expected}." if expected else "")
    assert person["r"] == ("family" if family else "friend" if friend else "coworker" if coworker else "contact")


@pytest.mark.parametrize("strict", [False, True])
def test_partner_bio_keeps_overview_romance_guard_and_hides_ex(tmp_path, strict):
    fx = Fx(tmp_path / "privacy-roles.db")
    fx.ent("owner", "PERSON", "Owner Example", identity="owner")
    fx.ent("person", "PERSON", "Alex Example")
    fx.ent("ex", "PERSON", "Former Example")
    fx.card("person", "Alex Example")
    fx.card("ex", "Former Example", ended=1)
    fx.c.execute("UPDATE person_cards SET has_active_romantic = 1 WHERE entity_id = 'person'")
    fx.c.commit()
    fx.c.close()
    payload, _, _ = DE.build_payload(DE._connect(fx.path, strict_privacy=strict), DE.Span(2023, 1, 12))
    person = next(p for p in payload["people"] if p["id"] == "person")
    assert person["bio"] == "Alex Example is your partner."
    assert DE.safe_headline(person["bio"], person["bio"]) == ""
    assert all(p["id"] != "ex" for p in payload["people"])


def test_legacy_card_without_active_romantic_column(tmp_path):
    fx = Fx(tmp_path / "legacy-roles.db")
    fx.ent("owner", "PERSON", "Owner Example", identity="owner")
    fx.ent("person", "PERSON", "Alex Example")
    fx.card("person", "Alex Example", cow=1)
    fx.c.execute("ALTER TABLE person_cards DROP COLUMN has_active_romantic")
    fx.c.commit()
    fx.c.close()
    payload, _, _ = DE.build_payload(DE._connect(fx.path), DE.Span(2023, 1, 12))
    person = next(p for p in payload["people"] if p["id"] == "person")
    assert person["bio"] == "Alex Example is your coworker."


def test_overview_keeps_business_partner_wording():
    text = "Alex is a business partner at the studio."
    assert DE.safe_headline(text, text) == text
    assert DE.safe_headline("Alex is your partner.", "Alex is your partner.") == ""


def test_dial_excludes_planned_homes_preserves_ended_place_spans_and_same_month_confirmed_cs_ce(tmp_path):
    fx = Fx(tmp_path / "planned-homes.db")
    fx.c.execute("ALTER TABLE edges_with_status ADD COLUMN status_reason TEXT DEFAULT ''")
    fx.ent("owner", "PERSON", "Owner Example", identity="owner")
    fx.ent("friend", "PERSON", "Maya Example")
    fx.ent("c_austin", "PLACE", "Austin", identity="shared")
    fx.ent("c_denver", "PLACE", "Denver", identity="shared")
    fx.ent("c_boston", "PLACE", "Boston", identity="shared")
    fx.geo("c_austin", "Austin", "city", display="Austin")
    fx.geo("c_denver", "Denver", "city", display="Denver")
    fx.geo("c_boston", "Boston", "city", display="Boston")
    fx.card("friend", "Maya Example", friend=1)

    # Owner: ended home in Austin (same-month stated event_date & explicit status_reason -> cs=1, ce=1),
    # active home in Boston, PLUS a future `status='planned'` move to Denver (which MUST NOT enter ego['homes'] or chapters!)
    fx.c.executemany(
        "INSERT INTO edges_with_status "
        "(subject_entity_id, subject_name, predicate, qualifier, object_entity_id, object_name, event_date, first_seen, last_seen, "
        "seen_count, status, started_at, ended_at, status_reason, is_stale_plan, months_seen, evidence_messages) "
        "VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 4, 6)",
        [
            ("owner", "Owner Example", "lives_in", "c_austin", "Austin", "2022-03-05", "2022-03-10", "2023-08-25", 6, "ended", "2022-03-05", "2023-08-15", "explicit"),
            # Planned revisit/relocation to Austin in 2025 MUST NOT widen Austin's ended `l` from 2023-08 to 2025-09!
            ("owner", "Owner Example", "lives_in", "c_austin", "Austin", "2025-09-01", "2024-11-10", "2024-11-10", 1, "planned", "2025-09-01", None, ""),
            ("owner", "Owner Example", "lives_in", "c_boston", "Boston", "2023-09-01", "2023-09-04", "2024-11-20", 8, "active", "2023-09-01", None, ""),
            ("owner", "Owner Example", "lives_in", "c_denver", "Denver", "2025-06-01", "2024-11-15", "2024-11-15", 2, "planned", "2025-06-01", None, ""),
            ("owner", "Owner Example", "friend_of", "friend", "Maya Example", None, "2022-03-10", "2024-11-20", 10, "active", "2022-03-10", None, ""),
            # Friend same-month stated start & explicit end on Austin -> cs=1 and ce=1 preserved!
            ("friend", "Maya Example", "lives_in", "c_austin", "Austin", "2022-05-01", "2022-05-12", "2024-02-20", 5, "ended", "2022-05-01", "2024-02-10", "explicit"),
        ],
    )
    fx.c.commit()
    fx.c.close()

    span = DE.Span(2022, 1, 36)
    payload, _, _ = DE.build_payload(DE._connect(fx.path), span)
    home_names = [h["n"] for h in payload["ego"]["homes"]]
    assert "Denver" not in home_names
    assert home_names == ["Boston", "Austin"] or set(home_names) == {"Boston", "Austin"}
    austin_home = next(h for h in payload["ego"]["homes"] if h["n"] == "Austin")
    assert austin_home["f"] == "2022-03" and austin_home["l"] == "2023-08" and austin_home["st"] == "ended"

    chapters = DE.derive_chapters([], payload["ego"]["homes"] + [{"n": "Denver", "f": "2025-06", "l": "2025-06", "st": "planned"}], payload["people"], span)
    chapter_texts = " ".join(ch[3] for ch in chapters)
    assert "Denver" not in chapter_texts
    assert "You lived in Austin, from Mar 2022 to Aug 2023." in chapter_texts

    # Verify same-month stated start/end sets cs=1 and ce=1 on Austin's context people entries
    austin_ctx_people = {rec["n"]: rec for rec in payload["contexts"]["c_austin"]["people"]}
    assert austin_ctx_people["Maya Example"]["cs"] == 1 and austin_ctx_people["Maya Example"]["ce"] == 1
    assert austin_ctx_people["Owner Example"]["cs"] == 1 and austin_ctx_people["Owner Example"]["ce"] == 1


def test_dial_ui_unlabeled_bio_paragraphs_do_not_indent_under_empty_beat_label():
    """Unlabeled continuation bio paragraphs ('p') stay full-width instead of reserving an empty .beat label column."""
    from dial_pkg import dial_explorer_ui as _UI

    assert "else if (s[0] === 'p') h += '<div class=\"prose beat-p\"><p>' + esc(s[2]) + '</p></div>';" in _UI.JS_VIEWS
    assert ".beat p.beat-l:empty{display:block}" not in _UI.CSS
    assert "Places, activities, schools, organizations, and groups with the most people connected." in _UI.HTML


def test_circles_rank_shared_hubs_by_distinct_connected_people(tmp_path):
    """Circles surface the non-person hubs (place, activity, school, org, group) with the most distinct connected non-owner people."""
    db_path = tmp_path / "hubs.db"
    c = sqlite3.connect(str(db_path))
    c.executescript(
        """
        CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT);
        INSERT INTO graph_manifest VALUES (1, '{"source":"state","person_bio_version":2}');
        CREATE TABLE entities (id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT, status TEXT, identity_kind TEXT, is_global INTEGER, note TEXT);
        CREATE TABLE edges_with_status (
            subject_entity_id TEXT, subject_name TEXT, predicate TEXT, qualifier TEXT, qualifier_inverse TEXT,
            object_entity_id TEXT, object_name TEXT, event_date TEXT, first_seen TEXT, last_seen TEXT,
            seen_count INTEGER, months_seen INTEGER, evidence_messages INTEGER, status TEXT,
            started_at TEXT, ended_at TEXT, status_reason TEXT, is_stale_plan INTEGER
        );
        """
    )
    people = [("owner", "Owner Example", "owner")] + [(f"p{k}", f"Member {k}", "contact") for k in range(1, 7)]
    c.executemany("INSERT INTO entities VALUES (?, 'PERSON', ?, 'named', ?, 1, '')", people)
    c.executemany(
        "INSERT INTO entities VALUES (?, ?, ?, 'named', 'global', 1, '')",
        [
            ("a_ski", "ACTIVITY", "Skiing"),
            ("pl_austin", "PLACE", "Austin"),
            ("s_uni", "SCHOOL", "State University"),
            ("g_small", "GROUP", "Tiny Club"),
        ],
    )
    edges = []
    # Skiing: 5 distinct people; Austin: 4 distinct people (3 lives_in + 1 traveled_to); State University: 3; Tiny Club: 2 (filtered out).
    for k in range(1, 6):
        edges.append((f"p{k}", f"Member {k}", "does_activity", "a_ski", "Skiing", "active"))
    for k in range(1, 4):
        edges.append((f"p{k}", f"Member {k}", "lives_in", "pl_austin", "Austin", "active"))
    edges.append(("p4", "Member 4", "traveled_to", "pl_austin", "Austin", "active"))
    # Planned trip to Austin must not inflate count
    edges.append(("p6", "Member 6", "traveled_to", "pl_austin", "Austin", "planned"))
    for k in range(1, 4):
        edges.append((f"p{k}", f"Member {k}", "studied_at", "s_uni", "State University", "active"))
    for k in range(1, 3):
        edges.append((f"p{k}", f"Member {k}", "member_of", "g_small", "Tiny Club", "active"))
    # Keep all 6 people connected to owner so they enter the Dial graph
    for k in range(1, 7):
        edges.append(("owner", "Owner Example", "friend_of", f"p{k}", f"Member {k}", "active"))
    c.executemany(
        "INSERT INTO edges_with_status VALUES (?, ?, ?, NULL, NULL, ?, ?, NULL, '2024-01-01', '2025-01-01', 4, 3, 10, ?, '2024-01-01', NULL, '', 0)",
        edges,
    )
    c.commit()
    c.close()

    data = DE.build_dial_data(db_path)
    ordered = [(item["n"], len(item["m"]), item["tg"]) for item in data["C"]]
    assert ordered == [
        ("Skiing", 5, ["Activity"]),
        ("Austin", 4, ["Place"]),
        ("State University", 3, ["School"]),
    ]
    assert all(item["n"] != "Tiny Club" for item in data["C"])


# ----------------------------------------------------------------------------- which prose is already in the second person
@pytest.mark.parametrize("prompts, native", [
    ({}, ()),
    ({"describe-lean": "prompt-describe-8:x"}, ("bios_native",)),
    ({"describe-lean": "prompt-describe-7:x"}, ()),
    ({"lean-month": "prompt-month-you-1:x"}, ("months_native",)),
    ({"lean-year": "prompt-year-you-1:x"}, ("years_native",)),
    ({"lean-month": "prompt-month-1:x", "lean-year": "prompt-year-1:x"}, ()),
    ({"lean-month": "prompt-year-you-1:x", "lean-year": "prompt-month-you-1:x"}, ()),        # each key reads only its own kind
])
def test_second_person_voice_is_read_from_each_prompt_stamp(prompts, native):
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT)")
        conn.execute("INSERT INTO graph_manifest VALUES (1, ?)", (json.dumps({"code": {"prompts": prompts}}),))
        flags = DE.voice_provenance(DE._DB(conn))
    assert flags == {k: k in native for k in ("bios_native", "months_native", "years_native")}


# ----------------------------------------------------------------------------- a failed privacy read never passes as "nothing to hide"
@pytest.mark.parametrize("strict", [False, True])
def test_a_broken_privacy_table_stops_the_build(sora, tmp_path, strict):
    dst = tmp_path / "broken.db"
    dst.write_bytes(sora.read_bytes())
    with closing(sqlite3.connect(str(dst))) as c:
        c.execute("DROP TABLE entity_names")
        c.execute("CREATE TABLE gone (entity_id TEXT, name TEXT)")
        c.execute("CREATE VIEW entity_names AS SELECT entity_id, name FROM gone")
        c.execute("DROP TABLE gone")
        c.commit()
    with pytest.raises(sqlite3.OperationalError):
        DE.build_dial_data(dst, strict_privacy=strict)


def test_writing_the_page_makes_private_folders(sora, tmp_path):
    out = tmp_path / "made" / "on-the-way" / "dial.html"
    DE.write_dial_html(sora, out)
    assert [stat.S_IMODE(p.stat().st_mode) for p in (out.parent.parent, out.parent, out)] == [0o700, 0o700, 0o600]
