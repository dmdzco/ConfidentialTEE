"""The "Decade as a Dial" explorer: one private, offline HTML page for a whole personal history, built from a Schema v2 `graph.db`.

usage: python -m dial_pkg.dial_explorer --db GRAPH.db --out dial.html [--title "..."] [--audience owner_private|shared_restricted]

The months of the record run clockwise around a rim; every person sits at the month they were first noted and nearer the centre the closer
they are to you; a hand moves through time. Tap a person and what surrounds them blooms on the dial (cities, school and work, groups and
interests); tap a year or a month on the rim to read its narrative. People, Circles and Places are lists behind the dial, and
every person has a page. So does every place, school, workplace, group and interest: a card that says what it is, what the record
holds about it, and every tie it has, grouped by standing (here now, before, visited; there now, alumni) and dated as far as the
record supports. Opening one from anywhere (a person's page, a list, a month or a year, another card, search) sets it on the dial itself: its mark,
and a hairline to each person tied to it (solid where the tie holds now, dotted where it is past).
`dial_explorer_ui.py` holds the page; this module reads the database and ships the data.

Episodes (`episodes`, `episode_participants`, `episode_places`) are not shown. Where an input database holds rows in those tables, the Dial does not
use the scores or dates they fed, and takes ranking and dates from independent evidence. Raw event evidence, claims, dated facts and
`life_milestones` stand on their own.

Self-contained on purpose: standard library and `sqlite3` only, zero external dependencies. Every optional Schema v2 table or column (`entity_metrics`,
`places_geo`, `life_milestones`, `rel_summaries`, `person_cards`, ...) may be empty or missing; the page then shows less and never fails.

Nothing here is keyed to one person: names, places and dates come from the database. Some text-cleaning rules assume English prose and US or
Canadian addresses.
  * the dial's first month and length are read from the months the record itself covers (`derive_span`), at least 12 and at most 600;
  * life chapters come from the owner's own dated bio or, failing that, from the places they lived and the years the record covers;
  * closeness, circles and places come from the graph (`entity_metrics`, shared groups/schools/workplaces/places), never from a name list;
  * a name that must not ship is found in the data and removed from every line of prose, then checked again by `audit`.

The page is private: it holds names and notes about real people, so it is written 0600. What is removed depends on the audience (the default is
`shared_restricted`, and so is any unknown value):
  * either audience: hidden entities are removed, and `audit` refuses a build that still names one;
  * `shared_restricted`: former partners are removed too; phone numbers, email addresses, street addresses, residences and long digit runs are
    rewritten or dropped; `audit` also refuses a build that still holds any of these;
  * `owner_private`, the owner's own view: former partners, contact details, addresses and digits are shown as they are, and `audit` does not
    refuse a build for them (follow-up suggestions are still left off a former partner's page).
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import contextvars
import functools
import hashlib
import json
import math
import os
import pathlib
import re
import sqlite3
import sys
import unicodedata

from . import dial_explorer_ui as UI

AUDIENCE_OWNER_PRIVATE = "owner_private"
AUDIENCE_SHARED_RESTRICTED = "shared_restricted"
_VALID_AUDIENCES = (AUDIENCE_OWNER_PRIVATE, AUDIENCE_SHARED_RESTRICTED)
_DIAL_PERSON_CARD_COLUMNS: tuple[str, ...] = (
    "entity_id", "preferred_name", "is_friend", "is_family", "family_qualifier", "is_coworker",
    "has_active_romantic", "is_unresolved_handle", "is_global", "current_city", "current_work",
    "current_school", "current_partner", "current_partner_status", "top_interests_json",
    "allergies_json", "diet_json", "short_bio", "lately_text", "lately_as_of_ym",
    "birthday_label", "birthday_mmdd", "facets_json",
)
_AUDIENCE_VAR: contextvars.ContextVar[str] = contextvars.ContextVar(
    "dial_audience", default=AUDIENCE_SHARED_RESTRICTED
)


def normalize_audience(value: str | None) -> str:
    """Unknown or missing audience values fail closed to `shared_restricted`."""
    return value if value in _VALID_AUDIENCES else AUDIENCE_SHARED_RESTRICTED


def current_audience() -> str:
    return normalize_audience(_AUDIENCE_VAR.get())


def is_owner_private() -> bool:
    return current_audience() == AUDIENCE_OWNER_PRIVATE


@contextlib.contextmanager
def using_audience(value: str | None):
    """Set the audience for the enclosed block; `None` keeps the ambient audience."""
    if value is None:
        yield current_audience()
        return
    token = _AUDIENCE_VAR.set(normalize_audience(value))
    try:
        yield current_audience()
    finally:
        _AUDIENCE_VAR.reset(token)


def accepts_audience(fn):
    """Allow `fn` to take an `audience=` keyword that scopes the ambient audience for the call."""

    @functools.wraps(fn)
    def wrapper(*args, audience: str | None = None, **kwargs):
        with using_audience(audience):
            return fn(*args, **kwargs)

    return wrapper

_GENERIC_GROUP_STOPWORDS = frozenset({
    "gym", "fitness", "fitness club", "health club", "fraternity", "sorority",
    "workout group", "exercise class", "local gym",
})
_GENERIC_GROUP_RE = re.compile(
    r"^(?:(?:a|the|my|their|our)\s+)?(?:(?:local|nearby)\s+)?(?:gym|fitness\s+(?:center|club|studio|group)|health\s+club|(?:workout|exercise)\s+(?:class|group)|fraternity|sorority)(?:\s+with\s+.*)?$",
    re.IGNORECASE,
)

_SHORT_HIDDEN_COMMON = frozenset({
    "a", "an", "am", "as", "at", "be", "by", "do", "go", "he", "hi", "if",
    "in", "is", "it", "me", "my", "no", "of", "oh", "ok", "on", "or", "so", "to", "up", "us", "we",
    "al", "de", "di", "du", "el", "en", "es", "et", "la", "le", "lo", "se", "si", "su", "un",
})
_SHORT_3_COMMON = frozenset({
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her", "was", "one", "our", "out",
    "day", "get", "has", "him", "his", "how", "man", "new", "now", "old", "see", "two", "way", "who", "did",
    "its", "let", "put", "say", "she", "too", "use", "mom", "dad", "son", "sis", "bro", "sun", "bar", "car",
    "dog", "cat", "red", "big", "hot", "top", "end", "far", "fun", "run", "set", "box", "cup", "map", "bus",
    "van", "cab", "hat", "bag", "bed", "job", "tax", "fee", "law", "war", "age", "air", "arm", "ear", "eye",
    "leg", "lip", "toe", "ice", "tea", "pie", "egg", "oil", "gas", "oak", "ash", "bay", "eve", "may", "art",
    "pat", "ray", "rob", "sue", "dot", "kit", "mar", "ace", "bud", "joy", "sky", "sol",
})
_COMMON_NAME_WORDS = frozenset({
    "ace", "alba", "alma", "amber", "angel", "ange", "april", "aria", "art", "ash", "august", "autumn",
    "baker", "bay", "bell", "bella", "berg", "berry", "bill", "blanca", "brandy", "brook", "bud",
    "candy", "cara", "carol", "carter", "chance", "charity", "chase", "cherry", "chip", "christian", "chuck",
    "cielo", "clair", "claire", "clara", "cliff", "clover", "cooper", "coral", "cove", "creek", "crystal",
    "daisy", "dale", "dawn", "dean", "destiny", "dora", "dot", "drew", "duke",
    "earl", "east", "elm", "eve",
    "faith", "fern", "field", "fisher", "fleur", "flint", "flor", "flora", "ford", "frank", "frost",
    "gale", "ginger", "glen", "grace", "grant", "grove",
    "harbor", "harmony", "haven", "hazel", "heath", "heather", "hill", "holly", "honey", "honor", "hope", "hunter",
    "iris", "island", "ivy",
    "jack", "jade", "jasmine", "joy", "june", "juniper", "justice",
    "king", "kit",
    "lake", "lance", "lane", "laurel", "ledge", "legacy", "legend", "lily", "linden", "luna", "luz", "lyric",
    "magnolia", "maple", "mar", "march", "mark", "mason", "may", "meadow", "melody", "mercy", "mesa", "miles", "miller", "moss", "myrtle",
    "nick", "noble", "north", "nova",
    "oak", "olive", "opal",
    "page", "park", "parker", "pat", "patience", "paz", "pearl", "penny", "pepper", "petunia", "pine", "piper", "poppy", "porter", "primrose", "prince", "prudence",
    "rain", "raven", "ray", "reed", "rich", "ridge", "river", "rob", "robin", "roman", "rosa", "rose", "rosemary", "rowan", "royal", "ruby",
    "saffron", "sage", "scarlett", "shore", "sierra", "skip", "sky", "skye", "slate", "smith", "snow", "sol", "south", "spring", "star", "stein", "stella", "sterling", "stern", "stone", "storm", "sue", "summer", "summit", "sunny",
    "tanner", "taylor", "timber", "trip", "truly",
    "vale", "valley", "vera", "veronica", "victor", "vida", "violet", "vita",
    "wade", "wald", "walker", "ward", "west", "will", "willow", "winter", "wolf", "wood", "wren",
    "zinnia",
})

MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
GAP_DEG = 26.0                    # the opening at 12 o'clock between "now" and the start
MIN_MONTHS, MAX_MONTHS = 12, 600  # the dial never covers fewer than a year, nor more than fifty
FALLBACK_SPAN = (2020, 1, 12)     # a database with no dated row at all still gets a dial: one empty year
CLOSE_FRIEND = 0.48               # combined closeness from which a friend reads as "Close friend"
MAX_PEOPLE = 320                  # shared_restricted: the viewer's people cap
MAX_PEOPLE_OWNER_PRIVATE = 20000  # owner_private: effectively everyone the owner asks for
HAZARD_RE = re.compile(r"<\s*/?\s*script|<!--|javascript\s*:", re.IGNORECASE)

# Mentions of romance are kept out of one-line overview surfaces (dial readout, year headers).
ROMANCE_RE = re.compile(
    r"\b(former partner|ex[- ]?(?:girlfriend|boyfriend|partner)|dated|dating|girlfriend|boyfriend|"
    r"broke up|break[- ]?up|hook(?:ed|ing)? up|romantic|your partner)\b",
    re.IGNORECASE,
)
ROMANTIC_CONTEXT_RE = re.compile(
    r"\b(?:broke up|breakup|split up|ex-girlfriend|ex-boyfriend|ex-partner|relationship ended|"
    r"ended (?:his|her|your|their|the) relationship|dated|dating|girlfriend|boyfriend|romantic|anniversary|"
    r"fianc[eé]e?|engaged|wedding|married|spouse|wife|husband|partner)\b",
    re.IGNORECASE,
)

# ----------------------------------------------------------------------------- privacy patterns (structural: no name of any street, building or city)
_CAP = r"[A-ZÀ-ÖØ-Þ]"                       # a capital letter (Latin, with accents)
_WORD = r"[^\W\d_]"                          # any letter
_CAPWORD = rf"{_CAP}[\w'’-]*"
_ORD = r"\d+(?:st|nd|rd|th)"
_DIR = r"(?:North|South|East|West|[NSEW]\.?)"
_SUFFIX = (
    r"(?i:Street|St(?:\.(?!\s+[A-Z]))?|Avenue|Ave(?:\.(?!\s+[A-Z]))?|Road|Rd(?:\.(?!\s+[A-Z]))?|Drive|Dr(?:\.(?!\s+[A-Z]))?|"
    r"Boulevard|Blvd(?:\.(?!\s+[A-Z]))?|Lane|Ln(?:\.(?!\s+[A-Z]))?|Court|Ct(?:\.(?!\s+[A-Z]))?|Way|Place|Pl(?:\.(?!\s+[A-Z]))?|"
    r"Circle|Cir(?:\.(?!\s+[A-Z]))?|Parkway|Pkwy(?:\.(?!\s+[A-Z]))?|Terrace|Ter(?:\.(?!\s+[A-Z]))?|Trail|Trl(?:\.(?!\s+[A-Z]))?|"
    r"Loop|Row|Alley|Square|Sq(?:\.(?!\s+[A-Z]))?|Plaza|Crescent|Cres(?:\.(?!\s+[A-Z]))?|Pike|Highway|Hwy|Close|Gardens|Mews|Walk|Grove)"
)
_PREFIX = (  # streets named the other way round: "Rue de Rivoli", "Calle Mayor", "Hauptstraße"
    r"(?i:Rue|Via|Viale|Corso|Calle|Avenida|Rua|Strada|Carrer|Paseo|Camino|Chemin|Allée|Impasse|Quai|Piazza|Platz|Strasse|Straße)"
)
_PARTICLE = r"(?:(?:de|del|della|di|da|des|du|la|le|los|las|van|von|der|den|dos|do)\s+|d['’]|l['’])"
_NAMED = rf"(?:(?:{_ORD}|{_CAPWORD})(?:\s+(?:{_ORD}|{_CAPWORD})){{0,3}})"

PHONE_RE = re.compile(r"^\+?\d[\d\s\-./()]{6,}$")
PHONE_EMBED_RE = re.compile(
    r"\+\d{1,3}(?:[\s\-./]+\(?\d{1,6}\)?){2,5}\b|"
    r"\b00[\s\-./]?\d{1,3}(?:[\s\-./]+\d{2,5}){2,4}\b|"
    r"\b00[1-9]\d{8,13}\b|"
    r"(?:\+\d{1,3}[\s\-.]?)?(?:\(?\d{3}\)?[\s\-./])\d{3}[\s\-./]\d{4}\b|"
    r"\b[2-9]\d{2}[2-9]\d{6}\b|"
    r"\+\d{9,15}"
)
EMAIL_EMBED_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
BROKEN_ADDR_RE = re.compile(r"\[address redacted\][A-Za-z]*", re.IGNORECASE)
STREET_ADDRESS_SCRUB_RE = re.compile(
    # 123 Oak Street, 45 N. 5th Ave Apt 4B, 12 Rue de Rivoli, Rue de Rivoli 12, Hauptstraße 5, 3-4-5 Jingumae
    rf"\b\d{{1,5}}[A-Za-z]?\s+(?:{_DIR}\s+)?{_NAMED}\s+{_SUFFIX}(?:\s+{_DIR}(?=[,.;:!?\s]|$))?"
    rf"(?:\s*,?\s*(?i:Apt\.?|Unit|Suite|Ste\.?|#)\s*[A-Za-z0-9-]+)?(?=[,.;:!?\s]|$)"
    rf"|\b\d{{1,5}}[A-Za-z]?,?\s+{_PREFIX}\s+(?:{_PARTICLE})?{_CAPWORD}(?:\s+{_CAPWORD}){{0,2}}"
    rf"|\b{_PREFIX}\s+(?:{_PARTICLE})?{_CAPWORD}(?:\s+{_CAPWORD}){{0,2}},?\s+\d{{1,5}}[A-Za-z]?\b"
    rf"|\b{_CAP}{_WORD}+(?i:stra(?:ß|ss)e|gasse|allee|platz|laan|straat|plein)\s+\d{{1,5}}[a-z]?\b"
    r"|\d{1,4}\s*(?:丁目|番地)[\d\s\-ー－−]*"
)
PROSE_INTERSECTION_RE = re.compile(
    # "lives near Elm and 5th", "lived at Oak Street and Pine Avenue"
    rf"\b([Ll]ives?|[Ll]ived|[Ll]iving|[Ss]tays?|[Ss]taying|[Ss]tayed)\s+(?:near|at|on|around)\s+{_CAPWORD}(?:\s+{_CAPWORD})?(?:\s+{_SUFFIX})?\s+(?:and|&)\s+"
    rf"(?:{_ORD}(?:\s+{_SUFFIX})?|{_CAPWORD}(?:\s+{_CAPWORD})?\s+{_SUFFIX})\b"
)
RES_STREET_ON_RE = re.compile(
    rf"\b([Ll]ives?|[Ll]ived|[Ll]iving|[Ss]tays?|[Ss]taying|[Ss]tayed)\s+on\s+(?:{_DIR}\s+)?{_NAMED}\s+{_SUFFIX}"
    rf"(?:\s+{_DIR}(?=[,.;:!?\s]|$))?(?=[,.;:!?\s]|$)"
)
RES_NOUN_ON_STREET_RE = re.compile(
    rf"\b(house|home|apartment|condo|flat|place|residence|loft|address)\s+on\s+(?:{_DIR}\s+)?{_NAMED}\s+{_SUFFIX}"
    rf"(?:\s+{_DIR}(?=[,.;:!?\s]|$))?(?=[,.;:!?\s]|$)",
    re.IGNORECASE,
)
SUFFIXLESS_ADDR_RE = re.compile(
    r"\b(lives at|lived at|living at|stayed at|staying at|pregame at|party at|dinner at|drinks at|hosted at|invitation to|at)\s+"
    r"(?!\d{4}\b)\d{1,5}\s+(?:" + _DIR + r"\s+)?" + _CAP + r"[^\W\d_]{2,}(?:\s+" + _CAP + r"[^\W\d_]{2,})?"
    r"(?=[,.;:!?]|\s+(?:in|with|for|before|after|to|and|on|where|from|because)\b|$)"
)
UNIT_ROOM_RE = re.compile(r"\b(?:Room|Rm\.?|Apt\.?|Apartment|Suite|Ste\.?|Unit)\s+#?(?=[A-Z0-9-]*\d)[A-Z0-9-]{1,6}\b", re.IGNORECASE)
INTERSECTION_PLACE_RE = re.compile(r"\b(?:and|&)\s+\d+(?:st|nd|rd|th)\b", re.IGNORECASE)
# a place name that is a building or a room, not a city: "<Name> Hall 307", "<Name> 1204", "<Name> Apartments"
DORM_PLACE_NAME_RE = re.compile(rf"^({_CAP}[a-z]{{2,}}(?:\s+(?:Hall|Dorm|College|House|Tower))?)(?:\s+[A-Za-z])?\s+(?!\d{{4}}$)[A-Za-z]?\d{{2,4}}[A-Za-z]?$")
RES_COMPLEX_PLACE_RE = re.compile(
    r"^.+\b(?:Apartments?|Condos?|Condominiums?|Lofts?|Residences?|Dormitor(?:y|ies)|Townhomes?|Housing|Villas)\b(?:(?:\s+at\s+|\s+in\s+|,\s*).*)?$",
    re.IGNORECASE,
)
STREETISH_PLACE_RE = re.compile(rf"\d|^\s*{_PREFIX}\b|\w\s+{_SUFFIX}\.?\s*(?:,|$)|[#@]|['’]s\b")
GENERIC_PLACE_RE = re.compile(r"^(local area|home|unknown|nearby|around here|local|n/a|none|unspecified)$", re.IGNORECASE)
_FINER_THAN_CITY_RE = re.compile(
    r"\b(?:apartments?|apts?|houses?|homes?|dorms?|dormitor(?:y|ies)|halls?|suites?|floors?|units?|rooms?|"
    r"buildings?|bldgs?|towers?|condos?|condominiums?|lofts?|residences?|addresses?|villas?|manors?|"
    r"cottages?|cabins?|shelters?|studios?|townhomes?)\b",
    re.IGNORECASE,
)
_ROMANTIC_PREDICATES = frozenset({"romantic", "dating", "engaged_to", "married_to"})
_ROMANTIC_ENDED_QUALIFIERS = frozenset({"ex", "broken_up", "divorced", "separated", "former"})
_FAMILY_CONJUGAL_QUALIFIERS = frozenset({"spouse", "partner", "fiance", "fiancé", "ex_spouse", "co_parent"})
_FAMILY_HARD_KIN_QUALIFIERS = frozenset({
    "mother", "father", "parent", "child", "son", "daughter",
    "sibling", "brother", "sister", "grandparent", "grandchild",
    "aunt_uncle", "niece_nephew", "step_parent", "step_sibling",
    "step_child", "half_sibling",
})
_FAMILY_NON_BLOOD_QUALIFIERS = frozenset({"", "other", "in_law"})
_FINE_GRAINS = {"venue", "poi", "building", "landmark", "neighborhood", "street", "address"}
_COARSE_GRAINS = {"city", "metro", "state", "country", "region"}
# How a tie reads on the page: "<predicate> | active | past | planned". "=" says it reads as the column before; a predicate that is not listed reads as its
# own name spoken aloud ("attended" -> "Attended"). A display table, parsed once: it holds the page's wording only.
_WORDING = """
lives_in      | Lives in    | Lived in        | Moving to
works_at      | Works at    | Worked at       | Starting at
studied_at    | Studied at  | =               | Attending
member_of     | Member of   | Former member   | Joining
does_activity | Enjoys      | Enjoyed         | =
from_place    | From        | =               | =
family_of     | Family      | =               | =
friend_of     | Friend      | =               | =
romantic      | Partner     | Past partner    | =
traveled_to   | Visited     | =               | Planning visit to
works_with    | Coworker    | Former coworker | =
owns          | Owns        | Owned           | =
"""
_PEER_REASONS = """
friend_of | Friends
family_of | Family
works_with | Coworkers
romantic | Partners
roommate | Roommates
housemate | Housemates
classmate | Classmates
teammate | Teammates
shared_group | Shared circle
shared_org | Shared workplace
shared_school | Same school
shared_event | Shared event
shared_context | Shared circle
shared context | Shared circle
"""


def _table(text: str) -> list[list[str]]:
    return [[c.strip() for c in line.split("|")] for line in text.strip().splitlines() if line.strip()]


def _wording() -> dict[str, tuple[str, str, str]]:
    out = {}
    for pred, active, *rest in _table(_WORDING):
        past, planned = (active if c == "=" else c for c in rest)
        out[pred] = (active, past, planned)
    return out


WORDING = _wording()
PEER_REASON_LABELS = {k: v for k, v in _table(_PEER_REASONS)}
EPISODIC_PREDICATES = {"attended", "event_location", "located_in"}
PLACE_PREDICATES = {"lives_in", "from_place", "traveled_to"}
CONTEXT_PREDICATES = {"works_at", "studied_at", "member_of", "does_activity"}
CONTEXT_TYPES = {"ORG", "SCHOOL", "GROUP", "ACTIVITY"}


# ----------------------------------------------------------------------------- small helpers
def safe_str(val: object) -> str:
    return unicodedata.normalize("NFC", str(val or "").strip())


def _id_str(val: object) -> str:
    if val is None or isinstance(val, bool):
        return ""
    if isinstance(val, int):
        return str(val)
    return safe_str(val)


def norm_key(name: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFC", (name or "").strip()).lower())


def stable_unit(key: str) -> float:
    return int(hashlib.md5(key.encode("utf-8"), usedforsecurity=False).hexdigest()[:8], 16) / 0xFFFFFFFF      # layout jitter only


def cap_first(text: str) -> str:
    for i, ch in enumerate(text):
        if ch.isalpha():
            return text[:i] + ch.upper() + text[i + 1:]
        if not (ch.isspace() or ch in "\"'“‘("):
            break
    return text


def sentence_case(text: str) -> str:
    text = text.strip()
    return text[:1].upper() + text[1:].lower() if text else text


def parse_json_list(val: object) -> list:
    if not val:
        return []
    try:
        parsed = json.loads(str(val))
    except (TypeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


# A run of seven or more digits, or ten or more set out like a phone number, is never something to show: it is a phone number standing in for a
# name, or an account, booking or identity number caught up in a sentence. `PHONE_*` miss a bare run of digits, so names and prose are checked here too.
_LONG_DIGITS_RE = re.compile(r"\d{7,}|(?:\+?\d[\s().-]{0,2}){10,}")


def has_long_digits(text: object, *, audience: str | None = None) -> bool:
    """Shared output only: a long digit run is not shown. The owner's private view keeps every digit (dates, prices, bookings)."""
    eff = normalize_audience(audience) if audience is not None else current_audience()
    return isinstance(text, str) and eff != AUDIENCE_OWNER_PRIVATE and bool(_LONG_DIGITS_RE.search(text))


def romance_blocked(text: object, *, audience: str | None = None) -> bool:
    """Shared one-line overview surfaces skip romance sentences; the owner's private view does not."""
    eff = normalize_audience(audience) if audience is not None else current_audience()
    return eff != AUDIENCE_OWNER_PRIVATE and bool(ROMANCE_RE.search(safe_str(text)))


def has_phone(s: str) -> bool:
    """True for a name that is, or holds, a phone number, an email address (or, for shared output, a long run of digits)."""
    t = safe_str(s)
    return bool(PHONE_RE.match(t) or PHONE_EMBED_RE.search(t) or EMAIL_EMBED_RE.search(t) or has_long_digits(t))


def normalize_person_name(name: str) -> str:
    """Shouted names get ordinary capitals; a doubled Shift-key capital ("MAria") is repaired; anything else is left alone."""
    s = safe_str(name)
    letters = [ch for ch in s if ch.isalpha()]
    if len(letters) >= 5 and s == s.upper():
        return " ".join(w.capitalize() if len(w) > 2 else w for w in s.split())
    return " ".join(re.sub(rf"^({_CAP})({_CAP})([a-zà-öø-ÿ]{{3,}})$", lambda m: m.group(1) + m.group(2).lower() + m.group(3), w) for w in s.split())


def pred_label_for(pred: str, st: str) -> str:
    own = pred.replace("_", " ").capitalize()
    active, past, planned = WORDING.get(pred, (own, own, own))
    return planned if st == "planned" else active if st == "active" else past


def humanize_reason(raw: str) -> str:
    s = re.sub(r"^(?:direct|group|episode|org|place|circle):\s*", "", safe_str(raw), flags=re.I).strip()
    if not s:
        return "Shared circle"
    low = s.lower()
    if low in PEER_REASON_LABELS:
        return PEER_REASON_LABELS[low]
    return s.replace("_", " ").capitalize() if "_" in s and s == low else s


def humanize_event_title(title: str, owner_name: str) -> str:
    t = fix_unbalanced_parens(safe_str(title))
    t = re.sub(r"\s*#[A-Za-z0-9._-]+(?:-\d{4}-\d{2}-\d+)?\s*$", "", t)    # a trailing "#tag" or "#tag-YYYY-MM-N" suffix
    t = PHONE_EMBED_RE.sub("a friend", t)
    first = owner_name.split()[0] if owner_name.split() else ""
    for who in {owner_name, first if len(first) >= 3 else ""} - {""}:
        t = re.sub(rf"^{re.escape(who)}(?:'s|’s)\b", "My", t, flags=re.IGNORECASE)
    if owner_name:
        t = re.sub(rf"\b{re.escape(owner_name)}(?:'s|’s)\b", "My", t, flags=re.IGNORECASE)
    return t[:1].upper() + t[1:] if t and t[0].islower() else t


# ----------------------------------------------------------------------------- sentences and trimming
def has_malformed_parens(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return True
    return depth != 0


def fix_unbalanced_parens(text: str) -> str:
    """Repair unbalanced or misordered parentheses without leaving dangling syntax."""
    t = safe_str(text)
    if not t:
        return t
    kept, depth = [], 0
    for ch in t:
        if ch == "(":
            depth += 1
            kept.append(ch)
        elif ch == ")":
            if depth > 0:
                depth -= 1
                kept.append(ch)
        else:
            kept.append(ch)
    t = "".join(kept)
    while t.count("(") > t.count(")"):
        idx = t.rfind("(")
        before, after = t[:idx].rstrip(" ,;:-"), t[idx + 1:].strip()
        t = (before if before else after) if (len(after) <= 28 or idx > len(t) * 0.55) else (before + " " + after).strip()
    return re.sub(r"\s{2,}", " ", t).strip()


def _slice_multiline_balanced(text: str, limit: int) -> str:
    """Slice multi-paragraph bio text to `limit` chars while preserving paragraph breaks and balanced parens."""
    s = safe_str(text)[:limit]
    if not has_malformed_parens(s):
        return s
    parts = re.split(r"(\n+)", s)
    out = [
        part if (not part or part.startswith("\n") or not has_malformed_parens(part)) else fix_unbalanced_parens(part)
        for part in parts
    ]
    res = "".join(out)
    return fix_unbalanced_parens(res) if has_malformed_parens(res) else res


def ensure_terminal_punct(text: str) -> str:
    t = safe_str(text)
    return t + "." if t and t[-1] not in ".!?…\"')”" else t


_ABBREV_SPLIT_RE = re.compile(
    r"(?<!\bMr\.)(?<!\bMrs\.)(?<!\bMs\.)(?<!\bDr\.)(?<!\bSt\.)(?<!\bJr\.)(?<!\bSr\.)(?<!\bProf\.)(?<!\bInc\.)(?<!\bvs\.)(?<!\b[A-Z]\.)(?<=[.!?])\s+"
)
_TRAILING_DANGLING_RE = re.compile(
    r"(?:\s+(?:and|or|but|with|to|from|in|at|on|of|for|by|the|a|an|his|her|their|your|my|as|where|who|which|that|before|after|while|"
    r"including|such|into|about|over|through|near|around|during))+$",
    re.IGNORECASE,
)


def split_sentences_safe(text: str) -> list[str]:
    raw = [s for s in _ABBREV_SPLIT_RE.split(text) if s]
    if len(raw) < 2:
        return raw
    merged = [raw[0]]
    for s in raw[1:]:
        # a short possessive or lower-case fragment belongs to the sentence before it
        if len(s.split()) <= 3 and (re.match(rf"^{_CAP}[\w-]+(?:'s|’s)\b", s) or (s and s[0].islower())):
            merged[-1] += " " + s
        else:
            merged.append(s)
    return merged


def repair_list_conjunction(text: str) -> str:
    """Restore a missing "and" before the last item of a trimmed list ("around A, B." -> "around A and B.")."""
    t = safe_str(text)
    m = re.search(r"(\b(?:around|about|over|through|built on|spanning|including|between|sharing|for|from|on|with)\s+[^.!?;:]{2,55}),\s+([a-z][a-z\s'-]{1,28})([.!?])$", t)
    if m:
        lead, tail, punct = m.group(1), m.group(2).strip(), m.group(3)
        if not re.search(r"\b(?:and|or|but|while|though|since|because|until|where|who|which|when|as|that)\b", tail, re.I) and " and " not in lead[-36:] and " or " not in lead[-36:]:
            joiner = ", and " if "," in lead.split(" ", 1)[-1] else " and "
            t = t[: m.start()] + lead + joiner + tail + punct
    return t


def clean_clause_trim(text: str, max_chars: int = 230) -> str:
    """Trim prose on a sentence or clause boundary: never mid-phrase, never an ellipsis."""
    t = fix_unbalanced_parens(re.sub(r"\s+", " ", safe_str(text)).strip())
    if not t:
        return ""
    if len(t) <= max_chars:
        return repair_list_conjunction(ensure_terminal_punct(t))
    out = ""
    for s in split_sentences_safe(t):
        cand = f"{out} {s}".strip() if out else s
        if len(cand) > max_chars:
            break
        out = cand
    if out and len(out) >= min(42, max_chars // 2):
        return repair_list_conjunction(ensure_terminal_punct(fix_unbalanced_parens(out)))
    sub, min_pos, best = t[:max_chars], max(36, int(max_chars * 0.42)), ""
    for sep in ("; ", ", and ", ", where ", ", before ", ", while ", ", who ", ", which ", ", ", " before ", " while ", " where ", " and "):
        pos = sub.rfind(sep)
        if pos >= min_pos:
            cand = _TRAILING_DANGLING_RE.sub("", sub[:pos].rstrip(" ,;:-(")).rstrip(" ,;:-(")
            if cand and not re.search(r"(?:'s|’s)$", cand) and len(cand) >= 28:
                best = cand
                break
    if not best:
        cand = sub.rsplit(" ", 1)[0].rstrip(" ,;:-(")
        cand = _TRAILING_DANGLING_RE.sub("", re.sub(r"\s+\S+(?:'s|’s)$", "", cand)).rstrip(" ,;:-(")
        best = cand or sub.rstrip(" ,;:-(")
    return repair_list_conjunction(ensure_terminal_punct(fix_unbalanced_parens(best)))


def first_sentences(text: str, max_chars: int = 230) -> str:
    t = re.sub(r"\s+", " ", safe_str(text)).strip()
    head = re.split(r"\b(?:Context|Over time):\s*", t, maxsplit=1)[0].strip()
    return clean_clause_trim(head or t, max_chars) if (head or t) else ""


def spread_sentences(text: str, max_chars: int) -> str:
    """A long recap cut to fit by keeping sentences evenly through the whole of it, in order, so the end of the span is not lost."""
    t = re.sub(r"\s+", " ", safe_str(text)).strip()
    if len(t) <= max_chars:
        return ensure_terminal_punct(fix_unbalanced_parens(t)) if t else ""
    sents = split_sentences_safe(t)
    if len(sents) < 2:
        return clean_clause_trim(t, max_chars)
    keep, acc, size, step = [False] * len(sents), 0.0, 0, max_chars / max(1, len(t))
    for i, s in enumerate(sents):
        acc += step
        if i in (0, len(sents) - 1) or acc >= 1.0:
            keep[i] = True
            acc = max(0.0, acc - 1.0)
    chosen = [s for s, k in zip(sents, keep) if k]
    while len(" ".join(chosen)) > max_chars and len(chosen) > 2:
        chosen.pop(len(chosen) // 2)
    return clean_clause_trim(" ".join(chosen), max_chars)


# ----------------------------------------------------------------------------- reading the database
class Span(collections.namedtuple("Span", "y0 m0 nm")):
    """The dial's months: `nm` of them, the first being month `m0` (1..12) of year `y0`. Month index 0 is the first; `nm - 1` is "now"."""
    __slots__ = ()

    def index(self, ym: object) -> int:
        """'YYYY-MM[-DD]' -> month index, or -1 when unknown or outside the dial."""
        m = _YM_RE.match(safe_str(ym))
        if not m:
            return -1
        y, mo = int(m.group(1)), int(m.group(2))
        if not 1 <= mo <= 12:
            return -1
        idx = (y - self.y0) * 12 + (mo - self.m0)
        return idx if 0 <= idx < self.nm else -1

    def year_month(self, idx: int) -> tuple[int, int]:
        t = idx + self.m0 - 1
        return self.y0 + t // 12, t % 12 + 1

    def year_of(self, idx: int) -> int:
        return self.year_month(idx)[0]

    def label(self, idx: int) -> str:
        y, m = self.year_month(idx)
        return f"{MON[m - 1]} {y}"

    @property
    def span_label(self) -> str:
        return f"{self.label(0)} – {self.label(self.nm - 1)}"

    @property
    def years(self) -> range:
        return range(self.y0, self.year_of(self.nm - 1) + 1)


_YM_RE = re.compile(r"^(\d{4})-(\d{2})")
_YEAR_ONLY_RE = re.compile(r"^(\d{4})$")


def _ym_number(value: object) -> int | None:
    m = _YM_RE.match(safe_str(value))
    if not m:
        return None
    y, mo = int(m.group(1)), int(m.group(2))
    return y * 12 + mo - 1 if y >= 1 and 1 <= mo <= 12 else None


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


class _DB:
    """A read-only Schema v2 database where any table or column may be missing: a missing one reads as no rows / NULL."""

    def __init__(self, conn: sqlite3.Connection, *, strict_privacy: bool = False):
        self.conn = conn
        self._cols: dict[str, set[str]] = {}
        self.strict_privacy = strict_privacy

    def cols(self, table: str) -> set[str]:
        if table not in self._cols:
            try:
                self._cols[table] = {r[1] for r in self.conn.execute(f"PRAGMA table_info({_quote_ident(table)})")}
            except sqlite3.Error:
                return set()
        return self._cols[table]

    def cols_strict(self, table: str) -> set[str]:
        """Like ``cols`` but propagates SQLite errors and invalid identifiers for fail-closed checks."""
        if table not in self._cols:
            self._cols[table] = {r[1] for r in self.conn.execute(f"PRAGMA table_info({_quote_ident(table)})")}
        return self._cols[table]

    def rows(self, table: str, wanted: list[str], where: str = "", params: tuple = (), order: str = "") -> list[dict]:
        have = self.cols_strict(table) if self.strict_privacy else self.cols(table)
        if not have:
            return []
        if self.strict_privacy:
            return self._select(table, have, wanted, where, params, order)
        try:
            return self._select(table, have, wanted, where, params, order)
        except sqlite3.Error:
            return []

    def _select(self, table: str, have: set[str], wanted: list[str], where: str, params: tuple, order: str) -> list[dict]:
        sel = ", ".join(c if c in have else f"NULL AS {c}" for c in wanted)
        sql = f"SELECT {sel} FROM {_quote_ident(table)}" + (f" WHERE {where}" if where else "") + (f" ORDER BY {order}" if order else "")
        return [dict(r) for r in self.conn.execute(sql, params)]

    def rows_fail_closed(self, table: str, wanted: list[str], where: str = "", params: tuple = (), order: str = "") -> list[dict]:
        """For the reads that decide what must be hidden. A missing table still reads as no rows and a missing column as NULL (no rows
        when `where` needs it), but any other SQLite error propagates, so a failed read never passes as "nothing to hide"."""
        have = self.cols_strict(table)
        if not have:
            return []
        try:
            return self._select(table, have, wanted, where, params, order)
        except sqlite3.OperationalError as exc:
            if str(exc).startswith("no such column:"):
                return []
            raise

    def rows_strict(self, table: str, wanted: list[str], where: str = "", params: tuple = (), order: str = "") -> list[dict]:
        """Like ``rows`` but propagates SQLite errors and missing columns for fail-closed hosted checks."""
        have = self.cols_strict(table)
        if not have or not set(wanted).issubset(have):
            raise sqlite3.OperationalError(f"missing columns on {table}")
        sel = ", ".join(_quote_ident(c) for c in wanted)
        sql = f"SELECT {sel} FROM {_quote_ident(table)}" + (f" WHERE {where}" if where else "") + (f" ORDER BY {order}" if order else "")
        return [dict(r) for r in self.conn.execute(sql, params)]

    def rows_strict_if_present(self, table: str, wanted: list[str], where: str = "", params: tuple = (), order: str = "") -> list[dict]:
        """Like ``rows_strict`` when ``table`` exists, and returns ``[]`` only when the table is genuinely absent."""
        if not self.cols_strict(table):
            return []
        return self.rows_strict(table, wanted, where=where, params=params, order=order)

    def tables_with(self, column: str, *, strict: bool = False) -> list[str]:
        try:
            names = [r[0] for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")]
        except sqlite3.Error:
            if strict:
                raise
            return []
        cols_fn = self.cols_strict if strict else self.cols
        return [n for n in names if column in cols_fn(n)]


def _connect(db_path: str | os.PathLike, *, strict_privacy: bool = False) -> _DB:
    path = pathlib.Path(db_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"no such database: {path.name}")
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("SELECT count(*) FROM sqlite_master").fetchone()      # a file that is not a database fails here, not halfway through
    return _DB(conn, strict_privacy=strict_privacy)


# ----------------------------------------------------------------------------- the dial's months
def _trim_outliers(months: list[int], gap: int = 24) -> list[int]:
    """A lone month more than two years from the rest (a stray date in an old note) must not stretch the dial."""
    months = sorted(months)
    while len(months) > 1 and months[1] - months[0] > gap:
        months = months[1:]
    while len(months) > 1 and months[-1] - months[-2] > gap:
        months = months[:-1]
    return months


def derive_span(db: _DB) -> Span:
    """First month and length of the dial, read from the months the record itself covers.

    Sources, in the order of how directly they observe the corpus: monthly relationship summaries, one-to-one and orbit months,
    when edges were first and last seen, and the months of life milestones. Stated dates ("since 2009") are not used: they say when
    something began in a life, not when the record covers it. The span is at least `MIN_MONTHS` (extended backwards from the last month, so the
    dial still ends at "now") and at most `MAX_MONTHS` (the latest ones). With no dated row at all it is `FALLBACK_SPAN`."""
    seen: set[int] = set()

    def add(value: object) -> None:
        n = _ym_number(value)
        if n is not None:
            seen.add(n)

    years: set[int] = set()
    for r in db.rows("rel_summaries", ["period"]):
        period = safe_str(r["period"])
        if len(period) >= 7:
            add(period)
        elif _YEAR_ONLY_RE.match(period):
            years.add(int(period))
    for r in db.rows("entity_metrics", ["first_1on1_ym", "last_1on1_ym", "last_orbit_ym"]):
        for v in r.values():
            add(v)
    for r in db.rows("edges_with_status", ["first_seen", "last_seen"]):
        add(r["first_seen"])
        add(r["last_seen"])
    for r in db.rows("life_milestones", ["period"]):
        add(r["period"])

    if not seen and not years:
        return Span(*FALLBACK_SPAN)
    if seen:
        months = _trim_outliers(list(seen))
        first, last = months[0], months[-1]
    else:                                       # only yearly summaries: the whole of the first year to the whole of the last
        first, last = min(years) * 12, max(years) * 12 + 11
    if last - first + 1 < MIN_MONTHS:
        first = last - MIN_MONTHS + 1
    if last - first + 1 > MAX_MONTHS:
        first = last - MAX_MONTHS + 1
    return Span(first // 12, first % 12 + 1, last - first + 1)


def _has_retired_episode_rows(db: _DB) -> bool:
    """Identify older precomputed scores without reading legacy episode content."""
    tables = db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('episodes', 'episode_participants', 'episode_places')"
    )
    for (table,) in tables:
        try:
            if db.conn.execute(f'SELECT 1 FROM "{table}" LIMIT 1').fetchone() is not None:
                return True
        except sqlite3.Error:
            return True
    return False


# ----------------------------------------------------------------------------- the second person
_VERB_PAIRS = [
    ("lives", "live"), ("works", "work"), ("has", "have"), ("is", "are"), ("was", "were"), ("enjoys", "enjoy"), ("travels", "travel"),
    ("plays", "play"), ("loves", "love"), ("likes", "like"), ("runs", "run"), ("goes", "go"), ("stays", "stay"), ("spends", "spend"),
    ("plans", "plan"), ("splits", "split"), ("studies", "study"), ("hosts", "host"), ("organizes", "organize"), ("wraps", "wrap"),
    ("finishes", "finish"), ("moves", "move"), ("returns", "return"), ("attends", "attend"), ("celebrates", "celebrate"),
    ("watches", "watch"), ("asks", "ask"), ("skips", "skip"), ("discusses", "discuss"), ("arranges", "arrange"), ("apologizes", "apologize"),
    ("gives", "give"), ("tells", "tell"), ("wishes", "wish"), ("sends", "send"), ("shares", "share"), ("invites", "invite"),
    ("thanks", "thank"), ("calls", "call"), ("texts", "text"), ("agrees", "agree"), ("says", "say"), ("mentions", "mention"),
    ("notes", "note"), ("explains", "explain"), ("offers", "offer"), ("keeps", "keep"), ("brings", "bring"), ("takes", "take"),
    ("makes", "make"), ("gets", "get"), ("comes", "come"), ("meets", "meet"), ("joins", "join"), ("helps", "help"), ("visits", "visit"),
    ("buys", "buy"), ("sells", "sell"), ("hopes", "hope"), ("wants", "want"), ("needs", "need"), ("expects", "expect"),
    ("decides", "decide"), ("tries", "try"), ("starts", "start"), ("continues", "continue"), ("feels", "feel"), ("thinks", "think"),
    ("remains", "remain"), ("does", "do"), ("wasn't", "weren't"), ("isn't", "aren't"), ("hasn't", "haven't"), ("doesn't", "don't"),
    ("balances", "balance"), ("builds", "build"), ("connects", "connect"), ("turns", "turn"), ("carries", "carry"),
]
_VMAP = dict(_VERB_PAIRS)
_VALT = "|".join(re.escape(k) for k in sorted(_VMAP, key=len, reverse=True))
_VADV = r"(?:also|still|often|already|just|usually|regularly|later|then|soon|never|always|frequently|eventually|initially|briefly|officially)"
_YOU_VERB_RE = re.compile(rf"\b(You|you)\s+((?:{_VADV}\s+)?)({_VALT})(?![\w'’])")
_YOU_WHO_RE = re.compile(rf"\b((?:You|you),\s+who\s+)({_VALT})\b")
_YOU_WHO_AND_RE = re.compile(rf"\b((?:You|you),\s+who\s+[^,.!?]{{2,55}}?\band\s+)({_VALT})\b")
# `"you X and <verb>"` is only safe for verbs that are never nouns: "You shared news and plans" keeps "plans".
_YOU_AND_SKIP = ('is', 'was', 'has', 'lives', 'works', 'plans', 'needs', 'starts', 'turns', 'builds', 'hopes', 'wants', 'does')
_YOU_AND_RE = re.compile(rf"\b((?:You|you)\s+[a-z]{{2,14}}\b[^.!?]{{0,90}}?\band\s+)({'|'.join(re.escape(k) for k in sorted(_VMAP, key=len, reverse=True) if k not in _YOU_AND_SKIP)})\b")


def conjugate_you_verbs(text: str) -> str:
    """Third-person verbs after a name was turned into "you": "You lives" -> "You live", "you also enjoys" -> "you also enjoy"."""
    t = _YOU_VERB_RE.sub(lambda m: f"{m.group(1)} {m.group(2)}{_VMAP[m.group(3)]}", text)
    t = _YOU_WHO_RE.sub(lambda m: m.group(1) + _VMAP[m.group(2)], t)
    t = _YOU_WHO_AND_RE.sub(lambda m: m.group(1) + _VMAP[m.group(2)], t)
    t = _YOU_AND_RE.sub(lambda m: m.group(1) + _VMAP[m.group(2)], t)
    t = re.sub(r"\b((?:You|you)\s+live\b[^.!?]{0,45}?\band\s+)works\b", r"\1work", t)
    return t


def _conjugate_changed_sentences(before: str, after: str) -> str:
    """`conjugate_you_verbs` only on the sentences where a name really became \"you\": text the writer already put in the second person
    (\"You shared news and plans\") is never touched. When the sentence split changed, every sentence is conjugated as before."""
    b, a = split_sentences_safe(before), split_sentences_safe(after)
    if len(a) != len(b):
        return conjugate_you_verbs(after)
    return " ".join(conjugate_you_verbs(x) if x != y else x for x, y in zip(a, b))


def second_person_voice(text: str, owner_name: str) -> str:
    """The owner's name (full, possessive, first name as a clear object) becomes "you"; a bare first name left as a subject is finished by `owner_voice`."""
    t = fix_unbalanced_parens(safe_str(text))
    if not t or not owner_name:
        return t
    t = PHONE_EMBED_RE.sub("a contact", t)
    parts = owner_name.split()
    first, last = parts[0], (parts[-1] if len(parts) >= 2 else "")
    full = re.escape(owner_name)
    t = re.sub(rf"\b{full}(?:'s|’s)\b", "your", t)
    t = re.sub(rf"\bof\s+{full}\b", "of yours", t)
    t = re.sub(rf"\b{full}\b", "you", t)
    if len(first) >= 3:
        not_last = rf"(?!\s+{re.escape(last)}\b)" if last else ""
        t = re.sub(rf"\b{re.escape(first)}{not_last}(?:'s|’s)\b", "your", t)
        t = re.sub(
            rf"(?<!\bcousin )(?<!\buncle )(?<!\baunt )(?<!\bbrother )(?<!\bsister )\b(asked|picked|offered|sent|texted|informed|hosted|joined|met|called|messaged|"
            rf"emailed|thanked|congratulated|supported|surprised|introduced|invited|visited|helped|for|with|to)\s+{re.escape(first)}\b(?!\s+{_CAP}[^\W\d_])",
            r"\1 you",
            t,
        )
    if last:
        t = re.sub(rf"\b(You|you|Your|your)\s+{re.escape(last)}\b", r"\1", t)
    t = re.sub(r"\bof\s+your(?=[,.;:!?]|$)", "of yours", t, flags=re.IGNORECASE)
    return t


_PARA_OPENER_RE = re.compile(
    r"^(?:On|In|By|From|Throughout|During|Over|Later|Meanwhile|Looking ahead|At the|Toward|Towards|Early|Mid|Late|"
    r"That|The next|After|Before|Around|Between|As|Back|Elsewhere|Separately)\b"
)
# A narrative has many more shapes than "<Name> verb": "..., and <Name> later offered", "told <Name> that", "so <Name> could".
_VOICE_LEAD_OK = {
    "While", "After", "When", "Because", "Although", "Once", "Since", "If", "As", "Before", "Then", "Meanwhile", "Later", "Afterward", "Afterwards",
    "Until", "Though", "But", "And", "So", "Yet", "Also", "Whenever", "Still", "Instead", "However", "Throughout", "During", "That", "Where", "Whether",
}
_VOICE_KIN_RE = re.compile(r"(?:cousin|uncle|aunt|brother|sister|nephew|niece|named|called|friend|father|mother|dad|mom|grandfather|grandmother|mr\.?|ms\.?|mrs\.?)\s*$", re.IGNORECASE)
_VOICE_AGREE = {
    "was": "were", "is": "are", "has": "have", "wasn't": "weren't", "isn't": "aren't", "hasn't": "haven't", "doesn't": "don't", "needs": "need",
    "wants": "want", "plans": "plan", "hopes": "hope", "expects": "expect", "feels": "feel", "thinks": "think", "decides": "decide",
    "continues": "continue", "remains": "remain", "keeps": "keep", "gets": "get", "goes": "go", "does": "do",
}
_VOICE_AGREE_RE = re.compile(
    r"\b([Yy]ou)\s+((?:also|later|then|still|already|just|soon|never|always|often|frequently|regularly|eventually|initially|briefly|officially)\s+)?("
    + "|".join(re.escape(k) for k in sorted(_VOICE_AGREE, key=len, reverse=True)) + r")(?![\w'’])"
)
# "you gave you", "you reassured you": the name was the giver and "you" already the receiver, or the other way round. Either the name means
# someone else or an earlier rewrite went wrong; such a sentence is left exactly as written.
_VOICE_CLASH_RE = re.compile(
    r"\b[Yy]ou\s+(?:[a-z']+\s+){0,2}(?:gave|give|told|tell|reassured|reassure|asked|ask|helped|help|texted|text|called|call|invited|invite|"
    r"visited|visit|met|meet|picked|drove|drive|sent|send|offered|offer|thanked|thank|updated|update|informed|inform|joined|join|paid|pay|"
    r"showed|show|reminded|remind|warned|warn|congratulated|hosted|host|surprised|introduced|emailed|messaged|brought|bring|took|take|"
    r"bought|buy|lent|lend|owed|owe|saw|see|hugged|blocked|unblocked|contacted|contact)\s+you\b(?!r)"
)


def owner_voice(text: str, first: str) -> tuple[str, int]:
    """Finish the turn to second person in a narrative: a bare mention of the owner's first name becomes "you".

    Deliberately narrow. A sentence that names someone else with the same first name (a surname follows, or a word like "cousin" comes
    before) is left exactly as it is, and so is the sentence after it, where the bare name may still mean that person. A mention right
    after another capitalised word is left too (it may be the second half of a double first name). Returns the text and how many
    mentions were turned. No pronoun is rewritten: which pronoun an owner uses is not something to assume."""
    if len(first) < 3:
        return text, 0
    name_re = re.compile(rf"(?<![\w'’-]){re.escape(first)}(?![\w’'-])")
    other_re = re.compile(rf"(?<![\w'’-]){re.escape(first)}\s+{_CAP}[^\W\d_]|(?:cousin|uncle|aunt|brother|sister|nephew|niece|named|called)\s+{re.escape(first)}\b")
    appos_re = re.compile(
        rf"\b(?:her|his|their|your)\s+(?:son|daughter|child|grandson|granddaughter|partner|spouse|roommate|housemate|friend)\s+{re.escape(first)}(?![\w’'-])(?!\s+{_CAP})"
    )
    turned = 0
    out_paras: list[str] = []
    for para in re.split(r"\n{2,}", text):
        hold = False   # the sentence before named another person with this first name
        done: list[str] = []
        for sent in split_sentences_safe(para.strip()):
            if other_re.search(sent):
                hold = True
                done.append(sent)
                continue
            if hold or not name_re.search(sent):
                hold = False
                done.append(sent)
                continue
            as_written = sent
            sent, n_appos = appos_re.subn("you", sent)
            count = [n_appos]

            def swap(m: re.Match) -> str:
                before = m.string[: m.start()].rstrip()
                if not before:
                    count[0] += 1
                    return "You"
                if _VOICE_KIN_RE.search(before):
                    return m.group(0)
                prev = re.search(r"([^\W\d_][\w'’-]*)$", before)
                if prev and prev.group(1)[0].isupper() and prev.group(1) not in _VOICE_LEAD_OK:
                    return m.group(0)
                count[0] += 1
                return "you"

            sent = name_re.sub(swap, sent)
            if count[0] and len(_VOICE_CLASH_RE.findall(sent)) > len(_VOICE_CLASH_RE.findall(as_written)):
                sent, count[0] = as_written, 0
            if count[0]:
                sent = _VOICE_AGREE_RE.sub(lambda m: f"{m.group(1)} {m.group(2) or ''}{_VOICE_AGREE[m.group(3)]}", sent)
                turned += count[0]
            done.append(sent)
        out_paras.append(" ".join(done))
    return "\n\n".join(p for p in out_paras if p), turned


# ----------------------------------------------------------------------------- what must not ship
_UNSPACED_SCRIPT_CHARS = (
    r"\u1100-\u11ff\u3005\u3040-\u30ff\u3100-\u312f\u3130-\u318f\u31a0-\u31bf\u31f0-\u31ff"
    r"\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af"
    r"\u0e00-\u0e7f\u0e80-\u0eff\u1780-\u17ff\u1000-\u109f\uff65-\uff9f\uffa0-\uffdc"
    r"\U00020000-\U0002fa1f"
)
_UNSPACED_SCRIPT_RE = re.compile(f"[{_UNSPACED_SCRIPT_CHARS}]")
_SPACED_WORD_CHAR = f"[^\\W{_UNSPACED_SCRIPT_CHARS}]"
_SPACED_WORD_CHAR_RE = re.compile(_SPACED_WORD_CHAR)
_NAME_JOINERS = "-\u2010\u2011\u2012\u2013\u2014\u2212'\u2019\u02bc"
_UNICODE_HYPHENS_RE = re.compile(r"[\u2010\u2011\u2012\u2013\u2014\u2212]")
_ALL_HYPHENS_CLASS = r"[-\u2010\u2011\u2012\u2013\u2014\u2212]"
_ALL_HYPHENS_RE = re.compile(_ALL_HYPHENS_CLASS)
_UNICODE_APOSTROPHES_RE = re.compile(r"[\u2019\u02bc]")
_ALL_APOSTROPHES_CLASS = r"['\u2019\u02bc]"
_ALL_APOSTROPHES_RE = re.compile(_ALL_APOSTROPHES_CLASS)
_JOINER_SPLIT_RE = re.compile(r"([-\u2010\u2011\u2012\u2013\u2014\u2212'\u2019\u02bc])")


def _norm_joiners(s: str) -> str:
    return _UNICODE_APOSTROPHES_RE.sub("'", _UNICODE_HYPHENS_RE.sub("-", s))


def _norm_token_key(s: str) -> str:
    return _norm_joiners(s).lower()


def _escape_term(t: str) -> str:
    if not _JOINER_SPLIT_RE.search(t):
        return re.escape(t)
    out = []
    for part in _JOINER_SPLIT_RE.split(t):
        if not part:
            continue
        if _ALL_HYPHENS_RE.fullmatch(part):
            out.append(_ALL_HYPHENS_CLASS)
        elif _ALL_APOSTROPHES_RE.fullmatch(part):
            out.append(_ALL_APOSTROPHES_CLASS)
        else:
            out.append(re.escape(part))
    return "".join(out)


class _GuardedRegex:
    """Compiled regex that exempts an unspaced match only when surrounded by a visible superstring's exact (prefix, suffix)."""

    def __init__(self, rx: re.Pattern, guards: dict[str, tuple[tuple[str, str], ...]] | None = None, ignorecase: bool = True):
        self.rx = rx
        self.ignorecase = ignorecase
        self._guards: dict[str, tuple[tuple[str, str], ...]] = {}
        if guards:
            for term, pairs in guards.items():
                norm_t = _norm_joiners(term)
                key = norm_t.casefold() if ignorecase else norm_t
                norm_pairs = tuple(
                    (_norm_joiners(pre).casefold(), _norm_joiners(suf).casefold())
                    if ignorecase else (_norm_joiners(pre), _norm_joiners(suf))
                    for pre, suf in pairs
                )
                if norm_pairs:
                    self._guards[key] = norm_pairs

    def _is_exempt(self, text: str, m: re.Match) -> bool:
        raw_match = _norm_joiners(m.group(0))
        key = raw_match.casefold() if self.ignorecase else raw_match
        pairs = self._guards.get(key)
        if not pairs:
            return False
        s, e = m.start(), m.end()
        for pre, suf in pairs:
            if pre:
                if s < len(pre):
                    continue
                seg = _norm_joiners(text[s - len(pre):s])
                if (seg.casefold() if self.ignorecase else seg) != pre:
                    continue
            if suf:
                if e + len(suf) > len(text):
                    continue
                seg = _norm_joiners(text[e:e + len(suf)])
                if (seg.casefold() if self.ignorecase else seg) != suf:
                    continue
                if suf[:1].isspace() and e + len(suf) < len(text) and _SPACED_WORD_CHAR_RE.match(text[e + len(suf)]):
                    continue
            return True
        return False

    def search(self, text: str) -> re.Match | None:
        if not self._guards:
            return self.rx.search(text)
        pos, n = 0, len(text)
        while pos < n:
            m = self.rx.search(text, pos)
            if m is None:
                return None
            if not self._is_exempt(text, m):
                return m
            pos = m.start() + 1
        return None

    def sub(self, repl: str, text: str) -> str:
        if not self._guards:
            return self.rx.sub(repl, text)
        out: list[str] = []
        copied = 0
        pos, n = 0, len(text)
        while pos < n:
            m = self.rx.search(text, pos)
            if m is None:
                break
            if self._is_exempt(text, m):
                pos = m.start() + 1
                continue
            out.append(text[copied:m.start()])
            out.append(repl)
            copied = m.end()
            pos = m.end()
        if copied == 0:
            return text
        out.append(text[copied:])
        return "".join(out)


def _term_pattern(t: str) -> str:
    esc = _escape_term(t)
    if _UNSPACED_SCRIPT_RE.search(t):
        return esc
    return rf"(?<!{_SPACED_WORD_CHAR}){esc}(?!{_SPACED_WORD_CHAR})"


def _build_guarded_regex(
    terms: object,
    guards: dict[str, tuple[tuple[str, str], ...]] | None,
    flags: int,
) -> _GuardedRegex | re.Pattern | None:
    normalized = sorted({unicodedata.normalize("NFC", t) for t in terms if t}, key=len, reverse=True)       # type: ignore[union-attr]
    if not normalized:
        return None
    rx = re.compile("|".join(_term_pattern(t) for t in normalized), flags)
    relevant = {
        t: guards[_norm_joiners(t)]
        for t in normalized
        if guards and _norm_joiners(t) in guards
    }
    return _GuardedRegex(rx, relevant, ignorecase=bool(flags & re.IGNORECASE)) if relevant else rx


def _name_regex(terms: object, guards: dict[str, tuple[tuple[str, str], ...]] | None = None) -> _GuardedRegex | re.Pattern | None:
    return _build_guarded_regex(terms, guards, re.IGNORECASE)


def _short_exact_regex(terms: object, guards: dict[str, tuple[tuple[str, str], ...]] | None = None) -> _GuardedRegex | re.Pattern | None:
    return _build_guarded_regex(terms, guards, 0)


def _residence_regex(terms: object, guards: dict[str, tuple[tuple[str, str], ...]] | None = None) -> _GuardedRegex | re.Pattern | None:
    normalized = sorted({unicodedata.normalize("NFC", t) for t in terms if t}, key=len, reverse=True)       # type: ignore[union-attr]
    if not normalized:
        return None
    parts = []
    for t in normalized:
        if len(t.split()) >= 2:
            body = r"[^\w']+".join(_escape_term(tok) for tok in t.split())
            left = "" if _UNSPACED_SCRIPT_RE.match(t[0]) else rf"(?<!{_SPACED_WORD_CHAR})"
            right = "" if _UNSPACED_SCRIPT_RE.match(t[-1]) else rf"(?!{_SPACED_WORD_CHAR})"
            parts.append(f"{left}{body}{right}")
        else:
            parts.append(_term_pattern(t))
    rx = re.compile("|".join(parts), re.IGNORECASE)
    relevant = {
        t: guards[_norm_joiners(t)]
        for t in normalized
        if guards and _norm_joiners(t) in guards
    }
    return _GuardedRegex(rx, relevant, ignorecase=True) if relevant else rx


def _is_letter_char(ch: str) -> bool:
    return ch.isalpha() or unicodedata.category(ch).startswith("M")


def _is_letter_word(s: str) -> bool:
    return bool(s) and any(ch.isalpha() for ch in s) and all(_is_letter_char(ch) for ch in s)


def _base_len(s: str) -> int:
    return sum(1 for ch in s if not unicodedata.category(ch).startswith("M"))


def _word_tokens(text: str) -> list[str]:
    t = unicodedata.normalize("NFC", text or "")
    out: list[str] = []
    buf: list[str] = []
    has_letter = False
    for ch in t:
        cat = unicodedata.category(ch)
        if cat.startswith("L"):
            buf.append(ch)
            has_letter = True
        elif cat.startswith("M") and buf:
            buf.append(ch)
        else:
            if has_letter:
                out.append("".join(buf))
            buf.clear()
            has_letter = False
    if has_letter:
        out.append("".join(buf))
    return out


def _alpha_tokens(name: str) -> list[str]:
    return [w for w in _word_tokens(name) if _base_len(w) >= 2]


class Privacy:
    """What may not leave the database, found in the data itself.

    * hidden entities: `entities.status = 'hidden'` or any `is_hidden = 1` row of any table, with their aliases;
    * former partners: anyone with an ended romantic tie to the owner and none active, with their aliases;
    * residences: the places someone lives at that are an address, a unit or a named building rather than a city;
    * the owner's name, for the second-person voice.
    Full names (and any name of two or more words) are removed everywhere. A single word (a first name) is removed everywhere only when it
    cannot be mistaken for something else: it is not another visible person's name, not the current partner's, and the corpus never
    writes it in lower case (a word like "grace" or "april"). The rest are removed only from sentences that are about romance."""

    bios_native = months_native = years_native = False      # set from the manifest by `voice_provenance`; False means legacy third-person text

    def __init__(self, db: _DB, owner_id: str = "", owner_name: str = "", vocab_texts: object = (), *, audience: str | None = None):
        self.audience = normalize_audience(audience) if audience is not None else current_audience()
        strict = getattr(db, "strict_privacy", False)
        read_rows = db.rows_strict if strict else db.rows_fail_closed
        read_opt = db.rows_strict_if_present if strict else db.rows_fail_closed
        ent_cols = db.cols_strict("entities")
        ent_wanted = ["id", "type", "preferred_name", "status", "identity_kind"] + (["note"] if "note" in ent_cols else [])
        ents = read_rows("entities", ent_wanted)
        ent_notes = {_id_str(e["id"]): safe_str(e.get("note")) for e in ents if _id_str(e["id"])}
        ent_owner = next((e for e in ents if safe_str(e["identity_kind"]) == "owner"), None) or next((e for e in ents if _id_str(e["id"]) == "owner"), None)
        self.owner_id = (_id_str(ent_owner["id"]) if ent_owner else "") or _id_str(owner_id)
        self.owner_name = (normalize_person_name(ent_owner["preferred_name"]) if ent_owner and safe_str(ent_owner["preferred_name"]) else "") or owner_name
        self.owner_first = self.owner_name.split()[0] if self.owner_name.split() else ""
        self.types = {_id_str(e["id"]): safe_str(e["type"]).upper() for e in ents if _id_str(e["id"])}
        names_by_id: dict[str, set[str]] = collections.defaultdict(set)
        for e in ents:
            eid = _id_str(e["id"])
            nm = safe_str(e["preferred_name"])
            if eid and nm:
                names_by_id[eid].add(nm)
                if safe_str(e["type"]).upper() == "EVENT":
                    base_ev = re.sub(r"\s*\(\d{4}(?:-\d{2}(?:-\d{2})?)?\)\s*$", "", nm).strip()
                    if base_ev:
                        names_by_id[eid].add(base_ev)
                        hum = humanize_event_title(base_ev, self.owner_name)
                        if hum:
                            names_by_id[eid].add(hum)
        for r in read_rows("entity_names", ["entity_id", "name"]):
            eid = _id_str(r["entity_id"])
            if eid and safe_str(r["name"]):
                names_by_id[eid].add(safe_str(r["name"]))
        for r in read_rows("person_cards", ["entity_id", "preferred_name"]):
            eid = _id_str(r["entity_id"])
            if eid and safe_str(r["preferred_name"]):
                names_by_id[eid].add(safe_str(r["preferred_name"]))
        def _register_title(val: str, target: set[str]) -> None:
            """A hidden row's title as it may be worded elsewhere: as stored, without a trailing date, and as the page words it for the owner."""
            v = safe_str(val)
            if not v:
                return
            target.add(v)
            base_v = re.sub(r"\s*\(\d{4}(?:-\d{2}(?:-\d{2})?)?\)\s*$", "", v).strip()
            if base_v:
                target.add(base_v)
                hum_b = humanize_event_title(base_v, self.owner_name)
                if hum_b:
                    target.add(hum_b)
            hum_v = humanize_event_title(v, self.owner_name)
            if hum_v:
                target.add(hum_v)

        self.hidden_ids = {_id_str(e["id"]) for e in ents if safe_str(e["status"]).lower() == "hidden" and _id_str(e["id"])}
        specific_id_cols = ("entity_id", "person_entity_id", "place_id", "person_id")
        name_cols = ("preferred_name", "display_name", "name", "title")
        hidden_extra_names: set[str] = {
            safe_str(e["preferred_name"]) for e in ents
            if safe_str(e["status"]).lower() == "hidden" and safe_str(e["preferred_name"])
        }
        for table in db.tables_with("is_hidden", strict=True):
            have = db.cols_strict(table)
            # A table keyed by retired episodes (old databases still hold rows) gives no entity id: an episode key is not an entity id, so
            # integer episode 0 must never hide entity 0 (its own `id` column is no entity id either), and nothing is shown from it anyway.
            # A row someone hid still has its title scrubbed from other prose (fail closed).
            legacy_ep_tbl = "episode" in table.lower()
            episode_keyed = legacy_ep_tbl or "episode_id" in have
            active_id_cols = [c for c in specific_id_cols if c in have]
            if not active_id_cols and not episode_keyed:
                active_id_cols = [c for c in ("id",) if c in have]
            pick = active_id_cols + [c for c in name_cols if c in have]
            if episode_keyed and not pick:
                continue
            for r in read_rows(table, pick, "COALESCE(is_hidden, 0) = 1"):
                for c in active_id_cols:
                    hid = _id_str(r.get(c))
                    if hid:
                        self.hidden_ids.add(hid)
                for c in name_cols:
                    val_h = safe_str(r.get(c))
                    if val_h:
                        if legacy_ep_tbl or c == "title":
                            _register_title(val_h, hidden_extra_names)
                        else:
                            hidden_extra_names.add(val_h)
        place_alias_rows = read_opt("place_aliases", ["alias_norm", "place_id"])
        for r in place_alias_rows:
            apid = _id_str(r["place_id"])
            aname = safe_str(r["alias_norm"])
            if apid in self.hidden_ids and aname:
                names_by_id[apid].add(aname)
                hidden_extra_names.add(aname)
        geo_cols = db.cols_strict("places_geo")
        geo_wanted = ["place_id", "preferred_name", "display_name", "granularity", "canonical_city_id", "canonical_city_name", "metro_id", "metro_name"]
        if "resolution_source" in geo_cols:
            geo_wanted.append("resolution_source")
        geo_rows = read_rows("places_geo", geo_wanted)
        for r in geo_rows:
            pid_r = _id_str(r["place_id"])
            if pid_r and pid_r in self.hidden_ids:
                for col in ("preferred_name", "display_name"):
                    g_nm = safe_str(r[col])
                    if g_nm:
                        names_by_id[pid_r].add(g_nm)
                        hidden_extra_names.add(g_nm)
        self.hidden_names = (
            {norm_key(n) for i in self.hidden_ids for n in names_by_id.get(i, ())}
            | {norm_key(n) for n in hidden_extra_names}
        )
        self.hidden_names.discard("")

        # partners
        _rom_preds_sql = ", ".join(f"'{p}'" for p in sorted(_ROMANTIC_PREDICATES))
        edges = read_rows(
            "edges_with_status",
            [
                "subject_entity_id", "subject_name", "object_entity_id", "object_name",
                "status", "predicate", "is_stale_plan", "qualifier", "seen_count",
                "started_at", "ended_at", "first_seen", "last_seen",
            ],
            f"predicate IN ({_rom_preds_sql})",
        )
        # A person recorded as the owner's active blood family is not treated as a partner or former partner when the family
        # evidence outweighs the romantic evidence.
        def _is_named_kinship(q: str) -> bool:
            return bool(q) and q not in _FAMILY_NON_BLOOD_QUALIFIERS and q not in _FAMILY_CONJUGAL_QUALIFIERS

        def _is_fam_prot(
            fam_seen: int,
            rom_seen: int,
            *,
            has_named_kinship: bool,
            explicit_rom_end: bool,
            has_active_rom: bool = False,
            has_conjugal: bool = False,
            has_hard_kin: bool = False,
        ) -> bool:
            if has_conjugal:
                return False
            if fam_seen < 2 or rom_seen <= 0:
                return False
            if has_hard_kin or has_named_kinship:
                return fam_seen > rom_seen if explicit_rom_end else fam_seen * 2 >= rom_seen
            if has_active_rom:
                return False
            return fam_seen > rom_seen

        def _is_rom_reconciled(active_dt: str, ended_dt: str, *, is_committed: bool = False) -> bool:
            adt, edt = str(active_dt or "").strip(), str(ended_dt or "").strip()
            if edt:
                if not adt:
                    return False
                # Precision-align YYYY-MM vs YYYY-MM-DD so same-month day timestamps don't resurrect ended ties.
                n_cmp = min(len(adt), len(edt))
                if n_cmp in (4, 7):
                    return adt[:n_cmp] > edt[:n_cmp]
                return adt > edt
            return bool(adt) or bool(is_committed)

        fam_edges = read_rows(
            "edges_with_status",
            ["subject_entity_id", "object_entity_id", "status", "predicate", "qualifier", "seen_count"],
            "predicate = 'family_of'",
        )
        fam_seen_by_id: dict[str, int] = collections.defaultdict(int)
        fam_named_ids: set[str] = set()
        fam_hard_ids: set[str] = set()
        fam_conjugal_ids: set[str] = set()
        for fr in fam_edges:
            if safe_str(fr["status"]).lower() != "active":
                continue
            q_low = safe_str(fr.get("qualifier")).lower()
            fsid, foid = _id_str(fr["subject_entity_id"]), _id_str(fr["object_entity_id"])
            cnt = max(1, int(fr.get("seen_count") or 1))
            other_f = foid if self.owner_id == fsid else (fsid if self.owner_id == foid else "")
            if other_f:
                fam_seen_by_id[other_f] += cnt
                if q_low in _FAMILY_CONJUGAL_QUALIFIERS:
                    fam_conjugal_ids.add(other_f)
                if q_low in _FAMILY_HARD_KIN_QUALIFIERS:
                    fam_hard_ids.add(other_f)
                    fam_named_ids.add(other_f)
                elif _is_named_kinship(q_low):
                    fam_named_ids.add(other_f)

        rom_seen_by_id: dict[str, int] = collections.defaultdict(int)
        rom_explicit_end: set[str] = set()
        rom_active_dt: dict[str, tuple[str, bool]] = {}
        rom_ended_dt: dict[str, str] = {}
        for rr in edges:
            rsid, roid = _id_str(rr["subject_entity_id"]), _id_str(rr["object_entity_id"])
            if self.owner_id not in (rsid, roid) or rr["is_stale_plan"]:
                continue
            rother = roid if rsid == self.owner_id else rsid
            if not rother:
                continue
            rom_seen_by_id[rother] += max(1, int(rr.get("seen_count") or 1))
            q_low = safe_str(rr.get("qualifier")).lower()
            p_low = safe_str(rr.get("predicate")).lower()
            st_low = safe_str(rr.get("status")).lower()
            if st_low == "active" and q_low not in _ROMANTIC_ENDED_QUALIFIERS:
                adt = max(safe_str(rr.get("started_at")), safe_str(rr.get("last_seen")), safe_str(rr.get("first_seen")))
                is_com = q_low in ("married", "engaged") or p_low in ("married_to", "engaged_to")
                prev_dt, prev_com = rom_active_dt.get(rother, ("", False))
                rom_active_dt[rother] = (max(prev_dt, adt), prev_com or is_com)
            elif st_low == "ended" or q_low in _ROMANTIC_ENDED_QUALIFIERS:
                if q_low in _ROMANTIC_ENDED_QUALIFIERS:
                    rom_explicit_end.add(rother)
                edt = max(
                    safe_str(rr.get("ended_at")),
                    safe_str(rr.get("last_seen")),
                    safe_str(rr.get("started_at")),
                    safe_str(rr.get("first_seen")),
                )
                rom_ended_dt[rother] = max(rom_ended_dt.get(rother, ""), edt)

        reconciled_active: set[str] = {
            pid for pid, (adt, is_com) in rom_active_dt.items()
            if pid not in rom_ended_dt or _is_rom_reconciled(adt, rom_ended_dt.get(pid, ""), is_committed=is_com)
        }
        reconciled_committed: set[str] = {
            pid for pid in reconciled_active if rom_active_dt[pid][1]
        }
        owner_family_ids: set[str] = {
            pid for pid, fcnt in fam_seen_by_id.items()
            if _is_fam_prot(
                fcnt,
                rom_seen_by_id.get(pid, 0),
                has_named_kinship=pid in fam_named_ids,
                explicit_rom_end=pid in rom_explicit_end,
                has_active_rom=pid in reconciled_active,
                has_conjugal=pid in fam_conjugal_ids,
                has_hard_kin=pid in fam_hard_ids,
            )
        }

        cur_partner: set[str] = set()
        ex_ids: set[str] = set()
        for r in edges:
            sid, oid = _id_str(r["subject_entity_id"]), _id_str(r["object_entity_id"])
            if self.owner_id not in (sid, oid) or r["is_stale_plan"]:
                continue
            other = oid if sid == self.owner_id else sid
            if not other or other in owner_family_ids:
                continue
            names_by_id[other].add(normalize_person_name(r["object_name"] if sid == self.owner_id else r["subject_name"]))
            if other in reconciled_active:
                cur_partner.add(other)
            else:
                ex_ids.add(other)
        card_ended_ex: set[str] = set()
        for r in read_rows("person_cards", ["entity_id", "has_ended_romantic_with_ego"], "has_ended_romantic_with_ego = 1"):
            eid = _id_str(r["entity_id"])
            if eid and eid not in owner_family_ids and eid not in reconciled_committed:
                ex_ids.add(eid)
                card_ended_ex.add(eid)
        self.current_partner_ids = (cur_partner - card_ended_ex) | reconciled_committed
        # Build ex scrub terms across ALL ex-partners (including hidden exes) so a hidden ex's
        # name still gets full ex-partner scrub rules in other people's text, while keeping self.ex_ids
        # disjoint from self.hidden_ids for card-visibility accounting.
        all_ex_ids = (((ex_ids - cur_partner) | card_ended_ex) - reconciled_committed) - owner_family_ids
        # Detected former partners are kept apart from the user's explicit `hidden_ids`. Only a restricted audience loses them;
        # the owner sees their own former partners (an explicit `hidden` status still applies through `hidden_ids`).
        self.ex_ids_detected = all_ex_ids - self.hidden_ids
        if self.audience == AUDIENCE_OWNER_PRIVATE:
            all_ex_ids = set()
        self.ex_ids = all_ex_ids - self.hidden_ids
        self.partner_tokens = {t.lower() for i in (self.current_partner_ids - self.hidden_ids) for n in names_by_id.get(i, ()) for t in _alpha_tokens(n)}

        # what a single word might also be
        visible = set()
        visible_short: set[str] = set()
        visible_short_bare: set[str] = set()
        surnames: dict[str, set[str]] = collections.defaultdict(set)
        first_names: dict[str, set[str]] = collections.defaultdict(set)
        visible_person_full_names: set[str] = set()
        for i, ns in names_by_id.items():
            if self.types.get(i) != "PERSON" or i in self.ex_ids or i in self.hidden_ids or i == self.owner_id:
                continue
            for n in ns:
                norm_n = normalize_person_name(n)
                raw_toks = norm_n.split()
                if raw_toks and (self._is_compound_name_token(raw_toks[0]) or self._is_alnum_name_token(raw_toks[0])):
                    low_raw = raw_toks[0].lower()
                    low_norm = _norm_token_key(raw_toks[0])
                    visible.update((low_raw, low_norm))
                    if len(raw_toks) >= 2:
                        rest_raw = " ".join(raw_toks[1:])
                        surnames[low_raw].update((raw_toks[-1], rest_raw))
                        surnames[low_norm].update((raw_toks[-1], rest_raw))
                if len(raw_toks) >= 2 and not any(ch.isdigit() for ch in norm_n):
                    visible_person_full_names.add(norm_key(norm_n))
                    first_raw = " ".join(raw_toks[:-1])
                    first_names[raw_toks[-1].lower()].add(first_raw)
                    first_names[_norm_token_key(raw_toks[-1])].add(first_raw)
                toks = _alpha_tokens(norm_n)
                visible.update(t.lower() for t in toks if _base_len(t) >= 3)
                visible_short.update(t.lower() for t in toks if _base_len(t) == 2)
                if len(toks) == 1 and _base_len(toks[0]) == 2:
                    visible_short_bare.add(toks[0].lower())
                if len(toks) >= 2:
                    rest_alpha = " ".join(toks[1:])
                    surnames[toks[0].lower()].update((toks[-1], rest_alpha))
                    if len(raw_toks) >= 2 and raw_toks[0].lower() == toks[0].lower():
                        surnames[toks[0].lower()].add(" ".join(raw_toks[1:]))
                    first_alpha = " ".join(toks[:-1])
                    first_names[toks[-1].lower()].add(first_alpha)
                    first_names[_norm_token_key(toks[-1])].add(first_alpha)
        for i, t in self.types.items():                       # a place or organisation word is also not a first name
            if t not in ("PERSON", "EPISODE", "EVENT") and i not in self.hidden_ids:
                for n in names_by_id.get(i, ()):
                    toks_o = _alpha_tokens(n)
                    visible.update(w.lower() for w in toks_o if _base_len(w) >= 3)
                    visible_short.update(w.lower() for w in toks_o if _base_len(w) == 2)
        visible |= {t for t in self.partner_tokens if _base_len(t) >= 3}
        visible_short |= {t for t in self.partner_tokens if _base_len(t) == 2}
        self._surnames = surnames
        self._first_names = first_names
        lowercase_words: set[str] = set()
        for text in vocab_texts:                               # type: ignore[union-attr]
            lowercase_words.update(w for w in _word_tokens(text) if _base_len(w) >= 2 and w == w.lower() and w != w.upper())
        # Target-text scans alone must never demote an arbitrary hidden/ex name into the ambiguous path
        # via a single lowercase typo or casual mention; require membership in the common-word vocabulary too.
        person_lowercase_words = lowercase_words & _COMMON_NAME_WORDS

        self.ex_terms, self.ex_ambiguous = self._terms(all_ex_ids, names_by_id, visible, person_lowercase_words)
        ex_extra, ex_ambig_extra, ex_short_exact = self._short_person_terms(
            all_ex_ids, names_by_id, visible, visible_short, visible_short_bare, person_lowercase_words
        )
        self.ex_terms = sorted(set(self.ex_terms) | ex_extra, key=len, reverse=True)
        self.ex_ambiguous = sorted(set(self.ex_ambiguous) | ex_ambig_extra, key=len, reverse=True)
        self.ex_short_exact = sorted(ex_short_exact - set(self.ex_terms), key=len, reverse=True)

        hidden_people = {i for i in self.hidden_ids if self.types.get(i, "PERSON") == "PERSON"}
        hidden_other = self.hidden_ids - hidden_people
        self.hidden_person_terms, self.hidden_person_ambiguous = self._terms(hidden_people, names_by_id, visible, person_lowercase_words)
        person_extra, person_ambig_extra, short_person_exact = self._short_person_terms(
            hidden_people, names_by_id, visible, visible_short, visible_short_bare, person_lowercase_words
        )
        self.hidden_person_terms = sorted(set(self.hidden_person_terms) | person_extra, key=len, reverse=True)
        self.hidden_person_ambiguous = sorted(set(self.hidden_person_ambiguous) | person_ambig_extra, key=len, reverse=True)
        self.hidden_other_terms, _ = self._terms(hidden_other, names_by_id, visible, person_lowercase_words, whole=True)
        extra = {safe_str(n) for n in hidden_extra_names if len(safe_str(n)) >= 3} - set(self.hidden_person_terms) - set(self.ex_terms)
        short_other_exact: set[str] = set()
        raw_other = (
            {safe_str(n) for i in hidden_other for n in names_by_id.get(i, ())}
            | {safe_str(n) for n in hidden_extra_names}
        )
        for s in raw_other:
            if not s or has_phone(s):
                continue
            if _base_len(s) == 2 and _is_letter_word(s) and not _UNSPACED_SCRIPT_RE.search(s):
                low = s.lower()
                if low not in _SHORT_HIDDEN_COMMON and low not in person_lowercase_words and low not in visible and low not in visible_short:
                    extra.add(s)
                elif (low in _SHORT_HIDDEN_COMMON or low in person_lowercase_words) and low not in visible_short and any(ch.isupper() for ch in s):
                    short_other_exact.add(s)
            elif (_base_len(s) == 2 and (not _is_letter_word(s) or _UNSPACED_SCRIPT_RE.search(s))) or (_base_len(s) == 1 and s not in ("I", "a") and (s.isupper() or _UNSPACED_SCRIPT_RE.search(s) or not _is_letter_word(s))):
                short_other_exact.add(s)
            elif len(s) == 3 and not _is_letter_word(s) and any(ch.isupper() or ch.isdigit() for ch in s):
                short_other_exact.add(s)
        self.hidden_other_terms = sorted(set(self.hidden_other_terms) | extra, key=len, reverse=True)
        self.hidden_person_short_exact = sorted(short_person_exact - set(self.hidden_person_terms), key=len, reverse=True)
        self.hidden_other_short_exact = sorted(
            short_other_exact - set(self.hidden_other_terms) - set(self.hidden_person_terms)
            - set(self.hidden_person_short_exact) - set(self.ex_terms) - set(self.ex_short_exact),
            key=len, reverse=True,
        )
        self.hidden_short_exact = sorted(
            set(self.ex_short_exact) | set(self.hidden_person_short_exact) | set(self.hidden_other_short_exact),
            key=len, reverse=True,
        )
        visible_unspaced_people = {
            safe_str(n)
            for i, ns in names_by_id.items()
            if self.types.get(i) == "PERSON" and i not in self.hidden_ids and i not in self.ex_ids
            for n in ns
            if _UNSPACED_SCRIPT_RE.search(safe_str(n))
        }
        visible_unspaced_other = {
            safe_str(n)
            for i, ns in names_by_id.items()
            if self.types.get(i) not in ("PERSON", "EVENT", "EPISODE") and i not in self.hidden_ids and i not in self.ex_ids
            for n in ns
            if _UNSPACED_SCRIPT_RE.search(safe_str(n))
        }

        def _collect_guards(terms_set: set[str], superstrings: set[str]) -> dict[str, tuple[tuple[str, str], ...]]:
            out: dict[str, tuple[tuple[str, str], ...]] = {}
            for t in terms_set:
                if not _UNSPACED_SCRIPT_RE.search(t):
                    continue
                t_norm = _norm_joiners(unicodedata.normalize("NFC", t))
                pairs: set[tuple[str, str]] = set()
                for v in superstrings:
                    v_norm = _norm_joiners(unicodedata.normalize("NFC", v))
                    if t_norm == v_norm or t_norm not in v_norm:
                        continue
                    start = 0
                    while True:
                        idx = v_norm.find(t_norm, start)
                        if idx < 0:
                            break
                        pairs.add((v_norm[:idx], v_norm[idx + len(t_norm):]))
                        start = idx + 1
                if pairs:
                    out[t_norm] = tuple(sorted(pairs, key=lambda p: (len(p[0]) + len(p[1]), len(p[0]), p), reverse=True))
            return out

        person_guarded_terms = (
            set(self.ex_terms) | set(self.ex_short_exact)
            | set(self.hidden_person_terms) | set(self.hidden_person_short_exact)
        )
        other_guarded_terms = set(self.hidden_other_terms) | set(self.hidden_other_short_exact)
        person_guards = _collect_guards(person_guarded_terms, visible_unspaced_people)
        for t in person_guarded_terms:
            t_norm = _norm_joiners(unicodedata.normalize("NFC", t))
            if " " in t_norm or _UNSPACED_SCRIPT_RE.search(t_norm):
                continue
            surs = self._surnames.get(_norm_token_key(t_norm)) or self._surnames.get(t_norm.lower())
            if surs:
                sur_pairs = tuple(("", " " + s) for s in sorted(surs, key=len, reverse=True))
                person_guards[t_norm] = tuple(person_guards.get(t_norm, ())) + sur_pairs
        # Visible PERSON superstrings (excluding EVENT/EPISODE) also protect visible people from hidden non-person substrings.
        other_guards = _collect_guards(other_guarded_terms, visible_unspaced_people | visible_unspaced_other)
        self.person_guards: dict[str, tuple[tuple[str, str], ...]] = person_guards
        self.other_guards: dict[str, tuple[tuple[str, str], ...]] = other_guards
        self.term_guards: dict[str, tuple[tuple[str, str], ...]] = dict(other_guards)
        self.term_guards.update(person_guards)
        self._ex_re = _name_regex(self.ex_terms, guards=person_guards)
        self._ex_short_exact_re = _short_exact_regex(self.ex_short_exact, guards=person_guards)
        self._hid_person_re = _name_regex(self.hidden_person_terms, guards=person_guards)
        self._hid_other_re = _name_regex(self.hidden_other_terms, guards=other_guards)
        self._hid_person_short_exact_re = _short_exact_regex(self.hidden_person_short_exact, guards=person_guards)
        self._hid_short_exact_re = _short_exact_regex(self.hidden_other_short_exact, guards=other_guards)
        self._ambig = {"a former partner": self._ambig_regex(self.ex_ambiguous), "someone": self._ambig_regex(self.hidden_person_ambiguous)}

        # residences: an address, a unit or a named building someone lives at
        _res_geo_grains = {"address", "building", "street"}
        _res_note_re = re.compile(
            r"\b(?:apartments?|apts?|houses?|dorms?|dormitor(?:y|ies)|halls?|suites?|floors?|units?|rooms?|"
            r"buildings?|bldgs?|towers?|condos?|condominiums?|lofts?|residences?|addresses|streets?|alleys?|"
            r"lanes?|roads?|campuses?|shelters?|cabins?|cottages?|villas?|studios?|manors?|townhomes?|"
            r"(?:private|family|personal|shared|residential)\s+homes?|home\s+address)\b",
            re.IGNORECASE,
        )
        _venue_nbhd_note_re = re.compile(
            r"\b(?:neighborhoods?|boroughs?|districts?|venues?|restaurants?|bars?|parks?|clubs?|hotels?|fields?|stadiums?|lodges?)\b",
            re.IGNORECASE,
        )
        _city_def_note_re = re.compile(
            r"^(?P<subj>[^,.;:]{1,60}(?:\s+is\s+|,\s*))?(?:a|an|the)\s+"
            r"(?:(?!in\b|of\b|at\b|on\b|near\b|within\b|inside\b|across\b|around\b|with\b|"
            r"park\b|venue\b|restaurant\b|bar\b|club\b|hotel\b|field\b|stadium\b|lodge\b|"
            r"neighborhood\b|borough\b|district\b|"
            r"apartment\b|apt\b|house\b|dorm\b|dormitory\b|hall\b|suite\b|unit\b|room\b|"
            r"building\b|bldg\b|tower\b|condo\b|condominium\b|loft\b|residence\b|address\b|"
            r"street\b|alley\b|lane\b|road\b|campus\b|shelter\b|cabin\b|cottage\b|villa\b|"
            r"studio\b|manor\b|townhome\b|home\b)[a-z-]+\s+){0,3}"
            r"(?:city|town|village|metro|metropolitan\s+area|municipality|capital|suburb)"
            r"(?=$|[.,;:!?\-\u2013\u2014)]|\s+(?:in|of|with|on|near|by|at|for|to|from|and|or|that|which|where|"
            r"known|famous|located|situated|home|south|north|east|west|along|across|around|between|outside|inside|"
            r"just|about|roughly|over|under)\b)",
            re.IGNORECASE,
        )

        def _is_city_def_note(note_v: str) -> bool:
            if not note_v:
                return False
            m = _city_def_note_re.match(note_v.strip())
            if not m:
                return False
            subj = m.group("subj") or ""
            if subj and (_res_note_re.search(subj) or _venue_nbhd_note_re.search(subj)):
                return False
            return True
        _city_note_re = re.compile(
            r"\b(?:city|cities|towns?|villages?|metros?|metropolitan|municipalit(?:y|ies)|capitals?|suburbs?)\b"
            r"(?!\s+(?:parks?|halls?|centers?|centres?|squares?|stations?|stops?|lines?|clubs?|bars?|lodges?|"
            r"hotels?|restaurants?|stadiums?|fields?|venues?|buildings?|houses?|apartments?|towers?|lofts?|"
            r"condos?|blocks?|streets?|roads?|avenues?|lanes?|districts?|boroughs?|neighborhoods?|campuses?)\b)",
            re.IGNORECASE,
        )
        _known_region_suffixes = frozenset({
            "alabama", "alaska", "arizona", "arkansas", "california", "colorado", "connecticut",
            "delaware", "florida", "georgia", "hawaii", "idaho", "illinois", "indiana", "iowa",
            "kansas", "kentucky", "louisiana", "maine", "maryland", "massachusetts", "michigan",
            "minnesota", "mississippi", "missouri", "montana", "nebraska", "nevada", "new hampshire",
            "new jersey", "new mexico", "new york state", "north carolina", "north dakota", "ohio",
            "oklahoma", "oregon", "pennsylvania", "rhode island", "south carolina", "south dakota",
            "tennessee", "texas", "utah", "vermont", "virginia", "washington", "west virginia",
            "wisconsin", "wyoming", "ontario", "quebec", "british columbia", "alberta", "manitoba",
            "saskatchewan", "nova scotia", "new brunswick", "newfoundland and labrador", "prince edward island",
            "east coast", "west coast", "midwest", "new england", "pacific northwest",
            "united states", "usa", "us", "u s", "u s a", "canada", "mexico",
            "united kingdom", "uk", "england", "scotland", "wales", "ireland",
            "france", "germany", "italy", "spain", "portugal", "netherlands", "belgium",
            "switzerland", "austria", "sweden", "norway", "denmark", "finland", "iceland",
            "poland", "czech republic", "czechia", "greece", "turkey", "croatia", "hungary",
            "romania", "ukraine", "russia", "israel", "uae", "united arab emirates",
            "saudi arabia", "egypt", "morocco", "south africa", "kenya", "nigeria",
            "india", "china", "japan", "south korea", "korea", "taiwan", "singapore",
            "thailand", "vietnam", "indonesia", "philippines", "malaysia", "pakistan",
            "australia", "new zealand", "brazil", "argentina", "chile", "colombia", "peru",
            "ecuador", "costa rica", "panama", "puerto rico", "dominican republic", "cuba", "jamaica",
            "europe", "asia", "africa", "north america", "south america", "central america",
            "latin america", "middle east", "oceania", "caribbean", "scandinavia",
            "al", "ak", "az", "ar", "ca", "co", "ct", "de", "fl", "ga", "hi", "id", "il", "in", "ia",
            "ks", "ky", "la", "me", "md", "ma", "mi", "mn", "ms", "mo", "mt", "ne", "nv", "nh", "nj",
            "nm", "ny", "nc", "nd", "oh", "ok", "or", "pa", "ri", "sc", "sd", "tn", "tx", "ut", "vt",
            "va", "wa", "wv", "wi", "wy", "dc", "pr",
            "on", "qc", "bc", "ab", "mb", "sk", "ns", "nb", "nl", "pe",
            "mx", "au", "nz", "fr", "it", "es", "pt", "be", "ch", "at", "se", "no", "dk", "fi", "ie",
            "jp", "kr", "cn", "sg", "hk", "br", "cl", "za", "eu",
        })

        def _looks_fine_place(name_v: str, note_v: str = "") -> bool:
            note_fine = bool(
                note_v and not _is_city_def_note(note_v) and (
                    _res_note_re.search(note_v)
                    or _venue_nbhd_note_re.search(note_v)
                )
            )
            return bool(
                (name_v and (
                    STREETISH_PLACE_RE.search(name_v)
                    or DORM_PLACE_NAME_RE.match(name_v)
                    or RES_COMPLEX_PLACE_RE.match(name_v)
                    or _FINER_THAN_CITY_RE.search(name_v)
                ))
                or note_fine
            )

        res: set[str] = set()
        geo: dict[str, str] = {}
        parent_region_names: set[str] = set()
        coarse_city_names: set[str] = set()
        fine_geo_names: set[str] = set()
        located_parents: set[str] = set()
        located_parent_of: dict[str, str] = {}
        for r in read_rows("edges_with_status", ["subject_entity_id", "object_entity_id"],
                           "predicate = 'located_in' AND COALESCE(is_stale_plan, 0) = 0"):
            s_loc, o_loc = _id_str(r["subject_entity_id"]), _id_str(r["object_entity_id"])
            if s_loc and o_loc:
                located_parents.add(o_loc)
                located_parent_of.setdefault(s_loc, o_loc)
        child_geos: set[str] = set()
        for r in geo_rows:
            pid_r = _id_str(r["place_id"])
            gran_r = safe_str(r["granularity"]).lower()
            if pid_r:
                geo[pid_r] = gran_r
            if gran_r in ("state", "country", "region"):
                p_nm = norm_key(safe_str(r["preferred_name"]))
                if p_nm:
                    parent_region_names.add(p_nm)
            for id_col in ("canonical_city_id", "metro_id"):
                tid = _id_str(r[id_col])
                if tid and tid != pid_r:
                    child_geos.add(tid)

        self.verified_coarse_ids: set[str] = set()
        self.coarse_names_by_id: dict[str, set[str]] = collections.defaultdict(set)
        for r in geo_rows:
            pid_r = _id_str(r["place_id"])
            gran_r = safe_str(r["granularity"]).lower()
            if not pid_r or gran_r not in _COARSE_GRAINS:
                continue
            pref_r = safe_str(r["preferred_name"])
            disp_r = safe_str(r["display_name"])
            note_r = ent_notes.get(pid_r, "").splitlines()[0].lower() if ent_notes.get(pid_r) else ""
            if _looks_fine_place(pref_r, note_r) or (disp_r and _looks_fine_place(disp_r)):
                continue
            res_src = safe_str(r.get("resolution_source")).lower()
            cid_self = _id_str(r["canonical_city_id"])
            if strict and gran_r == "metro" and res_src == "self" and cid_self in ("", pid_r):
                parent_id_r = located_parent_of.get(pid_r, "")
                parts_r = [norm_key(p) for p in pref_r.split(",") if norm_key(p)] if "," in pref_r else []

                def _is_known_reg(tok: str) -> bool:
                    return tok in _known_region_suffixes or tok in parent_region_names

                comma_geo = (
                    (len(parts_r) == 2 and len(parts_r[0]) >= 3 and _is_known_reg(parts_r[1]) and not _is_known_reg(parts_r[0]))
                    or (len(parts_r) == 3 and len(parts_r[0]) >= 3 and _is_known_reg(parts_r[1]) and _is_known_reg(parts_r[2]) and not _is_known_reg(parts_r[0]))
                )
                has_geo_cue = (
                    comma_geo
                    or pid_r in child_geos
                    or pid_r in located_parents
                    or (parent_id_r and geo.get(parent_id_r, "") in ("state", "country", "region"))
                    or bool(_city_note_re.search(note_r))
                )
                if not has_geo_cue:
                    continue
            self.verified_coarse_ids.add(pid_r)
            for val_c in (pref_r, disp_r):
                nk_c = norm_key(val_c)
                if nk_c and not _looks_fine_place(val_c):
                    self.coarse_names_by_id[pid_r].add(nk_c)
                    coarse_city_names.add(nk_c)

        def _is_verified_coarse_ref(row: dict, col: str, id_col: str, row_pid: str) -> str:
            val_c = safe_str(row[col])
            cid_c = _id_str(row[id_col])
            nk_c = norm_key(val_c)
            if not nk_c or not cid_c or cid_c == row_pid or _looks_fine_place(val_c):
                return ""
            if cid_c in geo:
                if cid_c not in self.verified_coarse_ids or nk_c not in self.coarse_names_by_id.get(cid_c, ()):
                    return ""
            elif strict or nk_c in (norm_key(row["preferred_name"]), norm_key(row["display_name"])):
                return ""
            return nk_c

        for r in geo_rows:
            pid_r = _id_str(r["place_id"])
            gran_r = safe_str(r["granularity"]).lower()
            if gran_r in _COARSE_GRAINS and pid_r in self.verified_coarse_ids:
                own_names = self.coarse_names_by_id.get(pid_r, ())
                for col, id_col in (("canonical_city_name", "canonical_city_id"), ("metro_name", "metro_id")):
                    val_rc = safe_str(r[col])
                    cid_rc = _id_str(r[id_col])
                    nk_rc = norm_key(val_rc)
                    if not nk_rc or not cid_rc or _looks_fine_place(val_rc) or cid_rc in geo or nk_rc not in own_names:
                        continue
                    self.verified_coarse_ids.add(cid_rc)
                    self.coarse_names_by_id[cid_rc].add(nk_rc)
                    coarse_city_names.add(nk_rc)

        for r in geo_rows:
            pid_r = _id_str(r["place_id"])
            gran_r = safe_str(r["granularity"]).lower()
            if gran_r in _res_geo_grains or (gran_r in _COARSE_GRAINS and pid_r and pid_r not in self.verified_coarse_ids):
                row_coarse = set()
                for c_col, cid_col in (("canonical_city_name", "canonical_city_id"), ("metro_name", "metro_id")):
                    nk_rc = _is_verified_coarse_ref(r, c_col, cid_col, pid_r)
                    if nk_rc:
                        row_coarse.add(nk_rc)
                for col in ("preferred_name", "display_name"):
                    nk_f = norm_key(r[col])
                    if nk_f and nk_f not in row_coarse:
                        fine_geo_names.add(nk_f)
                if pid_r and self.types.get(pid_r) not in ("PERSON", "EVENT", "EPISODE"):
                    for n in names_by_id.get(pid_r, ()):
                        nk_f = norm_key(n)
                        if nk_f and nk_f not in row_coarse:
                            fine_geo_names.add(nk_f)
        for r in place_alias_rows:
            apid = _id_str(r["place_id"])
            if geo.get(apid, "") in _res_geo_grains and self.types.get(apid) not in ("PERSON", "EVENT", "EPISODE"):
                nk_a = norm_key(r["alias_norm"])
                if nk_a:
                    fine_geo_names.add(nk_a)
        for r in geo_rows:
            if safe_str(r["granularity"]).lower() not in _res_geo_grains:
                continue
            pid_r = _id_str(r["place_id"])
            for col, id_col in (("canonical_city_name", "canonical_city_id"), ("metro_name", "metro_id")):
                nk_c = _is_verified_coarse_ref(r, col, id_col, pid_r)
                if nk_c and nk_c not in fine_geo_names:
                    coarse_city_names.add(nk_c)
        for pid_g, gran_g in geo.items():
            if gran_g in _res_geo_grains and self.types.get(pid_g) not in ("PERSON", "EVENT", "EPISODE"):
                for n in names_by_id.get(pid_g, ()):
                    nk_n = norm_key(n)
                    if nk_n and nk_n not in coarse_city_names:
                        res.add(safe_str(n))
        for r in geo_rows:
            if safe_str(r["granularity"]).lower() in _res_geo_grains:
                for col in ("preferred_name", "display_name"):
                    gname = safe_str(r[col])
                    if gname and norm_key(gname) not in coarse_city_names:
                        res.add(gname)
        lives_in_noncoarse: set[str] = set()
        lives_in_noncoarse_ids: set[str] = set()
        for r in read_rows("edges_with_status", ["predicate", "object_entity_id", "object_name", "is_stale_plan"], "predicate = 'lives_in'"):
            nm = safe_str(r["object_name"])
            if not nm:
                continue
            oid = _id_str(r["object_entity_id"])
            oid_gran = geo.get(oid, "")
            nk_nm = norm_key(nm)
            is_coarse_target = (oid in self.verified_coarse_ids) or (nk_nm in coarse_city_names)
            is_explicit_res = oid_gran in _res_geo_grains or bool(
                STREETISH_PLACE_RE.search(nm)
                or DORM_PLACE_NAME_RE.match(nm)
                or RES_COMPLEX_PLACE_RE.match(nm)
                or _FINER_THAN_CITY_RE.search(nm)
            )
            if is_explicit_res:
                if nk_nm not in coarse_city_names:
                    res.add(nm)
            elif self.types.get(oid) in ("PERSON", "EVENT", "EPISODE") or nk_nm in visible_person_full_names:
                continue
            if not is_coarse_target and nk_nm:
                lives_in_noncoarse.add(nk_nm)
                if oid and oid_gran != "neighborhood":
                    lives_in_noncoarse_ids.add(oid)
                if (geo or strict) and oid_gran != "neighborhood":
                    res.add(nm)
                    if self.types.get(oid) not in ("PERSON", "EVENT", "EPISODE"):
                        for alias_n in names_by_id.get(oid, ()):
                            nk_a = norm_key(alias_n)
                            if nk_a and nk_a not in coarse_city_names:
                                if not is_explicit_res and " " not in nk_a and not _looks_fine_place(alias_n) and nk_a in visible:
                                    continue
                                res.add(safe_str(alias_n))
                    m_res = re.match(r"^\s*([^(),]+?)\s*(?:\([^()]+\)|,\s*.+)$", nm)
                    if m_res:
                        head_nm = safe_str(m_res.group(1))
                        if head_nm and norm_key(head_nm) not in coarse_city_names:
                            res.add(head_nm)
        for r in place_alias_rows:
            aname = safe_str(r["alias_norm"])
            apid = _id_str(r["place_id"])
            if not (aname and apid) or self.types.get(apid) in ("PERSON", "EVENT", "EPISODE"):
                continue
            is_res_grain = geo.get(apid, "") in _res_geo_grains
            if is_res_grain or ((geo or strict) and apid in lives_in_noncoarse_ids):
                nk_an = norm_key(aname)
                if not is_res_grain and " " not in nk_an and not _looks_fine_place(aname) and nk_an in visible:
                    continue
                if nk_an not in coarse_city_names:
                    res.add(aname)
        res = {r for r in res if norm_key(r) and norm_key(r) not in coarse_city_names and norm_key(r) not in _known_region_suffixes}
        self._has_geo = bool(geo)
        self._strict_privacy = strict
        self.lives_in_noncoarse: frozenset[str] = frozenset(lives_in_noncoarse)
        self.residence_names: frozenset[str] = frozenset(norm_key(r) for r in res if norm_key(r))
        _res_stopwords = {
            "the", "and", "for", "our", "his", "her", "apt", "ave", "box", "flr", "lot", "ste", "way", "new", "old", "big", "top", "end",
            "in", "on", "at", "to", "of", "by", "an", "as", "or", "no", "up", "go", "so", "do", "be", "he", "we", "me", "my", "it", "is",
            "if", "us", "am", "oh", "hi", "ok", "pm", "id", "re", "vs", "ex", "st", "rd", "dr", "ln", "ct", "pl", "ne", "nw", "se", "sw",
            "ad", "ah", "ha", "lo", "ma", "ox", "pa", "pi", "uh", "um", "ya", "ye", "yo",
        }
        res_terms_set = {
            r for r in res
            if len(r) >= 4
            or (_UNSPACED_SCRIPT_RE.search(r) and _base_len(r) >= 2)
            or (len(r) == 2 and _is_letter_word(r) and r.lower() not in _res_stopwords)
            or (len(r) == 3 and _is_letter_word(r) and r.lower() not in _res_stopwords and r.lower() not in lowercase_words)
        }
        res_short_exact_set: set[str] = set()
        for r in res:
            if len(r) == 3 and _is_letter_word(r) and not _UNSPACED_SCRIPT_RE.search(r) and r.lower() not in _res_stopwords and r.lower() in lowercase_words:
                res_short_exact_set.add(r.capitalize())
                res_short_exact_set.add(r.upper())
                if any(ch.isupper() for ch in r):
                    res_short_exact_set.add(r)
        self.residence_terms = sorted(res_terms_set, key=len, reverse=True)
        self.residence_short_exact = sorted(res_short_exact_set - res_terms_set, key=len, reverse=True)
        for t in self.residence_terms + self.residence_short_exact:
            t_norm = _norm_joiners(unicodedata.normalize("NFC", t))
            if " " in t_norm or _UNSPACED_SCRIPT_RE.search(t_norm) or any(ch.isdigit() for ch in t_norm):
                continue
            surs = self._surnames.get(_norm_token_key(t_norm)) or self._surnames.get(t_norm.lower())
            firsts = self._first_names.get(_norm_token_key(t_norm)) or self._first_names.get(t_norm.lower())
            pairs = (
                tuple(("", " " + s) for s in sorted(surs or (), key=len, reverse=True))
                + tuple((f + " ", "") for f in sorted(firsts or (), key=len, reverse=True))
            )
            if pairs:
                existing = self.person_guards.get(t_norm, ())
                self.person_guards[t_norm] = tuple(dict.fromkeys(existing + pairs))
                self.term_guards[t_norm] = self.person_guards[t_norm]
        self._res_re = _residence_regex(self.residence_terms, guards=self.person_guards)
        self._res_short_exact_re = _short_exact_regex(self.residence_short_exact, guards=self.person_guards)
        # a street the database itself knows (the word of an address that is not a number, a direction or a kind of street) is also removed when
        # prose says someone lives on it without the kind of street ("lived on <Name> near the park")
        suffix_word = re.compile(rf"^{_SUFFIX}$")
        streets = {w for r in self.residence_terms for w in re.findall(rf"{_CAP}[^\W\d_'’-]{{2,}}", r)
                   if not suffix_word.match(w) and not re.fullmatch(_DIR, w) and w.lower() not in {"apartments", "apartment", "residence", "residences", "hall", "tower"}}
        self._street_on_re = (re.compile(rf"\b([Ll]ives?|[Ll]ived|[Ll]iving|[Ss]tays?|[Ss]taying|[Ss]tayed)\s+on\s+(?:{_DIR}\s+)?(?:{'|'.join(re.escape(w) for w in sorted(streets, key=len, reverse=True))})\b(?:\s+{_CAPWORD}){{0,2}}")
                              if streets else None)
        self.all_terms = sorted(set(self.ex_terms) | set(self.hidden_person_terms) | set(self.hidden_other_terms), key=len, reverse=True)
        self.ex_names = {norm_key(normalize_person_name(n)) for i in all_ex_ids for n in names_by_id.get(i, ())} - {""}
        self._all_re = _name_regex(self.all_terms, guards=self.term_guards)
        if self.audience == AUDIENCE_OWNER_PRIVATE:
            # the owner's own residences and place names are shown as they are
            self._res_re = self._res_short_exact_re = self._street_on_re = None
            self.residence_names = frozenset()
            self.lives_in_noncoarse = frozenset()

    @staticmethod
    def _is_compound_name_token(s: str) -> bool:
        return (
            bool(s)
            and any(ch in _NAME_JOINERS for ch in s)
            and _base_len(s) >= 4
            and all(_is_letter_char(ch) or ch.isdigit() or ch in _NAME_JOINERS for ch in s)
            and any(ch.isalpha() for ch in s)
        )

    @staticmethod
    def _is_alnum_name_token(s: str) -> bool:
        return (
            bool(s)
            and _base_len(s) >= 4
            and any(ch.isalpha() for ch in s)
            and any(ch.isdigit() for ch in s)
            and all(_is_letter_char(ch) or ch.isdigit() or ch in _NAME_JOINERS + "_." for ch in s)
        )

    def _short_person_terms(
        self,
        ids: set[str],
        names_by_id: dict,
        visible: set[str],
        visible_short: set[str],
        visible_short_bare: set[str],
        lowercase_words: set[str],
    ) -> tuple[set[str], set[str], set[str]]:
        extra: set[str] = set()
        ambig_extra: set[str] = set()
        short_exact: set[str] = set()
        for i in ids:
            for raw in names_by_id.get(i, ()):
                for cand_raw in (normalize_person_name(raw), safe_str(raw)):
                    if not cand_raw or has_phone(cand_raw):
                        continue
                    toks = cand_raw.split()
                    if len(toks) >= 2 and 3 <= len(cand_raw) < 5:
                        extra.add(cand_raw)
                    short_cands = []
                    if len(toks) == 1 and (_base_len(cand_raw) <= 2 or (len(cand_raw) <= 3 and not _is_letter_word(cand_raw))):
                        short_cands.append(cand_raw)
                    if toks and (_base_len(toks[0]) <= 2 or (len(toks[0]) <= 3 and not _is_letter_word(toks[0]))):
                        short_cands.append(toks[0])
                    for p_short in short_cands:
                        low = p_short.lower()
                        if _base_len(p_short) == 2 and _is_letter_word(p_short) and not _UNSPACED_SCRIPT_RE.search(p_short):
                            if low in visible_short_bare:
                                if any(ch.isupper() for ch in p_short):
                                    ambig_extra.add(p_short)
                            elif low not in _SHORT_HIDDEN_COMMON and low not in lowercase_words and low not in visible and low != self.owner_first.lower():
                                extra.add(p_short)
                            elif (low in _SHORT_HIDDEN_COMMON or low in lowercase_words) and any(ch.isupper() for ch in p_short):
                                short_exact.add(p_short)
                        elif p_short not in ("I", "a") and (any(ch.isupper() or ch.isdigit() for ch in p_short) or _UNSPACED_SCRIPT_RE.search(p_short) or (len(p_short) >= 2 and not _is_letter_word(p_short))):
                            short_exact.add(p_short)
        return extra, ambig_extra, short_exact

    def _terms(self, ids: set[str], names_by_id: dict, visible: set[str], lowercase_words: set[str], whole: bool = False) -> tuple[list[str], list[str]]:
        full: set[str] = set()
        single_clean: set[str] = set()
        ambiguous: set[str] = set()
        for i in ids:
            for raw in names_by_id.get(i, ()):
                nm = normalize_person_name(raw)
                if not nm or has_phone(nm):
                    continue
                if whole:                       # a place, school or group that must not ship: its name as a whole, one word or several
                    if len(nm) >= 3:
                        full.add(nm)
                        if _norm_joiners(nm) != nm:
                            full.add(_norm_joiners(nm))
                    continue
                toks = nm.split()
                if len(toks) >= 2 and len(nm) >= 5:
                    full.add(nm)
                    if _norm_joiners(nm) != nm:
                        full.add(_norm_joiners(nm))
                    cands = [toks[0]]
                elif len(toks) == 1:
                    cands = [nm]
                else:
                    cands = []
                for c in cands:
                    c_key = _norm_token_key(c)
                    owner_key = _norm_token_key(self.owner_first)
                    if self._is_compound_name_token(c) or self._is_alnum_name_token(c):
                        if c_key not in visible and c.lower() not in lowercase_words and c_key not in lowercase_words and c_key != owner_key:
                            single_clean.add(c)
                            if _norm_joiners(c) != c:
                                single_clean.add(_norm_joiners(c))
                        else:
                            ambiguous.add(c)
                            if _norm_joiners(c) != c:
                                ambiguous.add(_norm_joiners(c))
                        continue
                    if _base_len(c) < 3 or not _is_letter_word(c):
                        continue
                    c_low = c.lower()
                    if (_UNSPACED_SCRIPT_RE.search(c) and c_low not in visible and c_low != self.owner_first.lower()) or (
                        _base_len(c) >= 4 and c_low not in visible and c_low not in lowercase_words and c_low != self.owner_first.lower()
                    ) or (
                        _base_len(c) == 3 and c_low not in _SHORT_3_COMMON and c_low not in visible and c_low not in lowercase_words and c_low != self.owner_first.lower()
                    ):
                        single_clean.add(c)
                    else:
                        ambiguous.add(c)
        ambiguous -= single_clean
        return sorted(full | single_clean, key=len, reverse=True), sorted(ambiguous, key=len, reverse=True)

    def _ambig_regex(self, names: list[str]) -> re.Pattern | None:
        if not names:
            return None
        parts = []
        for nm in names:
            surs = sorted(self._surnames.get(_norm_token_key(nm), ()) or self._surnames.get(nm.lower(), ()), key=len, reverse=True)
            guard = rf"(?!\s+(?:{'|'.join(_escape_term(s) for s in surs)})(?!{_SPACED_WORD_CHAR}))" if surs else ""
            esc_nm = _escape_term(nm)
            if _UNSPACED_SCRIPT_RE.search(nm):
                parts.append(rf"{esc_nm}{guard}")
            else:
                parts.append(rf"(?<!{_SPACED_WORD_CHAR}){esc_nm}(?!{_SPACED_WORD_CHAR}){guard}")
        return re.compile("|".join(parts), re.IGNORECASE)

    def is_residence(self, name: str) -> bool:
        n = safe_str(name)
        if not n:
            return False
        nk = norm_key(n)
        res_keys = self.residence_names | (self.lives_in_noncoarse if (self._has_geo or self._strict_privacy) else frozenset())
        if nk in res_keys or (self._res_re is not None and self._res_re.search(n)) or (self._res_short_exact_re is not None and self._res_short_exact_re.search(n)):
            return True
        m = re.fullmatch(r"([^()]+?)\s*\(([^()]+)\)", n)
        if m:
            hk = norm_key(m.group(1))
            if hk in self.residence_names or hk in self.lives_in_noncoarse:
                return True
        if "," in n:
            hk = norm_key(n.split(",", 1)[0])
            if hk in self.residence_names or hk in self.lives_in_noncoarse:
                return True
        return False

    def leaks(self, text: str) -> bool:
        """True when a line of prose still holds a name, a phone, an email or an address that must not ship."""
        if self.audience == AUDIENCE_OWNER_PRIVATE:
            return bool(
                (self._all_re is not None and self._all_re.search(text))
                or (self._hid_person_short_exact_re is not None and self._hid_person_short_exact_re.search(text))
                or (self._hid_short_exact_re is not None and self._hid_short_exact_re.search(text))
            )
        return bool(
            (self._all_re is not None and self._all_re.search(text))
            or (self._ex_short_exact_re is not None and self._ex_short_exact_re.search(text))
            or (self._hid_person_short_exact_re is not None and self._hid_person_short_exact_re.search(text))
            or (self._hid_short_exact_re is not None and self._hid_short_exact_re.search(text))
            or (self._res_re is not None and self._res_re.search(text))
            or (self._res_short_exact_re is not None and self._res_short_exact_re.search(text))
            or PHONE_EMBED_RE.search(text) or EMAIL_EMBED_RE.search(text)
            or BROKEN_ADDR_RE.search(text) or STREET_ADDRESS_SCRUB_RE.search(text)
        )

    # ------------------------------------------------------------------------- the scrubber
    def hidden(self, entity_id: object = "", name: str = "") -> bool:
        eid = _id_str(entity_id)
        return bool((eid and eid in self.hidden_ids) or (name and norm_key(name) in self.hidden_names))

    def blocked(self, name: str = "", entity_id: object = "") -> bool:
        """True for anything that must not appear as a node or a name: hidden, or a former partner."""
        n = safe_str(name)
        eid = _id_str(entity_id)
        if eid and (eid in self.hidden_ids or eid in self.ex_ids):
            return True
        if not n:
            return False
        return norm_key(n) in self.hidden_names or norm_key(n) in self.ex_names or any(
            rx is not None and rx.search(n) for rx in (
                self._ex_re, self._ex_short_exact_re,
                self._hid_person_re, self._hid_other_re, self._hid_person_short_exact_re, self._hid_short_exact_re,
            )
        )

    def _scrub_structural(self, t: str) -> str:
        """Phones, emails, street addresses and the owner's residences, rewritten for a restricted audience (never run for `owner_private`)."""
        t = PHONE_EMBED_RE.sub("a contact", t)
        t = re.sub(rf"\b((?:your|his|her|their|my)\s+(?:aunt|uncle|mother|father|mom|dad|sister|brother|cousin|grandmother|grandfather|friend|colleague|relative))\s+{EMAIL_EMBED_RE.pattern}", r"\1", t, flags=re.IGNORECASE)
        t = re.sub(rf"\s*\(\s*{EMAIL_EMBED_RE.pattern}\s*\)", "", t)
        t = EMAIL_EMBED_RE.sub("a contact", t)
        t = BROKEN_ADDR_RE.sub("a residence", t)
        t = STREET_ADDRESS_SCRUB_RE.sub("a residence", t)
        t = PROSE_INTERSECTION_RE.sub(r"\1 nearby", t)
        t = re.sub(RES_STREET_ON_RE.pattern + r"(?=\s+in\b)", r"\1", t)           # "lives on <Street> in <City>" -> "lives in <City>"
        t = RES_STREET_ON_RE.sub(r"\1 locally", t)
        if self._street_on_re is not None:
            t = self._street_on_re.sub(r"\1 locally", t)
        t = RES_NOUN_ON_STREET_RE.sub(r"\1", t)
        t = re.sub(r"\b(house|home|apartment|condo|flat|place|residence)\s+on\s+a residence\b", r"\1", t, flags=re.IGNORECASE)
        t = SUFFIXLESS_ADDR_RE.sub(r"\1 a residence", t)
        t = re.sub(r"\ba residence(?:\s+(?:North|South|East|West|[NSEW])(?=[,.;:!?\s]|$))?(?:\s*,?\s*(?i:Apt\.?|Unit|Suite|Ste\.?|#)\s*[A-Za-z0-9-]+)?\b", "a residence", t)
        t = UNIT_ROOM_RE.sub("", t)
        if self._res_re is not None:
            t = self._res_re.sub("a residence", t)
        if self._res_short_exact_re is not None:
            t = self._res_short_exact_re.sub("a residence", t)
        t = re.sub(r"\b((?:your|his|her|their|my|the|shared)\s+(?:house|home|apartment|flat|place|residence))\s+(?:at|on|in)\s+a residence\b", r"\1", t, flags=re.IGNORECASE)
        t = re.sub(r"\b(?:house|home)\s+at\s+a residence\b", "home", t, flags=re.IGNORECASE)
        return t

    def scrub_prose(self, text: object, *, owner_second_person: bool = False, native: bool = False) -> str:
        """One visibility + phone + email + address + voice scrubber, applied to every line of prose that ships.

        `native=True` marks text already written in the second person, to the owner: the voice, conjugation and
        you/your-capitalisation rewrites are skipped, while ALL privacy, ex, hidden and PII redaction still runs."""
        t = safe_str(text)
        if not t:
            return ""
        if "\n\n" in t:                         # a multi-paragraph bio keeps its paragraphs
            paras = [self.scrub_prose(p, owner_second_person=owner_second_person, native=native) for p in re.split(r"\n{2,}", t)]
            return "\n\n".join(p for p in paras if p)
        if self.audience != AUDIENCE_OWNER_PRIVATE:
            t = self._scrub_structural(t)
        for rx, word in ((self._ex_re, "a former partner"), (self._ex_short_exact_re, "a former partner"),
                         (self._hid_person_re, "someone"), (self._hid_person_short_exact_re, "someone"),
                         (self._hid_other_re, "a place"), (self._hid_short_exact_re, "a place")):
            if rx is not None:
                t = rx.sub(word, t)
        if self.audience != AUDIENCE_OWNER_PRIVATE:
            for word, rx in self._ambig.items():
                if rx is not None and ROMANTIC_CONTEXT_RE.search(t):
                    t = " ".join(rx.sub(word, s) if ROMANTIC_CONTEXT_RE.search(s) else s for s in split_sentences_safe(t))
        t = re.sub(r"\b([aA] former partner)\s+[A-Z]\.?(?=\s*[,;.)]|\s+(?:[a-z]|$)|$)", r"\1", t)      # a last initial left behind
        if native:
            t = fix_unbalanced_parens(t)
        elif owner_second_person and self.owner_name:
            before = t
            t = second_person_voice(t, self.owner_name)
            t, _ = owner_voice(t, self.owner_first)
            t = _conjugate_changed_sentences(before, t)
            t = re.sub(r"(^|[.!?]\s+)you\b", r"\1You", t)
            t = re.sub(r"(^|[.!?]\s+)your\b", r"\1Your", t)
        else:
            t = fix_unbalanced_parens(t)
        t = re.sub(r"(^|[.!?]\s+)a former partner\b", r"\1A former partner", t)
        t = re.sub(r"(^|[.!?]\s+)someone\b", r"\1Someone", t)
        t = re.sub(r"\s+([,.;:!?])", r"\1", t)
        return re.sub(r"\s{2,}", " ", t).strip()


_PLAIN_PRIVACY_BY_AUDIENCE: dict[str, Privacy] = {}


def scrub_prose(
    text: object,
    privacy: Privacy | None = None,
    *,
    owner_second_person: bool = False,
    native: bool = False,
    audience: str | None = None,
) -> str:
    """Scrub one line of prose. Without a `Privacy` only the structural rules apply (and none for `owner_private`)."""
    if privacy is None:
        eff = normalize_audience(audience) if audience is not None else current_audience()
        privacy = _PLAIN_PRIVACY_BY_AUDIENCE.get(eff)
        if privacy is None:
            with contextlib.closing(_empty_connection()) as conn:
                privacy = Privacy(_DB(conn), audience=eff)
            _PLAIN_PRIVACY_BY_AUDIENCE[eff] = privacy
    return privacy.scrub_prose(text, owner_second_person=owner_second_person, native=native)


def _empty_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    return conn


# ----------------------------------------------------------------------------- places: metro, city and satellite, from the graph's own geography
_PLACE_PUNCT_RE = re.compile(r"[^\w\s'-]")


def _place_norm(name: str) -> str:
    return re.sub(r"\s+", " ", _PLACE_PUNCT_RE.sub(" ", safe_str(name).casefold())).strip()


def _place_norm_compat(name: str) -> str:
    nfd = unicodedata.normalize("NFD", str(name or "").strip()).casefold()
    return re.sub(r"\s+", " ", _PLACE_PUNCT_RE.sub(" ", nfd)).strip()


def city_level(name: str) -> bool:
    """True only for names that read as a city, region or country: never a street, a number, a building or someone's home."""
    name = safe_str(name)
    return bool(
        name and len(name) <= 48 and not has_phone(name) and not GENERIC_PLACE_RE.match(name) and not STREETISH_PLACE_RE.search(name)
        and not DORM_PLACE_NAME_RE.match(name) and not INTERSECTION_PLACE_RE.search(name) and not RES_COMPLEX_PLACE_RE.match(name)
        and not _FINER_THAN_CITY_RE.search(name)
    )


class Places:
    """Cities and metros read from `places_geo` (`canonical_city_*`, `metro_*`, `granularity`, `is_parent_region`, `display_name`, `parent_place_id`)
    and `located_in` edges. A place that is an address, a unit or a named building is never shown: its city is, when the graph knows it.
    Nothing here knows a city by name; a satellite is a place whose metro is another place."""

    def __init__(self, db: _DB, privacy: Privacy):
        self.privacy = privacy
        strict = getattr(db, "strict_privacy", False)
        self._strict = bool(strict)
        read_geo = db.rows_strict if strict else db.rows
        read_opt = db.rows_strict_if_present if strict else db.rows
        self.geo = {
            _id_str(r["place_id"]): r
            for r in read_geo("places_geo", ["place_id", "preferred_name", "granularity", "parent_place_id", "canonical_city_id", "canonical_city_name",
                                             "metro_id", "metro_name", "display_name", "is_parent_region", "resolution_source"])
            if _id_str(r["place_id"])
        }
        self.parent: dict[str, str] = {}
        parent_names: list[tuple[str, str]] = []
        for r in read_geo("edges_with_status", ["subject_entity_id", "subject_name", "object_entity_id", "predicate", "is_stale_plan"],
                          "predicate = 'located_in' AND COALESCE(is_stale_plan, 0) = 0"):
            s, o = _id_str(r["subject_entity_id"]), _id_str(r["object_entity_id"])
            if s and o:
                self.parent.setdefault(s, o)
                sn = safe_str(r["subject_name"])
                if sn:
                    parent_names.append((s, sn))
        for pid, g in self.geo.items():
            pp = _id_str(g["parent_place_id"])
            if pp:
                self.parent.setdefault(pid, pp)
        ent_types: dict[str, str] = {}
        for r in read_opt("entities", ["id", "type", "preferred_name"]):
            eid = _id_str(r["id"])
            etype = safe_str(r["type"]).upper()
            if eid:
                ent_types[eid] = etype
                if eid in self.parent and etype not in ("PERSON", "EVENT", "EPISODE"):
                    pn = safe_str(r["preferred_name"])
                    if pn:
                        parent_names.append((eid, pn))
        for r in read_opt("entity_names", ["entity_id", "name"]):
            eid = _id_str(r["entity_id"])
            en = safe_str(r["name"])
            if eid in self.parent and en and ent_types.get(eid) not in ("PERSON", "EVENT", "EPISODE"):
                parent_names.append((eid, en))
        def _gran_rank(pid: str) -> int:
            g = self.geo.get(pid)
            if g is None:
                return 0
            gran = safe_str(g["granularity"]).lower()
            if gran in _COARSE_GRAINS:
                return 3
            if gran in _FINE_GRAINS:
                return 2
            return 1

        self.parent_by_name: dict[str, str] = {}
        for sid, sname in parent_names:
            if sid in self.geo or self.privacy.blocked(entity_id=sid) or self.privacy.blocked(name=sname):
                continue
            cur = sid
            seen_chain: set[str] = set()
            anc_geo: str = ""
            while cur in self.parent and cur not in seen_chain and len(seen_chain) < 8:
                seen_chain.add(cur)
                cur = self.parent[cur]
                if self.privacy.blocked(entity_id=cur):
                    anc_geo = ""
                    break
                if cur in self.geo:
                    anc_geo = cur
                    break
            if not anc_geo or self.privacy.blocked(entity_id=anc_geo):
                continue
            for k in (norm_key(sname), _place_norm(sname), _place_norm_compat(sname)):
                if k:
                    prev = self.parent_by_name.get(k)
                    if prev is None or _gran_rank(anc_geo) > _gran_rank(prev):
                        self.parent_by_name[k] = anc_geo

        self.alias: dict[str, str] = {}
        for r in read_opt("place_aliases", ["alias_norm", "place_id"]):
            an = safe_str(r["alias_norm"])
            apid = _id_str(r["place_id"])
            if not (an and apid):
                continue
            for k in (an, _place_norm(an), _place_norm_compat(an)):
                if k:
                    cur = self.alias.get(k)
                    if cur is None or _gran_rank(apid) > _gran_rank(cur):
                        self.alias[k] = apid
        self.by_name: dict[str, str] = {}
        for pid, g in self.geo.items():
            pname = safe_str(g["preferred_name"])
            if not pname:
                continue
            for k in (norm_key(pname), _place_norm(pname), _place_norm_compat(pname)):
                if k:
                    cur = self.by_name.get(k)
                    if cur is None or _gran_rank(pid) > _gran_rank(cur):
                        self.by_name[k] = pid
        self.metro_by_name: dict[str, str] = {}
        self.metros: dict[str, dict] = {}
        self.city_by_name: dict[str, str] = {}
        self.cities: dict[str, dict] = {}

    def ok_name(self, name: str) -> bool:
        name = safe_str(name)
        return bool(
            name and len(name) <= 60 and not has_phone(name) and not GENERIC_PLACE_RE.match(name) and not STREETISH_PLACE_RE.search(name)
            and not DORM_PLACE_NAME_RE.match(name) and not INTERSECTION_PLACE_RE.search(name) and not RES_COMPLEX_PLACE_RE.match(name)
            and not _FINER_THAN_CITY_RE.search(name)
            and not self.privacy.is_residence(name) and not self.privacy.hidden(name=name)
        )

    def _lookup_geo_name(self, text: str) -> dict | None:
        s = safe_str(text)
        if not s:
            return None
        keys = (norm_key(s), _place_norm(s), _place_norm_compat(s))
        best: tuple[tuple[int, int, int], str] | None = None
        for table, src_prio in ((self.by_name, 1), (self.alias, 0)):
            for key_idx, k in enumerate(keys):
                pid = table.get(k)
                if not pid or pid not in self.geo:
                    continue
                gran = safe_str(self.geo[pid]["granularity"]).lower()
                rank = 3 if gran in _COARSE_GRAINS else (2 if gran in _FINE_GRAINS else 1)
                score = (rank, src_prio, -key_idx)
                if best is None or score > best[0]:
                    best = (score, pid)
        return self.geo.get(best[1]) if best else None

    def city_level(self, name: str) -> bool:
        return city_level(name) and not self.privacy.hidden(name=name)

    def ancestors(self, pid: str) -> set[str]:
        out, cur = set(), pid
        while cur in self.parent and self.parent[cur] not in out and len(out) < 8:
            cur = self.parent[cur]
            out.add(cur)
        return out

    def _metro(self, mid: str, name: str, is_parent: bool, gran: str) -> dict:
        mid = self.metro_by_name.setdefault(norm_key(name), mid)
        return self.metros.setdefault(
            mid, {"id": mid, "name": name, "is_parent": is_parent, "gran": gran if gran in _COARSE_GRAINS else "metro", "children": set()}
        )

    def _city(self, cid: str, name: str, is_parent: bool, gran: str, metro: dict) -> dict:
        cid = self.city_by_name.setdefault(norm_key(name), cid)
        return self.cities.setdefault(cid, {"id": cid, "name": name, "is_parent": is_parent, "gran": gran, "metro_id": metro["id"], "metro_name": metro["name"]})

    def _lookup_parent_name(self, text: str) -> dict | None:
        s = safe_str(text)
        if not s:
            return None
        for k in (norm_key(s), _place_norm(s), _place_norm_compat(s)):
            hit = self.parent_by_name.get(k)
            if hit and hit in self.geo:
                return self.geo[hit]
        return None

    def _resolve_composite(self, head: str, tail: str, *, allow_any_head_geo: bool) -> tuple[dict | None, bool]:
        head_pg = self._lookup_geo_name(head)
        if head_pg is not None and (allow_any_head_geo or safe_str(head_pg["granularity"]).lower() in (_FINE_GRAINS | {"address"})):
            return head_pg, True
        parent_head_pg = self._lookup_parent_name(head)
        if parent_head_pg is not None and (allow_any_head_geo or safe_str(parent_head_pg["granularity"]).lower() in (_FINE_GRAINS | {"address"})):
            return parent_head_pg, True
        if self.privacy.is_residence(head) or norm_key(head) in self.privacy.lives_in_noncoarse or parent_head_pg is not None:
            tail_pg = self._lookup_geo_name(tail)
            if tail_pg is not None and safe_str(tail_pg["granularity"]).lower() in _COARSE_GRAINS:
                return tail_pg, True
            return None, True
        return None, False

    def resolve(self, pid: object, raw: str = "") -> tuple[dict, dict] | None:
        """(metro, city) of a place, or None when it is not one worth showing. A metro lists its satellite cities as `children`."""
        pid = _id_str(pid)
        raw_s = safe_str(raw)
        if (pid and self.privacy.blocked(entity_id=pid)) or (raw_s and self.privacy.blocked(name=raw_s)):
            return None
        pg = self.geo.get(pid)
        if pg is None and pid:
            cur = pid
            seen_anc: set[str] = set()
            while cur in self.parent and cur not in seen_anc and len(seen_anc) < 8:
                seen_anc.add(cur)
                cur = self.parent[cur]
                if self.privacy.blocked(entity_id=cur):
                    return None
                if cur in self.geo:
                    pg = self.geo[cur]
                    break
        if pg is None and raw_s:
            pg = self._lookup_geo_name(raw_s)
            if pg is None:
                m_paren = re.fullmatch(r"([^()]+?)\s*\(([^()]+)\)", raw_s)
                if m_paren:
                    pg, handled = self._resolve_composite(safe_str(m_paren.group(1)), safe_str(m_paren.group(2)), allow_any_head_geo=True)
                    if handled and pg is None:
                        return None
            if pg is None and "," in raw_s:
                head_c, tail_c = (safe_str(x) for x in raw_s.split(",", 1))
                pg, handled = self._resolve_composite(head_c, tail_c, allow_any_head_geo=False)
                if handled and pg is None:
                    return None
            if pg is None:
                pg = self._lookup_parent_name(raw_s)
        if pg is None:
            return None if self._strict else self._from_name(pid, raw)
        pid = _id_str(pg["place_id"]) or pid
        gran = safe_str(pg["granularity"]).lower()
        cid, cname = _id_str(pg["canonical_city_id"]), safe_str(pg["canonical_city_name"])
        mid, mname = _id_str(pg["metro_id"]) or cid, safe_str(pg["metro_name"]) or cname
        if (
            self.privacy.blocked(entity_id=pid)
            or (cid and self.privacy.blocked(entity_id=cid))
            or (mid and self.privacy.blocked(entity_id=mid))
        ):
            return None
        is_parent = bool(pg["is_parent_region"]) or gran in ("state", "country", "region")
        if gran == "address":
            if not cid or cid == pid or not self.ok_name(cname):
                return None
            if (cid in self.geo or self._strict) and (
                cid not in self.privacy.verified_coarse_ids or norm_key(cname) not in self.privacy.coarse_names_by_id.get(cid, ())
            ):
                return None
        if gran in _FINE_GRAINS or (self._strict and gran not in _COARSE_GRAINS):
            if not mid or mid == pid or not self.ok_name(mname):
                return None
            if (mid in self.geo or self._strict) and (
                mid not in self.privacy.verified_coarse_ids or norm_key(mname) not in self.privacy.coarse_names_by_id.get(mid, ())
            ):
                return None
        if self._strict and gran in _COARSE_GRAINS and pid not in self.privacy.verified_coarse_ids:
            return None
        if gran in _COARSE_GRAINS and mid != pid and (mid in self.geo or self._strict):
            if mid not in self.privacy.verified_coarse_ids or norm_key(mname) not in self.privacy.coarse_names_by_id.get(mid, ()):
                mid = pid
                mname = safe_str(pg["display_name"] or pg["preferred_name"])
        if not self.ok_name(mname):
            mname = safe_str(pg["display_name"] or pg["preferred_name"])
            mid = mid or pid
        if not self.ok_name(mname) or self.privacy.blocked(mname, mid):
            return None
        metro = self._metro(mid or pid, mname, is_parent, gran)
        cdisp = safe_str(pg["display_name"] or pg["preferred_name"]) if gran == "city" else mname
        if gran == "city" and self.ok_name(cdisp):
            city = self._city(pid, cdisp, is_parent, gran, metro)
        else:
            city = self._city(metro["id"], mname, is_parent, gran, metro)
        if norm_key(city["name"]) != norm_key(metro["name"]):
            metro["children"].add(city["name"])
        return metro, city

    def _from_name(self, pid: str, raw: str) -> tuple[dict, dict] | None:
        cleaned = safe_str(raw)
        if not self.ok_name(cleaned):
            return None
        metro = self._metro(pid or "place:" + norm_key(cleaned), cleaned, False, "city")
        city = self._city(metro["id"], cleaned, False, "city", metro)
        return metro, city

    def project(self, raw: str) -> str:
        """The city a raw place string stands for ('' when it is a street, a building or nothing)."""
        raw = safe_str(raw)
        if not raw or has_phone(raw):
            return ""
        res = self.resolve("", raw)
        if res:
            return res[1]["name"] if res[1]["gran"] == "city" else res[0]["name"]
        return ""


# ----------------------------------------------------------------------------- closeness: pagerank to the owner, contact closeness, the dual score
def personalized_pagerank_to_ego(edges: list[tuple[str, str, float]], ego: str, alpha: float = 0.85, iters: int = 40) -> dict[str, float]:
    """Personalized PageRank restarting at `ego`, over weighted undirected edges. Pure Python: a power iteration, normalised to sum to 1."""
    if not ego:
        return {}
    adj: dict[str, list[tuple[str, float]]] = collections.defaultdict(list)
    for a, b, w in edges:
        if a != b and w > 0:
            adj[a].append((b, w))
            adj[b].append((a, w))
    if ego not in adj:
        return {}
    out = {n: sum(w for _, w in nb) for n, nb in adj.items()}
    rank = {ego: 1.0}
    for _ in range(iters):
        nxt: dict[str, float] = collections.defaultdict(float)
        for n, r in rank.items():
            for m, w in adj[n]:
                nxt[m] += alpha * r * w / out[n]
        nxt[ego] += 1.0 - alpha
        rank = nxt
    total = sum(rank.values()) or 1.0
    return {n: r / total for n, r in rank.items()}


def _percentile_95(sorted_values: list[float]) -> float:
    return sorted_values[max(0, math.ceil(0.95 * len(sorted_values)) - 1)] if sorted_values else 0.0


def _dormancy_bell(gap_months: int) -> float:
    if gap_months < 3:
        return 0.0
    if gap_months < 10:
        return 0.55 + 0.45 * (gap_months - 3) / 7.0
    if gap_months <= 30:
        return 1.0
    return 0.35 + 0.65 * math.exp(-(gap_months - 30) / 36.0)


def person_scores(
    ids: list[str], metrics: dict[str, dict], months: dict[str, dict[int, int]], evidence: dict[str, int], ppr: dict[str, float], span: Span, observed: int = 0,
) -> dict[str, dict]:
    """Closeness per person, on one scale for everyone (all of it from the person's own record, none of it from who they are):

    * `contact` (how deep and how recent): depth = (half the share of the record's months spent with them + half their message volume, log-scaled to
      the 95th percentile) x a/(a+2) for `a` months in touch, times a recency decay with a 12-month half-life since the last contact;
    * `pagerank`: personalized pagerank to you (the metrics', else the one computed from the edges), log-scaled between the median and the largest;
    * `combined` = half each, in 0..1: the dial's distance from the centre and the size of a dot; `reconnect` (deep, and quiet for a while);
    * `active_months`, `total_chars` (what was written about the exchanges), `first_active_ym`, `last_active_ym`.
    `months[id]` maps a month index to the characters of that month's note; `evidence[id]` is the message volume of the owner's edges to them."""
    end_abs = span.y0 * 12 + span.m0 - 1 + span.nm - 1
    a_cnt: dict[str, int] = {}
    last_abs: dict[str, int | None] = {}
    first_ym: dict[str, str] = {}
    volume: dict[str, int] = {}
    for pid in ids:
        mx = metrics.get(pid) or {}
        mo = months.get(pid, {})
        a_cnt[pid] = max(len(mo), int(mx.get("active_1on1_months") or 0))
        lasts = [span.y0 * 12 + span.m0 - 1 + max(mo)] if mo else []
        em_last = _ym_number(mx.get("last_1on1_ym"))
        if em_last is not None:
            lasts.append(em_last)
        last_abs[pid] = max(lasts) if lasts else None
        first_ym[pid] = span.label(min(mo)) if mo else safe_str(mx.get("first_1on1_ym"))[:7]
        volume[pid] = max(int(evidence.get(pid, 0)), int(mx.get("ego_seen_count") or 0))
    norm_months = max(observed, max(a_cnt.values(), default=0))
    cap_volume = _percentile_95(sorted(float(v) for v in volume.values() if v > 0))
    positive = sorted(p for p in (ppr.get(i, 0.0) or float((metrics.get(i) or {}).get("pagerank") or 0.0) for i in ids) if p > 0)
    median = (positive[len(positive) // 2] if len(positive) % 2 else 0.5 * (positive[len(positive) // 2 - 1] + positive[len(positive) // 2])) if positive else 0.0
    largest = positive[-1] if positive else 0.0
    cap_close = _percentile_95(sorted(float((metrics.get(i) or {}).get("closeness_score") or 0.0) for i in ids if float((metrics.get(i) or {}).get("closeness_score") or 0.0) > 0))
    out: dict[str, dict] = {}
    for pid in ids:
        mx = metrics.get(pid) or {}
        a, v = a_cnt[pid], volume[pid]
        m_ratio = min(1.0, a / norm_months) if norm_months > 0 and a > 0 else 0.0
        vol = min(1.0, math.log1p(v) / math.log1p(cap_volume)) if v > 0 and cap_volume > 0 else 0.0
        depth = (0.5 * m_ratio + 0.5 * vol) * (a / (a + 2.0)) if a > 0 else 0.0
        gap = max(0, end_abs - last_abs[pid]) if last_abs[pid] is not None else None
        contact = depth * math.exp(-math.log(2.0) * gap / 12.0) if (a > 0 and gap is not None) else 0.0
        close = float(mx.get("closeness_score") or 0.0)
        if contact <= 0 and a == 0 and close > 0 and cap_close > 0:        # no month-by-month record at all: the metrics' own closeness stands in
            contact = min(1.0, close / cap_close) * 0.5
        raw_pr = ppr.get(pid, 0.0) or float(mx.get("pagerank") or 0.0)
        pnorm = min(1.0, math.log1p(raw_pr / median) / math.log1p(largest / median)) if raw_pr > 0 and median > 0 and largest > median else (1.0 if raw_pr > 0 and largest == raw_pr else 0.0)
        stored = mx.get("reconnect_score")
        reconnect = (float(stored) if stored is not None and float(stored) > 0 else depth * _dormancy_bell(gap)) if (a >= 2 and gap is not None and gap >= 3) else 0.0
        mo = months.get(pid, {})
        out[pid] = {
            "active_months": a, "total_chars": sum(mo.values()), "reconnect": reconnect, "contact": contact, "pagerank": pnorm,
            "combined": round(min(1.0, 0.5 * pnorm + 0.5 * contact), 4), "first_active_ym": first_ym[pid],
            "last_active_ym": f"{last_abs[pid] // 12:04d}-{last_abs[pid] % 12 + 1:02d}" if last_abs[pid] is not None else "",
        }
    return out


# ----------------------------------------------------------------------------- the record, read into people, places and circles
def _normal_pred_rank(pred: str, st: str, cnt: int) -> tuple[int, int]:
    if pred == "lives_in" and st != "planned":
        if st == "active":
            return 4, cnt
        if cnt >= 5:
            return 3, cnt
        return 2, cnt
    if pred == "from_place" and st != "planned":
        return (3 if cnt >= 3 else 2), cnt
    if pred == "lives_in":
        return 1, cnt
    return (1 if st == "active" else 0), cnt


def _communities(adj: list[dict[int, float]]) -> list[int]:
    """Weighted modularity local moves (the first phase of Louvain): each person joins the neighbouring community that raises modularity most,
    until nobody moves. Deterministic: people are taken closest-first, ties go to the lowest community number."""
    n = len(adj)
    comm = list(range(n))
    degree = [sum(a.values()) for a in adj]
    two_m = sum(degree)
    if two_m <= 0:
        return comm
    total = degree[:]
    order = sorted(range(n), key=lambda i: (-degree[i], i))
    for _ in range(30):
        moved = False
        for i in order:
            ci = comm[i]
            links: dict[int, float] = collections.defaultdict(float)
            for j, w in adj[i].items():
                links[comm[j]] += w
            total[ci] -= degree[i]
            best, best_gain = ci, links.get(ci, 0.0) - total[ci] * degree[i] / two_m
            for c in sorted(links):
                gain = links[c] - total[c] * degree[i] / two_m
                if gain > best_gain + 1e-12:
                    best, best_gain = c, gain
            total[best] += degree[i]
            if best != ci:
                comm[i] = best
                moved = True
        if not moved:
            break
    return comm


def _kind_of(entity_type: str) -> str:
    return "org" if entity_type in ("ORG", "SCHOOL") else "group"


# Compatibility with existing databases. All the old `graph_manifest` names the page still reads are here.
#  * `code.prompts.<key>` records which prompt wrote each text, as "<prefix>-<kind>-<version>:<hash>". A producer may instead declare
#    `voice: {bios|months|years|narratives: "native"}`.
#  * `portrait_projection.<key>` turns the Follow up labels on. The built page carries that as `st.<key>`, which readers of the page use.
_LEGACY_BIOS_KEY, _LEGACY_MONTHS_KEY, _LEGACY_YEARS_KEY = "describe-lean", "lean-month", "lean-year"
_LEGACY_BIOS_STAMP_RE = re.compile(r"-describe-(\d+)(?::|$)")
_LEGACY_BIOS_NATIVE_FROM = 8                                             # the first bio prompt version that writes in the second person
_LEGACY_MONTHS_NATIVE_MARK, _LEGACY_YEARS_NATIVE_MARK = "-month-you-", "-year-you-"
_LEGACY_FOLLOWUP_KEY, _LEGACY_FOLLOWUP_STAT = "v5_followup", "v5f"

_PERSON_BIO_VERSION = 2  # Schema v2 export contract with supported activities in person profiles.


def _graph_manifests(db: _DB):
    for r in db.rows("graph_manifest", ["manifest_json"]):
        try:
            manifest = json.loads(safe_str(r.get("manifest_json")) or "{}")
        except ValueError:
            continue
        if isinstance(manifest, dict):
            yield manifest


def voice_provenance(db: _DB) -> dict[str, bool]:
    """Which owner prose was written in the second person: `bios_native`, `months_native` and `years_native`. Each text has its
    own stamp (see the compatibility block above) or `voice` entry. Missing means third-person text that the page rewrites."""
    flags = {"bios_native": False, "months_native": False, "years_native": False}
    for manifest in _graph_manifests(db):
        code = manifest.get("code")
        prompts = code.get("prompts") if isinstance(code, dict) else None
        prompts = prompts if isinstance(prompts, dict) else {}
        voice = manifest.get("voice") if isinstance(manifest.get("voice"), dict) else {}
        m = _LEGACY_BIOS_STAMP_RE.search(safe_str(prompts.get(_LEGACY_BIOS_KEY)))
        flags["bios_native"] = flags["bios_native"] or bool((m and int(m.group(1)) >= _LEGACY_BIOS_NATIVE_FROM) or voice.get("bios") == "native")
        flags["months_native"] = flags["months_native"] or bool(
            _LEGACY_MONTHS_NATIVE_MARK in safe_str(prompts.get(_LEGACY_MONTHS_KEY)) or voice.get("months", voice.get("narratives")) == "native")
        flags["years_native"] = flags["years_native"] or bool(
            _LEGACY_YEARS_NATIVE_MARK in safe_str(prompts.get(_LEGACY_YEARS_KEY)) or voice.get("years", voice.get("narratives")) == "native")
    return flags


def _portrait_projection_meta(db: _DB) -> dict:
    """Read optional `portrait_projection` metadata (Follow up / Full history) from `graph_manifest`."""
    for manifest in _graph_manifests(db):
        pp = manifest.get("portrait_projection")
        if isinstance(pp, dict):
            return pp
    return {}


def _person_bio_provenance(db: _DB) -> tuple[int, set[str], bool]:
    """The profile contract, verified generated milestones, and edge evidence provenance."""
    projected = 0
    generated_ids = set()
    observed_activity_edges = False
    for manifest in _graph_manifests(db):
        observed_activity_edges = observed_activity_edges or manifest.get("source") == "state"
        version = manifest.get("person_bio_version")
        if type(version) is not int or version not in (1, _PERSON_BIO_VERSION):
            continue
        projected = max(projected, version)
        ids = manifest.get("generated_friend_bio_eids")
        if isinstance(ids, list):
            generated_ids.update(_id_str(eid) for eid in ids if type(eid) in (str, int))
    return projected, generated_ids, observed_activity_edges


def _activity_has_repeated_evidence(edge: dict) -> bool:
    return all(type(edge[key]) is int and edge[key] >= 2 for key in ("seen_count", "months_seen", "evidence_messages"))


def _person_profile_prose(text: object, privacy: Privacy) -> str:
    clean = privacy.scrub_prose(text)
    aud = privacy.audience
    if not has_long_digits(clean, audience=aud):
        return clean
    paragraphs = []
    for paragraph in clean.split("\n\n"):
        kept = " ".join(s for s in split_sentences_safe(paragraph) if not has_long_digits(s, audience=aud))
        if kept:
            paragraphs.append(kept)
    clean = "\n\n".join(paragraphs)
    return "" if has_long_digits(clean, audience=aud) else clean


def _relationship_bio(name: str, role: str, family_role: str) -> str:
    if role == "family":
        relation = FAMILY_LABEL.get(family_role, "Family member").lower()
    elif role in ("friend", "partner", "coworker"):
        relation = role
    else:
        return ""
    return f"{name} is your {relation}."


def build_payload(db: _DB, span: Span, *, max_people: int | None = None) -> tuple[dict, Privacy, Places]:
    """Everything the dial shows, read from Schema v2 and scrubbed: people (with closeness), places and other contexts,
    circles and the owner's own profile. Every table is optional; a missing one only means less is shown."""
    ents = db.rows("entities", ["id", "type", "preferred_name", "status", "identity_kind", "is_global", "note"])
    owner = next((e for e in ents if safe_str(e["identity_kind"]) == "owner"), None) or next((e for e in ents if _id_str(e["id"]) == "owner"), None)
    hint_owner_id = _id_str(owner["id"]) if owner else ""
    hint_owner_name = normalize_person_name(owner["preferred_name"]) if owner and safe_str(owner["preferred_name"]) else ""

    edge_cols = db.cols("edges_with_status")
    summaries = db.rows("rel_summaries", ["subject_entity_id", "object_entity_id", "period", "source", "summary"], order="period DESC, subject_entity_id, object_entity_id")
    bios = {_id_str(r["entity_id"]): (safe_str(r["long_description"]), parse_json_list(r["milestones_json"]))
            for r in db.rows("entity_bios", ["entity_id", "long_description", "milestones_json"]) if _id_str(r["entity_id"])}
    cards = db.rows("person_cards", list(_DIAL_PERSON_CARD_COLUMNS))
    vocab_life_ms = db.rows("life_milestones", ["title", "snippet"])
    vocab_attrs = db.rows("entity_attributes", ["value"])
    vocab_edges = db.rows("edges_with_status", ["qualifier"])
    vocab = (
        [r["summary"] for r in summaries]
        + [b[0] for b in bios.values()]
        + [safe_str(m.get("title") or m.get("text") or m.get("event")) if isinstance(m, dict) else safe_str(m)
           for _, ms_list in bios.values() for m in ms_list]
        + [safe_str(c[col]) for c in cards for col in ("short_bio", "lately_text", "current_work", "current_school")]
        + [safe_str(x.get("text") or x.get("value") or x.get("label")) if isinstance(x, dict) else safe_str(x)
           for c in cards for col in ("top_interests_json", "allergies_json", "diet_json")
           for x in parse_json_list(c.get(col))]
        + [safe_str(r[col]) for r in vocab_life_ms for col in ("title", "snippet")]
        + [safe_str(e["note"]) for e in ents]
        + [safe_str(r["value"]) for r in vocab_attrs]
        + [safe_str(r["qualifier"]) for r in vocab_edges]
    )
    privacy = Privacy(db, hint_owner_id, hint_owner_name, vocab)
    privacy.bios_native, privacy.months_native, privacy.years_native = (voice_provenance(db)[k] for k in ("bios_native", "months_native", "years_native"))
    person_bio_version, generated_bio_ids, observed_activity_edges = _person_bio_provenance(db)
    portrait_meta = _portrait_projection_meta(db)
    followup_enabled = bool(portrait_meta.get(_LEGACY_FOLLOWUP_KEY))
    current_person_projection = person_bio_version == _PERSON_BIO_VERSION
    owner_id = privacy.owner_id or "owner"
    owner_name = privacy.owner_name or hint_owner_name
    places = Places(db, privacy)
    sp = privacy.scrub_prose
    ex_ids = privacy.ex_ids
    last_year = span.year_of(span.nm - 1)

    ent_by_id: dict[str, dict] = {}
    for e in ents:
        eid = _id_str(e["id"])
        nm = safe_str(e["preferred_name"])
        if not eid or e["is_global"] not in (None, 1) or privacy.blocked(nm, eid) or not nm or has_phone(nm):
            continue
        etype = safe_str(e["type"]).upper()
        ent_by_id[eid] = {"id": eid, "type": etype, "name": normalize_person_name(nm) if etype == "PERSON" else nm, "note": safe_str(e["note"])}
    ctx_canon: dict[str, str] = {}        # one id for two entities with the same name and kind (unless strict_privacy keeps IDs distinct)
    seen_ctx: dict[tuple[str, str], str] = {}
    for eid in sorted(ent_by_id):
        ent = ent_by_id[eid]
        if ent["type"] in CONTEXT_TYPES:
            if db.strict_privacy:
                ctx_canon[eid] = eid
            else:
                ctx_canon[eid] = seen_ctx.setdefault((_kind_of(ent["type"]), norm_key(sp(ent["name"]))), eid)

    # ---- who was in touch each month, and the owner's own recaps
    months: dict[str, dict[int, int]] = {}
    observed_months: set[int] = set()          # the months the record covers at all, for "how much of the record was spent with this person"
    evidence: dict[str, int] = collections.defaultdict(int)
    rel_sums: dict[str, list[dict]] = {}
    yearly_sums: list[dict] = []
    year_headlines: dict[str, str] = {}
    for r in summaries:
        src, per, txt = safe_str(r["source"]), safe_str(r["period"]), safe_str(r["summary"])
        if not txt:
            continue
        if src.startswith("msum") and span.index(per) >= 0:
            observed_months.add(span.index(per))
        ym = re.match(r"^(\d{4})", per)
        if src == "ysum_ego":
            clean = sp(txt, owner_second_person=True, native=privacy.years_native)
            yearly_sums.append({"p": per, "s": spread_sentences(clean, 1760)})
            if ym and ym.group(1) not in year_headlines:
                year_headlines[ym.group(1)] = clean_clause_trim(first_sentences(clean, 168), 168)
        elif src == "msum_thread":
            a, b = _id_str(r["subject_entity_id"]), _id_str(r["object_entity_id"])
            other = b if a == owner_id else a if b == owner_id else (a if a in ent_by_id else b if b in ent_by_id else None)
            if not other or other == owner_id or privacy.blocked(entity_id=other):
                continue
            idx = span.index(per)
            if idx >= 0:
                months.setdefault(other, {})
                months[other][idx] = months[other].get(idx, 0) + len(txt)
            lst = rel_sums.setdefault(other, [])
            if len(lst) < 12:
                # Preserve who said and did what in the conversation as recorded.
                lst.append({"p": per, "s": clean_clause_trim(sp(txt), 420)})

    # ---- edges
    order = ", ".join(f"{c} DESC" for c in ("seen_count", "last_seen") if c in edge_cols) + (", " if edge_cols else "") + "subject_entity_id, object_entity_id, predicate"
    ev_max: dict[tuple[str, str, str], int] = {}
    metro_raw: dict[str, dict[str, dict]] = {}
    city_raw: dict[str, dict[str, dict]] = {}
    other_edges: dict[str, list[dict]] = {}
    owner_edges: dict[str, set[str]] = collections.defaultdict(set)
    unverified_activity_people: set[str] = set()
    family_qual: dict[str, str] = {}
    visible_peer_direct: dict[tuple[str, str], tuple[str, float]] = {}
    visible_peer_groups: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    visible_peer_orgs: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    for r in db.rows(
        "edges_with_status",
        ["subject_entity_id", "subject_name", "predicate", "qualifier", "qualifier_inverse", "object_entity_id", "object_name", "event_date", "first_seen", "last_seen", "seen_count", "status",
         "started_at", "ended_at", "status_reason", "is_stale_plan", "months_seen", "evidence_messages"],
        "COALESCE(is_stale_plan, 0) = 0 AND LOWER(COALESCE(status, 'active')) NOT IN ('unverified', 'unsupported')", order=order,
    ):
        pred = safe_str(r["predicate"])
        sid, oid = _id_str(r["subject_entity_id"]), _id_str(r["object_entity_id"])
        if not sid or not oid or pred in EPISODIC_PREDICATES or privacy.blocked(entity_id=sid) or privacy.blocked(entity_id=oid):
            continue
        st = safe_str(r["status"]) or "active"
        if pred == "does_activity" and sid != owner_id:
            # Judged-only dates may be derived from the people involved rather than observing this activity.
            if not (observed_activity_edges and st in ("active", "ended")
                    and privacy.types.get(sid) == "PERSON" and privacy.types.get(oid) == "ACTIVITY"
                    and _activity_has_repeated_evidence(r)):
                if st == "active":
                    unverified_activity_people.add(sid)
                continue
        sname, oname = normalize_person_name(r["subject_name"]), safe_str(r["object_name"])
        if not sname or not oname or has_phone(sname) or has_phone(oname) or privacy.blocked(sname) or privacy.blocked(oname):
            continue
        if owner_id in (sid, oid) and int(r["evidence_messages"] or 0) > 0:      # the message volume behind the owner's ties to a person (largest per kind of tie)
            who = oid if sid == owner_id else sid
            ev_key = (who, pred, safe_str(r["status"]) or "active")
            if int(r["evidence_messages"]) > ev_max.get(ev_key, 0):
                ev_max[ev_key] = int(r["evidence_messages"])
        if owner_id in (sid, oid) and pred in ("friend_of", "family_of", "works_with") and st == "active":
            who = oid if sid == owner_id else sid
            owner_edges[who].add(pred)
            if pred == "family_of":
                q_val = safe_str(r["qualifier"]).lower()
                if sid == owner_id:
                    q_val = safe_str(r["qualifier_inverse"]).lower() or (q_val if q_val in ("sibling", "cousin", "in_law") else "")
                if q_val:
                    family_qual.setdefault(who, q_val)
        if db.strict_privacy and st != "planned" and sid != owner_id and oid != owner_id:
            stype = privacy.types.get(sid) or ent_by_id.get(sid, {}).get("type")
            otype = privacy.types.get(oid) or ent_by_id.get(oid, {}).get("type")
            pw = 3.5 if pred in ("romantic", "family_of") else (2.5 if pred == "friend_of" else (2.0 if pred == "works_with" else 0.0))
            if pw > 0.0 and stype == "PERSON" and otype == "PERSON" and sid in ent_by_id and oid in ent_by_id:
                pa, pb = (sid, oid) if sid < oid else (oid, sid)
                prev_pw = visible_peer_direct.get((pa, pb))
                if not prev_pw or pw > prev_pw[1]:
                    visible_peer_direct[(pa, pb)] = (pred, pw)
            elif pred in ("member_of", "studied_at") and stype == "PERSON" and oid in ent_by_id and ent_by_id[oid]["type"] in CONTEXT_TYPES:
                glabel = sp(ent_by_id[oid]["name"])
                if (
                    glabel
                    and glabel.lower() not in _GENERIC_GROUP_STOPWORDS
                    and not _GENERIC_GROUP_RE.match(glabel.strip())
                    and not privacy.leaks(glabel)
                ):
                    visible_peer_groups[(oid, glabel)].add(sid)
            elif pred == "works_at" and stype == "PERSON" and oid in ent_by_id and ent_by_id[oid]["type"] in CONTEXT_TYPES:
                olabel = sp(ent_by_id[oid]["name"])
                if olabel and not privacy.leaks(olabel):
                    visible_peer_orgs[(oid, olabel)].add(sid)
        raw_start, raw_end, raw_first, raw_last = safe_str(r["started_at"])[:7], safe_str(r["ended_at"])[:7], safe_str(r["first_seen"])[:7], safe_str(r["last_seen"])[:7]
        f_ym, l_ym = raw_start or raw_first, raw_end or raw_last
        ev_dt_s = safe_str(r["event_date"])
        sr_s = safe_str(r["status_reason"])
        sr_low = sr_s.lower()
        # confirmed start/end only when stated/explicit, including same-month stated event_date or non-superseded status_reason
        ce = 1 if (st == "ended" and raw_end and "superseded" not in sr_low and (bool(sr_s) or not raw_last or raw_end != raw_last)) else 0
        cs = 1 if (st != "planned" and (bool(ev_dt_s) or (raw_start and (not raw_first or raw_start != raw_first)))) else 0
        cnt = int(r["seen_count"] or 1)
        qual = sp(r["qualifier"])
        if pred in PLACE_PREDICATES:
            res = places.resolve(oid, oname)
            if not res:
                continue
            _st_rank = {"active": 2, "ended": 1, "unclear": 1, "planned": 0}
            for bucket, meta in ((metro_raw, res[0]), (city_raw, res[1])):
                key = meta["id"]
                sb = bucket.setdefault(sid, {})
                ex = sb.get(key)
                if ex is None:
                    sb[key] = {"sid": sid, "sn": sname, "pr": pred, "q": qual, "oid": key, "on": meta["name"], "st": st, "f": f_ym, "l": l_ym, "ce": ce, "cs": cs,
                               "cnt": cnt, "is_parent": meta["is_parent"], "src": oid}
                    continue
                new, old = _normal_pred_rank(pred, st, cnt), _normal_pred_rank(ex["pr"], ex["st"], ex["cnt"])
                if pred == ex["pr"]:                       # the same tie seen again: widen its dates, never let a plan corrupt actual spans
                    if ex["st"] == "planned" and st != "planned":
                        ex.update({"st": st, "f": f_ym, "l": l_ym, "ce": ce, "cs": cs, "src": oid})
                        if qual:
                            ex["q"] = qual
                    elif st == "planned" and ex["st"] != "planned":
                        pass
                    else:
                        if _st_rank.get(st, 0) > _st_rank.get(ex["st"], 0):
                            ex["st"] = st
                            if st == "active":
                                ex["ce"] = 0
                        elif st == "active":
                            ex["st"], ex["ce"] = "active", 0
                        if f_ym and (not ex["f"] or f_ym < ex["f"]):
                            ex["f"], ex["cs"] = f_ym, cs
                        elif f_ym and f_ym == ex["f"] and cs:
                            ex["cs"] = 1
                        if l_ym and (not ex["l"] or l_ym > ex["l"]):
                            ex["l"] = l_ym
                            if ex["st"] == "ended":
                                ex["ce"] = ce
                        elif l_ym and l_ym == ex["l"] and ex["st"] == "ended" and ce:
                            ex["ce"] = 1
                elif new > old:
                    ex.update({"pr": pred, "st": st, "f": f_ym, "l": l_ym, "ce": ce, "cs": cs, "src": oid})
                    if qual:
                        ex["q"] = qual
                ex["cnt"] += cnt
        else:
            if ent_by_id.get(oid, {}).get("type") == "PERSON":
                oname = normalize_person_name(oname)
            elif privacy.is_residence(oname) or privacy.leaks(oname):
                continue
            other_edges.setdefault(sid, []).append({"sid": sid, "sn": sname, "pr": pred, "pl": pred_label_for(pred, st), "q": qual, "oid": ctx_canon.get(oid, oid),
                                                    "on": oname, "st": st, "f": f_ym, "l": l_ym, "ce": ce, "cs": cs, "cnt": cnt})

    def finalize(raw: dict[str, dict[str, dict]]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for sid, bucket in raw.items():
            covered: set[str] = set()
            for rec in bucket.values():
                if not rec["is_parent"]:
                    covered |= places.ancestors(rec["src"]) | {places.parent.get(rec["oid"], "")}
            kept = []
            for rec in bucket.values():
                if rec["is_parent"] and (rec["src"] in covered or rec["oid"] in covered):
                    continue                              # "Japan" is not listed beside a city in Japan the same person has
                rec["pl"] = pred_label_for(rec["pr"], rec["st"])
                kept.append(rec)
            kept.sort(key=lambda x: (x["st"] == "active", {"lives_in": 3, "from_place": 2, "traveled_to": 1}.get(x["pr"], 0), x["cnt"]), reverse=True)
            out[sid] = kept
        return out

    metro_edges, city_edges = finalize(metro_raw), finalize(city_raw)
    edges_by_subj: dict[str, list[dict]] = {}
    for sid in set(metro_edges) | set(other_edges):
        edges_by_subj[sid] = metro_edges.get(sid, []) + other_edges.get(sid, [])

    def compact_facts(eid: str, limit: int) -> list[dict]:
        seen, out = set(), []
        for e in edges_by_subj.get(eid, []):
            if e["oid"] == owner_id and e["pr"] in ("friend_of", "family_of"):
                continue
            key = (e["pr"], e["on"].lower(), e["oid"] if db.strict_privacy else "", e["st"])
            if key in seen:
                continue
            seen.add(key)
            rec = {"pr": e["pl"], "on": e["on"], "oid": e["oid"], "st": e["st"], "f": e["f"], "l": e["l"], "q": e["q"], "c": e["cnt"]}
            if e.get("ce"):
                rec["ce"] = 1
            if e.get("cs"):
                rec["cs"] = 1
            out.append(rec)
            if len(out) >= limit:
                break
        return out

    # ---- people
    legacy_episode_scores = _has_retired_episode_rows(db)
    metrics = {_id_str(r["entity_id"]): r for r in db.rows(
        "entity_metrics", ["entity_id", "pagerank", "closeness_score", "active_1on1_months", "reconnect_score", "last_1on1_ym", "first_1on1_ym"])
        if _id_str(r["entity_id"])}
    if legacy_episode_scores:
        for metric in metrics.values():
            # Both legacy scores include episode counts or episode-based contact dates.
            metric.pop("closeness_score", None)
            metric.pop("reconnect_score", None)
    id_to_card = {_id_str(c["entity_id"]): c for c in cards if _id_str(c["entity_id"])}
    cand_ids: list[str] = []
    if cards:
        cand_ids = [_id_str(c["entity_id"]) for c in cards if _id_str(c["entity_id"]) and c["is_global"] in (None, 1) and not c["is_unresolved_handle"]]
    else:
        cand_ids = [i for i, e in ent_by_id.items() if e["type"] == "PERSON"]
    people_ids = []
    for pid in cand_ids:
        ent = ent_by_id.get(pid)
        card = id_to_card.get(pid)
        nm = normalize_person_name(safe_str(card["preferred_name"]) if card else (ent["name"] if ent else ""))
        if (not ent and not card) or pid == owner_id or not nm or has_phone(nm) or privacy.blocked(nm, pid):
            continue
        people_ids.append(pid)
    ppr: dict[str, float] = {}
    if not any(float((metrics.get(i) or {}).get("pagerank") or 0) > 0 for i in people_ids):
        weights = [(_id_str(r["subject_entity_id"]), _id_str(r["object_entity_id"]), math.log1p(int(r["seen_count"] or 1)))
                   for r in db.rows("edges_with_status", ["subject_entity_id", "object_entity_id", "seen_count", "is_stale_plan"], "COALESCE(is_stale_plan, 0) = 0 AND LOWER(COALESCE(status, 'active')) NOT IN ('unverified', 'unsupported')")
                   if _id_str(r["subject_entity_id"]) and _id_str(r["object_entity_id"])
                   and not privacy.blocked(entity_id=r["subject_entity_id"]) and not privacy.blocked(entity_id=r["object_entity_id"])]
        ppr = personalized_pagerank_to_ego(weights, owner_id)
    for (who, _, _), volume in ev_max.items():
        evidence[who] += volume
    scores = person_scores(people_ids, metrics, months, evidence, ppr, span, len(observed_months))

    people: list[dict] = []
    for pid in people_ids:
        card = id_to_card.get(pid) or {}
        ent = ent_by_id.get(pid) or {}
        nm = normalize_person_name(safe_str(card.get("preferred_name") if card else "") or ent.get("name", ""))
        sc = scores[pid]
        flags = owner_edges.get(pid, set())
        is_fam, is_fr, is_cow = int(card.get("is_family") or 0) or ("family_of" in flags), int(card.get("is_friend") or 0) or ("friend_of" in flags), int(card.get("is_coworker") or 0) or ("works_with" in flags)
        role = "family" if is_fam else "friend" if is_fr else "coworker" if is_cow else "contact"
        family_role = safe_str(card.get("family_qualifier")).lower() or family_qual.get(pid, "")
        city = places.project(safe_str(card.get("current_city")))
        if not city:
            for e in metro_edges.get(pid, []):
                if e["pr"] == "lives_in" and e["st"] == "active" and not e["is_parent"]:
                    city = e["on"]
                    break
        partner = normalize_person_name(card.get("current_partner")) if card.get("current_partner") else ""
        partner = "" if has_phone(partner) or privacy.blocked(partner) else partner
        supported_interests = {
            norm_key(e["on"]): sp(e["on"])
            for e in other_edges.get(pid, ()) if e["pr"] == "does_activity" and e["st"] == "active"
        }
        cached_interest_keys = [
            norm_key(x) for x in parse_json_list(card.get("top_interests_json")) if isinstance(x, str) and x.strip()
        ]
        interest_keys = cached_interest_keys if current_person_projection and card else supported_interests
        interests = list(dict.fromkeys(supported_interests[k] for k in interest_keys if supported_interests.get(k)))[:10]
        # Older projected profiles could put a loosely supported activity into prose.
        keep_profile = current_person_projection or (
            person_bio_version == 1
            and pid not in unverified_activity_people
            and all(k in supported_interests for k in cached_interest_keys)
        )
        long_raw, ms_raw = bios.get(pid, ("", []))
        if not keep_profile:
            long_raw = ""
        pstatus = safe_str(card.get("current_partner_status"))
        if partner and long_raw and pstatus.lower() == "dating":      # the long bio knows when "dating" has become engaged or married
            p_first = re.escape(partner.split()[0].lower())
            low = long_raw.lower()
            if re.search(rf"\b(fianc[eé]e?|engaged)\b[^.]*\b{p_first}\b|\b{p_first}\b[^.]*\b(fianc[eé]e?|engaged)\b", low):
                pstatus = "engaged"
            elif re.search(rf"\b(wife|husband|married|spouse)\b[^.]*\b{p_first}\b|\b{p_first}\b[^.]*\b(wife|husband|married|spouse)\b", low):
                pstatus = "married"
        long_bio = _person_profile_prose(long_raw, privacy)
        short = _person_profile_prose(card.get("short_bio"), privacy) if keep_profile else ""
        if not short and not long_bio:
            bio_role = "family" if is_fam else "friend" if is_fr else "partner" if card.get("has_active_romantic") else "coworker" if is_cow else "contact"
            short = sp(_relationship_bio(nm, bio_role, family_role))
        milestones = []
        full_history = []
        for m in ms_raw if (pid in generated_bio_ids or keep_profile) else ():
            if isinstance(m, dict) and m.get("kind") == "chapter":
                ch_per = sp(safe_str(m.get("period") or m.get("date") or ""))
                ch_per = re.sub(r"^(\d{4})\s*[-\u2013\u2014]\s*\1$", r"\1", ch_per)
                ch_per = re.sub(r"^([A-Za-z]{3,9}\s+\d{4})\s*[-\u2013\u2014]\s*\1$", r"\1", ch_per, flags=re.I)
                ch_title = fix_unbalanced_parens(sp(safe_str(m.get("title") or "")))
                ch_sum = fix_unbalanced_parens(_person_profile_prose(m.get("summary"), privacy))
                if ch_sum:
                    full_history.append({"d": ch_per, "t": ch_title, "s": ch_sum})
                continue
            if pid not in generated_bio_ids or len(milestones) >= 10:
                continue
            raw = safe_str(m.get("title") or m.get("text") or m.get("event")) if isinstance(m, dict) else safe_str(m)
            mt = sp(raw)
            if mt:
                milestones.append({"d": safe_str(m.get("date") or m.get("period") or m.get("year")) if isinstance(m, dict) else "", "t": fix_unbalanced_parens(mt[:160])})

        followup_card = None
        if keep_profile and card.get("facets_json") and pid not in privacy.ex_ids_detected:
            for fc in parse_json_list(card.get("facets_json")):
                if isinstance(fc, dict) and str(fc.get("kind") or "").lower() == "follow_up":
                    fu_ask = fix_unbalanced_parens(_person_profile_prose(fc.get("ask"), privacy))
                    fu_gift = fix_unbalanced_parens(_person_profile_prose(fc.get("gift_or_gesture"), privacy))
                    fu_basis = fix_unbalanced_parens(sp(safe_str(fc.get("basis") or "")))
                    if fu_ask:
                        followup_card = {
                            "ask": fu_ask,
                            "gift": fu_gift,
                            "basis": fu_basis,
                            "tier": safe_str(fc.get("recency_tier") or ""),
                            "lym": safe_str(fc.get("last_exchange_month") or card.get("lately_as_of_ym") or ""),
                        }
                        followup_enabled = True
                    break

        def prefs(raw: object) -> list[dict]:
            out, seen = [], set()
            for item in parse_json_list(raw):
                txt = safe_str(item.get("text") or item.get("value") or item.get("label")) if isinstance(item, dict) else safe_str(item)
                txt = fix_unbalanced_parens(sp(txt)[:160])
                if txt and txt.lower() not in seen:
                    seen.add(txt.lower())
                    out.append({"t": txt, "st": 1 if isinstance(item, dict) and item.get("possibly_stale") else 0})
            return out

        diet, allergies = [], prefs(card.get("allergies_json"))
        have_alg = {a["t"].lower() for a in allergies}
        for d in prefs(card.get("diet_json")):
            if "allerg" in d["t"].lower():
                if d["t"].lower() not in have_alg:
                    allergies.append(d)
                    have_alg.add(d["t"].lower())
            else:
                diet.append(d)
        mx = metrics.get(pid) or {}
        first_ym = safe_str(mx.get("first_1on1_ym"))
        lately = sp(card.get("lately_text")) if keep_profile else ""
        people.append({
            "id": pid, "n": nm, "r": role, "fq": family_role,
            "c": city, "w": sp(card.get("current_work")), "s": sp(card.get("current_school")),
            "pt": partner, "pts": pstatus, "bd": safe_str(card.get("birthday_label") or card.get("birthday_mmdd")),
            "bio": first_sentences(short, 420 if current_person_projection else 210),
            "lbio": _slice_multiline_balanced(long_bio, 4000), "ms": milestones,
            **({"fh": full_history} if full_history else {}),
            **({"fu": followup_card} if followup_card else {}),
            "lat": lately, "lym": safe_str(card.get("lately_as_of_ym")) if lately else "",
            "am": sc["active_months"], "rc": 0.0 if pid in privacy.ex_ids_detected else round(sc["reconnect"], 4), "pr": round(sc["pagerank"], 4),
            "co": round(sc["contact"], 4), "cb": sc["combined"], "ci": -1,
            "ey": int(first_ym[:4]) if re.match(r"^\d{4}", first_ym) else 0,
            "int": interests, "alg": allergies[:6], "dt": diet[:6],
            "fx": compact_facts(pid, 22), "rs": rel_sums.get(pid, [])[:12 if len(long_bio.strip()) < 140 else 6],
        })
    people.sort(key=lambda x: (x["cb"], x["pr"], x["am"], x["n"]), reverse=True)
    cap = max_people if max_people is not None else (MAX_PEOPLE_OWNER_PRIVATE if privacy.audience == AUDIENCE_OWNER_PRIVATE else MAX_PEOPLE)
    if cap > 0:
        del people[cap:]
    id_to_idx = {p["id"]: i for i, p in enumerate(people)}

    # ---- peers: who is tied to whom, and why
    peer_prefix_re = re.compile(r"^(?:direct|group|episode|org|place|circle):\s*", flags=re.I)
    retired_episode_re = re.compile(r"^\s*episode:", flags=re.I)
    peer_date_tail_re = re.compile(r"(?:\s*,\s*(?:[A-Z][a-z]{2}\s+)?\d{4}|\s*\([^)]*\))$")

    def _peer_item_blocked(raw: object, humanized: str = "") -> bool:
        for val in (safe_str(raw), safe_str(humanized)):
            if not val:
                continue
            cand = peer_prefix_re.sub("", val).strip()
            for _ in range(2):
                if privacy.blocked(name=cand) or privacy.leaks(cand):
                    return True
                stripped = peer_date_tail_re.sub("", cand).strip()
                if not stripped or stripped == cand:
                    break
                cand = stripped
        return False

    def _visible_peer_weight(direct: str, has_addr: bool, n_groups: int, n_orgs: int) -> float:
        total = 0.0
        if direct:
            dt = direct.lower()
            if dt in ("romantic", "family_of", "partner", "spouse", "family", "sibling", "parent", "child"):
                total += 3.5
            elif dt in ("friend_of", "friend", "friends"):
                total += 2.5
            else:
                total += 2.0
        if has_addr:
            total += 2.2
        total += 1.2 * n_groups + 1.0 * n_orgs
        return total

    for p in people:
        p["nb"] = []
    peer_entries: list[tuple[float, str, str, dict]] = []
    if db.strict_privacy:
        # Hosted strict mode derives peer affinity purely from already privacy-filtered visible edges
        # (never reading precomputed person_peer_affinity or private residence edges).
        pair_w_vis: dict[tuple[str, str], float] = collections.defaultdict(float)
        pair_groups_vis: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
        pair_orgs_vis: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
        for pair, (_, pw) in sorted(visible_peer_direct.items()):
            if pair[0] in id_to_idx and pair[1] in id_to_idx:
                pair_w_vis[pair] += pw

        def _accum_vis(buckets: dict[tuple[str, str], set[str]], base_w: float, max_size: int, target: dict) -> None:
            for key in sorted(buckets):
                _, label = key
                total_n = len(buckets[key])
                if total_n < 2 or total_n > max_size:
                    continue
                mems = sorted(pid for pid in buckets[key] if pid in id_to_idx)
                n = len(mems)
                if n < 2:
                    continue
                idf = base_w / math.log2(total_n + 1.5)
                for idx_i in range(n):
                    for idx_j in range(idx_i + 1, n):
                        pair = (mems[idx_i], mems[idx_j])
                        pair_w_vis[pair] += idf
                        target[pair].append(label)

        _accum_vis(visible_peer_groups, 2.2, 80, pair_groups_vis)
        _accum_vis(visible_peer_orgs, 1.8, 40, pair_orgs_vis)

        for a, b in sorted(pair_w_vis):
            w_raw = pair_w_vis[(a, b)]
            if w_raw < 1.2:
                continue
            dtie = visible_peer_direct[(a, b)][0] if (a, b) in visible_peer_direct else ""
            groups = sorted(set(pair_groups_vis.get((a, b), ())))[:3]
            orgs = sorted(set(pair_orgs_vis.get((a, b), ())))[:2]
            reason = humanize_reason(sp(dtie)) if dtie else (groups[0] if groups else orgs[0] if orgs else "Shared circle")
            if privacy.leaks(reason):
                reason = "Shared circle"
            w_round = round(w_raw, 1)
            peer_entries.append((w_round, a, b, {"w": w_round, "rs": fix_unbalanced_parens(reason[:54]), "sg": groups, "so": orgs}))
    else:
        legacy_membership_unavailable = False
        legacy_episodes_by_person: dict[str, set[str]] = collections.defaultdict(set)
        if legacy_episode_scores:
            try:
                legacy_participants = db.rows_strict("episode_participants", ["episode_id", "person_entity_id"])
            except sqlite3.Error:
                legacy_membership_unavailable = True
            else:
                for participant in legacy_participants:
                    eid, pid = _id_str(participant["episode_id"]), _id_str(participant["person_entity_id"])
                    if eid and pid in id_to_idx:
                        legacy_episodes_by_person[pid].add(eid)

        for r in db.rows("person_peer_affinity", ["person_a_id", "person_b_id", "weight", "direct_tie", "shared_address", "shared_groups_json", "shared_orgs_json", "shared_events_json", "top_reason"],
                         order="weight DESC, person_a_id, person_b_id"):
            a, b = _id_str(r["person_a_id"]), _id_str(r["person_b_id"])
            if not a or not b or a == b or a not in id_to_idx or b not in id_to_idx:
                continue
            orig_groups = [x for x in parse_json_list(r["shared_groups_json"]) if safe_str(x)]
            orig_orgs = [x for x in parse_json_list(r["shared_orgs_json"]) if safe_str(x)]
            kept_groups = [c for x in orig_groups if not _peer_item_blocked(x) and (c := sp(x)) and not privacy.leaks(c)]
            kept_orgs = [c for x in orig_orgs if not _peer_item_blocked(x) and (c := sp(x)) and not privacy.leaks(c)]
            raw_direct = peer_prefix_re.sub("", safe_str(r["direct_tie"])).strip()
            raw_top = peer_prefix_re.sub("", safe_str(r["top_reason"])).strip()
            dropped_any = len(kept_groups) < len(orig_groups) or len(kept_orgs) < len(orig_orgs)
            # Legacy totals can include episode weight alongside a direct tie or group reason.
            retired_direct = retired_episode_re.match(safe_str(r["direct_tie"])) is not None
            shared_legacy_episode = a in legacy_episodes_by_person and not legacy_episodes_by_person[a].isdisjoint(
                legacy_episodes_by_person.get(b, ())
            )
            episode_weight = (
                legacy_membership_unavailable
                or shared_legacy_episode
                or retired_direct
                or retired_episode_re.match(safe_str(r["top_reason"])) is not None
                or safe_str(r["shared_events_json"]) not in ("", "[]", "null")
            )
            if retired_direct:
                raw_direct = ""
            if episode_weight:
                raw_top, dropped_any = "", True
            if raw_direct and _peer_item_blocked(raw_direct, humanize_event_title(raw_direct, owner_name)):
                raw_direct = ""
                dropped_any = True
            if raw_top and _peer_item_blocked(raw_top, humanize_event_title(raw_top, owner_name)):
                raw_top = ""
                dropped_any = True
            has_addr = bool(int(r.get("shared_address") or 0))
            surviving = len(kept_groups) + len(kept_orgs)
            if dropped_any and not raw_direct and not has_addr and surviving == 0:
                continue
            if dropped_any:
                visible_w = _visible_peer_weight(raw_direct, has_addr, len(kept_groups), len(kept_orgs))
                if visible_w < 1.2:
                    continue
                w = visible_w
            else:
                w = float(r["weight"] or 1.0)
            groups = kept_groups[:3]
            orgs = kept_orgs[:2]
            raw_reason = raw_direct or raw_top or ("shared_residence" if episode_weight and has_addr else "")
            reason = humanize_reason(sp(raw_reason)) if raw_reason else (groups[0] if groups else orgs[0] if orgs else "Shared circle")
            if privacy.leaks(reason):
                reason = "Shared circle"
            w_round = round(w, 1)
            peer_entries.append((w_round, a, b, {"w": w_round, "rs": fix_unbalanced_parens(reason[:54]), "sg": groups, "so": orgs}))
    peer_entries.sort(key=lambda t: (-t[0], t[1], t[2]))
    for _, a, b, entry in peer_entries:
        ia, ib = id_to_idx[a], id_to_idx[b]
        for i, j in ((ia, ib), (ib, ia)):
            if len(people[i]["nb"]) < 20:
                people[i]["nb"].append({"n": people[j]["n"], "i": j, **entry})

    # ---- contexts: places, schools, workplaces, groups
    in_graph = {p["id"] for p in people} | {owner_id}
    top12 = {p["id"] for p in people[:12]}
    ctx_meta: dict[str, dict] = {}
    links_graph: dict[str, list[dict]] = collections.defaultdict(list)
    links_all: dict[str, dict[str, dict]] = collections.defaultdict(dict)

    def honest_label(e: dict) -> str:
        """An "active" tie last seen before the final year no longer says "Works at": it says it was a tie."""
        if e["st"] == "active" and e["pr"] in ("works_at", "member_of", "does_activity"):
            yr = int(e["l"][:4]) if e["l"][:4].isdigit() else 0
            if 0 < yr < last_year:
                return {"works_at": "Work tie", "member_of": "Group tie", "does_activity": "Shared interest"}[e["pr"]]
        return e["pl"]

    for sid, elist in edges_by_subj.items():
        for e in elist:
            oid = e["oid"]
            if e["pr"] in PLACE_PREDICATES:
                meta = places.metros.get(oid)
                if not meta:
                    continue
                kind, et, disp = "place", "PLACE", meta["name"]
            elif e["pr"] in CONTEXT_PREDICATES:
                ent = ent_by_id.get(oid)
                if not ent or ent["type"] not in CONTEXT_TYPES:
                    continue
                et, kind, disp = ent["type"], _kind_of(ent["type"]), sp(ent["name"])
                if not disp:
                    continue
            else:
                continue
            ctx_meta.setdefault(oid, {"id": oid, "et": et, "k": kind, "n": disp})
            prev = links_all[oid].get(sid)
            if prev is None or (e["st"] == "active" and prev["st"] != "active") or e["cnt"] > prev["cnt"]:
                links_all[oid][sid] = e
            if sid in in_graph:
                links_graph[oid].append(e)

    def pick(kind: str, cap: int) -> list[str]:
        scored = []
        for cid, elist in links_graph.items():
            m = ctx_meta.get(cid)
            if not m or m["k"] != kind:
                continue
            uniq = {e["sid"] for e in elist}
            has_ego, has_top = owner_id in uniq, bool(uniq & top12)
            top_work = kind == "org" and any(e["sid"] in top12 and e["pr"] == "works_at" and e["st"] == "active" for e in elist)
            if kind == "place" and places.metros.get(cid, {}).get("is_parent") and len(uniq) < 4 and not has_ego:
                continue
            if len(uniq) < 2 and not has_ego and not top_work:
                continue
            scored.append((len(uniq) * 2.5 + len(links_all.get(cid, {})) * 0.35 + (5 if has_ego else 0) + (8 if top_work else 3 if has_top else 0), cid))
        scored.sort(key=lambda t: (-t[0], t[1]))
        return [cid for _, cid in scored[:cap]]

    chosen_places, chosen_orgs, chosen_groups = pick("place", 26), pick("org", 26), pick("group", 20)
    chosen = chosen_places + chosen_orgs + chosen_groups
    sat_links: dict[str, list[dict]] = collections.defaultdict(list)
    sat_all: dict[str, dict[str, dict]] = collections.defaultdict(dict)
    for sid, elist in city_edges.items():
        for e in elist:
            cmeta = places.cities.get(e["oid"])
            if not cmeta or cmeta["id"] == cmeta["metro_id"] or cmeta["metro_id"] not in set(chosen_places):
                continue
            prev = sat_all[cmeta["id"]].get(sid)
            if prev is None or (e["st"] == "active" and prev["st"] != "active") or e["cnt"] > prev["cnt"]:
                sat_all[cmeta["id"]][sid] = e
            if sid in in_graph:
                sat_links[cmeta["id"]].append(e)
    sat_scored = sorted(((len({e["sid"] for e in el}) * 2 + (3 if owner_id in {e["sid"] for e in el} else 0), cid) for cid, el in sat_links.items()
                         if len({e["sid"] for e in el}) >= 2 or owner_id in {e["sid"] for e in el}), key=lambda t: (-t[0], t[1]))
    chosen_sats = [cid for _, cid in sat_scored[:14]]

    contexts: dict[str, dict] = {}

    def register(cid: str, et: str, kind: str, disp: str, db_edges: list[dict], metro_parent: str = "", children: list[str] | None = None) -> None:
        db_edges.sort(key=lambda x: (x["sid"] == owner_id, x["st"] == "active", x["pr"] == "lives_in", x["sid"] in in_graph, x["cnt"], x["sid"]), reverse=True)
        conn_people, lives_active = [], 0
        for e in db_edges:
            if e["sid"] != owner_id and has_phone(e.get("sn", "")):
                continue
            if e["pr"] == "lives_in" and e["st"] == "active":
                lives_active += 1
            rec = {"n": (owner_name or "You") if e["sid"] == owner_id else e["sn"], "ego": e["sid"] == owner_id, "pi": id_to_idx.get(e["sid"], -1),
                   "pr": honest_label(e), "st": e["st"], "f": e["f"], "l": e["l"]}
            if e.get("ce"):
                rec["ce"] = 1
            if e.get("cs"):
                rec["cs"] = 1
            conn_people.append(rec)
        bio_raw, _ = bios.get(cid, ("", []))
        gran = ""
        if kind == "place":
            meta = places.metros.get(cid) or places.cities.get(cid) or {}
            gran = safe_str(meta.get("gran")).lower()
        contexts[cid] = {
            "id": cid, "n": disp, "et": et, "k": kind, "gr": gran, "bio": clean_description(bio_raw or ent_by_id.get(cid, {}).get("note", ""), privacy, limit=650),
            "total_people": len(conn_people), "active_res": lives_active, "people": conn_people,
            "ch": sorted(children or [])[:12], "mp": metro_parent,
        }

    for cid in chosen:
        m = ctx_meta[cid]
        register(cid, m["et"], m["k"], m["n"], list(links_all.get(cid, {}).values()), children=list(places.metros.get(cid, {}).get("children", ())) if m["k"] == "place" else [])
    for cid in chosen_sats:
        cm = places.cities[cid]
        register(cid, "PLACE", "place", cm["name"], list(sat_all.get(cid, {}).values()), metro_parent=cm["metro_id"])

    # ---- circles: top non-person hubs (places, activities, schools, organizations, groups) ranked by distinct connected people
    _hub_kind_labels = {"ACTIVITY": "Activity", "SCHOOL": "School", "ORG": "Organization", "GROUP": "Group"}
    all_member_ids = set(people_ids)
    hub_full_members: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    hub_members: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    hub_labels: dict[tuple[str, str], str] = {}
    hub_kinds: dict[tuple[str, str], str] = {}
    hub_owner: set[tuple[str, str]] = set()
    for mid_p, mid_edges in edges_by_subj.items():
        is_owner_row = (mid_p == owner_id)
        if not is_owner_row:
            if privacy.blocked(entity_id=mid_p):
                continue
            if privacy.types.get(mid_p) != "PERSON" and mid_p not in all_member_ids:
                continue
        p_idx = id_to_idx.get(mid_p, -1)
        for e in mid_edges:
            if e.get("st") == "planned":
                continue
            key: tuple[str, str] | None = None
            label_s = ""
            kind_s = ""
            if e["pr"] in PLACE_PREDICATES:
                meta = places.metros.get(e["oid"])
                if meta and not meta["is_parent"]:
                    key = ("place", e["oid"])
                    label_s = meta["name"]
                    kind_s = "Place"
            elif e["pr"] in CONTEXT_PREDICATES:
                ent = ent_by_id.get(e["oid"])
                if ent and ent["type"] in CONTEXT_TYPES:
                    cid_canon = ctx_canon.get(e["oid"], e["oid"])
                    key = ("ctx", cid_canon)
                    label_s = sp(ent["name"])
                    kind_s = _hub_kind_labels.get(ent["type"], "Group")
            if not key or not label_s or privacy.leaks(label_s):
                continue
            hub_labels.setdefault(key, label_s)
            hub_kinds.setdefault(key, kind_s)
            if is_owner_row:
                hub_owner.add(key)
            else:
                hub_full_members[key].add(mid_p)
                if p_idx >= 0:
                    hub_members[key].add(p_idx)

    # Keep peer affinity adjacency strictly for cross-hub bridge ordering.
    adj: list[dict[int, float]] = [dict() for _ in people]
    for p_i, p in enumerate(people):
        for nb in p["nb"]:
            j = nb["i"]
            if j > p_i:
                w = min(float(nb["w"]), 8.0)
                adj[p_i][j] = adj[p_i].get(j, 0.0) + w
                adj[j][p_i] = adj[j].get(p_i, 0.0) + w

    hub_candidates = []
    for key, mem in hub_members.items():
        full_n = len(hub_full_members[key])
        if full_n < 3 or len(mem) < 3:
            continue
        label_s = hub_labels[key]
        cb_sum = sum(people[i]["cb"] for i in mem)
        owner_bit = 0 if key in hub_owner else 1
        hub_candidates.append((-full_n, -len(mem), -cb_sum, owner_bit, label_s.lower(), str(key), key, mem, label_s))
    hub_candidates.sort()

    circles: list[dict] = []
    seen_circle_names: set[str] = set()
    for _, _, _, _, low_name, _, key, mem, label_s in hub_candidates:
        if low_name in seen_circle_names:
            continue
        seen_circle_names.add(low_name)
        ordered = sorted(mem, key=lambda i: (-people[i]["cb"], people[i]["n"]))[:60]
        kind_s = hub_kinds[key]
        circles.append({
            "id": len(circles),
            "label": label_s,
            "members": [people[i]["n"] for i in ordered],
            "member_ids": list(ordered),
            "mset": set(ordered),
            "bridges": [],
            "tags": [kind_s] if kind_s else [],
        })
        for i in ordered:
            if people[i]["ci"] < 0:
                people[i]["ci"] = len(circles) - 1
        if len(circles) >= 12:
            break

    for c in circles:                                     # bridges: strongest shared members linking into another top hub
        found: dict[int, tuple[float, int]] = {}
        for i in c["mset"]:
            for j, w in adj[i].items():
                other = people[j]["ci"]
                if other >= 0 and other != c["id"] and w > found.get(other, (0.0, -1))[0]:
                    found[other] = (w, i)
            for other_c in circles:
                other = other_c["id"]
                if other == c["id"] or i not in other_c["mset"]:
                    continue
                score = float(people[i]["cb"]) + 0.01
                if score > found.get(other, (0.0, -1))[0]:
                    found[other] = (score, i)
        used: set[int] = set()
        for other, (w, i) in sorted(found.items(), key=lambda kv: (-kv[1][0], kv[0])):
            if i not in used and len(c["bridges"]) < 2:
                used.add(i)
                c["bridges"].append({"i": i, "name": people[i]["n"], "to": circles[other]["label"], "to_id": other})
    for c in circles:
        c.pop("mset")
        c["count"] = len(c["members"])

    # ---- the owner
    owner_bio_raw, _ = bios.get(owner_id, ("", []))
    owner_lbio = sp(owner_bio_raw, owner_second_person=True, native=privacy.bios_native)
    owner_ent = next((e for e in ents if _id_str(e["id"]) == owner_id), {})
    owner_card_bio = owner_card_bio_text(owner_lbio, sp(safe_str(owner_ent.get("note")), owner_second_person=True, native=privacy.bios_native))
    owner_city = next((e["on"] for e in metro_edges.get(owner_id, []) if e["pr"] == "lives_in" and e["st"] == "active" and not e["is_parent"]), "")
    milestones_out = []
    for r in db.rows("life_milestones", ["year", "period", "kind", "title", "valence", "snippet"], order="period DESC"):
        raw_kind = safe_str(r["kind"]).lower()
        kind = raw_kind.replace("_", " ").capitalize()
        ms_native = privacy.years_native if raw_kind == "chapter" else (privacy.bios_native if raw_kind in ("achievement", "turning_point") else False)
        msn = clean_clause_trim(sp(safe_str(r["snippet"]), owner_second_person=True, native=ms_native), 260)
        if kind.lower() == "achievement" and re.search(r"\b(?:you\s+were|was)\s+away\b", msn, re.I):
            continue
        milestones_out.append({"y": r["year"], "p": safe_str(r["period"]), "k": kind, "t": sp(humanize_event_title(safe_str(r["title"]), owner_name)),
                               "v": safe_str(r["valence"]), "sn": msn})
    homes = [{"n": e["on"], "f": e["f"], "l": e["l"], "st": e["st"]} for e in metro_edges.get(owner_id, []) if e["pr"] == "lives_in" and e["st"] != "planned" and not e["is_parent"] and e["f"]]
    ego = {
        "id": owner_id, "n": owner_name or "You", "c": owner_city, "homes": homes, "bio": owner_card_bio, "lbio": _slice_multiline_balanced(owner_lbio, 4000), "ms": milestones_out,
        "fx": compact_facts(owner_id, 44), "ys": yearly_sums[:max(11, len(span.years))], "yh": year_headlines,
    }
    # what the record says about each place, school, workplace and group: its long description, else its note. Raw: `shape_payload` cleans what it shows.
    notes = {eid: text for eid, ent in ent_by_id.items() if ent["type"] != "PERSON" and (text := bios.get(eid, ("", []))[0] or ent["note"])}
    payload = {
        "stats": {
            "people_count": len(people), "span": span.span_label, "as_of": span.label(span.nm - 1),
            **({"followup": True} if followup_enabled else {}),
        },
        "strict_privacy": bool(db.strict_privacy),
        "ego": ego, "people": people, "contexts": contexts, "circles": circles, "threads": months, "notes": notes,
    }
    return payload, privacy, places


# ----------------------------------------------------------------------------- bios, narratives, chapters
SEG_LABELS = ("Context", "Over time", "Together", "Lately", "Birthday", "Roles", "Education details", "Diet", "Allergies")
_SEG_SPLIT_RE = re.compile(r"(?:^|(?<=[.!?”\"’)] ))(" + "|".join(SEG_LABELS) + r"):\s*")
_BEAT_RE = re.compile(r"^([A-Z0-9][^:.\n]{1,60}?):\s+(\S[\s\S]*)$")
_YEAR_RE = re.compile(r"(?<!\d)\d{4}(?!\d)")
_SEG_KIND = {"Context": "c", "Together": "t", "Lately": "y"}


def parse_bio(text: str) -> list[list[str]]:
    """Split a multi-beat biography into [kind, label, text] segments.

    kinds: l lead · c context · b beat (label = period) · t together · y lately · o other note · p paragraph"""
    out: list[list[str]] = []
    have_lead = False
    pending: str | None = None      # a heading alone on its line is accepted: it is carried to the next paragraph
    for para in re.split(r"\n+", (text or "").strip()):
        para = para.strip()
        if not para:
            continue
        parts = _SEG_SPLIT_RE.split(para)
        seq: list[tuple[str | None, str]] = []
        if parts[0].strip():
            seq.append((None, parts[0].strip()))
        for k in range(1, len(parts) - 1, 2):
            seq.append((parts[k], parts[k + 1].strip()))
        for label, body in seq:
            body = re.sub(r"^[,;:\s]+", "", body).strip()
            if not re.search(r"[^\W_]", body):
                body = ""
            if not body:
                if label is not None:
                    pending = label
                    have_lead = True
                continue
            if label is None and pending is not None:
                label, pending = pending, None
            else:
                pending = None
            if label is None:
                if not have_lead:
                    out.append(["l", "", cap_first(body)])
                    have_lead = True
                    continue
                m = _BEAT_RE.match(body)
                out.append(["b", m.group(1).strip(), cap_first(m.group(2).strip())] if m and _YEAR_RE.search(m.group(1)) else ["p", "", cap_first(body)])
            elif label == "Over time":
                m = _BEAT_RE.match(body)
                out.append(["b", m.group(1).strip(), cap_first(m.group(2).strip())] if m and _YEAR_RE.search(m.group(1)) else ["b", "", cap_first(body)])
            elif label in _SEG_KIND:
                out.append([_SEG_KIND[label], "", cap_first(body)])
            else:
                out.append(["o", label, cap_first(body)])
            have_lead = True
    return out


def _person_bio_segments(short: str, long: str) -> list[list[str]]:
    """Retain a distinct short person bio as the lead above the longer account."""
    segs = parse_bio(long)
    if not short:
        return segs
    opening = norm_key(" ".join(s[2] for s in segs if s[0] not in ("y", "o")))
    short_key = norm_key(short).rstrip(".!?")
    tail = opening[len(short_key):]
    if short_key and opening.startswith(short_key) and (not tail or tail[0] in " ,.!?;:"):
        return segs
    if segs and segs[0][0] == "l":
        segs[0][0] = "c"
    segs.insert(0, ["l", "", short])
    return segs


def owner_card_bio_text(owner_lbio: str, description: str = "") -> str:
    """The owner card's one-line bio: the lead (`l`) segment of the parsed bio when present, else the first 1-2 sentences of its Context
    (at most 220 characters), else the owner's `description`. Never a bare label."""
    segs = parse_bio(owner_lbio)
    lead = next((s[2] for s in segs if s[0] == "l"), "")
    if lead:
        return first_sentences(lead, 220)
    ctx = next((s[2] for s in segs if s[0] == "c"), "")
    if ctx:
        picked = first_sentences(ctx, 220)
        sentences = split_sentences_safe(ctx)
        if len(sentences) >= 2 and len(sentences[0]) + 1 + len(sentences[1]) <= 220:
            picked = sentences[0] + " " + sentences[1]
        return picked
    return first_sentences(description, 220) if description else ""


def clean_birthday(text: str) -> str:
    return re.sub(r"\s*\(\d{2}-\d{2}\)\s*", "", text or "").strip().rstrip(".")


def month_level(chars: int) -> int:
    """How much was on record with one person in one month (the characters of what was written about it), as a digit: 0 nothing, 1 the
    lightest, 9 the heaviest. One scale for everyone."""
    if chars <= 0:
        return 0
    v = (math.log(max(chars, 1)) - math.log(150.0)) / (math.log(2600.0) - math.log(150.0))
    v = max(0.0, min(1.0, v))
    return max(1, min(9, 1 + round(v * 8)))


def mask_hex(months: set[int], nm: int) -> str:
    value = 0
    for m in months:
        value |= 1 << m
    return format(value, f"0{(nm + 3) // 4}x")


def clean_narrative(text: str, privacy: Privacy, native: bool = False) -> tuple[list[str], int]:
    """One month's or one year's narrative, ready to show: [opening line, the rest as paragraphs].

    The text goes through the scrubber (phones, emails, addresses, residences, hidden entities, former partners, second-person voice unless `native`). Every
    sentence is then held to the release gate on its own, and one that still trips it is left out rather than shipped; the count of those
    is returned. The record stores each narrative as one block, so it is set into short paragraphs for reading."""
    clean = privacy.scrub_prose(text, owner_second_person=True, native=native)
    kept: list[str] = []
    dropped = 0
    for sent in split_sentences_safe(re.sub(r"\s+", " ", clean).strip()):
        sent = sent.strip()
        if sent and has_malformed_parens(sent):
            sent = fix_unbalanced_parens(sent)
        if not sent or privacy.leaks(sent) or has_malformed_parens(sent) or has_long_digits(sent, audience=privacy.audience):
            dropped += 1 if sent else 0
            continue
        kept.append(cap_first(sent))
    if not kept:
        return ["", ""], dropped
    lead = ""
    if len(kept) > 1 and len(kept[0]) <= 240 and not romance_blocked(kept[0], audience=privacy.audience):       # the opening sentence stands alone, unless long or about romance
        lead, kept = kept[0], kept[1:]
    paras: list[str] = []
    cur: list[str] = []
    size = 0
    for sent in kept:
        if cur and (size + len(sent) > 560 or (size >= 300 and _PARA_OPENER_RE.match(sent))):
            paras.append(" ".join(cur))
            cur, size = [], 0
        cur.append(sent)
        size += len(sent) + 1
    if cur:
        paras.append(" ".join(cur))
    if len(paras) > 1 and len(paras[-1]) < 140:
        paras[-2:] = [paras[-2] + " " + paras[-1]]
    return [lead, "\n\n".join(paras)], dropped


def build_narratives(db: _DB, privacy: Privacy, span: Span) -> dict:
    """The owner's own narrative of each month (`msum_ego`, by month index) and each year (`ysum_ego`, by year), through the scrubber."""
    monthly: dict[int, str] = {}
    yearly: dict[int, str] = {}
    for r in db.rows("rel_summaries", ["source", "period", "summary"], "source IN ('msum_ego', 'ysum_ego')", order="period, subject_entity_id, object_entity_id"):
        period, text = safe_str(r["period"]), safe_str(r["summary"])
        if not text:
            continue
        if r["source"] == "msum_ego":
            idx = span.index(period)
            if idx >= 0:
                monthly[idx] = (monthly[idx] + "\n\n" + text) if idx in monthly else text
        elif _YEAR_ONLY_RE.match(period[:4]) and int(period[:4]) in span.years:
            year = int(period[:4])
            yearly[year] = (yearly[year] + "\n\n" + text) if year in yearly else text
    dropped = 0
    months: list[list[str]] = []
    for idx in range(span.nm):
        pair, n = clean_narrative(monthly[idx], privacy, native=privacy.months_native) if idx in monthly else (["", ""], 0)
        dropped += n
        months.append(pair)
    years: dict[str, list[str]] = {}
    for year in sorted(yearly):
        pair, n = clean_narrative(yearly[year], privacy, native=privacy.years_native)
        dropped += n
        if pair[0] or pair[1]:
            years[str(year)] = pair
    return {"mo": months, "yf": years, "dropped": dropped, "raw_months": len(monthly), "raw_years": len(yearly)}


def derive_chapters(ego_segs: list[list[str]], homes: list[dict], people: list[dict], span: Span) -> list[list]:
    """Life chapters as [label, first month, last month, text], never from a fixed list.

    1. The owner's own dated bio: a beat whose label holds years ("2019–2021: ...") is a chapter for those years.
    2. Otherwise the places they lived: one chapter per home with its dates.
    3. Otherwise eras of whole calendar years across the span, each told by the new faces it holds."""
    def month_of(year: int, month: int) -> int:
        return (year - span.y0) * 12 + (month - span.m0)

    chapters: list[list] = []
    for seg in ego_segs:
        if seg[0] != "b":
            continue
        years = [int(y) for y in _YEAR_RE.findall(seg[1])]
        if years:
            a, b = month_of(min(years), 1), month_of(max(years), 12)
            if b >= 0 and a <= span.nm - 1:
                chapters.append([seg[1], max(0, a), min(span.nm - 1, b), seg[2]])
    if chapters:
        return chapters
    def ym_text(value: str) -> str:
        return f"{MON[int(value[5:7]) - 1]} {value[:4]}" if len(value) >= 7 and value[:4].isdigit() and value[5:7].isdigit() and 1 <= int(value[5:7]) <= 12 else value[:4]

    for h in sorted((h for h in homes if h.get("st") != "planned" and h.get("f") and h["f"][:4].isdigit()), key=lambda h: h["f"]):
        first, last = h["f"], safe_str(h.get("l"))
        a_raw = month_of(int(first[:4]), int(first[5:7]) if len(first) >= 7 and first[5:7].isdigit() else 1)
        current = h.get("st") == "active" or not last[:4].isdigit()
        b_raw = span.nm - 1 if current else month_of(int(last[:4]), int(last[5:7]) if len(last) >= 7 and last[5:7].isdigit() else 12)
        if b_raw < 0 or a_raw > span.nm - 1:
            continue
        a, b = max(0, a_raw), min(span.nm - 1, max(a_raw, b_raw))
        text = f"You live in {h['n']}, since {ym_text(first)}." if current else f"You lived in {h['n']}, from {ym_text(first)} to {ym_text(last)}."
        chapters.append([h["n"], a, b, text])
    if chapters:
        return chapters
    years = list(span.years)
    eras = max(1, min(5, round(len(years) / 3)))
    size = math.ceil(len(years) / eras)
    for k in range(0, len(years), size):
        group = years[k:k + size]
        a = max(0, month_of(group[0], 1))
        b = min(span.nm - 1, month_of(group[-1], 12))
        if b < a:
            continue
        fresh = sum(1 for p in people if p.get("_fm", -1) >= a and p.get("_fm", -1) <= b)
        text = f"{fresh} new {'face' if fresh == 1 else 'faces'}" if fresh else ""
        label = f"{group[0]}" if len(group) == 1 else f"{group[0]}–{group[-1]}"
        chapters.append([label, a, b, (text[:1].upper() + text[1:] + ".") if text else "A quiet stretch on record."])
    return chapters


# ----------------------------------------------------------------------------- dial layout
def dial_angle(month: float, nm: int) -> float:
    """Degrees clockwise from 12 o'clock."""
    return GAP_DEG / 2 + (month + 0.5) * (360 - GAP_DEG) / nm


def layout_dial(people: list[dict], nm: int) -> None:
    """Place each dated person at (angle = month first noted, radius = closeness rank), then relax overlaps while keeping everyone close to
    their true angle. Units: 1040-wide viewBox, centre 0,0."""
    r_in, r_out = 94.0, 384.0
    lo, hi = GAP_DEG / 2 + 1.6, 360 - GAP_DEG / 2 - 1.6
    idx = [i for i, p in enumerate(people) if p["fm"] >= 0]
    order = sorted(idx, key=lambda i: (-people[i]["cb"], people[i]["n"]))
    n = len(order)
    tgt: dict[int, tuple[float, float]] = {}
    pos: dict[int, list[float]] = {}
    size: dict[int, float] = {}
    for rank, i in enumerate(order):
        p = people[i]
        t = rank / max(1, n - 1)
        th = min(hi, max(lo, dial_angle(p["fm"] + (stable_unit(p["n"]) - 0.5) * 0.9, nm)))
        r = r_in + (r_out - r_in) * (t ** 0.6) + (stable_unit(p["n"] + "#r") - 0.5) * 10
        size[i] = round(5.2 + 10.5 * (p["cb"] / 100) ** 0.85, 1)
        tgt[i] = (th, r)
        a = math.radians(th)
        pos[i] = [r * math.sin(a), -r * math.cos(a)]
    for _ in range(140):
        for a_k in range(n):
            i = order[a_k]
            xi, yi = pos[i]
            si = size[i]
            for b_k in range(a_k + 1, n):
                j = order[b_k]
                dx = pos[j][0] - xi
                if dx > 40 or dx < -40:
                    continue
                dy = pos[j][1] - yi
                if dy > 40 or dy < -40:
                    continue
                need = si + size[j] + 3.6
                d2 = dx * dx + dy * dy
                if d2 >= need * need:
                    continue
                d = math.sqrt(d2)
                if d < 1e-6:
                    ang = stable_unit(f"{i}:{j}") * math.tau
                    dx, dy, d = math.cos(ang), math.sin(ang), 1.0
                push = (need - d) / d
                wi = size[j] / (si + size[j])  # the larger (closer) dot moves less
                wj = 1 - wi
                pos[i][0] -= dx * push * wi
                pos[i][1] -= dy * push * wi
                pos[j][0] += dx * push * wj
                pos[j][1] += dy * push * wj
                xi, yi = pos[i]
        for i in order:
            th_t, r_t = tgt[i]
            x, y = pos[i]
            r = math.hypot(x, y)
            th = math.degrees(math.atan2(x, -y)) % 360
            th = th_t + max(-9.0, min(9.0, ((th - th_t + 180) % 360) - 180)) * 0.97
            th = min(hi, max(lo, th))
            r = min(r_out + 10, max(r_in - 6, r + (r_t - r) * 0.04))
            a = math.radians(th)
            pos[i] = [r * math.sin(a), -r * math.cos(a)]
    for i in order:
        people[i]["x"] = round(pos[i][0], 1)
        people[i]["y"] = round(pos[i][1], 1)
        people[i]["sz"] = size[i]


# ----------------------------------------------------------------------------- payload shaping
# how a family qualifier reads on a person's card: a display table, parsed once like the wording above
_FAMILY_LABELS = """
mother      | Mother
father      | Father
child       | Child
cousin      | Cousin
aunt_uncle  | Aunt or uncle
niece_nephew | Niece or nephew
grandparent | Grandparent
grandchild  | Grandchild
in_law      | In-law
sibling     | Sibling
parent      | Parent
"""
FAMILY_LABEL = {k: v for k, v in _table(_FAMILY_LABELS)}
FACT_CAT = {
    "Lives in": 0, "Lived in": 0, "From": 0, "Visited": 0, "Planning visit to": 0, "Works at": 1, "Worked at": 1, "Studied at": 1,
    "Member of": 2, "Former member": 2, "Friend": 3, "Family": 3, "Partner": 3, "Coworker": 3, "Owns": 4, "Owned": 4,
}
STATUS_CODE = {"active": 0, "ended": 1, "past": 1, "unclear": 1, "planned": 2}
PARTNER_LABEL = {"married": "Married to", "engaged": "Engaged to", "dating": "Dating"}
_EVENT_SUFFIX_RE = re.compile(r"^(.*?)\s*\((\d{4})-(\d{2})\)$")

_STUB_RE = re.compile(
    r"(?:(?:an?|the)\s+)?(?:(?:local|small|private|public|youth|business|high|middle|elementary|social|sports?)\s+)*"
    r"(?:organi[sz]ation|group|university|college|school|company|business|firm|club|team|place|city|town|activity|hobby|interest)\.?",
    re.IGNORECASE,
)

# What surrounds a person on the dial: cities, school and work, groups, interests.
SAT_REL = ["Lives in", "Lived in", "From", "Works at", "Worked at", "Studied at", "Member of", "Former member", "Enjoys"]
SAT_ALL = SAT_REL + ["Visited", "Planning visit to"]      # every tie a thing's own card keeps; the last two are never shown around a person
SAT_PLACE, SAT_SCHOOL, SAT_WORK, SAT_GROUP, SAT_INTEREST = range(5)
SAT_CAP = 8
SAT_FILL = [("p", 0), ("o", 0), ("g", 0), ("a", 0), ("p", 1), ("o", 1), ("g", 1), ("a", 1), ("p", 2), ("o", 2)]   # one of each kind first
SAT_ORDER = {"p": 0, "o": 1, "g": 2, "a": 3}
_SAT_X_KIND = {"p": 0, "o": 1, "g": 2, "a": 2}
_SAT_PAST_REL = {"Lived in", "From", "Worked at", "Former member"}
_SAT_RANK = {"Lives in": 0, "Lived in": 1, "From": 2, "Works at": 0, "Studied at": 1, "Worked at": 2, "Member of": 0, "Former member": 1, "Enjoys": 0}
_SMALL_WORDS = {"of", "the", "and", "at", "in", "for", "on", "de", "la", "del", "du", "da"}


def fmt_shared(text: str) -> str:
    m = _EVENT_SUFFIX_RE.match(text or "")
    if m and 1 <= int(m.group(3)) <= 12:
        return f"{m.group(1)}, {MON[int(m.group(3)) - 1]} {m.group(2)}"
    return text or ""


def flags_of(rec: dict) -> int:
    return (1 if rec.get("ce") else 0) | (2 if rec.get("cs") else 0)


def safe_headline(headline: str, full_text: str) -> str:
    """One line for overview surfaces; never a romantic mention."""
    if headline and not romance_blocked(headline):
        return headline
    for sent in split_sentences_safe(full_text or ""):
        sent = sent.strip()
        if 40 <= len(sent) <= 200 and not romance_blocked(sent):
            return sent
    return ""


def nice_name(name: str) -> str:
    """Names that reached the record entirely in lower case get ordinary capitals; anything else is left alone."""
    name = re.sub(r"\s+", " ", (name or "").strip())
    if not name or name != name.lower():
        return name
    out: list[str] = []
    after_comma = False
    for k, word in enumerate(name.split(" ")):
        core = word.strip("(),.")
        if k and core in _SMALL_WORDS:
            out.append(word)
        elif (after_comma and len(core) == 2 and core.isalpha()) or (word.startswith("(") and len(core) <= 4 and core.isalpha()):
            out.append(word.upper())
        else:
            out.append("-".join(cap_first(part) for part in word.split("-")))
        after_comma = word.endswith(",")
    return " ".join(out)


def clean_description(text: str, privacy: Privacy, limit: int = 520) -> str:
    """A place's or an organization's own description, ready to show.

    Through the scrubber (phones, emails, street addresses, residences, former partners), then sentence by sentence through the release gate:
    a sentence that trips it, or that mentions romance, is left out. Kept to whole sentences and to about `limit` characters; a bare label
    ("a local organization") says nothing and is dropped."""
    if not text:
        return ""
    clean = privacy.scrub_prose(text)
    kept: list[str] = []
    size = 0
    for sent in split_sentences_safe(re.sub(r"\s+", " ", clean or "").strip()):
        sent = sent.strip()
        if sent and has_malformed_parens(sent):
            sent = fix_unbalanced_parens(sent)
        if not sent or privacy.leaks(sent) or romance_blocked(sent, audience=privacy.audience) or has_malformed_parens(sent) or has_long_digits(sent, audience=privacy.audience):
            continue
        if kept and size + len(sent) > limit:
            break
        if not kept and len(sent) > limit:
            sent = fix_unbalanced_parens(clean_clause_trim(sent, limit))
            if not sent or has_malformed_parens(sent):
                continue
        kept.append(cap_first(sent))
        size += len(sent) + 1
    out = " ".join(kept)
    return "" if _STUB_RE.fullmatch(out.strip()) else out


def build_satellites(
    people_src: list[dict], people: list[dict], places: list[dict], ctx_idx: dict[str, int], privacy: Privacy, geo: Places,
    ego: dict | None = None, distinct_ctx_ids: bool = False,
) -> tuple[list[list], collections.abc.Callable[[str, str, str], tuple[str, int] | None]]:
    """Index what surrounds each person on the dial, choose what to show around them, and keep every tie for the cards.

    No new names are read here: every one is already in the scrubbed payload (facts, the person's card, your own places). Places
    are kept to city level or coarser. Adds `sa` (ties to shared nodes) to each person on the dial.
    Returns
      the shared nodes: [kind, name, place-index, people there now, people before, every tie, your own tie, id of the thing in the record],
        where a tie is [person, relation, status, first, last, flags] and covers visits as well;
      a lookup from a fact (class, name, id) to ("x", place-index) or ("n", node-index)."""
    x_by_name: dict[tuple[int, str], int] = {}
    for k, x in enumerate(places):
        x_by_name.setdefault((x["k"], norm_key(x["n"])), k)
    on_dial = [("x" in rec) for rec in people]
    registry: dict[tuple, dict] = {}
    ties: list[dict[str, dict[tuple, dict]] | None] = []

    def key_of(cls: str, name: str, oid: str) -> tuple[tuple, str, int] | None:
        """(key, name to show, place-index) for the thing a fact points at; None when it must not be shown."""
        name = re.sub(r"\s+", " ", (name or "").strip())
        key_name = norm_key(name)
        if not key_name or privacy.hidden(oid, name):
            return None
        x = ctx_idx.get(oid, -1) if oid else -1
        if x >= 0 and places[x]["k"] != _SAT_X_KIND[cls]:
            x = -1
        if x < 0 and not (distinct_ctx_ids and cls in ("g", "o") and oid):
            x = x_by_name.get((_SAT_X_KIND[cls], key_name), -1)
        shown = places[x]["n"] if x >= 0 else nice_name(name)
        if privacy.hidden(name=shown) or privacy.is_residence(shown) or privacy.leaks(shown):
            return None
        if cls == "p" and (not geo.city_level(shown) or (x >= 0 and (places[x].get("gr") or "") in _FINE_GRAINS)):
            return None
        fallback_key = (cls, "id", oid) if (distinct_ctx_ids and cls in ("g", "o") and oid) else (cls, key_name)
        return (("x", x) if x >= 0 else fallback_key), shown, x

    def resolve(cls: str, label: str, name: str, oid: str) -> tuple | None:
        found = key_of(cls, name, oid)
        if found is None:
            return None
        key, shown, x = found
        if key not in registry:
            if cls == "p":
                kind = SAT_PLACE
            elif cls == "o":
                school = places[x].get("et") == "SCHOOL" if x >= 0 else label == "Studied at"
                kind = SAT_SCHOOL if school else SAT_WORK
            elif cls == "a" or (x >= 0 and places[x].get("et") == "ACTIVITY"):
                kind = SAT_INTEREST
            else:
                kind = SAT_GROUP
            registry[key] = {"k": kind, "n": shown, "x": x, "now": set(), "then": set(), "rows": {}, "oid": "", "me": None}
        if oid and not registry[key]["oid"]:
            registry[key]["oid"] = oid
        return key

    for i, src in enumerate(people_src):
        mine: dict[str, dict[tuple, dict]] = {"p": {}, "o": {}, "g": {}, "a": {}}

        def add(cls: str, label: str, name: str, oid: str, st: int, f: str, l: str, fl: int) -> None:
            key = resolve(cls, label, name, oid)
            if key is None:
                return
            tie = {"e": key, "rel": label, "st": st, "f": (f or "")[:7], "l": (l or "")[:7], "fl": fl}
            prev = mine[cls].get(key)
            if prev is None or (_SAT_RANK[label], st) < (_SAT_RANK[prev["rel"]], prev["st"]):
                mine[cls][key] = tie

        for f in src.get("fx", []):
            label = f.get("pr", "")
            cls = "p" if label in ("Lives in", "Lived in", "From") else "o" if label in ("Works at", "Worked at", "Studied at") else "g" if label in ("Member of", "Former member") else ""
            if cls:
                add(cls, label, f.get("on", ""), f.get("oid", ""), STATUS_CODE.get(f.get("st", "active"), 0), f.get("f", ""), f.get("l", ""), flags_of(f))
        if src.get("c") and not any(t["rel"] == "Lives in" for t in mine["p"].values()):      # the card's own city, when no dated fact already carries it
            add("p", "Lives in", src["c"], "", 0, "", "", 0)
        for label, val in (("Works at", src.get("w")), ("Studied at", src.get("s"))):
            if val and not any(registry[t["e"]]["n"].lower() == nice_name(val).lower() for t in mine["o"].values()):
                add("o", label, val, "", 0, "", "", 0)
        for name in people[i].get("int", []):
            add("a", "Enjoys", name, "", 0, "", "", 0)

        # every tie is kept for the thing's own card, for people off the dial too
        for group in mine.values():
            for tie in group.values():
                registry[tie["e"]]["rows"][i] = [SAT_ALL.index(tie["rel"]), tie["st"], tie["f"], tie["l"], tie["fl"]]
        # visits: on the card of a place, never among what is shown around a person
        for f in src.get("fx", []):
            label = f.get("pr", "")
            if label not in ("Visited", "Planning visit to"):
                continue
            key = resolve("p", label, f.get("on", ""), f.get("oid", ""))
            if key is None or key in mine["p"]:
                continue
            row = [SAT_ALL.index(label), STATUS_CODE.get(f.get("st", "active"), 0), (f.get("f") or "")[:7], (f.get("l") or "")[:7], flags_of(f)]
            prev = registry[key]["rows"].get(i)
            if prev is None or (prev[0] == SAT_ALL.index("Planning visit to") and label == "Visited"):
                registry[key]["rows"][i] = row
            elif prev[0] == row[0]:      # the same place under two ids: first and last visit across both
                prev[2] = min(filter(None, (prev[2], row[2])), default="")
                prev[3] = max(prev[3], row[3])

        if not on_dial[i]:
            ties.append(None)
            continue
        for group in mine.values():
            for tie in group.values():
                current = tie["st"] == 0 and tie["rel"] not in _SAT_PAST_REL
                registry[tie["e"]]["now" if current else "then"].add(i)
        ties.append(mine)

    # your own ties to places, so a place you alone went to still has a card
    if ego:
        me_rank = {"Lives in": 0, "Lived in": 1, "From": 2, "Planning visit to": 3, "Visited": 4}
        mine_rows = [(f.get("pr", ""), f.get("on", ""), f.get("oid", ""), f.get("st", "active"), f.get("f", ""), f.get("l", ""), flags_of(f)) for f in ego.get("fx", [])]
        mine_rows += [("Lives in" if h.get("st") == "active" else "Lived in", h.get("n", ""), h.get("id", ""), h.get("st", "active"), h.get("f", ""), h.get("l", ""), flags_of(h))
                      for h in ego.get("homes", [])]
        for label, name, oid, st, f, l, fl in mine_rows:
            if label not in me_rank:
                continue
            key = resolve("p", label, name, oid)
            if key is None:
                continue
            prev = registry[key]["me"]
            if prev is None or me_rank[label] < me_rank[prev[0]]:
                registry[key]["me"] = [label, STATUS_CODE.get(st, 0), (f or "")[:7], (l or "")[:7], fl]

    def reach(tie: dict) -> int:
        ent = registry[tie["e"]]
        return len(ent["now"] | ent["then"])

    nodes: list[list] = []
    node_idx: dict[tuple, int] = {}

    def node_of(key: tuple) -> int:
        if key not in node_idx:
            ent = registry[key]
            node_idx[key] = len(nodes)
            rows = [[i] + row for i, row in sorted(ent["rows"].items())]
            nodes.append([ent["k"], ent["n"], ent["x"], sorted(ent["now"]), sorted(ent["then"] - ent["now"]), rows, ent["me"] or 0, ent["oid"]])
        return node_idx[key]

    for i, mine in enumerate(ties):
        if mine is None:
            continue
        by_recent = lambda t: t["l"] or t["f"] or ""  # noqa: E731
        ranked: dict[str, list] = {}
        for cls in ("p", "o"):
            rows = sorted(mine[cls].values(), key=by_recent, reverse=True)
            ranked[cls] = sorted(rows, key=lambda t: (_SAT_RANK[t["rel"]], t["st"]))[:3]
        ranked["g"] = sorted(mine["g"].values(), key=lambda t: (t["st"], -reach(t), registry[t["e"]]["x"] < 0, registry[t["e"]]["n"]))[:2]
        ranked["a"] = list(mine["a"].values())[:2]

        chosen = [(cls, j) for cls, j in SAT_FILL if j < len(ranked[cls])][:SAT_CAP]
        chosen.sort(key=lambda c: (SAT_ORDER[c[0]], c[1]))
        rows_out = []
        for cls, j in chosen:
            tie = ranked[cls][j]
            rows_out.append([node_of(tie["e"]), SAT_REL.index(tie["rel"]), tie["st"], tie["f"], tie["l"], tie["fl"]])
        if rows_out:
            people[i]["sa"] = rows_out

    # everything else that has a tie or a tie of yours: a card of its own, though never shown around anyone.
    # Things with a page in Places already are left to that page.
    for key in sorted((k for k in registry if k[0] != "x" and k not in node_idx), key=lambda k: (registry[k]["k"], registry[k]["n"].lower(), str(k))):
        ent = registry[key]
        if ent["rows"] or ent["me"]:
            node_of(key)

    def locate(cls: str, name: str, oid: str) -> tuple[str, int] | None:
        found = key_of(cls, name, oid)
        if found is None or found[0] not in registry:
            return None
        key = found[0]
        if key[0] == "x":
            return ("x", key[1])
        return ("n", node_idx[key]) if key in node_idx else None

    return nodes, locate


def shape_payload(payload: dict, span: Span, privacy: Privacy, geo: Places, narratives: dict | None = None) -> dict:
    people_src = payload["people"]
    ego = payload["ego"]
    contexts = payload["contexts"]
    threads: dict[str, dict[int, int]] = payload.get("threads", {})
    nm = span.nm
    name_idx: dict[str, int] = {}
    for i, p in enumerate(people_src):
        name_idx.setdefault(p["n"].lower(), i)
    id_idx = {p["id"]: i for i, p in enumerate(people_src)}

    # ---- places, schools, workplaces, interests
    kind_code = {"place": 0, "org": 1, "group": 2}
    ctx_sorted = sorted(contexts.values(), key=lambda c: (kind_code.get(c["k"], 3), -int(c.get("total_people") or 0), c["n"], c["id"]))
    ctx_idx = {c["id"]: i for i, c in enumerate(ctx_sorted)}

    # the months each person is on record: the months something was written about them (a month's presence never comes from a retired episode)
    presence: list[set[int]] = [set(threads.get(p["id"], ())) for p in people_src]

    # ---- people
    people = []
    fact_src: list[list[tuple[list, str, str]]] = []      # each fact as shown, with the name and id it came from, to lead it to its card
    for i, p in enumerate(people_src):
        months = presence[i]
        fm = min(months) if months else -1
        if fm < 0:
            cand = [span.index(f.get("f", "")) for f in p.get("fx", []) if f.get("pr") in ("Friend", "Family", "Coworker")]
            cand = [c for c in cand if c >= 0]
            if cand:
                fm = min(cand)
            elif p.get("ey") and span.year_of(0) <= int(p["ey"]) <= span.year_of(nm - 1):
                fm = max(0, min(nm - 1, (int(p["ey"]) - span.y0) * 12 + (7 - span.m0)))      # the middle of the year it was first noted
        role = {"friend": 0, "family": 1}.get(p["r"], 2)
        if role == 1:
            role_label = FAMILY_LABEL.get(p.get("fq") or "", "Family")
        elif role == 0:
            role_label = "Close friend" if p["cb"] >= CLOSE_FRIEND else "Friend"
        else:
            role_label = "Acquaintance"

        segs = _person_bio_segments(p.get("bio") or "", p.get("lbio") or "")
        notes = [[s[1], s[2]] for s in segs if s[0] == "o" and s[1] != "Birthday"]
        has_lat = bool(p.get("lat"))
        story = [s for s in segs if s[0] != "o" and not (s[0] == "y" and has_lat)]
        note_labels = {n[0] for n in notes}
        if "Allergies" not in note_labels and p.get("alg"):
            notes.append(["Allergies", "; ".join(a["t"] for a in p["alg"] if a.get("t"))])
        if "Diet" not in note_labels and p.get("dt"):
            notes.append(["Diet", "; ".join(d["t"] for d in p["dt"] if d.get("t"))])

        facts = []
        src_rows: list[tuple[list, str, str]] = []
        fact_src.append(src_rows)
        for f in p.get("fx", []):
            label = f.get("pr", "")
            if label in ("Enjoys", "Enjoyed"):
                continue
            if label == "Past partner" or (label == "Partner" and f.get("q") == "broken_up"):
                continue
            cat = FACT_CAT.get(label)
            if cat is None:
                continue
            if label == "Partner":
                label = PARTNER_LABEL.get(f.get("q") or "", "Partner")
            facts.append([cat, label, f.get("on", ""), STATUS_CODE.get(f.get("st", "active"), 0), f.get("f", ""), f.get("l", ""), flags_of(f),
                          ctx_idx.get(f.get("oid", ""), -1), id_idx.get(f.get("oid", ""), -1)])
            src_rows.append((facts[-1], f.get("on", ""), f.get("oid", "")))
        chars = threads.get(p["id"], {})
        rec = {
            "n": p["n"], "r": role, "q": role_label, "cb": int(round(p["cb"] * 100)),
            "fm": fm, "pm": mask_hex(months, nm) if months else "",
            # how much was on record each month, one digit a month (0 none .. 9 most), the first month of the dial first
            "pv": "".join(str(max(1, month_level(chars.get(m, 0))) if m in months else 0) for m in range(nm)) if months else "",
            "b": story,
        }
        optional = {
            "c": p.get("c"), "w": p.get("w"), "s": p.get("s"), "pt": p.get("pt"), "pts": p.get("pts") if p.get("pt") else "",
            "bd": clean_birthday(p.get("bd", "")), "ms": [[m.get("d", ""), m.get("t", "")] for m in p.get("ms", []) if m.get("t")],
            "fh": [[c.get("d", ""), c.get("t", ""), c.get("s", "")] for c in p.get("fh", []) if c.get("s")],
            "fu": p.get("fu"),
            "lat": p.get("lat"), "lym": p.get("lym"), "int": p.get("int"), "nt": notes,
            "fx": facts,
            "rs": [[r.get("p", ""), r.get("s", "")] for r in p.get("rs", []) if r.get("s")],
        }
        for key, val in optional.items():
            if val:
                rec[key] = val
        if p.get("ci", -1) >= 0:
            rec["ci"] = p["ci"]
        people.append(rec)

    # mutual connections, with a plain-language reason
    for i, p in enumerate(people_src):
        nb = []
        for x in p.get("nb", []):
            j = x.get("i", -1)
            if not (0 <= j < len(people_src)) or j == i:
                continue
            other = people_src[j]
            rs = x.get("rs") or ""
            parts: list[str] = []
            if rs in ("Friends", "Family", "Coworkers"):
                parts.append(rs)
            elif rs == "Partners":
                a_pt, b_pt = (p.get("pt") or "").lower(), (other.get("pt") or "").lower()
                together = (a_pt and other["n"].lower().startswith(a_pt)) or (b_pt and p["n"].lower().startswith(b_pt))
                parts.append("Partners" if together else "Close")
            elif rs:
                parts.append(fmt_shared(rs))
            for extra in (x.get("sg") or [])[:1] + (x.get("so") or [])[:1]:
                extra = fmt_shared(extra)
                if extra and extra not in parts and len(parts) < 3:
                    parts.append(extra)
            nb.append([j, round(float(x.get("w") or 0), 1), " · ".join(parts)])
        if nb:
            people[i]["nb"] = nb

    layout_dial(people, nm)

    # ---- circles
    circles = []
    for c in payload["circles"]:
        if "member_ids" in c:
            members = list(dict.fromkeys(k for k in c["member_ids"] if isinstance(k, int) and 0 <= k < len(people_src)))
        else:
            members = []
            for name in c.get("members", []):
                k = name_idx.get(name.lower())
                if k is not None and k not in members:
                    members.append(k)
        bridges = []
        for b in c.get("bridges", []):
            k = b.get("i") if isinstance(b.get("i"), int) else name_idx.get((b.get("name") or "").lower())
            if k is not None and 0 <= k < len(people_src) and isinstance(b.get("to_id"), int):
                bridges.append([k, b["to_id"]])
        circles.append({"n": c["label"], "m": members, "br": bridges, "tg": list(c.get("tags", []))})

    # ---- places and other contexts
    labels: list[str] = []
    label_idx: dict[str, int] = {}
    places = []
    for c in ctx_sorted:
        mine = None
        rows = []
        unnamed = 0
        for x in c.get("people", []):
            lab = x.get("pr", "")
            if lab not in label_idx:
                label_idx[lab] = len(labels)
                labels.append(lab)
            row = [STATUS_CODE.get(x.get("st", "active"), 0), x.get("f", ""), x.get("l", ""), flags_of(x)]
            if x.get("ego"):
                mine = [lab] + row
                continue
            who = x["pi"] if isinstance(x.get("pi"), int) and x["pi"] >= 0 else x.get("n", "")
            if has_long_digits(who, audience=privacy.audience):      # a number where a name should be: not shown, and not counted
                unnamed += 1
                continue
            rows.append([who, label_idx[lab]] + row)
        rec = {"n": c["n"], "k": kind_code.get(c["k"], 2), "et": c.get("et", ""), "bio": c.get("bio", ""),
               "tp": max(0, int(c.get("total_people") or 0) - unnamed), "ar": int(c.get("active_res") or 0), "pp": rows}
        if c.get("gr"):
            rec["gr"] = c["gr"]
        if mine:
            rec["me"] = mine
        if c.get("ch"):
            rec["ch"] = c["ch"]
        if c.get("mp") in ctx_idx:
            rec["mp"] = ctx_idx[c["mp"]]
        places.append(rec)

    # ---- what surrounds each person on the dial, and a card for each of those things
    sat_nodes, locate = build_satellites(
        people_src, people, places, ctx_idx, privacy, geo, ego,
        distinct_ctx_ids=bool(payload.get("strict_privacy")),
    )
    # a fact about a place, a school, a workplace or a group leads to that thing's card
    fact_cls = {0: "p", 1: "o", 2: "g"}
    for rows in fact_src:
        for row, name, oid in rows:
            cls = fact_cls.get(row[0])
            hit = locate(cls, name, oid) if cls else None
            if hit is None:
                continue
            if hit[0] == "x":
                if row[7] < 0:
                    row[7] = hit[1]
            elif row[7] < 0:
                row.append(hit[1])
    # what the record says about each thing that has no page in Places: its description, and for a place how coarse it is and the metro it
    # sits in. Descriptions pass the scrubber and the release gate, sentence by sentence.
    notes = payload.get("notes") or {}
    for node in sat_nodes:
        oid = node.pop()
        bio, grain, part = "", "", ""
        if node[2] < 0 and oid:
            bio = clean_description(notes.get(oid, ""), privacy)
            if node[0] == SAT_PLACE:
                geo_row = geo.geo.get(oid) or {}
                grain = safe_str(geo_row.get("granularity")).lower()
                grain = grain if grain in _COARSE_GRAINS else ""
                metro = nice_name(safe_str(geo_row.get("metro_name")))
                if metro and norm_key(metro) != norm_key(node[1]) and geo.city_level(metro):
                    part = metro
        node.extend([bio, grain, part])

    # ---- you
    ego_segs = parse_bio(ego.get("lbio") or "")
    for rec, src in zip(people, people_src):
        src["_fm"] = rec["fm"]
    chapters = derive_chapters(ego_segs, ego.get("homes", []), people_src, span)
    yearly = {str(y["p"])[:4]: y["s"] for y in ego.get("ys", []) if y.get("s") and str(y["p"])[:4].isdigit()}
    headlines = {yr: safe_headline((ego.get("yh") or {}).get(yr, ""), text) for yr, text in yearly.items()}
    achievements = []
    for m in ego.get("ms", []):
        if m.get("k") == "Chapter" or not m.get("sn"):
            continue
        title = sentence_case((m.get("t") or "").split(" / ")[-1])
        achievements.append([m.get("p", ""), title, m["sn"]])
    visited = sorted((f for f in ego.get("fx", []) if f.get("pr") == "Visited"), key=lambda f: -int(f.get("c") or 0))[:16]

    def node_ref(f: dict) -> int:
        hit = locate("p", f.get("on", ""), f.get("oid", ""))
        return hit[1] if hit and hit[0] == "n" else -1

    me = {
        "n": ego["n"], "c": ego.get("c", ""), "b": ego_segs, "ch": chapters,
        "ys": yearly, "yh": {k: v for k, v in headlines.items() if v},
        # the full narrative of every month and every year: [opening line, the rest]
        "mo": (narratives or {}).get("mo", [["", ""]] * nm), "yf": (narratives or {}).get("yf", {}),
        "ms": achievements,
        "vis": [[f["on"], ctx_idx.get(f.get("oid", ""), -1), f.get("f", ""), f.get("l", ""), node_ref(f)] for f in visited],
        "home": [[f["on"], ctx_idx.get(f.get("oid", ""), -1), f.get("f", ""), flags_of(f)]
                 for f in ego.get("fx", []) if f.get("pr") == "Lives in" and f.get("st") == "active"][:1],
    }
    stats = payload["stats"]
    return {
        "st": {
            "span": stats.get("span", span.span_label), "asof": stats.get("as_of", span.label(nm - 1)), "nm": nm, "gap": GAP_DEG, "y0": span.y0, "m0": span.m0,
            **({_LEGACY_FOLLOWUP_STAT: 1} if stats.get("followup") else {}),
        },
        "me": me, "P": people, "C": circles, "X": places, "XL": labels, "N": sat_nodes, "NR": SAT_ALL,
    }


# ----------------------------------------------------------------------------- release gate
class DialData(dict):
    """The data the page carries (a plain dict when it is written out), plus what `audit` needs and the page never holds."""
    audience: str | None = None
    ex_terms: tuple = ()             # every scrubbed name, of former partners and of hidden entities
    ex_only_terms: tuple = ()        # former partners' names alone
    ex_short_exact: tuple = ()
    hidden_names: frozenset = frozenset()
    hidden_short_exact: tuple = ()
    hidden_person_terms: tuple = ()
    hidden_person_short_exact: tuple = ()
    hidden_other_terms: tuple = ()
    hidden_other_short_exact: tuple = ()
    residence_terms: tuple = ()
    residence_short_exact: tuple = ()
    term_guards: dict | None = None
    person_guards: dict | None = None
    other_guards: dict | None = None


class AuditError(RuntimeError):
    """The data still leaks something; nothing is written. `.hits` says which checks failed, as counts only."""

    def __init__(self, hits: dict[str, int]):
        super().__init__("release gate refused the build: " + " ".join(f"{k}={v}" for k, v in hits.items()))
        self.hits = hits


def audit(data: dict, ex_terms: object = None, hidden: object = None) -> dict[str, int]:
    """The release gate. For `owner_private` the contact/address/digit/place counts are not gates (the owner's own data is shown as it is);
    hidden entities, shape, index and html counts still are."""
    hits = _audit_hits(data, ex_terms, hidden)
    eff = getattr(data, "audience", None) or current_audience()
    if eff == AUDIENCE_OWNER_PRIVATE:
        for key in ("phone", "email", "address", "digits", "sat_place"):
            hits[key] = 0
    return hits


def _audit_hits(data: dict, ex_terms: object = None, hidden: object = None) -> dict[str, int]:
    """Count what must be zero in what ships; every value 0 means clean.

    * leaks: `ex` (a hidden entity or a former partner named anywhere, by full name or by a name that cannot be mistaken), `phone`, `email`,
      `address`, `hidden` (a string that is exactly a hidden name), `parens` (an unbalanced parenthesis), `digits` (a run of seven or more digits
      in a name or a line of prose), `sat_place` (a place around a person, or the metro a card names, that is not a city or coarser);
    * shape: `levels` (a person's presence mask and bars disagree, or the bars are not `nm` long), `index` (a month, year, chapter or
      cross-reference outside what the data holds) and `card_ref` (a card's tie that points at no person or no known relation, a fact that
      leads to a card that is not there);
    * `html` (a string that holds a script tag, an HTML comment or a javascript: URL). The page escapes every string and the embedding
      cannot end a script, so this one only reports; `render_dial_html` does not refuse on it.
    `ex_terms`/`hidden` default to what `build_dial_data` attached to its result."""
    terms = tuple(ex_terms) if ex_terms is not None else tuple(getattr(data, "ex_terms", ()))
    hidden_names = frozenset(hidden) if hidden is not None else frozenset(getattr(data, "hidden_names", ()))
    short_exact = tuple(getattr(data, "hidden_short_exact", ()))
    data_guards = getattr(data, "term_guards", None)
    data_terms = tuple(getattr(data, "ex_terms", ()))
    use_split_guards = ex_terms is None and getattr(data, "person_guards", None) is not None
    if use_split_guards:
        p_guards = getattr(data, "person_guards", None)
        o_guards = getattr(data, "other_guards", None)
        ex_rx = _name_regex(getattr(data, "ex_only_terms", ()), guards=p_guards)
        ex_short_rx = _short_exact_regex(getattr(data, "ex_short_exact", ()), guards=p_guards)
        hid_person_rx = _name_regex(getattr(data, "hidden_person_terms", ()), guards=p_guards)
        hid_person_short_rx = _short_exact_regex(getattr(data, "hidden_person_short_exact", ()), guards=p_guards)
        hid_other_rx = _name_regex(getattr(data, "hidden_other_terms", ()), guards=o_guards)
        hid_other_short_rx = _short_exact_regex(getattr(data, "hidden_other_short_exact", ()), guards=o_guards)
        rx = None
        short_rx = None
    else:
        ex_guards = data_guards if (ex_terms is None or tuple(terms) == data_terms) else None
        rx = _name_regex(terms, guards=ex_guards)
        short_rx = _short_exact_regex(short_exact, guards=data_guards)
        ex_rx = ex_short_rx = hid_person_rx = hid_person_short_rx = hid_other_rx = hid_other_short_rx = None
    res_rx = _residence_regex(getattr(data, "residence_terms", ()), guards=getattr(data, "person_guards", None))
    res_short_rx = _short_exact_regex(getattr(data, "residence_short_exact", ()), guards=getattr(data, "person_guards", None))
    hits = {"ex": 0, "phone": 0, "email": 0, "address": 0, "parens": 0, "digits": 0, "hidden": 0, "sat_place": 0, "levels": 0, "index": 0, "card_ref": 0, "html": 0}
    st = data.get("st", {})
    nm, y0, m0 = int(st.get("nm", 0) or 0), int(st.get("y0", 0) or 0), int(st.get("m0", 0) or 0)
    if nm < MIN_MONTHS or nm > MAX_MONTHS or not 1 <= m0 <= 12 or y0 < 1:
        hits["index"] += 1
        return hits
    span = Span(y0, m0, nm)
    me, P, C, X, N = data.get("me", {}), data.get("P", []), data.get("C", []), data.get("X", []), data.get("N", [])
    hexlen = (nm + 3) // 4

    mo = me.get("mo", [])
    if len(mo) != nm or any(not isinstance(x, list) or len(x) != 2 for x in mo):
        hits["index"] += 1
    year_keys = {str(y) for y in span.years}
    hits["index"] += sum(1 for key in list(me.get("yf", {})) + list(me.get("ys", {})) + list(me.get("yh", {})) if key not in year_keys)
    hits["index"] += sum(1 for c in me.get("ch", []) if not (0 <= c[1] <= c[2] < nm))
    for person in P:
        pv, pm = person.get("pv", ""), person.get("pm", "")
        if bool(pv) != bool(pm) or (pv and (len(pv) != nm or not pv.isdigit() or len(pm) != hexlen or not re.fullmatch(r"[0-9a-f]+", pm)
                                            or mask_hex({m for m in range(nm) if pv[m] != "0"}, nm) != pm)):
            hits["levels"] += 1
        if not -1 <= person.get("fm", -1) < nm:
            hits["index"] += 1
        hits["index"] += sum(1 for n in person.get("nb", []) if not 0 <= n[0] < len(P))
        hits["index"] += sum(1 for f in person.get("fx", []) if f[7] >= len(X) or f[8] >= len(P))
        hits["card_ref"] += sum(1 for f in person.get("fx", []) if len(f) > 9 and not 0 <= f[9] < len(N))
        hits["index"] += sum(1 for r in person.get("sa", []) if not 0 <= r[0] < len(N))
        if "ci" in person and not 0 <= person["ci"] < len(C):
            hits["index"] += 1
    for node in N:
        if node[0] == SAT_PLACE and not city_level(node[1]):
            hits["sat_place"] += 1
        if node[0] == SAT_PLACE and len(node) > 9 and node[9] and not city_level(node[9]):
            hits["sat_place"] += 1
        if not (0 <= node[0] <= 4 and -1 <= node[2] < len(X) and all(0 <= i < len(P) for i in list(node[3]) + list(node[4]))):
            hits["index"] += 1
        # every tie on a card points at a real person and a known relation, and a node never claims a page it lacks
        if len(node) != 10:
            hits["card_ref"] += 1
            continue
        hits["card_ref"] += sum(1 for r in node[5] if not (0 <= r[0] < len(P) and 0 <= r[1] < len(SAT_ALL) and r[2] in (0, 1, 2)))
    for c in C:
        hits["index"] += sum(1 for i in c.get("m", []) if not 0 <= i < len(P))
        hits["index"] += sum(1 for b in c.get("br", []) if not (0 <= b[0] < len(P) and 0 <= b[1] < len(C)))
    for x in X:
        if "mp" in x and not 0 <= x["mp"] < len(X):
            hits["index"] += 1
        hits["index"] += sum(1 for r in x.get("pp", []) if isinstance(r[0], int) and not 0 <= r[0] < len(P))

    def walk(obj: object, key: str = "") -> None:
        if isinstance(obj, str):
            if not obj or key in ("pm", "pv"):
                return
            s_nfc = unicodedata.normalize("NFC", obj)
            if use_split_guards:
                if (ex_rx is not None and ex_rx.search(s_nfc)) or (ex_short_rx is not None and ex_short_rx.search(s_nfc)):
                    hits["ex"] += 1
                if (
                    norm_key(s_nfc) in hidden_names
                    or any(r is not None and r.search(s_nfc) for r in (hid_person_rx, hid_person_short_rx, hid_other_rx, hid_other_short_rx))
                ):
                    hits["hidden"] += 1
            else:
                if rx is not None and rx.search(s_nfc):
                    hits["ex"] += 1
                if norm_key(s_nfc) in hidden_names or (short_rx is not None and short_rx.search(s_nfc)):
                    hits["hidden"] += 1
            hits["phone"] += len(PHONE_EMBED_RE.findall(obj))
            hits["digits"] += len(_LONG_DIGITS_RE.findall(obj))
            hits["email"] += len(EMAIL_EMBED_RE.findall(obj))
            hits["address"] += (
                len(BROKEN_ADDR_RE.findall(obj))
                + len(STREET_ADDRESS_SCRUB_RE.findall(obj))
                + (1 if (res_rx is not None and res_rx.search(s_nfc)) or (res_short_rx is not None and res_short_rx.search(s_nfc)) else 0)
            )
            if has_malformed_parens(obj):
                hits["parens"] += 1
            if HAZARD_RE.search(obj):
                hits["html"] += 1
        elif isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, k)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                walk(v, key)

    walk(data)
    return hits


# ----------------------------------------------------------------------------- public API
DEFAULT_TITLE = "Your history as a dial"


@accepts_audience
def build_dial_data(db_path: str | os.PathLike, *, text_counts: dict[str, int] | None = None, strict_privacy: bool = False, max_people: int | None = None) -> dict:
    """Read a Schema v2 database (read-only) and return the data the page carries: the dial's span (`st`), people (`P`), circles
    (`C`), places (`X`), what surrounds each person (`N`) and the owner's own pages (`me`). Every name, number and line of prose has been through
    the scrubber. The result also holds (as attributes, never written out) what `audit` needs. Optional `text_counts` maps YYYY-MM to exact
    counts of mapped texts in this build; missing months remain unknown. Callers may supply zero only when they know it is exact."""
    db = _connect(db_path, strict_privacy=strict_privacy)
    try:
        span = derive_span(db)
        payload, privacy, places = build_payload(db, span, max_people=max_people)
        narratives = build_narratives(db, privacy, span)
        shaped = shape_payload(payload, span, privacy, places, narratives)
    finally:
        db.conn.close()
    data = DialData(shaped)
    if text_counts is not None:
        if any(not isinstance(k, str) or not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", k)
               or isinstance(v, bool) or not isinstance(v, int) or v < 0 for k, v in text_counts.items()):
            raise ValueError("invalid monthly text counts")
        data["st"]["text_counts"] = [text_counts.get(f"{year:04d}-{month:02d}")
                                       for year, month in (span.year_month(i) for i in range(span.nm))]
    data.audience = privacy.audience
    data.ex_terms = tuple(privacy.all_terms)
    data.ex_only_terms = tuple(privacy.ex_terms)
    data.ex_short_exact = tuple(privacy.ex_short_exact)
    data.hidden_names = frozenset(privacy.hidden_names)
    data.hidden_short_exact = tuple(privacy.hidden_short_exact)
    data.hidden_person_terms = tuple(privacy.hidden_person_terms)
    data.hidden_person_short_exact = tuple(privacy.hidden_person_short_exact)
    data.hidden_other_terms = tuple(privacy.hidden_other_terms)
    data.hidden_other_short_exact = tuple(privacy.hidden_other_short_exact)
    data.residence_terms = tuple(privacy.residence_terms)
    data.residence_short_exact = tuple(privacy.residence_short_exact)
    data.term_guards = dict(privacy.term_guards)
    data.person_guards = dict(privacy.person_guards)
    data.other_guards = dict(privacy.other_guards)
    return data


@accepts_audience
def render_dial_html(db_path: str | os.PathLike, *, title: str | None = None, strict_privacy: bool = False) -> tuple[str, dict]:
    """(the page as text, the data inside it). Raises `AuditError` when the data still leaks."""
    data = build_dial_data(db_path, strict_privacy=strict_privacy)
    hits = audit(data)
    bad = {k: v for k, v in hits.items() if v and k != "html"}
    if bad:
        raise AuditError(bad)
    return UI.build_page(data, title or DEFAULT_TITLE), data


def _write_private(path: pathlib.Path, text: str) -> None:
    """Write `text` to `path` readable by its owner only, and never visible half-written: a new 0600 file in the same folder, then a rename.
    Folders made on the way are 0700. The umask is process-wide while this runs."""
    old_umask = os.umask(0o077)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    finally:
        os.umask(old_umask)


@accepts_audience
def write_dial_html(db_path: str | os.PathLike, out_path: str | os.PathLike, *, title: str | None = None, strict_privacy: bool = False) -> dict:
    """Build the page and write it to `out_path` (0600). Returns the output path, counts and the audit result: no name and no line of
    prose from the data."""
    page, data = render_dial_html(db_path, title=title, strict_privacy=strict_privacy)
    out = pathlib.Path(out_path).expanduser()
    _write_private(out, page)
    st = data["st"]
    kinds = collections.Counter(node[0] for node in data["N"])
    nodes = data["N"]
    shown_around = {t[0] for p in data["P"] for t in p.get("sa", [])}
    cards = {      # every thing that has a card of its own, as counts
        "things": len(nodes), "shown_around_someone": len(shown_around), "card_only": len(nodes) - len(shown_around),
        "with_place_page": sum(1 for n in nodes if n[2] >= 0), "ties": sum(len(n[5]) for n in nodes),
        "visits_among_ties": sum(1 for n in nodes for r in n[5] if r[1] >= len(SAT_REL)), "with_your_own_tie": sum(1 for n in nodes if n[6]),
        "with_description": sum(1 for n in nodes if n[7]),
        "facts_leading_to_a_card": sum(1 for p in data["P"] for f in p.get("fx", []) if f[7] >= 0 or len(f) > 9),
    }
    return {
        "out": str(out), "bytes": len(page.encode("utf-8")), "months": st["nm"], "y0": st["y0"], "m0": st["m0"],
        "people": len(data["P"]), "on_dial": sum(1 for p in data["P"] if "x" in p), "circles": len(data["C"]),
        "places": len(data["X"]), "chapters": len(data["me"]["ch"]), "shared_nodes": len(data["N"]), "satellite_kinds": [kinds.get(k, 0) for k in range(5)], "cards": cards,
        "months_with_narrative": sum(1 for m in data["me"]["mo"] if m[0] or m[1]), "years_with_narrative": len(data["me"]["yf"]),
        "audit": audit(data),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m dial_pkg.dial_explorer", allow_abbrev=False,
                                description="Write the private, offline 'Decade as a Dial' page for a Schema v2 graph.db (0600).")
    p.add_argument("--db", required=True, help="a Schema v2 SQLite database (opened read-only)")
    p.add_argument("--out", required=True, help="the HTML file to write")
    p.add_argument("--title", default=None, help=f"the page title (default: {DEFAULT_TITLE!r})")
    p.add_argument("--audience", choices=(AUDIENCE_OWNER_PRIVATE, AUDIENCE_SHARED_RESTRICTED), default=AUDIENCE_SHARED_RESTRICTED,
                   help="owner_private keeps the owner's own data intact; shared_restricted (default) is fail-closed")
    a = p.parse_args(argv)
    try:
        info = write_dial_html(a.db, a.out, title=a.title, audience=a.audience)
    except AuditError as exc:
        sys.stderr.write(f"dial_explorer: {exc}\n")
        return 1
    except (OSError, sqlite3.DatabaseError) as exc:
        sys.stderr.write(f"dial_explorer: {exc}\n")
        return 2
    print(json.dumps(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
