"""For tests: what in an HTML page would make a browser load something from the network by itself (not a link a person clicks).

`network_loads(text, scripts=True)` lists the problems found:
  - an element that loads a resource: <script src>, <link> of any kind, <iframe>/<frame>/<embed>/<object>/<img>/<audio>/<video>/<source>/
    <track>/<input type=image> with a src, data, srcset or poster (a data: URL is local and allowed), <base href>
  - any attribute whose value is a URL with a scheme and host or protocol-relative ("http://", "//host")
  - <meta http-equiv="refresh"> with a URL
  - CSS in a <style> element or a style attribute that loads (url(...), @import, image-set(...))
  - with `scripts`, script text that names a way to load (fetch, XMLHttpRequest, WebSocket, EventSource, sendBeacon, import(), a worker,
    new Image) or to leave the page (window.open, setting location) or holds "://" at all: a page's own code must hold none; leave it off for a page whose data may hold such words
It also counts the <script> elements, so a test can tell that data in a page did not end a script early."""
from __future__ import annotations

import html.parser
import re

URL_ATTRS = {"src", "href", "srcset", "action", "formaction", "poster", "data", "background", "ping", "manifest", "codebase", "cite", "longdesc",
             "xlink:href", "lowsrc", "dynsrc", "icon", "archive", "profile", "usemap", "imagesrcset"}
LOADERS = {"iframe", "frame", "embed", "object", "img", "audio", "video", "source", "track", "image"}
NETWORK = re.compile(r"^\s*(?:[a-z][a-z0-9+.\-]*:)?//", re.I)
CSS_LOAD = re.compile(r"url\s*\(|@import|image-set\s*\(", re.I)
SCRIPT_LOAD = re.compile(r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|SharedWorker|Worker)\b|\bimport\s*\(|new\s+Image\b|://"
                         r"|\bwindow\.open\s*\(|\blocation(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\(")
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

DIAL_MARKER = "\n<script>window.__DIAL_DATA__="
DIAL_MARKER_SCAN_LIMIT = 1 << 20


class _Scan(html.parser.HTMLParser):
    def __init__(self, scripts: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts, self.problems, self.open, self.script_count = scripts, [], [], 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag not in VOID:
            self.open.append(tag)
        if tag == "script":
            self.script_count += 1
            if "src" in attr_map:
                self.problems.append("script src")
        if tag == "link":
            self.problems.append("link element")
        if tag == "base" and attr_map.get("href"):
            self.problems.append("base href")
        if tag in LOADERS or (tag == "input" and attr_map.get("type", "").lower() == "image"):
            for name in ("src", "data", "srcset", "poster"):
                if attr_map.get(name) and not attr_map[name].strip().lower().startswith("data:"):
                    self.problems.append(f"{tag} {name}")
        for name, value in attr_map.items():
            if name in URL_ATTRS and NETWORK.match(value):
                self.problems.append(f"{tag} {name} network url")
            if name == "style" and CSS_LOAD.search(value):
                self.problems.append(f"{tag} style loads")
        if tag == "meta" and attr_map.get("http-equiv", "").lower() == "refresh" and "url" in attr_map.get("content", "").lower():
            self.problems.append("meta refresh")

    def handle_endtag(self, tag: str) -> None:
        if self.open and self.open[-1] == tag:
            self.open.pop()

    def handle_data(self, data: str) -> None:
        where = self.open[-1] if self.open else ""
        if where == "style" and CSS_LOAD.search(data):
            self.problems.append("style loads")
        if where == "script" and self.scripts and SCRIPT_LOAD.search(data):
            self.problems.append("script loads: " + SCRIPT_LOAD.search(data)[0])


def network_loads(text: str, scripts: bool = True) -> list[str]:
    scan = _Scan(scripts)
    scan.feed(text)
    scan.close()
    return scan.problems


def script_count(text: str) -> int:
    scan = _Scan(False)
    scan.feed(text)
    scan.close()
    return scan.script_count


def dial_marker() -> tuple[str, int]:
    """(marker, scan_limit): an embedding viewer takes a page for a Dial page when `marker` occurs within its first `scan_limit` bytes."""
    return DIAL_MARKER, DIAL_MARKER_SCAN_LIMIT
