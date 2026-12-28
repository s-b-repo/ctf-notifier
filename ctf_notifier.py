#!/usr/bin/env python3
"""
CTF Notifier — a system-tray app that notifies you about CTF competitions with
rewards (prizes / vouchers / cert bundles), plus page-watchers for events that
aren't on CTFtime (OffSec's The Gauntlet, OffSec giveaways).

Data sources (polled on an interval; "realtime" within the poll window):
  - CTFtime JSON API  https://ctftime.org/api/v1/events/   (official, exposes a
    per-event `prizes` field — this is the reward feed)
  - CTFtime RSS       https://ctftime.org/event/list/upcoming/rss/  (browser
    fallback with structured dates when the JSON API is unavailable)
  - RSS/Atom news feeds  writeups and CTF posts from CTFtime, OffSec, HTB,
    Huntress and Snyk — shown in the GUI's Community tab
  - Web watchers       arbitrary pages, notify when a trigger keyword newly
    appears (OffSec Gauntlet / giveaways / vendor CTF pages)

It runs in the system tray with a live list of upcoming reward CTFs, a
"Check now" action, and quick links. If the tray backend is unavailable it
degrades to a headless notifier loop (notifications still fire).

Run:
    python3 ctf_notifier.py                 # tray (or headless fallback)
    python3 ctf_notifier.py --gui           # open the CTF browser window
    python3 ctf_notifier.py --headless      # force no tray
    python3 ctf_notifier.py --once          # one poll then exit (for cron/testing)
    python3 ctf_notifier.py --test-notify    # fire a test desktop notification
    python3 ctf_notifier.py --clear-notifications  # dismiss current popups
"""

from __future__ import annotations

import argparse
import html
import json
import logging
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------
CONFIG = {
    # How often to poll the sources, in minutes (floored at 10 to be kind to CTFtime).
    "poll_interval_min": 30,
    # How often the GUI refreshes while it is open, in minutes.
    "gui_refresh_min": 10,
    # How far ahead to look for upcoming events.
    "lookahead_days": 120,
    # How far back to look for events that started earlier but are still
    # running (long CTFs). Needed because the CTFtime API filters on start date.
    "active_lookback_days": 30,
    # Never fire more than this many individual "new CTF" notifications in one
    # poll; beyond it, a single summary notification is sent instead. Prevents a
    # notification storm when many events appear at once.
    "max_notifications_per_poll": 6,
    # Only surface CTFtime events that have a non-empty `prizes` field
    # (i.e. "with rewards"). Set False to also catch keyword-matching events
    # that have no prizes field.
    "require_prizes": True,
    # Events whose prizes/title mention any of these get a high-priority (critical)
    # notification and a star in the tray menu.
    "highlight_keywords": [
        "oscp", "offsec", "off-sec", "voucher", "certification", "certificate",
        "cert", "exam", "scholarship", "cash", "swag", "$", "€", "£", "usd",
        "btc", "prize pool", "hack the box", "htb", "burp",
    ],
    # Extra pages to watch (not on CTFtime). High-signal trigger words only: the
    # watcher alerts when one of these *newly appears* on the page, so rotating
    # tokens / build hashes in the page never cause false alarms.
    "web_watch": [
        {
            "name": "OffSec — The Gauntlet (free CTF, OSCP-course prizes)",
            "url": "https://www.offsec.com/events/the-gauntlet/",
            "keywords": ["season 4", "season 5", "register", "sign up", "signup",
                         "now open", "enroll", "apply now", "starts on"],
        },
        {
            "name": "OffSec — CTF / giveaways blog",
            "url": "https://www.offsec.com/blog/ctf/",
            "keywords": ["giveaway", "register now", "now open", "enter to win",
                         "sign up", "starts on"],
        },
        {
            "name": "Hack The Box — CTF events",
            "url": "https://ctf.hackthebox.com/",
            "keywords": ["upcoming", "register", "registration", "live now", "join"],
        },
        {
            "name": "TryHackMe — CTF events",
            "url": "https://tryhackme.com/ctf",
            "keywords": ["upcoming", "register", "registration", "live now", "join"],
        },
        {
            "name": "Snyk — Fetch the Flag",
            "url": "https://snyk.io/events/ctf",
            "keywords": ["registration", "register", "starts", "live", "ctf"],
        },
        {
            "name": "Huntress — CTF",
            "url": "https://www.huntress.com/cybersecurity-education/cybersecurity-awareness/capture-the-flag",
            "keywords": ["registration", "register", "sign up", "starts", "live"],
        },
        {
            "name": "Google CTF",
            "url": "https://capturetheflag.withgoogle.com/",
            "keywords": ["registration", "register", "qualifiers", "starts", "competition"],
        },
    ],
    # RSS/Atom feeds shown in the GUI's Community tab. "keywords" filters a
    # general security blog down to CTF-relevant posts; leave it empty to show
    # every item. These are best-effort extras and never block event polling.
    "news_feeds": [
        {
            "name": "CTFtime — latest writeups",
            "source": "CTFtime",
            "url": "https://ctftime.org/writeups/rss/",
            "keywords": [],
            "limit": 15,
        },
        {
            "name": "OffSec — blog",
            "source": "OffSec",
            "url": "https://www.offsec.com/feed/",
            "keywords": ["ctf", "capture the flag", "gauntlet", "giveaway",
                         "competition", "oscp"],
            "limit": 15,
        },
        {
            "name": "Hack The Box — blog",
            "source": "HTB",
            "url": "https://www.hackthebox.com/blog/rss.xml",
            "keywords": ["ctf", "capture the flag", "competition", "challenge"],
            "limit": 15,
        },
        {
            "name": "Huntress — blog",
            "source": "Huntress",
            "url": "https://www.huntress.com/blog/rss.xml",
            "keywords": ["ctf", "capture the flag", "competition", "challenge"],
            "limit": 15,
        },
        {
            "name": "Snyk — blog",
            "source": "Snyk",
            "url": "https://snyk.io/blog/feed/",
            "keywords": ["ctf", "capture the flag", "fetch the flag", "competition"],
            "limit": 15,
        },
    ],
    # Extra CTF feeds / sites shown as browsable bookmarks in the GUI (each gets
    # its own "Source" so you can filter by site). Add your own freely.
    "sites": [
        {"name": "CTFtime — upcoming events", "source": "CTFtime",
         "url": "https://ctftime.org/event/list/upcoming", "note": "full global calendar"},
        {"name": "CTFtime — all events", "source": "CTFtime",
         "url": "https://ctftime.org/event/list/", "note": "upcoming, live and archive"},
        {"name": "CTFtime — latest writeups", "source": "CTFtime",
         "url": "https://ctftime.org/writeups", "note": "solutions & techniques"},
        {"name": "OffSec — The Gauntlet (free CTF, OSCP-course prizes)", "source": "OffSec",
         "url": "https://www.offsec.com/events/the-gauntlet/", "note": "free seasonal CTF, course prizes"},
        {"name": "OffSec — CTF / giveaways blog", "source": "OffSec",
         "url": "https://www.offsec.com/blog/ctf/", "note": "tournaments & giveaways"},
        {"name": "Hack The Box — CTF platform", "source": "HTB",
         "url": "https://ctf.hackthebox.com/", "note": "HTB-hosted CTFs"},
        {"name": "TryHackMe — CTF", "source": "TryHackMe",
         "url": "https://tryhackme.com/ctf", "note": "beginner-friendly live CTFs"},
        {"name": "CyLab Security Academy (picoCTF)", "source": "picoCTF",
         "url": "https://www.cylabacademy.org/", "note": "free practice + picoCTF"},
        {"name": "pwn.college", "source": "pwn.college",
         "url": "https://pwn.college/", "note": "free training dojos"},
        {"name": "OverTheWire", "source": "OverTheWire",
         "url": "https://overthewire.org/wargames/", "note": "classic wargames"},
        {"name": "PortSwigger Web Security Academy", "source": "PortSwigger",
         "url": "https://portswigger.net/web-security", "note": "free web-security labs"},
        {"name": "Snyk — Fetch the Flag", "source": "Snyk",
         "url": "https://snyk.io/events/ctf", "note": "annual CTF with prizes"},
        {"name": "Huntress — CTF", "source": "Huntress",
         "url": "https://www.huntress.com/cybersecurity-education/cybersecurity-awareness/capture-the-flag",
         "note": "October CTF"},
        {"name": "Google CTF", "source": "Google",
         "url": "https://capturetheflag.withgoogle.com/", "note": "Google's annual CTF"},
        {"name": "DEF CON CTF", "source": "DEF CON",
         "url": "https://defcon.org/html/links/dc-ctf.html", "note": "qualifiers & finals"},
        {"name": "CyberDefenders", "source": "CyberDefenders",
         "url": "https://cyberdefenders.org/", "note": "blue-team challenges & CTFs"},
        {"name": "NahamCon", "source": "NahamCon",
         "url": "https://www.nahamcon.com/", "note": "annual conference CTF"},
        {"name": "National Cyber League", "source": "NCL",
         "url": "https://nationalcyberleague.org/", "note": "seasonal student CTF league"},
        {"name": "r/securityCTF", "source": "Reddit",
         "url": "https://www.reddit.com/r/securityCTF/", "note": "announcements & writeups"},
    ],
    "ctftime_api": "https://ctftime.org/api/v1/events/",
    "ctftime_rss": "https://ctftime.org/event/list/upcoming/rss/",
    "user_agent": "ctf-notifier/1.0 (personal CTF reminder; runs locally)",
}

STATE_DIR = Path(os.path.expanduser("~/.local/share/ctf-notifier"))
STATE_FILE = STATE_DIR / "state.json"
LOG_FILE = STATE_DIR / "ctf-notifier.log"

GAUNTLET_URL = "https://www.offsec.com/events/the-gauntlet/"
CTFTIME_LIST_URL = "https://ctftime.org/event/list/upcoming"

# -----------------------------------------------------------------------------
# Shared runtime state
# -----------------------------------------------------------------------------
LATEST_EVENTS: list[dict] = []   # for the tray menu (sorted, soonest first)
STOP = threading.Event()         # set to shut the poll loop down
WAKE = threading.Event()         # set by "Check now" to poll immediately
POLL_LOCK = threading.Lock()     # guards polls, state writes and LATEST_EVENTS
_ACTIVE_ICON = None              # active tray icon, if any (for SIGTERM)
_GUI_PROCS: list[subprocess.Popen] = []
_SENT_NOTIFY_IDS: list[int] = []

log = logging.getLogger("ctf-notifier")


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def setup_logging() -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        handlers.append(RotatingFileHandler(
            LOG_FILE, maxBytes=1_000_000, backupCount=2, encoding="utf-8"))
    except OSError as exc:
        print(f"warning: cannot write log file {LOG_FILE}: {exc}", file=sys.stderr)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )


def load_state() -> dict:
    try:
        with STATE_FILE.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {"seen": {}, "hashes": {}}
    except (json.JSONDecodeError, OSError, UnicodeError) as exc:
        log.warning("state file unreadable (%s); starting fresh", exc)
        return {"seen": {}, "hashes": {}}

    if not isinstance(data, dict):
        log.warning("state file has unexpected type %s; starting fresh",
                    type(data).__name__)
        return {"seen": {}, "hashes": {}}

    # Tolerate older/partially-corrupted state without crashing a poll.
    seen = data.get("seen")
    data["seen"] = ({
        str(key): value for key, value in seen.items() if isinstance(value, dict)
    } if isinstance(seen, dict) else {})
    hashes = data.get("hashes")
    data["hashes"] = hashes if isinstance(hashes, dict) else {}
    watched = data.get("watch_keywords")
    if isinstance(watched, dict):
        data["watch_keywords"] = {
            str(key): [item for item in value if isinstance(item, str)]
            for key, value in watched.items() if isinstance(value, (list, tuple))
        }
    elif watched is not None:
        data["watch_keywords"] = {}
    return data


def save_state(state: dict) -> None:
    tmp = STATE_FILE.with_suffix(".tmp")
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        tmp.replace(STATE_FILE)
    except (OSError, TypeError) as exc:
        log.error("could not save state: %s", exc)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # Normalise everything to UTC so "UTC" labels are always accurate.
    return dt.astimezone(timezone.utc)


def is_safe_url(url: str | None) -> bool:
    if not url:
        return False
    text = str(url).strip()
    if not text:
        return False
    try:
        parsed = urlparse(text)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def normalize_url(value: str | None, fallback: str = "") -> str:
    if value is not None:
        text = str(value).strip()
        if is_safe_url(text):
            return text
    if fallback:
        fb = str(fallback).strip()
        if is_safe_url(fb):
            return fb
    return ""


def safe_open_url(url: str | None) -> bool:
    clean = normalize_url(url)
    if not clean:
        log.warning("refusing to open unsafe or invalid URL: %r", url)
        return False
    return bool(webbrowser.open(clean))


def format_utc(dt: datetime, include_tz: bool = True) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC" if include_tz else "%Y-%m-%d %H:%M")


def as_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def humanize_delta(target: datetime, ref: datetime) -> str:
    secs = (target - ref).total_seconds()
    past = secs < 0
    secs = abs(secs)
    if secs < 60:
        return "just now" if past else "now"
    if secs < 3600:
        out = f"{int(secs // 60)}m"
    elif secs < 86400:
        out = f"{int(secs // 3600)}h"
    else:
        out = f"{int(secs // 86400)}d"
    return f"{out} ago" if past else f"in {out}"


_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style|noscript)\b[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def strip_html(text: str) -> str:
    raw = str(text or "")
    raw = _SCRIPT_STYLE_RE.sub(" ", raw)
    raw = _COMMENT_RE.sub(" ", raw)
    raw = _TAG_RE.sub(" ", raw)
    raw = html.unescape(raw)
    return _WS_RE.sub(" ", raw).strip()


_KEYWORD_RE_CACHE: dict[str, re.Pattern] = {}


def _keyword_pattern(keyword: str) -> re.Pattern:
    """Compile a keyword matcher.

    Word-like keywords use boundaries so "cert" does not match "HKCERT" and
    "exam" does not match "ExamBoot"; a trailing plural "s" is accepted.
    Symbols such as "$" / "€" / "£" still match anywhere.
    """
    pattern = _KEYWORD_RE_CACHE.get(keyword)
    if pattern is None:
        escaped = re.escape(keyword)
        if re.search(r"[A-Za-z0-9]", keyword):
            pattern = re.compile(
                rf"(?<![A-Za-z0-9]){escaped}s?(?![A-Za-z0-9])",
                re.IGNORECASE,
            )
        else:
            pattern = re.compile(escaped, re.IGNORECASE)
        _KEYWORD_RE_CACHE[keyword] = pattern
    return pattern


def has_keyword(text: str, keywords: list[str]) -> bool:
    text = str(text or "")
    for kw in keywords:
        keyword = str(kw).strip()
        if keyword and _keyword_pattern(keyword).search(text):
            return True
    return False


# -----------------------------------------------------------------------------
# RSS / Atom feeds
# -----------------------------------------------------------------------------
def _local_name(tag: str) -> str:
    """Return an XML tag name without its namespace, lower-cased."""
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(node, names) -> str:
    # Accept an ordered tuple/list (checked in priority order) or a set.
    if isinstance(names, (tuple, list)):
        for target in names:
            for child in node:
                if _local_name(child.tag) == target:
                    text = " ".join("".join(child.itertext()).split())
                    if text:
                        return text
        return ""
    for child in node:
        if _local_name(child.tag) in names:
            text = " ".join("".join(child.itertext()).split())
            if text:
                return text
    return ""


def _feed_link(node) -> str:
    fallback = ""
    for child in node:
        if _local_name(child.tag) != "link":
            continue
        href = (child.get("href") or "").strip()
        rel = (child.get("rel") or "alternate").strip().lower()
        text = (child.text or "").strip()
        if href and rel in ("", "alternate"):
            return href
        if text and not fallback:
            fallback = text
    return fallback


def _parse_feed_date(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError, IndexError):
        dt = None
    if dt is None:
        return parse_iso(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_ctftime_rss_date(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    for fmt in ("%Y%m%dT%H%M%S", "%Y%m%dT%H%M%S%z"):
        try:
            dt = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return parse_iso(value)


def _as_bool(value, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    if text in {"true", "1", "yes", "y", "on"}:
        return True
    if text in {"false", "0", "no", "n", "off"}:
        return False
    return default


def _read_limited_bytes(resp, max_bytes: int) -> bytes | None:
    """Read an HTTP response body up to max_bytes, returning None if exceeded."""
    headers = getattr(resp, "headers", None) or {}
    raw_len = headers.get("Content-Length") if hasattr(headers, "get") else None
    if raw_len is not None:
        try:
            if int(raw_len) > max_bytes:
                return None
        except (TypeError, ValueError):
            log.debug("ignoring invalid Content-Length header %r", raw_len)
    if hasattr(resp, "iter_content"):
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    content = getattr(resp, "content", b"")
    if isinstance(content, str):
        content = content.encode("utf-8", errors="replace")
    if len(content) > max_bytes:
        return None
    return content


def _fetch_xml(url: str) -> ET.Element | None:
    try:
        resp = requests.get(
            url,
            headers={
                "User-Agent": CONFIG["user_agent"],
                "Accept": ("application/rss+xml, application/atom+xml, "
                           "application/xml, text/xml;q=0.9, */*;q=0.1"),
            },
            timeout=25,
            stream=True,
        )
    except requests.RequestException as exc:
        log.warning("feed request failed (%s): %s", url, exc)
        return None
    try:
        if resp.status_code != 200:
            log.warning("feed HTTP %s for %s", resp.status_code, url)
            return None
        content = _read_limited_bytes(resp, 3_000_000)
        if content is None:
            log.warning("feed too large (>3MB), skipped: %s", url)
            return None
    finally:
        close = getattr(resp, "close", None)
        if callable(close):
            close()
    try:
        return ET.fromstring(content)
    except ET.ParseError as exc:
        log.warning("feed XML parse failed (%s): %s", url, exc)
        return None


def fetch_feed_items(url: str, limit: int | None = 20) -> list[dict]:
    """Fetch an RSS 2.0 or Atom feed and return normalised items."""
    root = _fetch_xml(url)
    if root is None:
        return []
    items: list[dict] = []
    for node in root.iter():
        if _local_name(node.tag) not in ("item", "entry"):
            continue
        title = strip_html(_child_text(node, ("title",)))
        raw_link = _feed_link(node)
        if not title or not raw_link:
            continue
        link = normalize_url(urljoin(url, raw_link))
        if not link:
            continue
        summary = strip_html(_child_text(
            node, ("description", "summary", "content", "encoded")))
        # CTFtime writeup descriptions are pure boilerplate ("[click on title
        # to read] URL: … Topics: … Rating: … <link>"); strip it, keeping the
        # useful "Topics: …" part. Gated so other feeds are untouched.
        if "[click on title to read]" in summary[:40]:
            summary = re.sub(r"^\[click on title to read\]\s*", "", summary,
                             flags=re.IGNORECASE)
            summary = re.sub(r"^URL:\s*\S+\s*", "", summary)
            summary = re.sub(r"\s*Rating:\s*.*$", "", summary)
            summary = re.sub(r"^https?://\S+$", "", summary.strip()).strip()
        published = _parse_feed_date(
            _child_text(node, ("pubdate", "published", "updated", "date")))
        items.append({
            "title": title,
            "url": link,
            "summary": summary[:400],
            "published": published,
        })
        if limit is not None and len(items) >= limit:
            break
    return items


def fetch_ctftime_rss_events() -> list[dict]:
    """Convert CTFtime's structured RSS feed into event dictionaries.

    The feed includes custom <start_date>, <finish_date>, <url>, <weight>,
    <restrictions> and <onsite> elements, so it is a useful browser fallback
    when the JSON API is unavailable. It has no prizes field.
    """
    url = str(CONFIG.get("ctftime_rss") or "")
    if not url:
        return []
    root = _fetch_xml(url)
    if root is None:
        return []
    events: list[dict] = []
    for node in root.iter():
        if _local_name(node.tag) != "item":
            continue
        title = strip_html(_child_text(node, ("title",)))
        start = _parse_ctftime_rss_date(_child_text(node, ("start_date",)))
        if not title or start is None:
            continue
        finish = _parse_ctftime_rss_date(_child_text(node, ("finish_date",)))
        raw_ctftime_url = _child_text(node, ("ctftime_url",)) or _feed_link(node)
        ctftime_url = (normalize_url(urljoin("https://ctftime.org", raw_ctftime_url))
                       if raw_ctftime_url else "")
        event_url = normalize_url(
            _child_text(node, ("url",)),
            ctftime_url or CTFTIME_LIST_URL,
        )
        event_id = (_child_text(node, ("guid",)) or ctftime_url or event_url or title)
        events.append({
            "id": event_id,
            "title": title,
            "url": event_url,
            "ctftime_url": ctftime_url,
            "start": start.isoformat(),
            "finish": finish.isoformat() if finish else None,
            "format": _child_text(node, ("format_text",)),
            "weight": as_float(_child_text(node, ("weight",))),
            "restrictions": _child_text(node, ("restrictions",)),
            "location": _child_text(node, ("location",)),
            "onsite": _as_bool(_child_text(node, ("onsite",)), False),
            "prizes": "",
            "_rss_fallback": True,
        })
    return events


def fetch_news_feeds() -> list[dict]:
    """Fetch all configured RSS/Atom news feeds, in parallel, as GUI rows."""
    feeds = [
        feed for feed in CONFIG.get("news_feeds", [])
        if isinstance(feed, dict) and feed.get("url")
    ]
    if not feeds:
        return []

    def load_one(feed: dict) -> list[dict]:
        url = str(feed["url"])
        source = str(feed.get("source") or feed.get("name") or "Feed")
        raw_keywords = feed.get("keywords", [])
        keywords = ([str(kw) for kw in raw_keywords if kw]
                    if isinstance(raw_keywords, (list, tuple)) else [])
        limit = max(1, min(50, int(as_float(feed.get("limit"), 15))))
        # Scan past `limit` when filtering by keywords so matching posts deeper
        # in a general security blog feed are not dropped before matching.
        scan_limit = None if keywords else limit
        rows: list[dict] = []
        for item in fetch_feed_items(url, limit=scan_limit):
            haystack = f"{item['title']} {item['summary']}"
            if keywords and not has_keyword(haystack, keywords):
                continue
            published = item.get("published")
            rows.append({
                "source": source,
                "title": item["title"],
                "url": item["url"],
                "summary": item.get("summary", ""),
                "published": published.isoformat() if published else None,
                "when": humanize_delta(published, now_utc()) if published else "—",
                "sort": published.timestamp() if published else 0.0,
                "reward": False,
                "live": False,
                "highlight": has_keyword(haystack, CONFIG["highlight_keywords"]),
            })
            if len(rows) >= limit:
                break
        return rows

    rows: list[dict] = []
    with ThreadPoolExecutor(max_workers=min(6, len(feeds))) as pool:
        futures = [pool.submit(load_one, feed) for feed in feeds]
        for future in as_completed(futures):
            try:
                rows.extend(future.result())
            except Exception:
                log.exception("news feed failed")
    rows.sort(key=lambda row: row["sort"], reverse=True)
    return rows[:120]


def _notify_dbus(title: str, body: str, highlight: bool = False) -> bool:
    """Send a freedesktop desktop notification over D-Bus via PyGObject/Gio."""
    try:
        from gi.repository import Gio, GLib
    except Exception:
        return False
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        urgency = GLib.Variant("y", 2 if highlight else 1)
        params = GLib.Variant(
            "(susssasa{sv}i)",
            (
                "CTF Notifier",
                0,
                "dialog-information",
                title,
                body,
                [],
                {"urgency": urgency},
                -1,
            ),
        )
        res = bus.call_sync(
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "Notify",
            params,
            GLib.VariantType("(u)"),
            Gio.DBusCallFlags.NONE,
            5000,
            None,
        )
        nid = int(res.unpack()[0])
        if nid > 0:
            _SENT_NOTIFY_IDS.append(nid)
            if len(_SENT_NOTIFY_IDS) > 200:
                del _SENT_NOTIFY_IDS[:-200]
        return True
    except Exception as exc:
        log.debug("D-Bus notify failed: %s", exc)
        return False


def notify(title: str, body: str, highlight: bool = False, url: str | None = None) -> None:
    full_body = body + (f"\n{url}" if url else "")
    urgency = "critical" if highlight else "normal"
    sent = False
    notify_bin = shutil.which("notify-send")
    if notify_bin:
        try:
            proc = subprocess.run(
                [notify_bin, "--app-name=CTF Notifier", f"--urgency={urgency}",
                 "--icon=dialog-information", "--", title, full_body],
                check=False, timeout=10,
            )
            sent = proc.returncode == 0
            if not sent:
                log.debug("notify-send exited with status %s", proc.returncode)
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("notify-send failed (%s)", exc)
    if not sent:
        sent = _notify_dbus(title, full_body, highlight=highlight)
    if not sent:
        if not notify_bin:
            log.warning("notify-send missing (install libnotify-bin) and D-Bus "
                        "notification unavailable. NOTIFY: %s | %s",
                        title, full_body)
        else:
            log.warning("desktop notification failed. NOTIFY: %s | %s",
                        title, full_body)
    log.info("NOTIFY%s: %s | %s", " *" if highlight else "", title, body)
    print(f"[notify]{' *' if highlight else ''} {title} — {body}" + (f" ({url})" if url else ""))


def _close_notifications_dbus() -> bool:
    """Close active notifications over a single D-Bus session connection."""
    try:
        from gi.repository import Gio, GLib
    except Exception:
        return False
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    except Exception as exc:
        log.debug("D-Bus session unavailable: %s", exc)
        return False
    ids = list(dict.fromkeys(_SENT_NOTIFY_IDS)) if _SENT_NOTIFY_IDS else list(range(1, 401))
    for nid in ids:
        try:
            bus.call_sync(
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
                "CloseNotification",
                GLib.Variant("(u)", (int(nid),)),
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
            )
        except Exception as exc:
            log.debug("D-Bus CloseNotification failed at id %s: %s", nid, exc)
            return False
    _SENT_NOTIFY_IDS.clear()
    log.info("requested close of %d notification ids via D-Bus", len(ids))
    return True


def clear_notifications() -> None:
    """Dismiss currently-shown desktop notifications (best effort, any daemon)."""
    if shutil.which("dunstctl"):
        try:
            subprocess.run(["dunstctl", "close-all"], check=False, timeout=5)
            subprocess.run(["dunstctl", "history-clear"], check=False, timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("dunstctl failed (%s)", exc)
            return
        log.info("cleared notifications via dunstctl")
        return
    if shutil.which("makoctl"):
        try:
            subprocess.run(["makoctl", "dismiss", "--all"], check=False, timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("makoctl failed (%s)", exc)
            return
        log.info("cleared notifications via makoctl")
        return
    if _close_notifications_dbus():
        return
    if shutil.which("gdbus"):
        # No "close all" in the freedesktop spec, so close known/recent ids.
        # Abort on the first failure so an unreachable D-Bus doesn't stall.
        ids = list(dict.fromkeys(_SENT_NOTIFY_IDS)) if _SENT_NOTIFY_IDS else list(range(1, 401))
        closed = 0
        for i in ids:
            try:
                proc = subprocess.run(
                    ["gdbus", "call", "--session", "--dest",
                     "org.freedesktop.Notifications",
                     "--object-path", "/org/freedesktop/Notifications",
                     "--method", "org.freedesktop.Notifications.CloseNotification",
                     str(i)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    check=False, timeout=2,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                log.debug("gdbus close failed at id %s: %s", i, exc)
                break
            if proc.returncode != 0:
                log.warning("gdbus CloseNotification failed (exit %s); aborting",
                            proc.returncode)
                break
            closed += 1
        if closed:
            _SENT_NOTIFY_IDS.clear()
            log.info("requested close of %d notification ids via gdbus", closed)
        return
    log.warning("no supported notification-clear tool found (dunstctl/makoctl/gdbus)")


# -----------------------------------------------------------------------------
# Sources
# -----------------------------------------------------------------------------
_PLACEHOLDER_PRIZES = {
    "", "-", "\u2013", "\u2014", "?", "n/a", "na", "none", "nil",
    "no", "no prize", "no prizes", "nothing", "tba", "tbd",
}


def _has_real_prizes(prizes: str) -> bool:
    cleaned = re.sub(r"[\s.!:;]+$", "", str(prizes or "").strip()).lower()
    return cleaned not in _PLACEHOLDER_PRIZES


def _event_finish(ev: dict, start: datetime) -> datetime | None:
    finish = parse_iso(ev.get("finish"))
    if finish is not None:
        return finish
    duration = ev.get("duration")
    if isinstance(duration, dict):
        days = max(0.0, as_float(duration.get("days")))
        hours = max(0.0, as_float(duration.get("hours")))
        if days > 0 or hours > 0:
            return start + timedelta(days=days, hours=hours)
    return None


def fetch_ctftime_events(start_offset_days: int = 0,
                         allow_rss_fallback: bool = True) -> list[dict]:
    # CTFtime filters on the event start date, so reaching back catches long
    # CTFs that started earlier but are still running.
    lookback = max(0, int(as_float(start_offset_days)))
    lookahead = max(0, int(as_float(CONFIG.get("lookahead_days"), 120)))
    start = int(time.time()) - lookback * 86400
    finish = int(time.time()) + lookahead * 86400

    def rss_fallback() -> list[dict]:
        if not allow_rss_fallback:
            return []
        log.info("CTFtime API unavailable; trying the RSS fallback")
        ref = now_utc()
        earliest = ref - timedelta(days=lookback)
        latest = ref + timedelta(days=lookahead)
        events = []
        for ev in fetch_ctftime_rss_events():
            ev_start = parse_iso(ev.get("start"))
            if ev_start is None or not (earliest <= ev_start <= latest):
                continue
            events.append(ev)
        if events:
            log.info("using %d events from the CTFtime RSS fallback", len(events))
        return events

    try:
        resp = requests.get(
            CONFIG["ctftime_api"],
            params={"limit": 500, "start": start, "finish": finish},
            headers={"User-Agent": CONFIG["user_agent"]},
            timeout=25,
        )
    except requests.RequestException as exc:
        log.warning("CTFtime request failed: %s", exc)
        return rss_fallback()
    if resp.status_code != 200:
        log.warning("CTFtime API HTTP %s (a UA is required; may be rate-limited)",
                    resp.status_code)
        return rss_fallback()
    try:
        data = resp.json()
    except ValueError as exc:
        log.warning("CTFtime API returned non-JSON: %s", exc)
        return rss_fallback()
    if not isinstance(data, list):
        log.warning("CTFtime API returned unexpected JSON type: %s",
                    type(data).__name__)
        return rss_fallback()
    events = [ev for ev in data if isinstance(ev, dict)]
    return events or rss_fallback()


def process_ctftime(state: dict) -> list[dict]:
    """Fetch CTFtime, fire notifications, return the list for the tray menu."""
    lookback = max(0, int(as_float(CONFIG.get("active_lookback_days"), 30)))
    # The RSS fallback has no prize information, so it is only used by the
    # browser; the notifier keeps its last good menu instead of alerting on
    # every CTF during an API outage.
    events = fetch_ctftime_events(start_offset_days=lookback,
                                  allow_rss_fallback=False)
    if not events:
        return LATEST_EVENTS  # keep whatever we last had on a transient failure

    ref = now_utc()
    seen = state.get("seen")
    if not isinstance(seen, dict):
        seen = {}
        state["seen"] = seen
    first_run = not state.get("initialized")
    live_count = 0
    new_notifs: list[dict] = []
    menu_events: list[dict] = []

    for ev in events:
        prizes = strip_html(ev.get("prizes") or "")
        title = str(ev.get("title") or "Untitled CTF").strip()
        url = normalize_url(
            ev.get("url"),
            normalize_url(ev.get("ctftime_url"), CTFTIME_LIST_URL),
        )
        raw_id = ev.get("id") if ev.get("id") is not None else ev.get("ctf_id")
        ev_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else url
        location = str(ev.get("location") or "").strip()

        keyword_hit = has_keyword(f"{title} {prizes}", CONFIG["highlight_keywords"])
        real_prizes = _has_real_prizes(prizes)
        if CONFIG["require_prizes"]:
            # Only events that actually advertise a concrete prize/reward.
            if not real_prizes:
                continue
        elif not real_prizes and not keyword_hit:
            continue

        start = parse_iso(ev.get("start"))
        if start is None:
            continue
        finish = _event_finish(ev, start)
        if finish is not None and finish < ref:
            # The lookback also returns recently-finished events; they are not
            # notification or menu material.
            continue
        if finish is None and start < ref - timedelta(days=2):
            # Avoid keeping undated historical events stuck as LIVE for weeks.
            continue

        live = start <= ref <= finish if finish else start <= ref
        soon = timedelta(0) < (start - ref) <= timedelta(hours=24)
        highlight = keyword_hit

        when = ("LIVE NOW" if live else humanize_delta(start, ref))
        prize_tag = f" — {prizes[:60]}" if prizes else ""
        star = "* " if highlight else ""
        menu_events.append({
            "id": ev_id,
            "start": start.isoformat(),
            "sort": start.timestamp(),
            "url": url,
            "menu_label": f"{star}{title}  ({when}){prize_tag}",
        })

        if live:
            live_count += 1

        rec = seen.setdefault(ev_id, {})
        rec["title"] = title
        rec["start"] = start.isoformat()
        rec["finish"] = finish.isoformat() if finish else None

        if first_run:
            # Seed the baseline silently so we don't fire a notification storm
            # on the very first poll; a single summary is sent below instead.
            rec["new"] = True
            if live:
                rec["live"] = True
            if soon:
                rec["soon"] = True
            continue

        if not rec.get("new"):
            new_notifs.append({
                "title": title, "when": when, "start": start,
                "prizes": prizes, "location": location,
                "highlight": highlight, "url": url,
            })
            rec["new"] = True
            # The new-event alert below already covers live/soon events, so
            # mark those flags to avoid a duplicate notification in this poll.
            if live:
                rec["live"] = True
            if soon:
                rec["soon"] = True
        elif live and not rec.get("live"):
            notify(f"LIVE NOW: {title}",
                   f"Running until {format_utc(finish) if finish else '?'}"
                   + (f"\nPrizes: {prizes[:160]}" if prizes else "")
                   + (f"\nLocation: {location}" if location else ""),
                   highlight=highlight, url=url)
            rec["live"] = True
        elif soon and not rec.get("soon"):
            notify(f"Starts {when}: {title}",
                   f"Begins {format_utc(start)}"
                   + (f"\nPrizes: {prizes[:160]}" if prizes else "")
                   + (f"\nLocation: {location}" if location else ""),
                   highlight=highlight, url=url)
            rec["soon"] = True

    # prune entries whose event finished (or started, if undated) >14 days ago
    cutoff = ref - timedelta(days=14)
    for ev_id in list(seen.keys()):
        anchor = parse_iso(seen[ev_id].get("finish")) or parse_iso(seen[ev_id].get("start"))
        if anchor and anchor < cutoff:
            del seen[ev_id]

    # Emit the collected "new event" notifications, capped to avoid a storm.
    cap = max(1, int(as_float(CONFIG.get("max_notifications_per_poll"), 6)))
    if new_notifs:
        new_notifs.sort(key=lambda n: not n["highlight"])
        if len(new_notifs) <= cap:
            for n in new_notifs:
                notify(
                    f"New reward CTF: {n['title']}",
                    f"{n['when']} · {format_utc(n['start'])}"
                    + (f"\nPrizes: {n['prizes'][:160]}" if n['prizes'] else "")
                    + (f"\nLocation: {n['location']}" if n['location'] else ""),
                    highlight=n['highlight'], url=n['url'],
                )
        else:
            hot = sum(1 for n in new_notifs if n['highlight'])
            sample = ", ".join(n['title'] for n in new_notifs[:3])
            notify(
                f"{len(new_notifs)} new reward CTFs",
                f"Including: {sample}…"
                + (f"\n{hot} match OSCP/voucher/cert." if hot else "")
                + "\nOpen the tray menu or the browser to see them all.",
                highlight=hot > 0, url=CTFTIME_LIST_URL,
            )

    if first_run:
        state["initialized"] = True
        notify(
            "CTF Notifier started",
            f"Tracking {len(menu_events)} reward CTFs "
            f"({live_count} live now). You'll be alerted on new ones, "
            f"24h before they start, and when they go live.",
            url=CTFTIME_LIST_URL,
        )

    menu_events.sort(key=lambda e: e["sort"])
    return menu_events


def process_web_watch(state: dict) -> None:
    # Track the SET of trigger keywords present on each page. Alert only when a
    # new keyword appears (not on every byte change), so rotating tokens / build
    # hashes embedded in the page never trigger false alarms.
    seen_kw = state.setdefault("watch_keywords", {})
    if not isinstance(seen_kw, dict):
        seen_kw = {}
        state["watch_keywords"] = seen_kw
    for watch in CONFIG.get("web_watch", []):
        if not isinstance(watch, dict):
            continue
        url = str(watch.get("url") or "")
        if not url:
            continue
        name = str(watch.get("name") or url)
        raw_keywords = watch.get("keywords", [])
        if not isinstance(raw_keywords, (list, tuple)):
            raw_keywords = []
        keywords = [str(kw) for kw in raw_keywords if kw]
        try:
            resp = requests.get(
                url,
                headers={"User-Agent": CONFIG["user_agent"]},
                timeout=25,
                stream=True,
            )
        except requests.RequestException as exc:
            log.warning("web-watch fetch failed (%s): %s", url, exc)
            continue
        try:
            if resp.status_code != 200:
                log.warning("web-watch HTTP %s for %s", resp.status_code, url)
                continue
            raw_bytes = _read_limited_bytes(resp, 5_000_000)
            if raw_bytes is None:
                log.warning("web-watch response too large (>5MB), skipped: %s", url)
                continue
            encoding = getattr(resp, "encoding", None) or "utf-8"
        finally:
            close = getattr(resp, "close", None)
            if callable(close):
                close()

        visible = strip_html(raw_bytes.decode(encoding, errors="replace"))
        current = sorted({kw for kw in keywords if has_keyword(visible, [kw])})
        prev = seen_kw.get(url)
        seen_kw[url] = current

        if not isinstance(prev, (list, tuple)):
            log.info("web-watch baseline for %s: %s", name, current or "none")
            continue

        prev_lower = {p.lower() for p in prev if isinstance(p, str)}
        new_kw = [k for k in current if k.lower() not in prev_lower]
        if new_kw:
            notify(f"Update: {name}",
                   "New on the page: " + ", ".join(new_kw) + " — check it now.",
                   highlight=True, url=url)
        else:
            log.debug("web-watch: %s unchanged trigger set", name)


# -----------------------------------------------------------------------------
# Poll loop
# -----------------------------------------------------------------------------
def do_poll(icon=None) -> None:
    global LATEST_EVENTS
    with POLL_LOCK:
        state = load_state()
        log.info("polling sources...")
        LATEST_EVENTS = process_ctftime(state)
        process_web_watch(state)
        save_state(state)
        tracked = len(LATEST_EVENTS)
    log.info("poll complete: %d reward CTFs tracked", tracked)
    if icon is not None:
        try:
            icon.menu = build_menu()
            icon.update_menu()
        except Exception as exc:  # tray refresh is best-effort
            log.debug("menu refresh failed: %s", exc)


def poll_loop(icon=None) -> None:
    interval = max(10, int(as_float(CONFIG.get("poll_interval_min"), 30))) * 60
    while not STOP.is_set():
        try:
            do_poll(icon)
        except Exception:
            log.exception("unhandled poll error")
        WAKE.wait(timeout=interval)
        WAKE.clear()


# -----------------------------------------------------------------------------
# Tray
# -----------------------------------------------------------------------------
def create_image():
    from PIL import Image, ImageDraw
    # Draw at 4x and downscale for smooth edges in the tray.
    S = 4
    img = Image.new("RGBA", (64 * S, 64 * S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def box(x0, y0, x1, y1):
        return [v * S for v in (x0, y0, x1, y1)]

    # dark rounded tile
    d.rounded_rectangle(box(2, 2, 62, 62), radius=13 * S, fill=(22, 25, 31, 255))
    # little red flag on a yellow pole (matches the app theme)
    d.rectangle(box(19, 11, 22, 53), fill=(255, 210, 63, 255))
    d.polygon(
        [(22 * S, 13 * S), (50 * S, 21 * S), (22 * S, 35 * S)],
        fill=(255, 90, 90, 255),
    )
    # base
    d.rounded_rectangle(box(14, 50, 32, 54), radius=2 * S, fill=(255, 210, 63, 255))
    resample = getattr(Image, "Resampling", Image).LANCZOS
    return img.resize((64, 64), resample)


def build_menu():
    import pystray
    with POLL_LOCK:
        events_snapshot = list(LATEST_EVENTS)
    items = [
        pystray.MenuItem("CTF Notifier", None, enabled=False),
        pystray.Menu.SEPARATOR,
    ]
    if events_snapshot:
        live_n = sum(1 for ev in events_snapshot
                     if "LIVE NOW" in ev.get("menu_label", ""))
        items.append(pystray.MenuItem(
            f"Reward CTFs — {len(events_snapshot)} upcoming"
            + (f", {live_n} live" if live_n else ""), None, enabled=False))
        for ev in events_snapshot[:12]:
            url = ev["url"]
            items.append(pystray.MenuItem(
                ev["menu_label"],
                (lambda _icon, _item, u=url: safe_open_url(u)),
            ))
    else:
        items.append(pystray.MenuItem("(no reward CTFs found yet)", None, enabled=False))
    items += [
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Browse all CTFs…", lambda _i, _it: open_gui_process()),
        pystray.MenuItem("Check now", lambda _i, _it: WAKE.set()),
        pystray.MenuItem(
            "Clear all notifications",
            lambda _i, _it: threading.Thread(
                target=clear_notifications, daemon=True).start(),
        ),
        pystray.MenuItem("Open CTFtime list",
                         lambda _i, _it: safe_open_url(CTFTIME_LIST_URL)),
        pystray.MenuItem("Open The Gauntlet",
                         lambda _i, _it: safe_open_url(GAUNTLET_URL)),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit", lambda icon, _it: (STOP.set(), WAKE.set(), icon.stop())),
    ]
    return pystray.Menu(*items)


def run_tray() -> bool:
    """Return True if the tray ran, False if it could not start (caller falls back)."""
    global _ACTIVE_ICON
    try:
        import pystray
    except Exception as exc:
        log.warning("pystray unavailable (%s) — falling back to headless", exc)
        return False
    try:
        icon = pystray.Icon("ctf-notifier", create_image(), "CTF Notifier")
        icon.menu = build_menu()
        _ACTIVE_ICON = icon

        def setup(icon):
            icon.visible = True
            threading.Thread(target=poll_loop, args=(icon,), daemon=True).start()

        try:
            icon.run(setup=setup)
        finally:
            _ACTIVE_ICON = None
        return True
    except Exception as exc:
        _ACTIVE_ICON = None
        log.warning("tray failed to start (%s) — falling back to headless", exc)
        return False


# -----------------------------------------------------------------------------
# GUI — global CTF / event browser
# -----------------------------------------------------------------------------
def _archive_path() -> Path:
    return STATE_DIR / "archive.json"


def load_archive() -> dict:
    try:
        with _archive_path().open(encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, OSError, UnicodeError) as exc:
        log.warning("archive cache unreadable (%s); starting fresh", exc)
        return {}
    if not isinstance(data, dict):
        log.warning("archive cache has unexpected type %s; starting fresh",
                    type(data).__name__)
        return {}
    return {str(key): value for key, value in data.items()
            if isinstance(value, dict)}


def save_archive(data: dict) -> None:
    tmp = _archive_path().with_suffix(".tmp")
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        tmp.replace(_archive_path())
    except (OSError, TypeError) as exc:
        log.error("could not save archive cache: %s", exc)


def build_browser_data(start_offset_days: int | None = None):
    """Return (active_rows, archive_rows, news_rows).

    Active = live or upcoming events plus the configured sites/feeds. Finished
    events are written to a cache (~/.local/share/ctf-notifier/archive.json) and
    kept for 24h, then pruned — those populate the Archive tab. News comes from
    the configured RSS/Atom feeds. Events with TBD/TBA prizes are kept."""
    if start_offset_days is None:
        start_offset_days = max(
            0, int(as_float(CONFIG.get("active_lookback_days"), 30)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        ev_future = pool.submit(
            fetch_ctftime_events, start_offset_days=start_offset_days)
        news_future = pool.submit(fetch_news_feeds)
        events = ev_future.result()
        news_rows = news_future.result()

    ref = now_utc()
    active, finished_now = [], []
    for ev in events:
        start = parse_iso(ev.get("start"))
        if start is None:
            continue
        finish = _event_finish(ev, start)
        prizes = strip_html(ev.get("prizes") or "")
        real_prizes = _has_real_prizes(prizes)
        title = str(ev.get("title") or "Untitled").strip()
        keyword = has_keyword(f"{title} {prizes}", CONFIG["highlight_keywords"])
        onsite = _as_bool(ev.get("onsite"), False)
        url = normalize_url(
            ev.get("url"),
            normalize_url(ev.get("ctftime_url"), CTFTIME_LIST_URL),
        )
        raw_id = ev.get("id") if ev.get("id") is not None else ev.get("ctf_id")
        ev_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else url
        row = {
            "id": ev_id,
            "source": "CTFtime",
            "title": title,
            "url": url,
            "start": format_utc(start, include_tz=False),
            "start_iso": start.isoformat(),
            "prizes": prizes or "TBD",
            "format": str(ev.get("format") or ""),
            "weight": as_float(ev.get("weight")),
            "restrictions": str(ev.get("restrictions") or ""),
            "location": str(ev.get("location") or ""),
            "online": not onsite,
            "reward": real_prizes or keyword,
            "highlight": keyword,
            "finish_iso": finish.isoformat() if finish else None,
            "rss_fallback": bool(ev.get("_rss_fallback")),
        }
        if finish is not None and finish < ref:
            row.update(status="FINISHED", live=False,
                       when=humanize_delta(finish, ref), sort=finish.timestamp())
            finished_now.append(row)
        elif finish is None and start < ref - timedelta(days=2):
            # Undated historical event from the lookback window; skip.
            continue
        else:
            live = (start <= ref <= finish) if finish else (start <= ref)
            row.update(status="LIVE" if live else "UPCOMING", live=live,
                       when="now" if live else humanize_delta(start, ref),
                       sort=start.timestamp())
            active.append(row)
    active.sort(key=lambda r: r["sort"])

    for site in CONFIG.get("sites", []):
        if not isinstance(site, dict) or not site.get("url"):
            continue
        site_url = normalize_url(site.get("url"))
        if not site_url:
            continue
        active.append({
            "source": str(site.get("source") or "Site"),
            "title": str(site.get("name") or site_url),
            "url": site_url,
            "status": "SITE", "when": "—", "start": "", "start_iso": None,
            "prizes": str(site.get("note") or "open in browser"), "format": "site",
            "weight": 0.0, "restrictions": "", "location": "", "online": True,
            "live": False, "reward": False, "highlight": False,
            "finish_iso": None, "sort": float("inf"),
        })

    # merge freshly-finished into the cache; prune anything finished >24h ago
    archive = load_archive()
    for row in finished_now:
        archive_key = str(row.get("id") or row["url"])
        # Drop legacy URL-keyed entry for the same event so it isn't duplicated.
        if archive_key != row["url"]:
            old = archive.get(row["url"])
            if isinstance(old, dict) and old.get("title") == row["title"]:
                archive.pop(row["url"], None)
        archive[archive_key] = row
    cutoff = ref - timedelta(hours=24)
    for key in list(archive):
        fin = parse_iso(archive[key].get("finish_iso"))
        if fin is None or fin < cutoff:
            del archive[key]
    save_archive(archive)

    archive_rows = []
    for key, row in archive.items():
        fin = parse_iso(row.get("finish_iso"))
        row = dict(row)
        row["url"] = normalize_url(row.get("url"), normalize_url(key, CTFTIME_LIST_URL))
        row["source"] = str(row.get("source") or "CTFtime")
        row["title"] = str(row.get("title") or "Untitled")
        row["start"] = str(row.get("start") or "")
        row["prizes"] = str(row.get("prizes") or "TBD")
        row["format"] = str(row.get("format") or "")
        row["restrictions"] = str(row.get("restrictions") or "")
        row["location"] = str(row.get("location") or "")
        row["online"] = _as_bool(row.get("online"), True)
        row["weight"] = as_float(row.get("weight"))
        row["highlight"] = bool(row.get("highlight"))
        row["reward"] = bool(
            row.get("reward")
            or _has_real_prizes(row["prizes"])
            or row["highlight"]
        )
        row["status"] = "FINISHED"
        row["live"] = False
        row["when"] = humanize_delta(fin, ref) if fin else "—"
        row["sort"] = fin.timestamp() if fin else 0.0
        archive_rows.append(row)
    archive_rows.sort(key=lambda r: r["sort"], reverse=True)
    return active, archive_rows, news_rows


def run_gui() -> int:
    try:
        import tkinter as tk
        from tkinter import ttk
    except Exception as exc:
        msg = f"GUI needs Tkinter — install it with: sudo apt-get install -y python3-tk  ({exc})"
        log.error(msg)
        print(msg, file=sys.stderr)
        return 1
    try:
        root = tk.Tk()
    except Exception as exc:
        msg = f"Cannot open a window (no graphical display?): {exc}"
        log.error(msg)
        print(msg, file=sys.stderr)
        return 1

    root.title("CTF Notifier — Global CTF / Event Browser")
    root.geometry("1280x740")
    root.minsize(960, 620)
    for icon_path in (
        Path(__file__).with_name("icon.png"),
        Path("/usr/share/icons/hicolor/256x256/apps/ctf-notifier.png"),
    ):
        if icon_path.exists():
            try:
                root._app_icon = tk.PhotoImage(file=str(icon_path))  # keep a ref
                root.iconphoto(True, root._app_icon)
                break
            except Exception as exc:
                log.debug("could not set window icon from %s: %s", icon_path, exc)

    # --- palette & typography -------------------------------------------------
    # Refined version of the original black/red/yellow theme: deep charcoal
    # surfaces, one-pixel borders instead of bevels, colour reserved for status.
    BG = "#0e1013"        # app background
    SURFACE = "#16191f"   # header / panels / status bar
    SURFACE2 = "#1d2129"  # raised controls, cards
    SURFACE3 = "#262c37"  # hover / pressed
    BORDER = "#2c323f"
    FG = "#eef1f6"
    MUTED = "#a3adbd"
    FAINT = "#707a8c"
    RED, RED_DARK = "#ff5a5a", "#8c2b2b"
    AMBER = "#ffb224"
    GREEN = "#35d07f"
    GOLD = "#ffc233"
    CYAN = "#4cc9f0"
    root.configure(bg=BG)

    F = "DejaVu Sans"
    title_font = (F, 16, "bold")
    subtitle_font = (F, 9)
    base_font = (F, 10)
    small_font = (F, 9)
    tiny_font = (F, 8, "bold")
    bold_font = (F, 10, "bold")
    detail_title_font = (F, 13, "bold")
    countdown_font = (F, 17, "bold")

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError as exc:
        log.debug("clam ttk theme unavailable; using default (%s)", exc)
    style.configure(".", background=BG, foreground=FG, fieldbackground=SURFACE2,
                    bordercolor=BORDER, font=base_font)
    style.configure("TFrame", background=BG)
    style.configure("TLabel", background=BG, foreground=FG)
    style.configure("Muted.TLabel", background=BG, foreground=MUTED)
    style.configure("TCombobox", fieldbackground=SURFACE2, foreground=FG,
                    background=SURFACE2, arrowcolor=AMBER, bordercolor=BORDER,
                    padding=5)
    style.map("TCombobox", fieldbackground=[("readonly", SURFACE2)],
              foreground=[("readonly", FG)])
    root.option_add("*TCombobox*Listbox.background", SURFACE2)
    root.option_add("*TCombobox*Listbox.foreground", FG)
    root.option_add("*TCombobox*Listbox.selectBackground", RED_DARK)
    root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
    style.configure("Treeview", background=BG, fieldbackground=BG, foreground=FG,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                    borderwidth=0, rowheight=30, font=base_font)
    style.configure("Treeview.Heading", background=SURFACE, foreground=MUTED,
                    relief="flat", padding=(8, 7), font=tiny_font)
    style.map("Treeview.Heading", background=[("active", SURFACE3)],
              foreground=[("active", FG)])
    style.map("Treeview", background=[("selected", RED_DARK)],
              foreground=[("selected", "#ffffff")])
    style.configure("Vertical.TScrollbar", background=SURFACE2, troughcolor=BG,
                    bordercolor=BG, arrowcolor=MUTED)
    style.configure("TNotebook", background=BG, borderwidth=0, bordercolor=BORDER,
                    lightcolor=BORDER, darkcolor=BORDER)
    style.configure("TNotebook.Tab", background=SURFACE, foreground=MUTED,
                    padding=(18, 8), font=(F, 10, "bold"))
    style.map("TNotebook.Tab", background=[("selected", SURFACE3), ("active", SURFACE2)],
              foreground=[("selected", FG), ("active", FG)])

    # Row colours are softened tints of the status colour (readable, not garish);
    # striping keeps long lists scannable.
    TAGS = {
        "even": {"background": BG},
        "odd": {"background": "#12151a"},
        "live": {"foreground": "#ff9d9d"},
        "reward": {"foreground": "#8fe6bb"},
        "star": {"foreground": GOLD, "font": bold_font},
        "site": {"foreground": "#93dcf7"},
        "finished": {"foreground": FAINT},
    }
    event_cols = ("source", "status", "title", "when", "start", "prizes",
                  "format", "weight", "restrictions")
    event_heads = {"source": "Source", "status": "Status", "title": "Event",
                   "when": "When", "start": "Start (UTC)", "prizes": "Prizes",
                   "format": "Format", "weight": "Weight",
                   "restrictions": "Restrictions"}
    # column -> (initial width, stretch, anchor)
    event_col_cfg = {
        "source": (82, False, "w"), "status": (104, False, "center"),
        "title": (246, True, "w"), "when": (74, False, "center"),
        "start": (130, False, "center"), "prizes": (216, True, "w"),
        "format": (76, False, "center"), "weight": (64, False, "center"),
        "restrictions": (112, True, "w"),
    }
    news_cols = ("source", "when", "title", "summary")
    news_heads = {"source": "Source", "when": "When", "title": "Headline",
                  "summary": "Summary"}
    news_col_cfg = {
        "source": (110, False, "w"), "when": (96, False, "center"),
        "title": (400, True, "w"), "summary": (460, True, "w"),
    }
    TAB_DEFS = {
        "active": ("Active", event_cols, event_heads, event_col_cfg),
        "archive": ("Archive (24h)", event_cols, event_heads, event_col_cfg),
        "news": ("Community", news_cols, news_heads, news_col_cfg),
    }

    store = {"active": [], "archive": [], "news": [], "loading": False,
             "loaded_once": False, "updated": "", "current": "active",
             "sort": {"active": ["start", False], "archive": ["start", True],
                      "news": ["when", True]},
             "urls": {"active": {}, "archive": {}, "news": {}},
             "rows": {"active": {}, "archive": {}, "news": {}}}
    load_queue: queue.Queue = queue.Queue()
    filter_state = {"reward": False, "live": False, "online": False}
    detail_url = {"url": ""}

    def fmt_duration(delta) -> str:
        secs = int(abs(delta.total_seconds()))
        if secs < 60:
            return "<1m"
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        mins = rem // 60
        if days:
            return f"{days}d {hours}h"
        if hours:
            return f"{hours}h {mins}m"
        return f"{mins}m"

    # --- header: brand + live stat cards + primary action ----------------------
    header = tk.Frame(root, bg=SURFACE)
    header.pack(fill="x")
    tk.Frame(root, bg=BORDER, height=1).pack(fill="x")
    head_inner = tk.Frame(header, bg=SURFACE)
    head_inner.pack(fill="x", padx=16, pady=11)

    tk.Label(head_inner, text="⚑", bg=RED, fg="#ffffff",
             font=(F, 17, "bold"), width=2, height=1).pack(side="left", padx=(0, 12))
    titles = tk.Frame(head_inner, bg=SURFACE)
    titles.pack(side="left")
    tk.Label(titles, text="CTF Notifier", bg=SURFACE, fg=FG,
             font=title_font, anchor="w").pack(anchor="w")
    tk.Label(titles, text="Global CTF & event browser — reward CTFs, live events, sites and community posts",
             bg=SURFACE, fg=MUTED, font=subtitle_font, anchor="w").pack(anchor="w")

    refresh_btn = tk.Button(head_inner, text="↻  Refresh", bg=RED, fg="#ffffff",
                            activebackground="#e04444", activeforeground="#ffffff",
                            relief="flat", bd=0, font=bold_font, padx=16, pady=7,
                            cursor="hand2", highlightthickness=0)
    refresh_btn.pack(side="right", padx=(14, 0))

    stat_labels = {}

    def make_stat(key, caption, colour):
        card = tk.Frame(head_inner, bg=SURFACE2, highlightbackground=BORDER,
                        highlightthickness=1)
        card.pack(side="right", padx=5)
        inner = tk.Frame(card, bg=SURFACE2)
        inner.pack(padx=14, pady=6)
        val = tk.Label(inner, text="—", bg=SURFACE2, fg=colour,
                       font=(F, 14, "bold"))
        val.pack(anchor="w")
        tk.Label(inner, text=caption, bg=SURFACE2, fg=MUTED,
                 font=tiny_font).pack(anchor="w")
        stat_labels[key] = val

    make_stat("highlight", "★ HIGHLIGHTED", GOLD)
    make_stat("reward", "WITH REWARDS", GREEN)
    make_stat("upcoming", "UPCOMING", AMBER)
    make_stat("live", "● LIVE NOW", RED)

    # --- toolbar: search, source, filter chips, clear -------------------------
    toolbar = tk.Frame(root, bg=BG)
    toolbar.pack(fill="x", padx=16, pady=(12, 9))

    search_wrap = tk.Frame(toolbar, bg=SURFACE2, highlightbackground=BORDER,
                           highlightthickness=1)
    search_wrap.pack(side="left")
    tk.Label(search_wrap, text="⌕", bg=SURFACE2, fg=MUTED,
             font=(F, 13)).pack(side="left", padx=(9, 0))
    PLACEHOLDER = "Search title, prizes, source…"
    search_state = {"placeholder": True, "last_query": ""}
    filter_after = {"id": None}
    search_entry = tk.Entry(search_wrap, bg=SURFACE2, fg=MUTED, font=base_font,
                            relief="flat", bd=0, highlightthickness=0,
                            insertbackground=RED, width=34)
    search_entry.pack(side="left", padx=(2, 6), pady=7)
    search_entry.insert(0, PLACEHOLDER)
    clear_search_btn = tk.Button(search_wrap, text="✕", bg=SURFACE2, fg=MUTED,
                                 activebackground=SURFACE3, activeforeground=FG,
                                 relief="flat", bd=0, font=small_font, padx=4,
                                 cursor="hand2", highlightthickness=0)

    def search_query() -> str:
        if search_state["placeholder"]:
            return ""
        return search_entry.get().strip().lower()

    def show_search_clear():
        if search_query():
            clear_search_btn.pack(side="right", padx=(0, 6))
        else:
            clear_search_btn.pack_forget()

    def set_placeholder():
        search_state["placeholder"] = True
        search_state["last_query"] = ""
        search_entry.delete(0, "end")
        search_entry.insert(0, PLACEHOLDER)
        search_entry.configure(fg=MUTED)
        show_search_clear()

    def clear_search(focus=True):
        if filter_after["id"]:
            root.after_cancel(filter_after["id"])
            filter_after["id"] = None
        if focus:
            search_entry.delete(0, "end")
            search_state["placeholder"] = False
            search_state["last_query"] = ""
            search_entry.configure(fg=FG)
            search_entry.focus_set()
            show_search_clear()
        elif root.focus_get() == search_entry:
            search_entry.delete(0, "end")
            search_state["placeholder"] = False
            search_state["last_query"] = ""
            search_entry.configure(fg=FG)
            show_search_clear()
        else:
            set_placeholder()
        apply_filter()

    def on_search_focus_in(_event=None):
        search_wrap.configure(highlightbackground=RED)
        if search_state["placeholder"]:
            search_state["placeholder"] = False
            search_entry.delete(0, "end")
            search_entry.configure(fg=FG)
        show_search_clear()

    def on_search_focus_out(_event=None):
        search_wrap.configure(highlightbackground=BORDER)
        if not search_entry.get().strip():
            set_placeholder()

    search_entry.bind("<FocusIn>", on_search_focus_in)
    search_entry.bind("<FocusOut>", on_search_focus_out)
    clear_search_btn.configure(command=clear_search)

    tk.Label(toolbar, text="Source", bg=BG, fg=MUTED,
             font=small_font).pack(side="left", padx=(16, 6))
    source_var = tk.StringVar(value="All sources")
    source_combo = ttk.Combobox(toolbar, textvariable=source_var, state="readonly",
                                width=15, values=["All sources"], font=small_font)
    source_combo.pack(side="left")

    chips = {}

    def chip_style(key):
        on = filter_state[key]
        active = {"reward": ("#123528", GREEN), "live": ("#3d1a1a", RED),
                  "online": ("#10333f", CYAN)}
        if on:
            bg_c, fg_c = active[key]
            return {"bg": bg_c, "fg": fg_c}
        return {"bg": SURFACE2, "fg": MUTED}

    def refresh_chips():
        for key, btn in chips.items():
            st = chip_style(key)
            btn.configure(bg=st["bg"], fg=st["fg"])

    def make_chip(key, text):
        btn = tk.Button(toolbar, text=text, relief="flat", bd=0, font=small_font,
                        padx=13, pady=6, cursor="hand2", highlightthickness=0,
                        bg=SURFACE2, fg=MUTED, activebackground=SURFACE3,
                        activeforeground=FG)
        btn.pack(side="left", padx=(10, 0))

        def toggle():
            filter_state[key] = not filter_state[key]
            refresh_chips()
            apply_filter()

        def enter(_e=None):
            if not filter_state[key]:
                btn.configure(bg=SURFACE3, fg=FG)

        def leave(_e=None):
            refresh_chips()

        btn.configure(command=toggle)
        btn.bind("<Enter>", enter)
        btn.bind("<Leave>", leave)
        chips[key] = btn

    make_chip("reward", "★  Rewards")
    make_chip("live", "●  Live only")
    make_chip("online", "Online only")

    def clear_filters():
        if filter_after["id"]:
            root.after_cancel(filter_after["id"])
            filter_after["id"] = None
        filter_state.update(reward=False, live=False, online=False)
        refresh_chips()
        source_var.set("All sources")
        search_entry.delete(0, "end")
        if root.focus_get() == search_entry:
            root.focus_set()
        set_placeholder()
        apply_filter()

    clear_filters_btn = tk.Button(toolbar, text="Clear filters", bg=SURFACE2,
                                  fg=MUTED, activebackground=SURFACE3,
                                  activeforeground=FG, relief="flat", bd=0,
                                  font=small_font, padx=12, pady=6, cursor="hand2",
                                  highlightthickness=0, command=clear_filters)
    clear_filters_btn.pack(side="right")

    # --- main split: tabs (table) over detail panel ----------------------------
    paned = tk.PanedWindow(root, orient="vertical", bg=BORDER, bd=0, sashwidth=6,
                           sashrelief="flat", showhandle=False)
    paned.pack(fill="both", expand=True, padx=16, pady=(0, 10))

    notebook = ttk.Notebook(paned)
    paned.add(notebook, stretch="always", minsize=220)
    frames, trees, empty_labels = {}, {}, {}

    detail = tk.Frame(paned, bg=SURFACE, highlightbackground=BORDER,
                      highlightthickness=1)
    paned.add(detail, stretch="never", minsize=120)
    det_left = tk.Frame(detail, bg=SURFACE)
    det_left.pack(side="left", fill="both", expand=True, padx=16, pady=12)
    badge_row = tk.Frame(det_left, bg=SURFACE)
    badge_row.pack(anchor="w")
    badge_lbl = tk.Label(badge_row, text="—", bg=SURFACE3, fg=MUTED,
                         font=tiny_font, padx=9, pady=3)
    badge_lbl.pack(side="left")
    star_lbl = tk.Label(badge_row, text="", bg=SURFACE, fg=GOLD, font=tiny_font)
    star_lbl.pack(side="left", padx=(8, 0))
    detail_title = tk.Label(det_left, text="Loading events…", bg=SURFACE, fg=FG,
                            font=detail_title_font, anchor="w", justify="left",
                            wraplength=860)
    detail_title.pack(anchor="w", pady=(7, 2), fill="x")
    detail_meta = tk.Label(det_left, text="", bg=SURFACE, fg=MUTED, font=small_font,
                           anchor="w", justify="left", wraplength=860)
    detail_meta.pack(anchor="w", fill="x")
    detail_prizes = tk.Label(det_left, text="", bg=SURFACE, fg=GREEN, font=base_font,
                             anchor="w", justify="left", wraplength=860)
    detail_prizes.pack(anchor="w", pady=(5, 0), fill="x")
    detail_summary = tk.Label(det_left, text="", bg=SURFACE, fg=MUTED,
                              font=small_font, anchor="w", justify="left",
                              wraplength=860)
    detail_summary.pack(anchor="w", pady=(3, 0), fill="x")

    def _fit_detail_wrap(event):
        # Keep wrapped detail text inside the (resizable) panel.
        width = max(240, event.width - 4)
        for lbl in (detail_title, detail_meta, detail_prizes, detail_summary):
            if lbl.cget("wraplength") != width:
                lbl.configure(wraplength=width)

    det_left.bind("<Configure>", _fit_detail_wrap)

    det_right = tk.Frame(detail, bg=SURFACE)
    det_right.pack(side="right", padx=16, pady=12)
    countdown_lbl = tk.Label(det_right, text="", bg=SURFACE, fg=AMBER,
                             font=countdown_font, anchor="e")
    countdown_lbl.pack(anchor="e")
    countdown_sub = tk.Label(det_right, text="", bg=SURFACE, fg=MUTED,
                             font=small_font, anchor="e")
    countdown_sub.pack(anchor="e", pady=(1, 9))

    def open_detail_url():
        if detail_url["url"]:
            safe_open_url(detail_url["url"])

    def copy_detail_url():
        if detail_url["url"]:
            root.clipboard_clear()
            root.clipboard_append(detail_url["url"])
            root.update_idletasks()
            set_status("Link copied to clipboard")

    btn_row = tk.Frame(det_right, bg=SURFACE)
    btn_row.pack(anchor="e")
    open_btn = tk.Button(btn_row, text="Open event  ↗", bg=RED, fg="#ffffff",
                         activebackground="#e04444", activeforeground="#ffffff",
                         relief="flat", bd=0, font=bold_font, padx=15, pady=6,
                         cursor="hand2", highlightthickness=0, command=open_detail_url)
    open_btn.pack(side="left", padx=(0, 8))
    copy_btn = tk.Button(btn_row, text="Copy link", bg=SURFACE3, fg=FG,
                         activebackground="#333b49", activeforeground=FG,
                         relief="flat", bd=0, font=base_font, padx=14, pady=6,
                         cursor="hand2", highlightthickness=0, command=copy_detail_url)
    copy_btn.pack(side="left")

    # --- status bar -------------------------------------------------------------
    tk.Frame(root, bg=BORDER, height=1).pack(fill="x")
    status_bar = tk.Frame(root, bg=SURFACE)
    status_bar.pack(fill="x")
    spinner_lbl = tk.Label(status_bar, text="", bg=SURFACE, fg=RED,
                           font=(F, 10, "bold"))
    spinner_lbl.pack(side="left", padx=(14, 2), pady=7)
    status_lbl = tk.Label(status_bar, text="Loading…", bg=SURFACE, fg=MUTED,
                          font=small_font)
    status_lbl.pack(side="left", pady=7)
    tk.Label(status_bar,
             text="Ctrl+F search  ·  Ctrl+R refresh  ·  Enter open  ·  Ctrl+C copy link",
             bg=SURFACE, fg=FAINT, font=small_font).pack(side="right", padx=14, pady=7)

    def set_status(text, colour=None):
        status_lbl.configure(text=text)
        if colour:
            status_lbl.configure(fg=colour)
        else:
            status_lbl.configure(fg=MUTED)

    spinner_frames = ["●○○", "○●○", "○○●"]
    spinner_state = {"i": 0, "after": None}

    def spin():
        if not store["loading"]:
            spinner_lbl.configure(text="")
            spinner_state["after"] = None
            return
        spinner_state["i"] = (spinner_state["i"] + 1) % len(spinner_frames)
        spinner_lbl.configure(text=spinner_frames[spinner_state["i"]])
        spinner_state["after"] = root.after(180, spin)

    def start_spin():
        if spinner_state["after"] is None:
            spin()

    # --- sorting / filtering -----------------------------------------------------
    STATUS_ORDER = {"LIVE": 0, "UPCOMING": 1, "FINISHED": 2, "SITE": 3}

    def row_start_dt(row):
        dt = parse_iso(row.get("start_iso"))
        if dt is None and row.get("start"):
            try:
                dt = datetime.strptime(str(row["start"]), "%Y-%m-%d %H:%M")
                dt = dt.replace(tzinfo=timezone.utc)
            except ValueError:
                dt = None
        return dt

    def sort_key(col):
        if col == "status":
            return lambda r: (
                STATUS_ORDER.get(str(r.get("status") or ""), 99),
                as_float(r.get("sort")),
            )
        if col == "start":
            def _start_ts(r):
                dt = row_start_dt(r)
                return dt.timestamp() if dt is not None else as_float(r.get("sort"))
            return _start_ts
        if col in ("sort", "when"):
            return lambda r: as_float(r.get("sort"))
        if col == "weight":
            return lambda r: as_float(r.get("weight"))
        return lambda r: str(r.get(col, "")).lower()

    def apply_sort(key):
        col, desc = store["sort"][key]
        rows = store[key]
        if key == "active" and col in ("start", "when", "weight", "status"):
            # Keep SITE bookmarks below real CTF events regardless of direction.
            events_only = [r for r in rows if r.get("status") != "SITE"]
            sites_only = [r for r in rows if r.get("status") == "SITE"]
            events_only.sort(key=sort_key(col), reverse=desc)
            store[key] = events_only + sites_only
        else:
            rows.sort(key=sort_key(col), reverse=desc)

    def refresh_headings(key=None):
        for k in ([key] if key else TAB_DEFS):
            tree = trees.get(k)
            if tree is None:
                continue
            col, desc = store["sort"][k]
            for c in TAB_DEFS[k][1]:
                arrow = ("  ▼" if desc else "  ▲") if c == col else ""
                tree.heading(c, text=f"{TAB_DEFS[k][2][c]}{arrow}")

    def sort_tab(key, col):
        cur = store["sort"][key]
        if cur[0] == col:
            cur[1] = not cur[1]
        else:
            cur[0], cur[1] = col, False
        apply_sort(key)
        refresh_headings(key)
        populate(key)

    def filter_rows(rows, key):
        q = search_query()
        src = source_var.get()
        out = []
        for r in rows:
            if key != "news":
                if filter_state["reward"] and not r.get("reward"):
                    continue
                if filter_state["live"] and not r.get("live"):
                    continue
                if filter_state["online"] and not r.get("online", True):
                    continue
            if src != "All sources" and str(r.get("source", "")) != src:
                continue
            if q:
                haystack = " ".join(str(r.get(f) or "") for f in (
                    "title", "prizes", "source", "format", "restrictions",
                    "location", "summary")).lower()
                if q not in haystack:
                    continue
            out.append(r)
        return out

    def row_tags(r, idx, key) -> list[str]:
        stripe = "odd" if idx % 2 else "even"
        if key == "news":
            color = "star" if r.get("highlight") else "site"
        elif key == "archive":
            color = "star" if r.get("highlight") else "finished"
        elif r.get("highlight"):
            color = "star"
        elif r.get("live"):
            color = "live"
        elif r.get("status") == "SITE":
            color = "site"
        elif r.get("reward"):
            color = "reward"
        else:
            return [stripe]  # plain row: default foreground from the Treeview style
        return [stripe, color]

    # --- detail panel -------------------------------------------------------------

    def update_detail(key=None):
        key = key or store["current"]
        tree = trees.get(key)
        row = None
        if tree is not None:
            sel = tree.selection()
            iid = sel[0] if sel else tree.focus()
            row = store["rows"][key].get(iid) if iid else None
        ref = now_utc()
        if row is None:
            badge_lbl.configure(text="NO SELECTION", bg=SURFACE3, fg=MUTED)
            star_lbl.configure(text="")
            detail_title.configure(text="Select an event to see details")
            detail_meta.configure(
                text="Click a row, or use ↑ / ↓ — Enter opens it, Ctrl+C copies the link.")
            detail_prizes.configure(text="")
            detail_summary.configure(text="")
            countdown_lbl.configure(text="", fg=AMBER)
            countdown_sub.configure(text="")
            detail_url["url"] = ""
            open_btn.configure(state="disabled", bg=SURFACE3, fg=FAINT)
            copy_btn.configure(state="disabled")
            return

        detail_url["url"] = str(row.get("url") or "")
        open_btn.configure(state="normal", bg=RED, fg="#ffffff")
        copy_btn.configure(state="normal", bg=SURFACE3, fg=FG)

        status = str(row.get("status") or "")
        if key == "news":
            badge_text, badge_bg, badge_fg = "NEWS POST", "#10333f", CYAN
        elif key == "archive" or status == "FINISHED":
            badge_text, badge_bg, badge_fg = "FINISHED", SURFACE3, MUTED
        elif row.get("live"):
            badge_text, badge_bg, badge_fg = "● LIVE NOW", RED, "#ffffff"
        elif status == "SITE":
            badge_text, badge_bg, badge_fg = "SITE / BOOKMARK", "#10333f", CYAN
        else:
            badge_text, badge_bg, badge_fg = "UPCOMING", "#4a3a08", AMBER
        badge_lbl.configure(text=badge_text, bg=badge_bg, fg=badge_fg)
        star_lbl.configure(text="★ HIGHLIGHTED — OSCP / voucher / cert signal"
                           if row.get("highlight") else "")

        title = str(row.get("title") or "Untitled")
        detail_title.configure(text=("★ " + title) if row.get("highlight") else title)

        start_dt = row_start_dt(row)
        finish_dt = parse_iso(row.get("finish_iso"))
        meta = [str(row.get("source") or "")]
        if row.get("when") and str(row["when"]) != "—":
            meta.append(str(row["when"]))
        if start_dt is not None:
            meta.append(f"Starts {format_utc(start_dt)}")
        elif row.get("start"):
            meta.append(str(row["start"]))
        if finish_dt is not None and key != "archive":
            meta.append(f"ends {format_utc(finish_dt)}")
        if row.get("format") and status != "SITE":
            meta.append(str(row["format"]).capitalize())
        if as_float(row.get("weight")) > 0:
            meta.append(f"CTFtime weight {as_float(row.get('weight')):.1f}")
        if key != "news" and status != "SITE":
            meta.append("Online" if row.get("online", True) else "On-site")
        for field in ("restrictions", "location"):
            if str(row.get(field) or "").strip():
                meta.append(str(row[field]).strip())
        detail_meta.configure(text="  ·  ".join(p for p in meta if p))

        prizes = str(row.get("prizes") or "").strip()
        if key == "news":
            detail_prizes.configure(text="")
            detail_summary.configure(text=str(row.get("summary") or "")[:300])
        elif status == "SITE":
            detail_prizes.configure(text=f"Note: {prizes}" if prizes else "",
                                    fg=MUTED)
            detail_summary.configure(text="")
        elif prizes and prizes != "TBD":
            detail_prizes.configure(text=f"Prizes: {prizes}", fg=GREEN)
            detail_summary.configure(text="")
        elif prizes == "TBD":
            detail_prizes.configure(text="Prizes: TBD", fg=MUTED)
            detail_summary.configure(text="")
        else:
            detail_prizes.configure(text="")
            detail_summary.configure(text="")

        # countdown / relative time, large on the right
        if key == "news":
            pub = parse_iso(row.get("published"))
            countdown_lbl.configure(
                text=humanize_delta(pub, ref) if pub else "", fg=CYAN)
            countdown_sub.configure(
                text=f"Published {format_utc(pub)}" if pub else "")
        elif row.get("live") and finish_dt is not None:
            countdown_lbl.configure(text=fmt_duration(finish_dt - ref), fg=RED)
            countdown_sub.configure(text=f"left · ends {format_utc(finish_dt)}")
        elif start_dt is not None and start_dt > ref:
            countdown_lbl.configure(text=fmt_duration(start_dt - ref), fg=AMBER)
            countdown_sub.configure(text=f"until start · {format_utc(start_dt)}")
        elif finish_dt is not None and finish_dt <= ref:
            countdown_lbl.configure(text=humanize_delta(finish_dt, ref), fg=MUTED)
            countdown_sub.configure(text=f"finished {format_utc(finish_dt)}")
        elif start_dt is not None:
            countdown_lbl.configure(text="LIVE", fg=RED)
            countdown_sub.configure(text=f"started {format_utc(start_dt)}")
        else:
            countdown_lbl.configure(text="", fg=AMBER)
            countdown_sub.configure(text="")

    # --- tables ---------------------------------------------------------------------
    def current_key(frame=None):
        frame = frame or notebook.select()
        for k, f in frames.items():
            if str(f) == str(frame):
                return k
        return store["current"]

    EMPTY_TAB_MSG = {
        "active": "No active events available right now.",
        "archive": "No events finished in the last 24 hours.",
        "news": "No community posts available right now.",
    }

    def row_identity(row: dict | None) -> tuple[str, str, str] | None:
        if not isinstance(row, dict):
            return None
        return (
            str(row.get("url") or ""),
            str(row.get("title") or ""),
            str(row.get("start_iso") or row.get("published") or ""),
        )

    def populate(key):
        tree = trees[key]
        sel = tree.selection()
        prev_id = row_identity(store["rows"][key].get(sel[0])) if sel else None
        prev_count = len(tree.get_children())
        yfrac = tree.yview()[0] if prev_count else 0.0
        tree.delete(*tree.get_children())
        store["urls"][key].clear()
        store["rows"][key].clear()
        rows = filter_rows(store[key], key)
        for i, r in enumerate(rows):
            iid = str(i)
            title = str(r.get("title") or "Untitled")
            label = ("★ " + title) if r.get("highlight") else title
            if key == "news":
                values = (str(r.get("source", "")), str(r.get("when", "")), label,
                          str(r.get("summary") or "")[:200])
            else:
                restrictions = " · ".join(p for p in (
                    str(r.get("restrictions") or "").strip(),
                    str(r.get("location") or "").strip()) if p)
                values = (str(r.get("source", "")), str(r.get("status", "")), label,
                          str(r.get("when", "")), str(r.get("start", "")),
                          str(r.get("prizes") or "")[:90], str(r.get("format", "")),
                          f'{as_float(r.get("weight")):.1f}', restrictions)
            tree.insert("", "end", iid=iid, tags=row_tags(r, i, key), values=values)
            store["urls"][key][iid] = str(r.get("url") or "")
            store["rows"][key][iid] = r

        label_txt = TAB_DEFS[key][0].replace(" (24h)", "")
        suffix = " (24h)" if key == "archive" else ""
        notebook.tab(frames[key], text=f"{label_txt}{suffix}  ·  {len(rows)}")

        if rows:
            empty_labels[key].place_forget()
            target = None
            if prev_id:
                for iid, r in store["rows"][key].items():
                    if row_identity(r) == prev_id:
                        target = iid
                        break
            if target is None:
                target = "0"
            tree.selection_set(target)
            tree.focus(target)
            if prev_id and target != "0" and prev_count == len(rows):
                tree.yview_moveto(yfrac)
            tree.see(target)
        else:
            if not store["loaded_once"]:
                msg = "Loading events…"
            elif not store[key]:
                msg = EMPTY_TAB_MSG[key]
            else:
                msg = ("No events match your filters.\n"
                       "Try a different search — or clear the filters above.")
            empty_labels[key].configure(text=msg)
            empty_labels[key].place(relx=0.5, rely=0.42, anchor="center")

        if key == store["current"]:
            update_detail(key)
            if not store["loading"]:
                total = len(store[key])
                where = store["updated"] + "  ·  " if store["updated"] else ""
                if rows:
                    set_status(f"{where}Showing {len(rows)} of {total} in {label_txt}")
                elif not store[key]:
                    set_status(f"{where}{EMPTY_TAB_MSG[key]}")
                else:
                    set_status(f"{where}Nothing matches the current filters")

    def update_stats():
        active = store["active"]
        stat_labels["live"].configure(
            text=str(sum(1 for r in active if r.get("live"))))
        stat_labels["upcoming"].configure(
            text=str(sum(1 for r in active
                         if r.get("status") == "UPCOMING")))
        stat_labels["reward"].configure(
            text=str(sum(1 for r in active if r.get("reward"))))
        stat_labels["highlight"].configure(
            text=str(sum(1 for r in active if r.get("highlight"))))

    def apply_filter():
        populate("active")
        populate("archive")
        populate("news")
        update_stats()
        show_search_clear()
        update_detail(store["current"])

    def schedule_filter():
        if filter_after["id"]:
            root.after_cancel(filter_after["id"])
        filter_after["id"] = root.after(180, apply_filter)

    def on_search_key(_event=None):
        show_search_clear()
        q = search_query()
        if q != search_state["last_query"]:
            search_state["last_query"] = q
            schedule_filter()

    search_entry.bind("<KeyRelease>", on_search_key)

    def open_selected(key, iid=None):
        tree = trees[key]
        if iid is None:
            sel = tree.selection()
            iid = sel[0] if sel else tree.focus()
        if not iid:
            return
        url = store["urls"][key].get(iid)
        if url:
            safe_open_url(url)

    def copy_selected(key, iid=None, what="url"):
        tree = trees[key]
        if iid is None:
            sel = tree.selection()
            iid = sel[0] if sel else tree.focus()
        if not iid:
            return
        if what == "title":
            row = store["rows"][key].get(iid) or {}
            text = str(row.get("title") or "")
        else:
            text = store["urls"][key].get(iid, "")
        if text:
            root.clipboard_clear()
            root.clipboard_append(text)
            root.update_idletasks()
            if key == store["current"]:
                set_status("Copied to clipboard")

    ctx_target = {"key": None, "iid": None}
    context_menu = tk.Menu(root, tearoff=0, bg=SURFACE2, fg=FG, bd=0,
                           activebackground=RED_DARK, activeforeground="#ffffff",
                           font=base_font)
    context_menu.add_command(label="Open link",
                             command=lambda: open_selected(ctx_target["key"],
                                                           ctx_target["iid"]))
    context_menu.add_command(label="Copy link",
                             command=lambda: copy_selected(ctx_target["key"],
                                                           ctx_target["iid"]))
    context_menu.add_command(label="Copy event title",
                             command=lambda: copy_selected(ctx_target["key"],
                                                           ctx_target["iid"],
                                                           what="title"))

    def show_context_menu(event, key, tree):
        iid = tree.identify_row(event.y)
        if not iid:
            return
        tree.selection_set(iid)
        tree.focus(iid)
        ctx_target["key"] = key
        ctx_target["iid"] = iid
        update_detail(key)
        try:
            context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            context_menu.grab_release()

    def make_tab(key):
        _label, columns, headings, col_cfg = TAB_DEFS[key]
        frame = ttk.Frame(notebook)
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=columns, show="headings", style="Treeview")
        for c in columns:
            width, stretch, anchor = col_cfg[c]
            tree.heading(c, text=headings[c],
                         command=lambda col=c, k=key: sort_tab(k, col))
            tree.column(c, width=width, minwidth=48, stretch=stretch, anchor=anchor)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview,
                            style="Vertical.TScrollbar")
        tree.configure(yscrollcommand=vsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        for tag, opts in TAGS.items():
            tree.tag_configure(tag, **opts)
        empty = tk.Label(frame, text="", bg=BG, fg=MUTED, font=base_font,
                         justify="center")
        empty_labels[key] = empty
        tree.bind("<Double-1>",
                  lambda e, k=key, t=tree: open_selected(k, t.identify_row(e.y)))
        tree.bind("<Return>", lambda _e, k=key: open_selected(k))
        tree.bind("<Control-c>", lambda _e, k=key: copy_selected(k))
        tree.bind("<Control-C>", lambda _e, k=key: copy_selected(k))
        tree.bind("<Button-3>",
                  lambda e, k=key, t=tree: show_context_menu(e, k, t))
        # Selection events also fire for hidden tabs during populate(); only
        # the visible tab may drive the detail panel.
        tree.bind("<<TreeviewSelect>>",
                  lambda _e, k=key: update_detail(k) if k == store["current"] else None)
        notebook.add(frame, text=_label)
        frames[key] = frame
        trees[key] = tree

    for tab_key in ("active", "archive", "news"):
        make_tab(tab_key)
    refresh_headings()

    def on_tab_changed(_event=None):
        store["current"] = current_key()
        update_detail()
        if store["loading"]:
            return
        key = store["current"]
        rows = filter_rows(store[key], key)
        label_txt = TAB_DEFS[key][0].replace(" (24h)", "")
        where = store["updated"] + "  ·  " if store["updated"] else ""
        if rows:
            set_status(f"{where}Showing {len(rows)} of {len(store[key])} in {label_txt}")
        elif not store[key]:
            set_status(f"{where}{EMPTY_TAB_MSG[key]}")
        else:
            set_status(f"{where}Nothing matches the current filters")

    notebook.bind("<<NotebookTabChanged>>", on_tab_changed)
    source_combo.bind("<<ComboboxSelected>>", lambda _e: apply_filter())

    # --- loading ------------------------------------------------------------------------
    def set_loading(on):
        store["loading"] = on
        if on:
            refresh_btn.configure(state="disabled", text="Loading…", bg=SURFACE3,
                                  fg=MUTED, activebackground=SURFACE3)
            set_status("Loading events from CTFtime & feeds…")
            start_spin()
        else:
            refresh_btn.configure(state="normal", text="↻  Refresh", bg=RED,
                                  fg="#ffffff", activebackground="#e04444")
            if spinner_state["after"] is not None:
                root.after_cancel(spinner_state["after"])
                spinner_state["after"] = None
            spinner_lbl.configure(text="")

    def load_async():
        if store["loading"]:
            return
        set_loading(True)

        def worker():
            try:
                data = build_browser_data()
            except Exception:
                log.exception("GUI load failed")
                data = None
            load_queue.put(data)

        threading.Thread(target=worker, daemon=True).start()

    refresh_btn.configure(command=load_async)

    def on_loaded(data):
        set_loading(False)
        store["loaded_once"] = True
        if data is None:
            set_status("⚠ Load failed — check your connection and press Refresh "
                       "(see log for details)", colour=AMBER)
            return
        active, archive, news = data
        store["active"], store["archive"], store["news"] = active, archive, news
        for key in ("active", "archive", "news"):
            apply_sort(key)
        sources = sorted({str(r.get("source")) for r in active + archive + news
                          if r.get("source")})
        values = ["All sources", *sources]
        source_combo["values"] = values
        if source_var.get() not in values:
            source_var.set("All sources")
        store["updated"] = f"Updated {format_utc(now_utc(), include_tz=False)} UTC"
        apply_filter()
        key = store["current"]
        rows = filter_rows(store[key], key)
        live_n = sum(1 for r in active if r.get("live"))
        reward_n = sum(1 for r in active if r.get("reward"))
        ctftime_rows = [r for r in active if r.get("source") == "CTFtime"]
        using_rss = any(r.get("rss_fallback") for r in ctftime_rows)
        if not ctftime_rows and not archive:
            set_status(
                f"{store['updated']}  ·  ⚠ CTFtime unreachable — showing bookmarks only"
                f" · {len(news)} news posts",
                colour=AMBER,
            )
        elif using_rss:
            set_status(
                f"{store['updated']}  ·  CTFtime RSS fallback (prizes unavailable)"
                f"  ·  Showing {len(rows)} of {len(store[key])} · {len(news)} news posts",
                colour=AMBER,
            )
        else:
            set_status(
                f"{store['updated']}  ·  Showing {len(rows)} of {len(store[key])}"
                f"  ·  {len(active)} active · {live_n} live · {reward_n} rewards"
                f" · {len(news)} news posts"
            )

    def poll_load_results():
        while True:
            try:
                data = load_queue.get_nowait()
            except queue.Empty:
                break
            try:
                on_loaded(data)
            except Exception:
                log.exception("GUI update failed")
                set_loading(False)
        root.after(150, poll_load_results)

    root.bind("<Control-r>", lambda _e: load_async())
    root.bind("<Control-R>", lambda _e: load_async())

    def focus_search():
        search_entry.focus_set()
        search_entry.select_range(0, "end")

    def copy_from_root(_event=None):
        if root.focus_get() == search_entry:
            return None
        copy_selected(store["current"])
        return "break"

    root.bind("<Control-f>", lambda _e: focus_search())
    root.bind("<Control-F>", lambda _e: focus_search())
    root.bind("<Control-c>", copy_from_root)
    root.bind("<Control-C>", copy_from_root)
    root.bind("<Escape>", lambda _e: clear_search(focus=False))

    refresh_min = max(1, int(as_float(CONFIG.get("gui_refresh_min"), 10)))

    def auto_refresh():
        load_async()
        root.after(refresh_min * 60_000, auto_refresh)

    def tick_detail():
        update_detail()
        root.after(30_000, tick_detail)

    # centre on screen
    root.update_idletasks()
    try:
        w, h = root.winfo_width(), root.winfo_height()
        x = max(0, (root.winfo_screenwidth() - w) // 2)
        y = max(0, (root.winfo_screenheight() - h) // 2)
        root.geometry(f"+{x}+{y}")
    except tk.TclError as exc:
        log.debug("could not centre window: %s", exc)

    load_async()
    root.after(100, poll_load_results)
    root.after(30_000, tick_detail)
    root.after(refresh_min * 60_000, auto_refresh)
    root.mainloop()
    return 0


def open_gui_process() -> None:
    _GUI_PROCS[:] = [proc for proc in _GUI_PROCS if proc.poll() is None]
    try:
        _GUI_PROCS.append(
            subprocess.Popen([sys.executable, os.path.abspath(__file__), "--gui"])
        )
    except OSError as exc:
        log.error("could not launch GUI window: %s", exc)


def _handle_terminate(signum, _frame) -> None:
    log.info("received signal %s; shutting down", signum)
    STOP.set()
    WAKE.set()
    icon = _ACTIVE_ICON
    if icon is not None:
        try:
            icon.stop()
        except Exception as exc:
            log.debug("could not stop tray icon cleanly: %s", exc)


# -----------------------------------------------------------------------------
# Entry point
# -----------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="CTF reward notifier (tray app)")
    ap.add_argument("--gui", action="store_true", help="open the global CTF browser window")
    ap.add_argument("--headless", action="store_true", help="run without a tray icon")
    ap.add_argument("--once", action="store_true", help="poll once and exit")
    ap.add_argument("--test-notify", action="store_true", help="send a test notification and exit")
    ap.add_argument("--clear-notifications", action="store_true",
                    help="dismiss all current desktop notifications and exit")
    args = ap.parse_args()

    setup_logging()
    log.info("CTF Notifier starting (state: %s)", STATE_DIR)

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_terminate)

    if args.test_notify:
        notify("CTF Notifier test", "If you can see this, notifications work.",
               highlight=False, url=CTFTIME_LIST_URL)
        return 0

    if args.clear_notifications:
        clear_notifications()
        return 0

    if args.gui:
        return run_gui()

    if args.once:
        do_poll(None)
        return 0

    has_display = any(os.environ.get(var) for var in ("DISPLAY", "WAYLAND_DISPLAY"))
    if args.headless or not has_display:
        if not args.headless:
            log.info("no DISPLAY/WAYLAND — running headless")
        poll_loop(None)
        return 0

    if not run_tray():
        poll_loop(None)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        STOP.set()
        sys.exit(0)
