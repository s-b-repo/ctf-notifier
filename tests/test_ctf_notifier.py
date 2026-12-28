"""Unit tests for CTF Notifier core logic, parsing, notifications, and icon generation."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone

import ctf_notifier as app
import make_icon


class FakeResponse:
    def __init__(
        self,
        body: bytes | str = b"",
        status_code: int = 200,
        headers: dict | None = None,
        json_data=None,
    ):
        self.status_code = status_code
        self.headers = headers or {}
        self._body = body.encode("utf-8") if isinstance(body, str) else body
        self._json = json_data
        self.encoding = "utf-8"
        self.closed = False

    @property
    def content(self) -> bytes:
        return self._body

    @property
    def text(self) -> str:
        return self._body.decode(self.encoding, errors="replace")

    def iter_content(self, chunk_size: int = 65536):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]

    def json(self):
        if self._json is not None:
            return self._json
        return json.loads(self.text)

    def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# Helpers & URL safety
# ---------------------------------------------------------------------------
def test_has_real_prizes_filters_placeholders():
    for placeholder in ("", "TBD", "tba.", "N/A", "None", "No prizes!", "-", "—"):
        assert app._has_real_prizes(placeholder) is False
    for real in ("$500", "OSCP voucher", "1st: TBD, 2nd: $100", "T-shirts"):
        assert app._has_real_prizes(real) is True


def test_parse_iso_whitespace_and_z():
    dt = app.parse_iso("  2026-12-28T10:30:00z  ")
    assert dt == datetime(2026, 12, 28, 10, 30, 0, tzinfo=timezone.utc)
    assert app.parse_iso("   ") is None
    assert app.parse_iso("not-a-date") is None


def test_strip_html_removes_scripts_styles_and_comments():
    raw = (
        "<html><head><style>.live { color: red; }</style>"
        "<script>function register() { return 'starts'; }</script></head>"
        "<body><!-- hidden register keyword --><p>Hello &amp; <b>Welcome</b>!</p></body></html>"
    )
    cleaned = app.strip_html(raw)
    assert cleaned == "Hello & Welcome !"
    assert "register" not in cleaned
    assert "live" not in cleaned
    assert "starts" not in cleaned


def test_has_keyword_respects_word_boundaries_and_symbols():
    assert app.has_keyword("Deliver results safely", ["live"]) is False
    assert app.has_keyword("HKCERT CTF 2026", ["cert"]) is False
    assert app.has_keyword("ExamBoot camp", ["exam"]) is False
    assert app.has_keyword("Win OSCP vouchers and $500", ["$"]) is True
    assert app.has_keyword("Win certification vouchers", ["voucher"]) is True
    assert app.has_keyword("Event is LIVE now", ["live"]) is True


def test_url_validation_blocks_unsafe_schemes(monkeypatch):
    opened = []
    monkeypatch.setattr(app.webbrowser, "open", lambda u: (opened.append(u), True)[1])

    assert app.is_safe_url("https://ctftime.org/event/1") is True
    assert app.is_safe_url("http://example.com") is True
    assert app.is_safe_url("file:///etc/passwd") is False
    assert app.is_safe_url("javascript:alert(1)") is False
    assert app.is_safe_url("ctftime.org/no-scheme") is False

    assert app.normalize_url("file:///etc/passwd", "https://ctftime.org/") == "https://ctftime.org/"
    assert app.safe_open_url("file:///etc/passwd") is False
    assert app.safe_open_url("javascript:alert(1)") is False
    assert app.safe_open_url("https://ctftime.org/event/1") is True
    assert opened == ["https://ctftime.org/event/1"]


# ---------------------------------------------------------------------------
# Feed parsing & news keyword filtering
# ---------------------------------------------------------------------------
def test_fetch_feed_items_skips_missing_link_and_reads_nested_xhtml(monkeypatch):
    atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <title>Missing Link Entry</title>
        <summary>Should be skipped, not rewritten to feed URL</summary>
      </entry>
      <entry>
        <title>Unsafe Link Entry</title>
        <link href="javascript:alert(1)" />
        <summary>Should also be skipped</summary>
      </entry>
      <entry>
        <title>Valid Atom Entry</title>
        <link rel="alternate" href="/posts/ctf-2026" />
        <summary type="xhtml"><div><span>Nested</span> <b>CTF</b> summary</div></summary>
        <published>2026-12-20T12:00:00Z</published>
      </entry>
    </feed>"""
    monkeypatch.setattr(app.requests, "get", lambda *a, **k: FakeResponse(atom))

    items = app.fetch_feed_items("https://example.org/feed.xml", limit=10)
    assert len(items) == 1
    assert items[0]["title"] == "Valid Atom Entry"
    assert items[0]["url"] == "https://example.org/posts/ctf-2026"
    assert items[0]["summary"] == "Nested CTF summary"


def test_fetch_feed_items_falls_back_to_content_encoded(monkeypatch):
    rss = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
      <channel>
        <item>
          <title>Encoded Post</title>
          <link>https://example.org/post-1</link>
          <content:encoded><![CDATA[<p>Capture the Flag writeup</p>]]></content:encoded>
        </item>
      </channel>
    </rss>"""
    monkeypatch.setattr(app.requests, "get", lambda *a, **k: FakeResponse(rss))

    items = app.fetch_feed_items("https://example.org/rss.xml", limit=10)
    assert len(items) == 1
    assert items[0]["summary"] == "Capture the Flag writeup"


def test_fetch_news_feeds_filters_before_limit(monkeypatch):
    # First 20 posts do not match "ctf"; post #21 does. With limit=5,
    # keyword filtering must still find post #21 instead of truncating at 5.
    entries = []
    for i in range(1, 21):
        entries.append(
            f"<item><title>General Security News {i}</title>"
            f"<link>https://blog.example/post-{i}</link>"
            f"<description>Regular threat intel</description></item>"
        )
    entries.append(
        "<item><title>Annual CTF 2026 Retro</title>"
        "<link>https://blog.example/ctf-retro</link>"
        "<description>OSCP voucher prizes awarded</description></item>"
    )
    xml = f"<rss version='2.0'><channel>{''.join(entries)}</channel></rss>"

    monkeypatch.setattr(app.requests, "get", lambda *a, **k: FakeResponse(xml))
    monkeypatch.setitem(
        app.CONFIG,
        "news_feeds",
        [{
            "name": "Test Blog",
            "source": "TestBlog",
            "url": "https://blog.example/rss.xml",
            "keywords": ["ctf"],
            "limit": 5,
        }],
    )

    rows = app.fetch_news_feeds()
    assert len(rows) == 1
    assert rows[0]["title"] == "Annual CTF 2026 Retro"
    assert rows[0]["highlight"] is True


def test_fetch_xml_rejects_oversized_response(monkeypatch):
    resp = FakeResponse(b"x" * 100, headers={"Content-Length": str(5_000_000)})
    monkeypatch.setattr(app.requests, "get", lambda *a, **k: resp)
    assert app._fetch_xml("https://example.org/huge.xml") is None
    assert resp.closed is True


# ---------------------------------------------------------------------------
# Web watch
# ---------------------------------------------------------------------------
def test_process_web_watch_uses_word_boundaries_and_strips_scripts(monkeypatch):
    alerts = []
    monkeypatch.setattr(
        app, "notify",
        lambda title, body, highlight=False, url=None: alerts.append((title, body, url)),
    )
    monkeypatch.setitem(
        app.CONFIG,
        "web_watch",
        [{
            "name": "Vendor CTF",
            "url": "https://vendor.example/ctf",
            "keywords": ["live", "register"],
        }],
    )

    # First poll: page has "deliver" (must NOT match "live") and "register" only in <script>.
    html_v1 = (
        "<html><script>const register = true;</script>"
        "<body>We deliver security training.</body></html>"
    )
    monkeypatch.setattr(app.requests, "get", lambda *a, **k: FakeResponse(html_v1))
    state: dict = {"seen": {}, "hashes": {}}
    app.process_web_watch(state)
    assert state["watch_keywords"]["https://vendor.example/ctf"] == []
    assert alerts == []

    # Second poll: "Register" appears in visible body text -> triggers alert!
    html_v2 = "<html><body>Registration is open — Register now!</body></html>"
    monkeypatch.setattr(app.requests, "get", lambda *a, **k: FakeResponse(html_v2))
    app.process_web_watch(state)
    assert state["watch_keywords"]["https://vendor.example/ctf"] == ["register"]
    assert len(alerts) == 1
    assert "register" in alerts[0][1].lower()


# ---------------------------------------------------------------------------
# CTFtime processing & browser archive deduplication
# ---------------------------------------------------------------------------
def test_process_ctftime_duration_fallback_and_stale_undated_skip(monkeypatch):
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(app, "now_utc", lambda: now)

    alerts = []
    monkeypatch.setattr(
        app, "notify",
        lambda title, body, highlight=False, url=None: alerts.append((title, body, highlight, url)),
    )

    events = [
        # Started 1 hour ago, no finish, duration 24h -> LIVE NOW
        {
            "id": 101,
            "title": "Duration CTF",
            "url": "https://duration.example",
            "start": (now - timedelta(hours=1)).isoformat(),
            "finish": None,
            "duration": {"days": 1, "hours": 0},
            "prizes": "$1000 cash",
        },
        # Started 10 days ago, no finish, no duration -> stale undated, skipped
        {
            "id": 102,
            "title": "Stale Undated CTF",
            "url": "https://stale.example",
            "start": (now - timedelta(days=10)).isoformat(),
            "finish": None,
            "prizes": "$500",
        },
        # Unsafe URL -> falls back to ctftime_url
        {
            "id": 103,
            "title": "Upcoming Safe Fallback CTF",
            "url": "javascript:alert(1)",
            "ctftime_url": "https://ctftime.org/event/103",
            "start": (now + timedelta(hours=10)).isoformat(),
            "finish": (now + timedelta(hours=34)).isoformat(),
            "prizes": "Swag",
        },
    ]
    monkeypatch.setattr(app, "fetch_ctftime_events", lambda **k: events)

    state = {"seen": {}, "hashes": {}, "initialized": True}
    menu = app.process_ctftime(state)
    ids = [e["id"] for e in menu]
    assert ids == ["101", "103"]
    assert "LIVE NOW" in menu[0]["menu_label"]
    assert menu[1]["url"] == "https://ctftime.org/event/103"
    assert len(alerts) == 2


def test_build_browser_data_avoids_archive_url_collisions(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "STATE_DIR", tmp_path)
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(app, "now_utc", lambda: now)

    # Two distinct finished events sharing the exact same homepage URL
    shared_url = "https://shared.example/"
    events = [
        {
            "id": 201,
            "title": "Shared CTF Quals",
            "url": shared_url,
            "start": (now - timedelta(hours=12)).isoformat(),
            "finish": (now - timedelta(hours=2)).isoformat(),
            "prizes": "$500",
            "onsite": False,
        },
        {
            "id": 202,
            "title": "Shared CTF Junior",
            "url": shared_url,
            "start": (now - timedelta(hours=10)).isoformat(),
            "finish": (now - timedelta(hours=1)).isoformat(),
            "prizes": "",
            "onsite": False,
        },
    ]
    monkeypatch.setattr(app, "fetch_ctftime_events", lambda **k: events)
    monkeypatch.setattr(app, "fetch_news_feeds", list)

    _active, archive_rows, _news = app.build_browser_data()
    titles = {r["title"] for r in archive_rows}
    assert titles == {"Shared CTF Quals", "Shared CTF Junior"}
    by_title = {r["title"]: r for r in archive_rows}
    assert by_title["Shared CTF Quals"]["reward"] is True
    assert by_title["Shared CTF Junior"]["reward"] is False


# ---------------------------------------------------------------------------
# Notifications & state persistence
# ---------------------------------------------------------------------------
def test_notify_passes_dash_separator_and_falls_back_to_dbus(monkeypatch):
    cmds = []

    def fake_run(cmd, **kwargs):
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(app.shutil, "which", lambda name: "/usr/bin/notify-send" if name == "notify-send" else None)
    monkeypatch.setattr(app.subprocess, "run", fake_run)
    dbus_calls = []
    monkeypatch.setattr(app, "_notify_dbus", lambda t, b, highlight=False: (dbus_calls.append(t), True)[1])

    app.notify("-leading-dash CTF", "Body text", highlight=True)
    assert cmds and "--" in cmds[0]
    assert cmds[0][cmds[0].index("--") + 1] == "-leading-dash CTF"
    assert dbus_calls == []

    # When notify-send is unavailable, D-Bus fallback is called
    monkeypatch.setattr(app.shutil, "which", lambda name: None)
    app.notify("Fallback CTF", "Body text", highlight=False)
    assert dbus_calls == ["Fallback CTF"]


def test_clear_notifications_aborts_on_first_gdbus_failure(monkeypatch):
    calls = []
    monkeypatch.setattr(app.shutil, "which", lambda name: "/usr/bin/gdbus" if name == "gdbus" else None)
    monkeypatch.setattr(app, "_close_notifications_dbus", lambda: False)
    monkeypatch.setattr(
        app.subprocess,
        "run",
        lambda cmd, **k: (calls.append(cmd), subprocess.CompletedProcess(cmd, 1))[1],
    )

    app.clear_notifications()
    assert len(calls) == 1


def test_load_and_save_state_handles_corruption(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "STATE_DIR", tmp_path)
    monkeypatch.setattr(app, "STATE_FILE", tmp_path / "state.json")

    app.STATE_FILE.write_text("{corrupt json", encoding="utf-8")
    assert app.load_state() == {"seen": {}, "hashes": {}}

    state = {"seen": {"1": {"title": "Test"}}, "hashes": {}, "initialized": True}
    app.save_state(state)
    loaded = app.load_state()
    assert loaded["seen"]["1"]["title"] == "Test"
    assert loaded["initialized"] is True


# ---------------------------------------------------------------------------
# Icon generator
# ---------------------------------------------------------------------------
def test_make_icon_generates_png(monkeypatch, tmp_path):
    fake_script = tmp_path / "make_icon.py"
    monkeypatch.setattr(make_icon, "__file__", str(fake_script))
    make_icon.main()
    out = tmp_path / "icon.png"
    assert out.is_file()
    assert out.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_create_image_returns_64x64_rgba():
    img = app.create_image()
    assert img.size == (64, 64)
    assert img.mode == "RGBA"


def test_fetch_ctftime_events_rss_fallback_toggle(monkeypatch):
    monkeypatch.setattr(
        app.requests,
        "get",
        lambda *a, **k: FakeResponse("rate limited", status_code=429),
    )
    now = app.now_utc()
    fake_rss = [{
        "id": "rss-1",
        "title": "RSS Fallback CTF",
        "url": "https://rss.example/",
        "start": (now + timedelta(days=1)).isoformat(),
        "finish": (now + timedelta(days=2)).isoformat(),
        "prizes": "",
        "_rss_fallback": True,
    }]
    monkeypatch.setattr(app, "fetch_ctftime_rss_events", lambda: fake_rss)

    assert app.fetch_ctftime_events(allow_rss_fallback=False) == []
    got = app.fetch_ctftime_events(allow_rss_fallback=True)
    assert len(got) == 1
    assert got[0]["title"] == "RSS Fallback CTF"


def test_process_ctftime_first_run_cap_and_pruning(monkeypatch):
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(app, "now_utc", lambda: now)

    alerts = []
    monkeypatch.setattr(
        app,
        "notify",
        lambda title, body, highlight=False, url=None: alerts.append(
            (title, body, highlight, url)
        ),
    )

    events = [
        {
            "id": i,
            "title": f"Prize CTF {i}" if i != 9 else "OSCP Grand CTF",
            "url": f"https://ctf{i}.example/",
            "start": (now + timedelta(days=i)).isoformat(),
            "finish": (now + timedelta(days=i + 1)).isoformat(),
            "prizes": "T-shirts and stickers" if i != 9 else "OSCP voucher",
        }
        for i in range(1, 10)
    ]
    monkeypatch.setattr(app, "fetch_ctftime_events", lambda **k: events)

    # First run emits a single startup summary, not 9 alerts
    state = {"seen": {}, "hashes": {}}
    app.process_ctftime(state)
    assert state["initialized"] is True
    assert len(alerts) == 1
    assert "started" in alerts[0][0].lower()

    # Subsequent poll with > max_notifications_per_poll new events emits a capped
    # summary with the highlighted OSCP CTF prioritised in the sample list, and
    # prunes both old finished and old undated entries.
    alerts.clear()
    state2 = {
        "seen": {
            "old-finished": {
                "title": "Old",
                "finish": (now - timedelta(days=20)).isoformat(),
            },
            "old-undated": {
                "title": "Old Undated",
                "start": (now - timedelta(days=20)).isoformat(),
                "finish": None,
            },
        },
        "hashes": {},
        "initialized": True,
    }
    app.process_ctftime(state2)
    assert "old-finished" not in state2["seen"]
    assert "old-undated" not in state2["seen"]
    assert len(alerts) == 1
    assert "9 new reward CTFs" in alerts[0][0]
    assert "OSCP Grand CTF" in alerts[0][1]
    assert alerts[0][2] is True


def test_build_browser_data_migrates_legacy_url_key_without_duplicates(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "STATE_DIR", tmp_path)
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(app, "now_utc", lambda: now)

    legacy = {
        "https://legacy.example/": {
            "source": "CTFtime",
            "title": "Legacy CTF",
            "url": "https://legacy.example/",
            "prizes": "$250",
            "finish_iso": (now - timedelta(hours=3)).isoformat(),
        }
    }
    (tmp_path / "archive.json").write_text(json.dumps(legacy), encoding="utf-8")

    events = [{
        "id": 555,
        "title": "Legacy CTF",
        "url": "https://legacy.example/",
        "start": (now - timedelta(hours=10)).isoformat(),
        "finish": (now - timedelta(hours=3)).isoformat(),
        "prizes": "$250",
        "onsite": False,
    }]
    monkeypatch.setattr(app, "fetch_ctftime_events", lambda **k: events)
    monkeypatch.setattr(app, "fetch_news_feeds", list)

    _active, archive_rows, _news = app.build_browser_data()
    assert len(archive_rows) == 1
    assert archive_rows[0]["title"] == "Legacy CTF"
    saved = json.loads((tmp_path / "archive.json").read_text(encoding="utf-8"))
    assert list(saved.keys()) == ["555"]
