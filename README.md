# CTF Notifier

A small Linux system-tray app that notifies you when a CTF with **rewards**
(prizes, vouchers, OSCP/OffSec course bundles) is upcoming, starting soon, or
live right now — and watches pages / feeds that aren't covered by CTFtime's
reward filter (OffSec's **The Gauntlet**, vendor CTF pages, writeups and CTF
community posts).

## What it does

- Polls the **CTFtime JSON API** every 30 minutes (configurable) and surfaces
  every event that has a non-empty `prizes` field. Events mentioning
  `oscp`, `offsec`, `voucher`, `cert`, `scholarship`, `$`, etc. are flagged
  high-priority.
- Falls back to the **CTFtime upcoming RSS feed** when the JSON API fails, so
  the browser can still show structured event dates (title, start, finish,
  format, weight, restrictions, online/on-site).
- Sends desktop notifications for: a newly-seen reward CTF, one starting within
  24 hours, and one going live. Location is included when CTFtime reports it.
- **Watches extra pages** (OffSec Gauntlet, OffSec CTF/giveaway blog, HTB,
  TryHackMe, Snyk Fetch the Flag, Huntress, Google CTF) and notifies when a
  trigger keyword (registration/dates/prizes) *newly appears* on the page, so
  rotating tokens and build hashes don't cause false alarms.
- Shows a **tray icon** with a live list of the next 12 reward CTFs (click to
  open), a **Check now** action, and quick links.
- Has a **full GUI browser** (`--gui`, or "Browse all CTFs…" in the tray) with a
  refined **dark charcoal theme + colour accents** (red = live, amber = upcoming,
  green = has prizes, gold = OSCP/voucher/cert, cyan = site/feed):
  - **Header dashboard** — live stat cards (live now / upcoming / with rewards /
    highlighted) at a glance, plus a primary **Refresh** button that shows a
    loading state while a refresh is in flight.
  - **Toolbar** — search box with placeholder text and a clear (✕) button,
    a **Source** dropdown, and toggle **filter chips** (Rewards / Live only /
    Online only) plus **Clear filters**; search is debounced so typing doesn't
    rebuild the tables on every keystroke.
  - **Detail panel** below the table — selecting a row shows its status badge,
    full title, prizes/notes, a meta line (dates, format, weight, restrictions,
    location), and a large **countdown** (time until start / time left live),
    with **Open event** and **Copy link** actions. Drag the divider to resize
    it; the current row and scroll position survive refreshes and re-filtering.
  - **Active tab** — sortable, searchable table of **active CTFs worldwide**
    (live + upcoming; TBD-prize events kept) plus browsable **sites/feeds**
    (CTFtime, OffSec, HTB, TryHackMe, picoCTF/CyLab, pwn.college,
    OverTheWire, PortSwigger, Snyk, Huntress, Google CTF, DEF CON CTF, NCL and
    more — extend in `CONFIG["sites"]`).
  - **Archive (24h) tab** — finished events are cached to
    `~/.local/share/ctf-notifier/archive.json` and kept for 24 hours, then pruned.
  - **Community tab** — CTFtime writeups plus CTF-relevant posts from OffSec,
    Hack The Box, Huntress and Snyk RSS feeds.
  - Click any column header to sort (the active column shows ▲/▼); tab titles
    carry live counts; an empty-state message replaces the table when nothing
    matches the filters. Double-click or `Enter` opens a row, `Ctrl+C` copies
    its link, and right-click offers **Open link**, **Copy link** and
    **Copy event title** in a theme-matched menu.
  - Auto-refreshes in the background; `Ctrl+R` forces a refresh, `Ctrl+F`
    focuses search, and `Esc` clears it. A status bar always shows what is
    displayed, when it was updated, and the keyboard shortcuts.
- Starts automatically at **login/boot** via an XDG autostart entry.

## Install

CTF Notifier supports a manual source install on Debian/Kali and Arch Linux,
and includes first-class packaging metadata for both.

### Manual source install

```bash
git clone https://github.com/s-b-repo/ctf-notifier.git
cd ctf-notifier
chmod +x install.sh
./install.sh
```

The installer detects `apt-get` on Debian/Kali and `pacman` on Arch, creates a
virtualenv, installs Python deps, generates the app icon, and sets up:

- a **Desktop icon** ("CTF Notifier") and an **Applications-menu entry** —
  double-click either to open the GUI browser, like a normal desktop app;
- a **CLI launcher** at `~/.local/bin/ctf-notifier`;
- a **login autostart** entry for the background tray notifier.

The source installer needs passwordless `sudo` to install desktop/tray system
packages. Without it, it continues and still installs the local app, but the
tray backend and/or GUI packages may need to be installed manually.

### Debian / Kali package

From a checkout on Debian or Kali:

```bash
sudo apt install -y debhelper python3-pil desktop-file-utils
dpkg-buildpackage -us -uc -b
sudo apt install ../ctf-notifier_0.2.0-1_all.deb
```

The Debian/Kali package installs:

- `/usr/bin/ctf-notifier`
- `/usr/share/ctf-notifier/ctf_notifier.py`
- `/usr/share/applications/ctf-notifier.desktop`
- `/usr/share/icons/hicolor/256x256/apps/ctf-notifier.png`
- `/usr/lib/systemd/user/ctf-notifier.service`

### Arch Linux / AUR package

Install the Arch build tools first if needed:

```bash
sudo pacman -S --needed base-devel git
```

Then build from a checkout:

```bash
makepkg -si
```

Or install the built package directly:

```bash
sudo pacman -U ctf-notifier-0.2.0-1-any.pkg.tar.zst
```

The Arch `PKGBUILD` pulls the matching release tag (`v$pkgver`), so build it
from a checkout tagged with that release (e.g. `v0.2.0`), or point `source=`
at another ref for local builds.

The Arch package installs the same launcher, desktop entry, icon, license and
`systemd --user` service.

### Enable the background tray notifier

The systemd user service is installed but intentionally not auto-enabled:

```bash
systemctl --user enable --now ctf-notifier.service
systemctl --user status ctf-notifier.service
```

## Run

Manual source install:

```bash
.venv/bin/python ctf_notifier.py              # tray (or headless fallback)
.venv/bin/python ctf_notifier.py --gui        # full global CTF browser window
.venv/bin/python ctf_notifier.py --test-notify # verify notifications work
.venv/bin/python ctf_notifier.py --once       # one poll, then exit (cron-friendly)
.venv/bin/python ctf_notifier.py --headless   # no tray, notifications only
.venv/bin/python ctf_notifier.py --clear-notifications  # dismiss current popups
```

Debian/Kali or Arch package:

```bash
ctf-notifier                                  # tray (or headless fallback)
ctf-notifier --gui                            # full global CTF browser window
ctf-notifier --test-notify                    # verify notifications work
ctf-notifier --once                           # one poll, then exit
ctf-notifier --headless                       # no tray, notifications only
ctf-notifier --clear-notifications            # dismiss current popups
```

## Configure

Edit the `CONFIG` block at the top of `ctf_notifier.py`:

- `poll_interval_min` — how often to poll sources (floored at 10 minutes).
- `gui_refresh_min` — how often the GUI auto-refreshes while open.
- `lookahead_days` — how far ahead to pull events.
- `active_lookback_days` — how far back to look for long-running CTFs that are
  still live.
- `require_prizes` — `True` = only events with a prizes field; `False` = also
  include keyword-matching events that have no prizes field.
- `highlight_keywords` — what gets a high-priority alert.
- `web_watch` — add any page you want monitored (name, url, keywords).
- `news_feeds` — RSS/Atom feeds for the GUI's Community tab. Each entry takes
  `name`, `source`, `url`, optional `keywords` (leave empty for all items), and
  an optional `limit`.
- `sites` — browsable bookmarks shown in the GUI's Active tab.
- `ctftime_rss` — RSS URL used as the browser fallback when the CTFtime JSON API
  is unavailable.

State (seen events, page-watch keyword baselines, the 24h archive cache, and
rotating logs) lives in `~/.local/share/ctf-notifier/`.

## Notes / limitations

- "Realtime" means within the poll interval — these sources don't push, so the
  app pulls. 30 minutes is plenty for CTF schedules and is gentle on CTFtime.
- The CTFtime RSS fallback is used by the browser only. That feed has no prize
  data, so the reward notifier keeps its last good CTFtime menu during an API
  outage instead of alerting on every CTF.
- The tray icon needs an AppIndicator/StatusNotifier backend.
  - Debian/Kali package dependencies install `gir1.2-ayatanaappindicator3-0.1`,
    `python3-gi`, `libnotify-bin`, `python3-tk`, and related Python packages.
  - Arch package dependencies install `libappindicator-gtk3`, `python-gobject`,
    `libnotify`, `tk`, `python-pystray`, and related Python packages.
  - If the backend is missing, the app runs **headless** and notifications
    still fire — you just won't see a tray icon.
- Page-watchers see static HTML. If a page is fully JavaScript-rendered, the
  watcher may detect little; the CTFtime feed is the reliable reward source.
- News feeds are best-effort extras and are fetched only by the GUI, so they
  never block the background notifier.
- Only legitimate sources are used. No voucher-code scraping.

## Uninstall

Debian/Kali package:

```bash
sudo apt remove ctf-notifier
```

Arch package:

```bash
sudo pacman -Rns ctf-notifier
```

Disable the background service if it was enabled:

```bash
systemctl --user disable --now ctf-notifier.service
```

Manual source install:

```bash
rm -f "$HOME/.config/autostart/ctf-notifier.desktop" \
      "$HOME/.local/share/applications/ctf-notifier.desktop" \
      "$HOME/Desktop/CTF Notifier.desktop" \
      "$HOME/.local/bin/ctf-notifier"
rm -rf ~/.local/share/ctf-notifier
# then delete the cloned repo folder (and its .venv)
```

## License

MIT — see [LICENSE](LICENSE).
