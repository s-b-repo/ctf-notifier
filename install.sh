#!/usr/bin/env bash
# Installer for CTF Notifier: sets up a venv, installs deps, and registers a
# boot/login autostart entry (XDG autostart .desktop) so it launches in the
# system tray each time you log in.
#
# Supported distributions:
#   - Debian / Kali Linux (apt-get)
#   - Arch Linux          (pacman)
# Other distributions can still use the installer, but system packages must be
# installed manually.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$DIR/.venv/bin/python"
PIP="$DIR/.venv/bin/pip"

# Escape a string for a double-quoted Exec= field in a .desktop file.
desktop_escape() {
  printf '%s' "$1" | sed 's/[\\"`$]/\\&/g; s/%/%%/g'
}

detect_package_manager() {
  if command -v apt-get >/dev/null 2>&1; then
    echo apt
  elif command -v pacman >/dev/null 2>&1; then
    echo pacman
  else
    echo none
  fi
}

PKG_MANAGER="$(detect_package_manager)"
SUDO=()
CAN_INSTALL_SYS=0
if [ "$(id -u)" = "0" ]; then
  CAN_INSTALL_SYS=1
elif sudo -n true 2>/dev/null; then
  SUDO=(sudo)
  CAN_INSTALL_SYS=1
fi

echo "==> CTF Notifier install (dir: $DIR)"
echo "==> Detected package manager: $PKG_MANAGER"

# ---- system deps (best effort; may need sudo) ---------------------------------
# notify-send  -> libnotify-bin / libnotify
# tray backend -> AppIndicator typelibs + PyGObject (so pystray can show a tray
#                 icon under XFCE/GNOME/KDE). Without these it still runs
#                 headless and notifications work; you just get no tray icon.
if [ "$PKG_MANAGER" = apt ]; then
  echo "==> Installing system packages (libnotify-bin, AppIndicator, PyGObject, venv)..."
  APT_PKGS=(
    libnotify-bin
    python3-venv
    python3-pip
    python3-tk
    python3-gi
    gir1.2-ayatanaappindicator3-0.1
  )
  if [ "$CAN_INSTALL_SYS" -eq 1 ]; then
    "${SUDO[@]}" apt-get update -qq || true
    if "${SUDO[@]}" apt-get install -y "${APT_PKGS[@]}"; then
      :
    elif "${SUDO[@]}" apt-get install -y \
      libnotify-bin python3-venv python3-pip python3-tk python3-gi \
      gir1.2-appindicator3-0.1; then
      :
    else
      echo "    (some Debian/Kali packages were unavailable — headless/notification mode still works)"
    fi
  else
    echo "    Skipping (no passwordless sudo). To enable the tray icon + GUI, run:"
    echo "      sudo apt-get install -y libnotify-bin python3-venv python3-pip python3-tk python3-gi gir1.2-ayatanaappindicator3-0.1"
  fi
elif [ "$PKG_MANAGER" = pacman ]; then
  echo "==> Installing system packages (libnotify, libappindicator, PyGObject, Python deps)..."
  PACMAN_PKGS=(
    libnotify
    python
    python-requests
    python-pillow
    python-pystray
    python-pip
    tk
    python-gobject
    python-xlib
    libappindicator-gtk3
  )
  if [ "$CAN_INSTALL_SYS" -eq 1 ]; then
    if "${SUDO[@]}" pacman -S --needed --noconfirm "${PACMAN_PKGS[@]}"; then
      :
    else
      # Some mirrors/toolchains expose the old AppIndicator provider name.
      PACMAN_PKGS=("${PACMAN_PKGS[@]/libappindicator-gtk3/libappindicator}")
      if "${SUDO[@]}" pacman -S --needed --noconfirm "${PACMAN_PKGS[@]}"; then
        :
      else
        echo "    (some Arch packages were unavailable — headless/notification mode still works)"
      fi
    fi
  else
    echo "    Skipping (no passwordless sudo). To enable the tray icon + GUI, run:"
    echo "      sudo pacman -S --needed --noconfirm libnotify python python-requests python-pillow python-pystray python-pip tk python-gobject python-xlib libappindicator-gtk3"
  fi
else
  echo "    Could not detect apt-get or pacman."
  echo "    Install equivalents manually:"
  echo "      libnotify, Python venv/pip, Tk, PyGObject, AppIndicator, Requests, Pillow, pystray"
fi

# ---- python venv -----------------------------------------------------------
echo "==> Creating virtualenv with system site-packages (so PyGObject is visible)..."
if ! python3 -m venv --system-site-packages "$DIR/.venv"; then
  echo "ERROR: could not create a virtualenv." >&2
  if [ "$PKG_MANAGER" = pacman ]; then
    echo "       Install the Python package group, e.g. sudo pacman -S python python-pip" >&2
  else
    echo "       Install python3-venv (e.g. sudo apt-get install -y python3-venv python3-pip)" >&2
  fi
  exit 1
fi
"$PIP" install -q --upgrade pip || true
"$PIP" install -q -r "$DIR/requirements.txt"

# ---- app icon --------------------------------------------------------------
echo "==> Generating app icon..."
"$PY" "$DIR/make_icon.py" || echo "    (icon generation skipped — Pillow missing)"
ICON="$DIR/icon.png"
[ -f "$ICON" ] || ICON="dialog-information"

EXEC_PY="$(desktop_escape "$PY")"
EXEC_SCRIPT="$(desktop_escape "$DIR/ctf_notifier.py")"

# ---- application launcher (Applications menu) ------------------------------
APPS="$HOME/.local/share/applications"
mkdir -p "$APPS"
LAUNCHER="$APPS/ctf-notifier.desktop"
cat > "$LAUNCHER" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=CTF Notifier
GenericName=CTF Browser
Comment=Browse active CTFs worldwide and get reward alerts
Exec="$EXEC_PY" "$EXEC_SCRIPT" --gui
Icon=$ICON
Terminal=false
Categories=System;Security;
Keywords=CTF;security;hacking;OSCP;capture the flag;
StartupNotify=true
EOF
chmod +x "$LAUNCHER"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" 2>/dev/null || true
echo "==> App launcher installed: $LAUNCHER"

# ---- desktop icon (double-click to open the GUI) ---------------------------
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
[ -n "$DESKTOP_DIR" ] || DESKTOP_DIR="$HOME/Desktop"
mkdir -p "$DESKTOP_DIR"
DESK_ICON="$DESKTOP_DIR/CTF Notifier.desktop"
cp "$LAUNCHER" "$DESK_ICON"
chmod +x "$DESK_ICON"
# mark trusted so GNOME/Nautilus/XFCE launch it without an "untrusted" prompt
gio set "$DESK_ICON" metadata::trusted true 2>/dev/null || true
gio set "$DESK_ICON" metadata::xfce-exe-checksum "$(sha256sum "$DESK_ICON" | cut -d' ' -f1)" 2>/dev/null || true
echo "==> Desktop icon placed: $DESK_ICON"

# ---- autostart entry (background notifier in the tray) ---------------------
# Use a generated launcher script instead of a shell command in Exec=: the
# desktop-entry format has its own quoting rules and rejects raw single quotes
# and unquoted semicolons (which the old `sh -c '...'` line contained).
AUTODIR="$HOME/.config/autostart"
mkdir -p "$AUTODIR"
TRAY_LAUNCHER="$DIR/.tray-launcher.sh"
{
  printf '#!/usr/bin/env bash\n'
  printf '# Generated by install.sh - waits for the desktop session, then starts.\n'
  printf 'sleep 15\n'
  printf 'exec %q %q\n' "$PY" "$DIR/ctf_notifier.py"
} > "$TRAY_LAUNCHER"
chmod +x "$TRAY_LAUNCHER"
EXEC_TRAY="$(desktop_escape "$TRAY_LAUNCHER")"
cat > "$AUTODIR/ctf-notifier.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CTF Notifier (background)
Comment=Tray notifier for CTFs with rewards (prizes / vouchers / cert bundles)
Exec="$EXEC_TRAY"
Icon=$ICON
Terminal=false
X-GNOME-Autostart-enabled=true
StartupNotify=false
EOF
echo "==> Autostart (tray notifier) registered: $AUTODIR/ctf-notifier.desktop"

# ---- CLI command wrapper (~/.local/bin/ctf-notifier) -----------------------
BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"
CLI_WRAPPER="$BIN_DIR/ctf-notifier"
{
  printf '#!/usr/bin/env bash\n'
  printf '# Generated by install.sh\n'
  printf 'exec %q %q "$@"\n' "$PY" "$DIR/ctf_notifier.py"
} > "$CLI_WRAPPER"
chmod +x "$CLI_WRAPPER"
echo "==> CLI launcher installed: $CLI_WRAPPER"

echo
echo "Done."
echo "  - Double-click the 'CTF Notifier' icon on your Desktop, or find it in your"
echo "    Applications menu (System/Security), to open the browser window."
echo "  - The background tray notifier also auto-starts at your next login."
echo
echo "Manual commands if you want them:"
echo "  - Browse CTFs (window):  ctf-notifier --gui"
echo "  - Test a notification:   ctf-notifier --test-notify"
echo "  - Start tray now:        ctf-notifier &"
