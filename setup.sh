#!/usr/bin/env bash
# WiFi scanner setup (Linux / macOS). Madad: ./setup.sh help
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="$DIR/.env"
OS="$(uname -s)"
LABEL="in.msuman.wifi-scanner"
UNIT="wifi-scanner"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
MAC_LOG="$HOME/Library/Logs/wifi-scanner.log"

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# macOS par Apple wala Python hi: Homebrew Python ko MAC address nahi milte.
python_bin() {
  if [ "$OS" = "Darwin" ]; then
    /usr/bin/python3 -c 'pass' >/dev/null 2>&1 || die "Python nahi mila. Pehle chalayein: xcode-select --install"
    echo /usr/bin/python3
  else
    command -v python3 || die "python3 install karein (sudo apt install python3)"
  fi
}

env_get() {
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -1 | sed -e "s/^'\(.*\)'\$/\1/" -e 's/^"\(.*\)"$/\1/'
}

# Value environment se jaati hai, taaki password process list mein na dikhe.
env_set() {
  SET_KEY="$1" SET_VALUE="$2" SET_FILE="$ENV_FILE" "$(python_bin)" -I - <<'PY'
import os
path, key, value = os.environ["SET_FILE"], os.environ["SET_KEY"], os.environ["SET_VALUE"]
try:
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
except FileNotFoundError:
    lines = []
new = "%s='%s'" % (key, value)
for i, line in enumerate(lines):
    if line.startswith(key + "="):
        lines[i] = new
        break
else:
    lines.append(new)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")
os.chmod(path, 0o600)
PY
}

ask_password() {
  local one two
  while true; do
    printf 'Dashboard ka password (kam se kam 8 akshar): '
    IFS= read -rs one || die "Password nahi mila."
    printf '\nDobara likhein: '
    IFS= read -rs two || die "Password nahi mila."
    printf '\n'
    if [ "$one" != "$two" ]; then say "Dono alag hain, phir se."; continue; fi
    if [ "${#one}" -lt 8 ]; then say "Bahut chhota hai."; continue; fi
    case "$one" in *"'"*) say "Password mein ' (single quote) na rakhein."; continue ;; esac
    break
  done
  env_set WIFI_ADMIN_PASSWORD "$one"
}

configure() {
  if [ ! -f "$ENV_FILE" ]; then
    (umask 077; cp "$DIR/.env.example" "$ENV_FILE")
  fi
  chmod 600 "$ENV_FILE"
  if [ -z "$(env_get WIFI_ADMIN_PASSWORD)" ]; then
    ask_password
  else
    say "Password .env mein pehle se hai. Badalne ke liye: ./setup.sh password"
  fi
  # Naya install ho to data alag folder mein. Purana data ho to jagah mat badlo.
  if [ -z "$(env_get WIFI_DATA_DIR)" ] && [ ! -f "$DIR/events.json" ] && [ ! -f "$DIR/known_devices.json" ]; then
    env_set WIFI_DATA_DIR data
  fi
  say "Settings: $ENV_FILE"
}

port() { local p; p="$(env_get PORT)"; echo "${p:-8765}"; }

port_busy() {
  "$(python_bin)" -I -c 'import socket,sys
s=socket.socket(); s.settimeout(0.5)
sys.exit(0 if s.connect_ex(("127.0.0.1",int(sys.argv[1])))==0 else 1)' "$(port)"
}

xml() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

service_file() {
  if [ "$OS" = "Darwin" ]; then
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$(python_bin)</string>
    <string>$(xml "$DIR/wifi_scanner.py")</string>
    <string>--web</string>
  </array>
  <key>WorkingDirectory</key><string>$(xml "$DIR")</string>
  <key>EnvironmentVariables</key><dict><key>PYTHONUNBUFFERED</key><string>1</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardOutPath</key><string>$(xml "$MAC_LOG")</string>
  <key>StandardErrorPath</key><string>$(xml "$MAC_LOG")</string>
</dict>
</plist>
EOF
  else
    cat <<EOF
[Unit]
Description=WiFi device scanner
Wants=network-online.target
After=network-online.target

[Service]
User=$(id -un)
WorkingDirectory=$DIR
Environment=PYTHONUNBUFFERED=1
ExecStart="$(python_bin)" "$DIR/wifi_scanner.py" --web
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  fi
}

root() { if [ "$(id -u)" = "0" ]; then "$@"; else sudo "$@"; fi; }

stop_service() {
  if [ "$OS" = "Darwin" ]; then
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  else
    root systemctl stop "$UNIT" 2>/dev/null || true
  fi
}

start_service() {
  if [ "$OS" = "Darwin" ]; then
    [ -f "$PLIST" ] || die "Service install nahi hai. Chalayein: ./setup.sh"
    launchctl bootstrap "gui/$(id -u)" "$PLIST"
  else
    root systemctl start "$UNIT"
  fi
}

restart_service() { stop_service; sleep 1; start_service; }

install_service() {
  if [ "$OS" = "Linux" ]; then
    command -v systemctl >/dev/null || die "systemd nahi mila. Docker use karein (SETUP.md dekhein)."
    command -v ping >/dev/null || die "ping install karein: sudo apt install iputils-ping"
    command -v ip >/dev/null || die "ip install karein: sudo apt install iproute2"
  elif [ "$OS" != "Darwin" ]; then
    die "Yeh script sirf Linux aur macOS ke liye hai."
  fi
  stop_service
  sleep 1
  if port_busy; then
    die "Port $(port) par pehle se kuch chal raha hai. Use band karein (Ctrl+C), ya .env mein PORT badlein."
  fi
  if [ "$OS" = "Darwin" ]; then
    mkdir -p "$(dirname "$PLIST")" "$(dirname "$MAC_LOG")"
    service_file > "$PLIST"
    start_service
  else
    service_file | root tee "/etc/systemd/system/$UNIT.service" >/dev/null
    root systemctl daemon-reload
    root systemctl enable --now "$UNIT"
  fi
}

address() {
  local ip
  ip="$("$(python_bin)" -I -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
try:
    s.connect(("8.8.8.8",80)); print(s.getsockname()[0])
except OSError:
    print("127.0.0.1")')"
  say "Isi computer par:      http://127.0.0.1:$(port)"
  say "Office ke WiFi se:     http://$ip:$(port)"
  say "Login user:            $(u="$(env_get WIFI_ADMIN_USER)"; echo "${u:-admin}")"
}

status() {
  if port_busy; then say "Chal raha hai."; address; else say "Band hai. Log dekhein: ./setup.sh logs"; fi
}

logs() {
  if [ "$OS" = "Darwin" ]; then tail -n 50 "$MAC_LOG"; else root journalctl -u "$UNIT" -n 50 --no-pager; fi
}

uninstall() {
  stop_service
  if [ "$OS" = "Darwin" ]; then
    rm -f "$PLIST"
  else
    root systemctl disable "$UNIT" 2>/dev/null || true
    root rm -f "/etc/systemd/system/$UNIT.service"
    root systemctl daemon-reload
  fi
  say "Service hata di. Data aur .env waise hi hain."
}

[ -z "${SUDO_USER:-}" ] || die "sudo ke bina chalayein. Zaroorat hogi to script khud poochhegi."

case "${1:-install}" in
  install)
    configure
    install_service
    sleep 3
    status
    ;;
  configure) configure ;;
  password)
    ask_password
    say "Naya password save ho gaya. Service restart karein: ./setup.sh restart"
    ;;
  status) status ;;
  logs) logs ;;
  restart) restart_service; sleep 3; status ;;
  stop) stop_service; say "Band kar diya." ;;
  uninstall) uninstall ;;
  print-service) service_file ;;
  *)
    say "Use: ./setup.sh [install|configure|password|status|logs|restart|stop|uninstall]"
    ;;
esac
