"""WiFi scanner ka web app: background scan + login wala dashboard."""
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import scanner
from .store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
MAC_OK = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}")
STATIC = {"/app.js": "text/javascript", "/style.css": "text/css"}
DESCRIBE_EVERY = 1800


def data_dir():
    return os.path.abspath(os.environ.get("WIFI_DATA_DIR") or "data")


def number(name, default, low):
    return max(low, int(os.environ.get(name) or default))


class Radar:
    def __init__(self, store):
        self.store = store
        self.interval = number("WIFI_INTERVAL", 20, 5)
        self.subnet = os.environ.get("WIFI_SUBNET") or ""
        self.scan_ports = os.environ.get("WIFI_NO_PORTS", "").lower() not in ("1", "true", "yes")
        self.wake = threading.Event()
        self.described = {}
        self.status = {"net": "", "my_ip": "", "updated": None, "error": ""}

    def scan(self):
        ip = scanner.my_ip()
        if not ip or ip.startswith("127."):
            raise RuntimeError("No network")
        net = scanner.network_of(ip, self.subnet)
        found = scanner.sweep(net, ip)
        # Sirf apna aap dikhe to network band hai; sabko "disconnect" mat likho.
        if len(found) <= 1:
            raise RuntimeError("No other device replied. Check the network.")
        for _, mac, action, addr, _old in self.store.update(found):
            print("%-10s %-15s %s" % (action.upper(), addr, mac), flush=True)
        self.status.update(net=str(net), my_ip=ip, updated=time.time(), error="")
        due = {mac: addr for addr, mac in found.items()
               if time.time() - self.described.get(mac, 0) >= DESCRIBE_EVERY}
        with ThreadPoolExecutor(max_workers=8) as pool:
            infos = pool.map(lambda item: (item[0], scanner.describe(item[1], item[0], self.scan_ports)), due.items())
            for mac, info in infos:
                self.store.describe(mac, info)
                self.described[mac] = time.time()

    def loop(self):
        while True:
            try:
                self.scan()
            except Exception as exc:  # scan thread kabhi band na ho
                self.status["error"] = str(exc)
                print("Scan failed: %s" % exc, flush=True)
            self.wake.wait(self.interval)
            self.wake.clear()


# --- login ---
SESSION_SECONDS = 30 * 24 * 3600
_fails = {}
_fail_lock = threading.Lock()


def saved_secret(name, maker):
    path = os.path.join(data_dir(), name)
    try:
        with open(path, encoding="utf-8") as handle:
            value = handle.read().strip()
        if value:
            return value
    except FileNotFoundError:
        pass
    value = maker()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(value + "\n")
    print("Created %s" % path, flush=True)
    return value


def load_admin():
    user = (os.environ.get("WIFI_ADMIN_USER") or "").strip() or "admin"
    password = (os.environ.get("WIFI_ADMIN_PASSWORD") or "").strip() \
        or saved_secret("admin_password", lambda: secrets.token_urlsafe(9))
    secret = (os.environ.get("WIFI_SESSION_SECRET") or "").strip() \
        or saved_secret("session_secret", lambda: secrets.token_hex(32))
    # Password badalte hi purane login band.
    return user, password, hashlib.sha256((secret + chr(0) + password).encode()).digest()


def sign(key, expires):
    return hmac.new(key, str(expires).encode(), hashlib.sha256).hexdigest()


def session_ok(key, token):
    expires, _, signature = str(token).partition(".")
    if not expires.isdigit() or int(expires) < time.time():
        return False
    return hmac.compare_digest(signature.encode(), sign(key, expires).encode())


class Handler(BaseHTTPRequestHandler):
    radar = None
    user = password = ""
    key = b""
    timeout = 30

    def log_message(self, *args):
        pass

    def send(self, code, kind, body, cookie=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if cookie is not None:
            age = SESSION_SECONDS if cookie else 0
            self.send_header("Set-Cookie", "sid=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d" % (cookie, age))
        self.end_headers()
        self.wfile.write(data)

    def json(self, value, code=200, cookie=None):
        self.send(code, "application/json", json.dumps(value), cookie)

    def file(self, name, kind):
        with open(os.path.join(HERE, "static", name), "rb") as handle:
            self.send(200, kind, handle.read())

    def logged_in(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                return session_ok(self.key, value)
        return False

    def client_ip(self):
        peer = self.client_address[0]
        # cloudflared isi machine se aata hai; asli visitor is header mein hota hai.
        if peer.startswith("127."):
            return (self.headers.get("CF-Connecting-IP") or peer)[:64]
        return peer

    def body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(length)) if 0 < length <= 4096 else {}
        except ValueError:
            data = {}
        return data if isinstance(data, dict) else {}

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        if path == "/":
            return self.file("index.html" if self.logged_in() else "login.html", "text/html")
        if path in STATIC:
            return self.file(path[1:], STATIC[path])
        if path == "/api/health":
            return self.json({"ok": True})
        if not self.logged_in():
            return self.json({"ok": False}, 401)
        store = self.radar.store
        mac = parse_qs(url.query).get("mac", [""])[0].upper()
        if path == "/api/state":
            devices = store.devices()
            return self.json(dict(self.radar.status, devices=devices, events=store.events()))
        if path == "/api/device":
            item = store.device(mac) if MAC_OK.fullmatch(mac) else {}
            if item:
                item.update(mac=mac, net=self.radar.status["net"], my_ip=self.radar.status["my_ip"])
            return self.json(item)
        if path == "/api/ping":
            item = store.device(mac) if MAC_OK.fullmatch(mac) else {}
            return self.json(scanner.ping(item.get("ip")))
        if path == "/api/history.csv":
            return self.send(200, "text/csv", store.export_csv())
        self.json({"ok": False}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.body()
        if path == "/api/login":
            return self.login(data)
        if path == "/api/logout":
            return self.json({"ok": True}, cookie="")
        if not self.logged_in():
            return self.json({"ok": False}, 401)
        if path == "/api/name":
            mac = scanner.clean_mac(data.get("mac"))
            name = " ".join(str(data.get("name") or "").split())
            if not mac or len(name) > 40:
                return self.json({"ok": False}, 400)
            self.radar.store.set_name(mac, name)
            return self.json({"ok": True})
        self.json({"ok": False}, 404)

    def login(self, data):
        ip = self.client_ip()
        with _fail_lock:
            count, until = _fails.get(ip, (0, 0))
        if time.time() < until:
            return self.json({"ok": False}, 429)
        user_ok = hmac.compare_digest(str(data.get("user") or "").strip().encode(), self.user.encode())
        pass_ok = hmac.compare_digest(str(data.get("password") or "").encode(), self.password.encode())
        with _fail_lock:
            if not (user_ok and pass_ok):
                count += 1
                _fails[ip] = (count, time.time() + 60 if count >= 8 else 0)
                return self.json({"ok": False}, 401)
            _fails.pop(ip, None)
        expires = int(time.time()) + SESSION_SECONDS
        self.json({"ok": True}, cookie="%d.%s" % (expires, sign(self.key, expires)))


def main():
    global SESSION_SECONDS
    SESSION_SECONDS = number("WIFI_SESSION_DAYS", 30, 1) * 24 * 3600
    folder = data_dir()
    os.makedirs(folder, exist_ok=True)
    Handler.user, Handler.password, Handler.key = load_admin()
    radar = Radar(Store(folder, number("WIFI_LEAVE_AFTER", 180, 60)))
    Handler.radar = radar
    host = os.environ.get("WIFI_HOST") or "0.0.0.0"
    port = number("PORT", 8765, 1)
    server = ThreadingHTTPServer((host, port), Handler)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    threading.Thread(target=radar.loop, daemon=True).start()
    print("Running on port %d, login user %s, data in %s" % (port, Handler.user, folder), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

