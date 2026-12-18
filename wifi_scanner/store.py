"""Sab kuch ek SQLite file (history.db) mein: devices, events, naam, scanner kab chalu tha."""
import csv
import glob
import io
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT DEFAULT '', vendor TEXT DEFAULT '',
    type TEXT DEFAULT '', ports TEXT DEFAULT '[]', first_seen REAL, last_seen REAL, online INTEGER);
CREATE TABLE IF NOT EXISTS events (at REAL, mac TEXT, action TEXT, ip TEXT, old_ip TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS events_at ON events (at);
CREATE INDEX IF NOT EXISTS events_mac ON events (mac, at);
CREATE TABLE IF NOT EXISTS names (mac TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS runs (start REAL, stop REAL);
"""


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


class Store:
    def __init__(self, folder, leave_after=180, now=None):
        os.makedirs(folder, exist_ok=True)
        self.folder = folder
        self.leave_after = leave_after
        self.started = now if now is not None else time.time()
        self.lock = threading.RLock()
        self.db = sqlite3.connect(os.path.join(folder, "history.db"), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        if not self.db.execute("SELECT 1 FROM devices LIMIT 1").fetchone():
            with self.db:
                self._import_old()

    # --- purane version ka data, sirf ek baar. Purani files waise hi rehti hain. ---
    def _import_old(self):
        files = glob.glob(os.path.join(self.folder, "*", "known_devices.json"))
        files.sort(key=os.path.getmtime)
        for path in [os.path.join(self.folder, "known_devices.json")] + files:
            data = _read_json(path)
            data = data.get("known_devices", data) if isinstance(data, dict) else {}
            for mac, name in data.items():
                if ":" in mac and isinstance(name, str) and name:
                    self.db.execute("INSERT OR REPLACE INTO names VALUES (?,?)", (mac.upper(), name[:40]))
        old = _read_json(os.path.join(self.folder, "events.json"))
        if not isinstance(old, dict):
            return
        present = old.get("present") or {}
        events = {}
        for row in old.get("events") or []:
            self._keep_old(events, row.get("mac"), row)
        for key, item in (old.get("seen") or {}).items():
            mac = str(item.get("mac") or "")
            if not key.startswith("m:") or not mac:
                continue
            self.db.execute(
                "INSERT OR REPLACE INTO devices VALUES (?,?,?,?,?,?,?,?,?)",
                (mac, item.get("ip") or "", item.get("hostname") or "", item.get("vendor") or "",
                 item.get("type") or "", json.dumps(item.get("ports") or []),
                 item.get("first_seen"), item.get("last_seen"), int(key in present)))
            for row in item.get("log") or []:
                self._keep_old(events, mac, row)
        self.db.executemany("INSERT INTO events VALUES (?,?,?,?,?)", sorted(events.values()))
        self.db.executemany("INSERT INTO runs VALUES (?,?)",
                            [r for r in old.get("runs") or [] if len(r) == 2])

    @staticmethod
    def _keep_old(events, mac, row):
        at, action = row.get("at"), row.get("action")
        if mac and ":" in mac and action and isinstance(at, (int, float)):
            events[(round(at, 3), mac, action)] = (at, mac, action, row.get("ip") or "", row.get("old_ip") or "")

    # --- har scan ke baad ---
    def update(self, found, now=None):
        """found = {ip: mac}. Naye events ki list lautata hai."""
        now = now if now is not None else time.time()
        by_mac = {}
        for ip, mac in sorted(found.items()):
            by_mac.setdefault(mac, []).append(ip)
        fresh = []
        with self.lock, self.db:
            known = {r["mac"]: r for r in self.db.execute("SELECT mac, ip, online, last_seen FROM devices")}
            for mac, ips in by_mac.items():
                row = known.get(mac)
                ip = row["ip"] if row and row["ip"] in ips else ips[0]
                if not row:
                    self.db.execute("INSERT INTO devices (mac, ip, first_seen, last_seen, online) "
                                    "VALUES (?,?,?,?,1)", (mac, ip, now, now))
                    fresh.append((now, mac, "connect", ip, ""))
                    continue
                if not row["online"]:
                    fresh.append((now, mac, "connect", ip, ""))
                if row["ip"] != ip:
                    fresh.append((now, mac, "ip", ip, row["ip"]))
                self.db.execute("UPDATE devices SET ip=?, last_seen=?, online=1 WHERE mac=?", (ip, now, mac))
            for mac, row in known.items():
                # Restart ke baad bhi utna hi samay do. Samay wahi likho jab aakhri baar dikha.
                if row["online"] and mac not in by_mac and \
                        now - max(row["last_seen"] or 0, self.started) > self.leave_after:
                    fresh.append((row["last_seen"], mac, "disconnect", row["ip"], ""))
                    self.db.execute("UPDATE devices SET online=0 WHERE mac=?", (mac,))
            self.db.executemany("INSERT INTO events VALUES (?,?,?,?,?)", fresh)
            run = self.db.execute("SELECT rowid, stop FROM runs ORDER BY stop DESC LIMIT 1").fetchone()
            if run and now - run["stop"] <= max(180, self.leave_after):
                self.db.execute("UPDATE runs SET stop=? WHERE rowid=?", (now, run["rowid"]))
            else:
                self.db.execute("INSERT INTO runs VALUES (?,?)", (now, now))
        return fresh

    def describe(self, mac, info):
        with self.lock, self.db:
            # Khali jawab se pehle ka pata mat mitao.
            for field in ("hostname", "vendor", "type"):
                if info.get(field):
                    self.db.execute("UPDATE devices SET %s=? WHERE mac=?" % field, (info[field], mac))
            if info.get("ports"):
                self.db.execute("UPDATE devices SET ports=? WHERE mac=?", (json.dumps(info["ports"]), mac))

    def set_name(self, mac, name):
        with self.lock, self.db:
            if name:
                self.db.execute("INSERT OR REPLACE INTO names VALUES (?,?)", (mac, name))
            else:
                self.db.execute("DELETE FROM names WHERE mac=?", (mac,))

    # --- padhna ---
    def _rows(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def devices(self):
        rows = self._rows("SELECT d.*, COALESCE(n.name, '') AS name FROM devices d "
                          "LEFT JOIN names n USING (mac) ORDER BY d.online DESC, d.last_seen DESC")
        for row in rows:
            row["ports"] = json.loads(row["ports"] or "[]")
            row["online"] = bool(row["online"])
        return rows

    def events(self, limit=200):
        return self._rows("SELECT e.*, COALESCE(n.name, '') AS name FROM events e "
                          "LEFT JOIN names n USING (mac) ORDER BY e.at DESC LIMIT ?", (limit,))

    def device(self, mac):
        found = [d for d in self.devices() if d["mac"] == mac]
        if not found:
            return {}
        item = found[0]
        item["log"] = self._rows("SELECT at, action, ip, old_ip FROM events WHERE mac=? ORDER BY at", (mac,))
        ips = []
        for ev in item["log"]:
            if ev["ip"] and ev["action"] != "disconnect" and (not ips or ips[-1]["ip"] != ev["ip"]):
                ips.append({"ip": ev["ip"], "at": ev["at"]})
        if not ips:
            ips = [{"ip": item["ip"], "at": item["first_seen"]}]
        item["ips"] = ips
        item["runs"] = [[r["start"], r["stop"]] for r in self._rows("SELECT * FROM runs ORDER BY start")]
        return item

    def export_csv(self):
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["time", "action", "name", "mac", "ip", "old_ip", "hostname"])
        for r in self._rows("SELECT e.*, n.name, d.hostname FROM events e LEFT JOIN names n USING (mac) "
                            "LEFT JOIN devices d USING (mac) ORDER BY e.at DESC"):
            cells = [str(r[f] or "") for f in ("name", "mac", "ip", "old_ip", "hostname")]
            # "=" se shuru hone wala naam spreadsheet mein formula na bane
            cells = ["'" + c if c[:1] in ("=", "+", "-", "@") else c for c in cells]
            writer.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["at"])), r["action"]] + cells)
        return out.getvalue()
