import ipaddress
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wifi_scanner import scanner, web
from wifi_scanner.__main__ import load_env
from wifi_scanner.store import Store

A, B = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"
T = 1_800_000_000.0


class ScannerTest(unittest.TestCase):
    def test_only_answering_neighbours(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        text = ("192.168.1.2 dev e lladdr aa:bb:cc:00:00:01 REACHABLE\n"
                "192.168.1.3 dev e lladdr aa:bb:cc:00:00:02 STALE\n"
                "192.168.1.4 dev e FAILED\n"
                "172.17.0.2 dev d lladdr aa:bb:cc:00:00:02 REACHABLE\n")
        self.assertEqual(scanner.parse_neighbours(text, net), {"192.168.1.2": A})

    def test_macos_arp_table(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        text = ("? (192.168.1.2) at aa:bb:cc:0:0:1 on en0 ifscope [ethernet]\n"
                "? (192.168.1.3) at (incomplete) on en0 ifscope [ethernet]\n"
                "? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n")
        self.assertEqual(scanner.parse_arp(text, net), {"192.168.1.2": A})


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def actions(self, store, found, at):
        return [(e[2], e[3], e[0] - T) for e in store.update(found, now=T + at)]

    def test_join_leave_return_and_ip_change(self):
        store = Store(self.dir, 60, now=T)
        self.assertEqual(len(self.actions(store, {"10.0.0.2": A, "10.0.0.3": B}, 0)), 2)
        self.assertEqual(self.actions(store, {"10.0.0.2": A}, 30), [])
        self.assertEqual(self.actions(store, {"10.0.0.2": A}, 90), [("disconnect", "10.0.0.3", 0)])
        self.assertEqual(self.actions(store, {"10.0.0.2": A, "10.0.0.3": B}, 120), [("connect", "10.0.0.3", 120)])
        self.assertEqual(self.actions(store, {"10.0.0.9": A, "10.0.0.3": B}, 150), [("ip", "10.0.0.9", 150)])
        self.assertEqual([i["ip"] for i in store.device(A)["ips"]], ["10.0.0.2", "10.0.0.9"])

    def test_restart_gives_grace(self):
        Store(self.dir, 60, now=T).update({"10.0.0.2": A}, now=T)
        store = Store(self.dir, 60, now=T + 1000)
        self.assertEqual(self.actions(store, {}, 1030), [])
        self.assertEqual(self.actions(store, {}, 1061), [("disconnect", "10.0.0.2", 0)])
        self.assertEqual(len(store.device(A)["runs"]), 2)

    def test_old_data_imported_once(self):
        os.mkdir(os.path.join(self.dir, "AA-BB"))
        with open(os.path.join(self.dir, "AA-BB", "known_devices.json"), "w") as handle:
            json.dump({"scanner_mac": B, "known_devices": {A: "=TV"}}, handle)
        row = {"mac": A, "ip": "10.0.0.2", "action": "connect", "at": T}
        with open(os.path.join(self.dir, "events.json"), "w") as handle:
            json.dump({"events": [row], "present": {"m:" + A: {}}, "runs": [[T, T + 5]],
                       "seen": {"m:" + A: {"mac": A, "ip": "10.0.0.2", "first_seen": T,
                                           "last_seen": T + 5, "log": [row]}}}, handle)
        for _ in range(2):
            store = Store(self.dir)
        self.assertEqual(len(store.events()), 1)
        self.assertEqual((store.devices()[0]["name"], store.devices()[0]["online"]), ("=TV", True))
        self.assertIn("'=TV", store.export_csv())


class WebTest(unittest.TestCase):
    def test_login_required_and_works(self):
        store = Store(tempfile.mkdtemp())
        store.update({"10.0.0.2": A})
        web.Handler.radar = web.Radar(store)
        web.Handler.user, web.Handler.password, web.Handler.key = "admin", "pw", b"k"
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = "http://127.0.0.1:%d" % server.server_port

        def get(path, data=None, cookie=""):
            body = json.dumps(data).encode() if data is not None else None
            return urllib.request.urlopen(urllib.request.Request(base + path, body, {"Cookie": cookie}), timeout=5)

        for path in ("/api/state", "/api/history.csv", "/api/device?mac=" + A):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                get(path)
            self.assertEqual(caught.exception.code, 401)
        with self.assertRaises(urllib.error.HTTPError):
            get("/api/login", {"user": "admin", "password": "bad"})
        cookie = get("/api/login", {"user": "admin", "password": "pw"}).headers["Set-Cookie"].split(";")[0]
        get("/api/name", {"mac": A, "name": "TV"}, cookie)
        self.assertEqual(json.load(get("/api/state", cookie=cookie))["devices"][0]["name"], "TV")
        self.assertEqual(json.load(get("/api/device?mac=" + A, cookie=cookie))["mac"], A)
        for path in ("/", "/app.js", "/style.css"):
            self.assertEqual(get(path, cookie=cookie).status, 200)
        with self.assertRaises(urllib.error.HTTPError):
            get("/../web.py", cookie=cookie)


class EnvFileTest(unittest.TestCase):
    def test_env_file_does_not_override_real_environment(self):
        path = os.path.join(tempfile.mkdtemp(), ".env")
        with open(path, "w") as handle:
            handle.write("# note\nNS_A='from file'\nNS_B=2\nNS_EMPTY=\n")
        os.environ["NS_B"] = "real"
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in ("NS_A", "NS_B")])
        load_env(path)
        self.assertEqual((os.environ["NS_A"], os.environ["NS_B"]), ("from file", "real"))
        self.assertNotIn("NS_EMPTY", os.environ)


if __name__ == "__main__":
    unittest.main()
