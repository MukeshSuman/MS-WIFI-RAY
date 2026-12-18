"""Network par kaun hai. Server ke liye Linux (host network); macOS local testing ke liye."""
import ipaddress
import os
import socket
import subprocess
import sys
import time

MAC_OS = sys.platform == "darwin"

PORTS = {22: "SSH", 80: "HTTP", 443: "HTTPS", 554: "RTSP", 1883: "MQTT",
         3000: "3000", 8080: "8080", 62078: "iOS"}

# MAC ke pehle 3 byte (OUI) se company
_ESPRESSIF = """24:0A:C4 24:6F:28 24:62:AB 30:AE:A4 3C:71:BF 7C:9E:BD 84:CC:A8 8C:AA:B5
A4:CF:12 AC:67:B2 B4:E6:2D BC:DD:C2 C4:4F:33 CC:50:E3 E8:DB:84 EC:94:CB F0:08:D1
08:3A:F2 34:86:5D 40:22:D8 48:3F:DA 58:BF:25 78:21:84 94:B9:7E C8:C9:A3 D8:BF:C0
A8:42:E3 E0:5A:1B 10:52:1C 30:C6:F7 3C:61:05 4C:11:AE 64:B7:08 80:7D:3A 98:F4:AB
9C:9C:1F A0:20:A6 B8:D6:1A C8:2B:96 CC:DB:A7 E8:68:E7 EC:FA:BC 08:B6:1F 70:B8:F6
84:F3:EB"""
VENDORS = {p: "Espressif (ESP32/ESP8266)" for p in _ESPRESSIF.split()}
VENDORS.update({p: "Raspberry Pi" for p in "B8:27:EB DC:A6:32 E4:5F:01 D8:3A:DD 2C:CF:67".split()})


def clean_mac(text):
    parts = str(text or "").replace("-", ":").split(":")
    if len(parts) != 6:
        return ""
    try:
        values = [int(p, 16) for p in parts]
    except ValueError:
        return ""
    if not any(values) or all(v == 255 for v in values) or any(v > 255 for v in values):
        return ""
    return ":".join("%02X" % v for v in values)


def my_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("8.8.8.8", 80))  # packet nahi jata, sirf route se apna IP
            return sock.getsockname()[0]
        except OSError:
            return ""


def network_of(ip, subnet=""):
    net = ipaddress.ip_network(subnet or ip + "/24", strict=False)
    if net.num_addresses > 1024:
        raise ValueError("Subnet is too large. Use a /24.")
    return net


def parse_arp(text, net):
    """macOS `arp -an` -> {ip: mac}."""
    found = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] != "at":
            continue
        ip, mac = parts[1].strip("()"), clean_mac(parts[3])
        if mac and ipaddress.ip_address(ip) in net:
            found[ip] = mac
    return found


def own_mac(ip):
    if MAC_OS:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
        mac = ""
        for line in out.splitlines():
            parts = line.split()
            if not line.startswith((" ", "\t")):
                mac = ""
            elif parts and parts[0] == "ether":
                mac = clean_mac(parts[1])
            elif parts[:2] == ["inet", ip]:
                return mac
        return ""
    out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True,
                         text=True, timeout=5).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[3].split("/")[0] == ip:
            try:
                with open("/sys/class/net/%s/address" % parts[1]) as handle:
                    return clean_mac(handle.read().strip())
            except OSError:
                return ""
    return ""


def parse_neighbours(text, net):
    """`ip neigh` ka output -> {ip: mac}, sirf jinhone abhi jawab diya."""
    found = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[-1] not in ("REACHABLE", "DELAY", "PERMANENT") or "lladdr" not in parts:
            continue
        mac = clean_mac(parts[parts.index("lladdr") + 1])
        if mac and ipaddress.ip_address(parts[0]) in net:
            found[parts[0]] = mac
    return found


def sweep(net, ip, wait=10.0):
    """Har address par ek khali UDP packet; kernel khud ARP poochhta hai. Koi ping process nahi."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        for host in net.hosts():
            try:
                sock.sendto(b"", (str(host), 9))
            except OSError:
                pass
    time.sleep(wait)
    command = ["/usr/sbin/arp", "-an"] if MAC_OS else ["ip", "-4", "neigh", "show"]
    out = subprocess.run(command, capture_output=True, text=True, timeout=8, check=True).stdout
    found = (parse_arp if MAC_OS else parse_neighbours)(out, net)
    mac = own_mac(ip)
    if mac and ipaddress.ip_address(ip) in net:
        found[ip] = mac
    return found


def is_private_mac(mac):
    return len(mac) == 17 and mac[1] in "26AE"


def describe(ip, mac, scan_ports=True):
    ports = []
    if scan_ports:
        for port, name in PORTS.items():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.3)
                if sock.connect_ex((ip, port)) == 0:
                    ports.append(name)
    try:
        hostname = socket.gethostbyaddr(ip)[0][:60]
    except OSError:
        hostname = ""
    vendor = VENDORS.get(mac[:8], "Private/Random MAC" if is_private_mac(mac) else "")
    kind = ""
    if "Espressif" in vendor:
        kind = "ESP32/ESP8266"
    elif "Raspberry" in vendor:
        kind = "Raspberry Pi"
    elif "RTSP" in ports:
        kind = "Camera"
    elif "iOS" in ports:
        kind = "Apple device"
    elif is_private_mac(mac):
        kind = "Phone (likely)"
    elif "SSH" in ports:
        kind = "Linux/NAS/PC"
    elif "HTTP" in ports:
        kind = "Web panel device"
    return {"hostname": hostname, "ports": ports, "vendor": vendor, "type": kind}


def ping(ip):
    """Device page ka button: 4 ping."""
    try:
        ip = str(ipaddress.IPv4Address(ip or ""))
    except ValueError:
        return {}
    try:
        env = dict(os.environ, LANG="C")
        out = subprocess.run(["ping", "-c", "4", "-W", "1000" if MAC_OS else "1", ip], capture_output=True,
                             text=True, timeout=10, env=env).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    result = {"ip": ip, "min": None, "avg": None, "max": None, "loss": None}
    for line in out.splitlines():
        if "packet loss" in line:
            result["loss"] = float(line.split("% packet loss")[0].split()[-1])
        elif "min/avg/max" in line:
            low, mid, high = line.split("=")[1].split()[0].split("/")[:3]
            result.update(min=float(low), avg=float(mid), max=float(high))
    return result
