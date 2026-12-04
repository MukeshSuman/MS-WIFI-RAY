#!/usr/bin/env python3
"""
Website: every device connected to the WiFi this computer is on.

    python wifi_scanner.py --web
    docker compose up -d --build

Join another WiFi and the page lists that network instead.
A browser cannot see nearby phones by itself. The scan runs on this computer.
Docker sees WiFi only when the container uses host networking (Linux).
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import wifi_scanner

MAC_OK = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}")
UNLOCK_CODE = os.environ.get("WIFI_UNLOCK_CODE") or "9199"

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WiFi devices</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #121611; color: #e7f0df; font: 16px/1.4 ui-sans-serif, system-ui, sans-serif; }
  header, .wrap { padding: 18px; }
  .headrow { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
  h1 { margin: 0; font-size: 28px; line-height: 1.15; }
  .sub { color: #9aa892; margin: 6px 0 0; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
  button {
    background: #243022; color: #e7f0df; border: 1px solid #3d4d38;
    border-radius: 8px; padding: 8px 12px; cursor: pointer; font: inherit;
  }
  button.primary { background: #31461c; border-color: #6d8f32; color: #d6ff6a; }
  .meta { display: flex; gap: 16px; flex-wrap: wrap; color: #9aa892; padding: 0 18px; }
  .meta b { color: #e7f0df; }
  #alert {
    display: none; margin: 14px 18px 0; padding: 12px 14px; border-radius: 12px;
    background: #24310f; border: 1px solid #6d8f32; color: #d6ff6a;
  }
  #alert.show { display: block; }
  #err { color: #ff8b8b; padding: 8px 18px 0; }
  .panel { margin: 14px 18px 18px; background: #1b2119; border: 1px solid #2c3528; border-radius: 12px; overflow: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 8px 10px; white-space: nowrap; vertical-align: middle; }
  th { color: #9aa892; font-size: 12px; border-bottom: 1px solid #2c3528; }
  td { border-bottom: 1px solid #232a21; }
  tr.c0 td { color: #5ce1ff; }
  tr.c1 td { color: #5ddea0; }
  tr.c2 td { color: #f0d060; }
  tr.c3 td { color: #e48bff; }
  tr.c4 td { color: #8eb0ff; }
  tr.c5 td { color: #ff8b8b; }
  tr.c6 td { color: #f4f4f4; }
  .new { color: #ff8b8b; font-weight: 700; }
  .namebox { display: flex; gap: 4px; }
  .namebox input {
    width: 120px; background: #121611; color: #e7f0df;
    border: 1px solid #3d4d38; border-radius: 6px; padding: 4px 6px;
  }
  .empty { color: #9aa892; padding: 16px; }
  .log h2 { margin: 0; padding: 12px 12px 0; font-size: 14px; color: #9aa892; }
  .log .rows { padding: 8px 12px 12px; }
  .log .more { margin: 0 12px 12px; }
  .online { color: #5ddea0; font-weight: 700; }
  .offline { color: #9aa892; }
  #deviceView { padding-bottom: 20px; }
  #deviceView[hidden] { display: none; }
  .dsec { padding: 14px; }
  .dsec h2 { margin: 8px 0 6px; font-size: 18px; }
  .dsec p { margin: 4px 0 8px; }
  .dsec .more { margin-top: 10px; }
  .label { color: #9aa892; font-size: 13px; display: block; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin: 14px 18px; }
  .card { background: #1b2119; border: 1px solid #2c3528; border-radius: 12px; padding: 12px; }
  .card b { display: block; margin: 4px 0; font-size: 17px; }
  .dayrow { display: grid; grid-template-columns: 150px 1fr 80px; gap: 10px; align-items: center; margin: 6px 0; font-size: 13px; }
  .bar { position: relative; height: 16px; background: #121611; border: 1px solid #2c3528; border-radius: 4px; overflow: hidden; }
  .bar i { position: absolute; top: 0; bottom: 0; }
  .bar i.on { background: #5ddea0; }
  .bar i.gap { background: repeating-linear-gradient(45deg, #3d4d38 0 4px, #121611 4px 8px); }
  .log .rows div { padding: 6px 0; border-bottom: 1px solid #232a21; }
  .log .when { color: #9aa892; margin-right: 10px; }
  .log .connect { color: #5ddea0; font-weight: 700; margin-right: 10px; }
  .log .disconnect { color: #ff8b8b; font-weight: 700; margin-right: 10px; }
  button.mac {
    background: none; border: 0; padding: 0; color: inherit;
    font: inherit; cursor: pointer; text-decoration: underline;
  }
  button.dot {
    position: fixed; top: 12px; right: 12px; z-index: 20;
    width: 14px; height: 14px; padding: 0; border: 0; border-radius: 50%;
    background: transparent; cursor: default; outline: none;
  }
  #gate {
    display: none; position: fixed; inset: 0; z-index: 30;
    background: rgba(0, 0, 0, 0.55); padding: 64px 16px 16px;
  }
  #gate.show { display: block; }
  .sheet {
    width: min(440px, 100%); margin: 0 0 0 auto; background: #1b2119;
    border: 1px solid #3d4d38; border-radius: 14px; padding: 16px;
  }
  .sheet.wide {
    width: min(1080px, 100%); max-height: calc(100vh - 88px); overflow: auto;
  }
  .sheet .panel { margin: 12px 0 0; }
  .sheet .sub { margin: 0; }
  .sheet h2 { margin: 0 0 12px; font-size: 18px; color: #e7f0df; }
  .sheet input {
    width: 100%; margin-bottom: 10px; background: #121611; color: #e7f0df;
    border: 1px solid #3d4d38; border-radius: 8px; padding: 8px 10px; font: inherit;
  }
  .sheet .rowb { display: flex; gap: 8px; justify-content: flex-end; }
  #gatemsg { min-height: 1.2em; color: #ff8b8b; margin: 8px 0 0; }
  .wifi { padding: 8px 0; border-bottom: 1px solid #232a21; }
  .wifi b { display: block; }
  .wifi span, .iface { color: #9aa892; font-size: 14px; }
  .iface { padding: 4px 0; }
  .on { color: #d6ff6a; }
  #tabs { display: flex; gap: 8px; padding: 14px 18px 0; }
  button.tab.on { background: #31461c; border-color: #6d8f32; color: #d6ff6a; }
  #wifiView[hidden], #historyView[hidden], #systemView[hidden] { display: none; }
  .battery { padding: 22px; }
  .batt-top { display: flex; align-items: center; gap: 18px; }
  .batt-pct { font-size: 64px; line-height: 1; font-weight: 700; }
  .batt-bar { height: 12px; margin-top: 18px; background: #121611; border-radius: 99px; overflow: hidden; }
  #battFill { height: 100%; width: 0; background: #6d8f32; }
  #battFill.low { background: #ff8b8b; }
  #battFill.mid { background: #f0d060; }
  #battFill.charge { background: #5ddea0; }
</style>
</head>
<body>
<button id="dot" class="dot" type="button" aria-label="Network"></button>
<div id="gate">
  <div class="sheet">
    <h2 id="gateTitle">Code</h2>
    <form id="gateForm">
      <input id="gateCode" inputmode="numeric" autocomplete="off" aria-label="Code">
      <div class="rowb">
        <button type="button" id="gateClose">Close</button>
        <button type="submit" class="primary" id="gateGo">Open</button>
      </div>
    </form>
    <p id="gateMsg"></p>
    <div id="gateList"></div>
  </div>
</div>
<header>
  <div class="headrow">
    <div>
      <h1 id="ssid">Connected devices</h1>
      <p class="sub" id="sub">Devices and the connect/disconnect log for this system.</p>
    </div>
    <button type="button" id="logout">Logout</button>
  </div>
</header>
<div id="tabs">
  <button type="button" id="tabWifi" class="tab on">WiFi Now</button>
  <button type="button" id="tabHistory" class="tab">WiFi History</button>
  <button type="button" id="tabSystem" class="tab">System</button>
</div>
<div id="wifiView">
<div class="meta">
  <div>Devices <b id="count">0</b></div>
  <div id="status">Scanning...</div>
</div>
<div id="err"></div>
<div id="alert"></div>
<div class="panel">
  <table>
    <thead>
      <tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Type</th><th>Hostname</th><th>Ports</th><th>Name</th></tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
  <div class="empty" id="empty">Scanning.</div>
</div>
<div class="panel log">
  <h2>Recent activity</h2>
  <div class="rows" id="recent"></div>
</div>
</div>
<div id="historyView" hidden>
<div class="meta">
  <div>Ever connected <b id="histCount">0</b></div>
  <div>Online now <b id="onlineCount">0</b></div>
</div>
<div class="panel">
  <table>
    <thead>
      <tr><th>Status</th><th>Name</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>First seen</th><th>Last seen</th></tr>
    </thead>
    <tbody id="seenRows"></tbody>
  </table>
</div>
<div class="panel log">
  <h2>Connect / Disconnect</h2>
  <div class="rows" id="log"></div>
  <button type="button" class="more" id="logMore" hidden>Show more</button>
</div>
</div>
<div id="deviceView" hidden></div>
<div id="systemView" hidden>
  <div class="panel battery">
    <div class="batt-top">
      <div class="batt-pct" id="battPct">—</div>
      <div>
        <div id="battStatus" class="batt-status"></div>
        <div id="battSource" class="sub"></div>
        <div id="battRemain" class="sub"></div>
      </div>
    </div>
    <div class="batt-bar"><div id="battFill"></div></div>
  </div>
</div>
<script>
const ssidEl = document.getElementById("ssid");
const subEl = document.getElementById("sub");
const rowsEl = document.getElementById("rows");
const emptyEl = document.getElementById("empty");
const alertEl = document.getElementById("alert");
let tableKey = "";
let seenGen = -1;
let stateFrom = "";
let view = "wifi";
let unlockCode = "";
let internalData = null;
let publicData = null;
let logKey = "";
let seenKey = "";
let devMac = "";
let deviceData = null;
let backView = "wifi";
let pingText = "";
let sessionLimit = 30;
let eventLimit = 50;
let logLimit = 20;
let historyEvents = [];

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function render(devices) {
  const key = JSON.stringify(devices);
  if (key === tableKey) return;
  tableKey = key;
  rowsEl.textContent = "";
  emptyEl.style.display = devices.length ? "none" : "block";
  devices.forEach((d) => {
    const tr = el("tr", null, "c" + (d.color || 0));
    ["ip", "mac", "vendor", "type", "hostname"].forEach((field) => {
      if (field === "mac" && d.mac && d.mac !== "?" && d.mac !== "-") {
        const td = el("td");
        td.appendChild(macButton(d.mac));
        tr.appendChild(td);
      } else {
        tr.appendChild(el("td", d[field] || ""));
      }
    });
    tr.appendChild(el("td", (d.ports || []).join(",")));
    const nameTd = el("td");
    if (!d.mac || d.mac === "?" || d.mac === "-" || d.name === "This computer" || d.name === "Ye computer") {
      const label = d.name === "Ye computer" ? "This computer" : (d.name || "");
      nameTd.appendChild(el("span", label, d.name === "NEW" ? "new" : ""));
    } else {
      const box = el("div", null, "namebox");
      const input = document.createElement("input");
      input.value = d.name === "NEW" ? "" : (d.name || "");
      input.placeholder = d.name === "NEW" ? "NEW" : "name";
      input.setAttribute("aria-label", "Device name");
      const btn = el("button", "Save");
      btn.type = "button";
      btn.addEventListener("click", () => saveName(d.mac, input.value));
      box.appendChild(input);
      box.appendChild(btn);
      nameTd.appendChild(box);
    }
    tr.appendChild(nameTd);
    rowsEl.appendChild(tr);
  });
}

async function saveName(mac, name) {
  const url = view === "internal" ? "/api/name" : (stateFrom || "/api/name");
  await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac: mac, name: name })
  });
  tableKey = "";
  if (view === "internal") refreshInternal();
  else tick();
}

function paintChrome(data, heading, sub, emptyWaiting) {
  const devices = data.devices || [];
  document.getElementById("count").textContent = String(devices.length);
  document.getElementById("err").textContent = data.error || data.warning || "";
  ssidEl.textContent = heading;
  subEl.textContent = sub;
  if (!devices.length) {
    emptyEl.textContent = data.scanning ? "Scanning." : emptyWaiting;
  }
  if (data.scanning) document.getElementById("status").textContent = "Scanning...";
  else if (!data.updated) document.getElementById("status").textContent = "Waiting for a scan";
  else {
    const ago = Math.max(0, Math.round(Date.now() / 1000 - data.updated));
    document.getElementById("status").textContent = "Last scan " + ago + "s ago";
  }
  render(devices);
  renderSeen(data.history || []);
  renderLog(data.events || []);
}

function macButton(mac) {
  const btn = el("button", mac, "mac");
  btn.type = "button";
  btn.addEventListener("click", () => showHistory(mac));
  return btn;
}

function clockText(at) {
  if (!at) return "";
  return new Date(at * 1000).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
}

function logLine(ev, withMac) {
  const row = el("div");
  row.appendChild(el("span", clockText(ev.at), "when"));
  const left = ev.action === "disconnect";
  const moved = ev.action === "ip";
  row.appendChild(el("span", moved ? "IP changed" : (left ? "Disconnect" : "Connect"), left ? "disconnect" : "connect"));
  const ip = moved ? ev.old_ip + " \u2192 " + ev.ip : ev.ip;
  const bits = [ev.name && ev.name !== "NEW" ? ev.name : "", ip, ev.hostname];
  if (withMac && ev.mac && ev.mac !== "?" && ev.mac !== "-") bits.push(ev.mac);
  row.appendChild(document.createTextNode(bits.filter(Boolean).join("   ")));
  return row;
}

function stamp(at) {
  if (!at) return "Not recorded";
  return new Date(at * 1000).toLocaleString("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function timeOnly(at) {
  return new Date(at * 1000).toLocaleTimeString("en-GB");
}

function dayName(at) {
  return new Date(at * 1000).toLocaleDateString("en-GB", { weekday: "short", day: "2-digit", month: "short", year: "numeric" });
}

function dayStart(at) {
  const d = new Date(at * 1000);
  d.setHours(0, 0, 0, 0);
  return d.getTime() / 1000;
}

function lasted(seconds) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return s + "s";
  const m = Math.floor(s / 60);
  if (m < 60) return m + "m " + (s % 60) + "s";
  const h = Math.floor(m / 60);
  if (h < 24) return h + "h " + (m % 60) + "m";
  return Math.floor(h / 24) + "d " + (h % 24) + "h";
}

function ago(at) {
  return at ? lasted(Date.now() / 1000 - at) + " ago" : "";
}

// Log (purana pehle) se connected sessions. 2 minute se chhota gap usi session ka "short drop" hai.
function sessionsFrom(log) {
  const list = [];
  log.forEach((ev) => {
    const last = list[list.length - 1];
    if (ev.action === "connect") {
      if (last && last.end && ev.at - last.end <= 120) {
        last.end = null;
        last.drops += 1;
      } else if (!last || last.end) {
        list.push({ start: ev.at, end: null, drops: 0, ip: ev.ip });
      }
    } else if (ev.action === "disconnect") {
      if (last && !last.end) last.end = ev.at;
      else list.push({ start: null, end: ev.at, drops: 0, ip: ev.ip });
    } else if (ev.action === "ip" && last && !last.end) {
      last.ip = ev.ip;
    }
  });
  return list;
}

// Scanner jab band tha: [shuru, khatam] ke jode.
function scannerGaps(runs) {
  const gaps = [];
  for (let i = 1; i < runs.length; i++) gaps.push([runs[i - 1][1], runs[i][0]]);
  return gaps;
}

// [from, to] mein se scanner band wala samay hata do.
function watched(from, to, gaps) {
  const parts = [];
  let at = from;
  gaps.forEach((g) => {
    if (g[1] <= at || g[0] >= to) return;
    if (g[0] > at) parts.push([at, g[0]]);
    at = Math.max(at, g[1]);
  });
  if (to > at) parts.push([at, to]);
  return parts;
}

function total(parts) {
  return parts.reduce((sum, p) => sum + (p[1] - p[0]), 0);
}

// Reconnect par badli IP ka alag event nahi hota, isliye IP history se jodo.
function fullLog(d) {
  const log = (d.log || []).filter((e) => e.action !== "ip");
  const ips = d.ips || [];
  for (let i = 1; i < ips.length; i++) {
    log.push({ at: ips[i].at, action: "ip", ip: ips[i].ip, old_ip: ips[i - 1].ip });
  }
  return log.sort((a, b) => a.at - b.at);
}

function analyse(d, now) {
  const log = fullLog(d);
  const gaps = scannerGaps(d.runs || []);
  const sessions = sessionsFrom(log);
  // Pehli scan par pehle se maujood device ka "connect" event nahi banta.
  const head = sessions[0];
  if (!head && d.first_seen) {
    sessions.push({ start: d.first_seen, end: d.online ? null : d.last_seen, drops: 0, ip: d.ip, firstSeen: true });
  } else if (head && !head.start) {
    head.start = Math.min(d.first_seen || head.end, head.end);
    head.firstSeen = true;
  }
  sessions.forEach((x, i) => {
    x.open = !x.end && i === sessions.length - 1 && !!d.online;
    const end = x.open ? now : x.end;
    x.parts = end && x.start ? watched(x.start, end, gaps) : [];
    x.seconds = total(x.parts);
    // Session ke dauran jitni IP rahi, kram se.
    const used = [];
    const until = end || x.start;
    const history = d.ips || [];
    history.forEach((entry, n) => {
      const next = history[n + 1];
      if (entry.at <= until && (!next || next.at > x.start)) used.push(entry.ip);
    });
    x.ipText = used.length ? used.join(" → ") : x.ip;
    x.offBefore = i > 0 && sessions[i - 1].end && x.start ? x.start - sessions[i - 1].end : 0;
  });
  const days = new Map();
  const day = (at) => {
    const key = dayStart(at);
    if (!days.has(key)) days.set(key, { start: key, seconds: 0, connects: 0, disconnects: 0, ipChanges: 0, parts: [] });
    return days.get(key);
  };
  sessions.forEach((x) => x.parts.forEach((p) => {
    let from = p[0];
    while (from < p[1]) {
      const next = new Date(dayStart(from) * 1000);
      next.setDate(next.getDate() + 1);
      const to = Math.min(p[1], next.getTime() / 1000);
      const row = day(from);
      row.seconds += to - from;
      row.parts.push([from, to]);
      from = to;
    }
  }));
  log.forEach((ev) => {
    const row = day(ev.at);
    if (ev.action === "connect") row.connects += 1;
    else if (ev.action === "disconnect") row.disconnects += 1;
    else row.ipChanges += 1;
  });
  const last = (action) => {
    for (let i = log.length - 1; i >= 0; i--) if (log[i].action === action) return log[i].at;
    return 0;
  };
  return {
    sessions: sessions,
    days: Array.from(days.values()).sort((a, b) => b.start - a.start),
    gaps: gaps,
    lastConnect: last("connect"),
    lastDisconnect: last("disconnect"),
    connects: log.filter((e) => e.action === "connect").length,
    disconnects: log.filter((e) => e.action === "disconnect").length,
    drops: sessions.reduce((n, x) => n + x.drops, 0),
    totalSeconds: sessions.reduce((n, x) => n + x.seconds, 0),
    longest: sessions.reduce((n, x) => Math.max(n, x.seconds), 0)
  };
}

function card(label, value, note) {
  const box = el("div", null, "card");
  box.appendChild(el("span", label, "label"));
  box.appendChild(el("b", value));
  if (note) box.appendChild(el("span", note, "label"));
  return box;
}

function section(title, hint) {
  const box = el("div", null, "panel dsec");
  box.appendChild(el("h2", title));
  if (hint) box.appendChild(el("p", hint, "label"));
  return box;
}

function tableOf(heads, rows) {
  const table = el("table");
  const head = el("tr");
  heads.forEach((h) => head.appendChild(el("th", h)));
  table.appendChild(head);
  rows.forEach((cells) => {
    const tr = el("tr");
    cells.forEach((c) => {
      const td = el("td");
      if (c && typeof c === "object") td.appendChild(c);
      else td.textContent = c === 0 ? "0" : (c || "-");
      tr.appendChild(td);
    });
    table.appendChild(tr);
  });
  return table;
}

function moreButton(box, shown, all, grow) {
  if (all <= shown) return;
  const btn = el("button", "Show more (" + (all - shown) + " left)", "more");
  btn.type = "button";
  btn.addEventListener("click", () => { grow(); paintDevice(deviceData); });
  box.appendChild(btn);
}

function dayBar(row, d, gaps, now) {
  const bar = el("div", null, "bar");
  const span = 86400;
  const paint = (from, to, cls) => {
    const a = Math.max(from, row.start);
    const b = Math.min(to, row.start + span);
    if (b <= a) return;
    const piece = el("i", null, cls);
    piece.style.left = ((a - row.start) / span * 100) + "%";
    piece.style.width = Math.max(0.25, (b - a) / span * 100) + "%";
    piece.title = (cls === "on" ? "Connected " : "Scanner off ") + timeOnly(a) + " - " + timeOnly(b);
    bar.appendChild(piece);
  };
  row.parts.forEach((p) => paint(p[0], p[1], "on"));
  gaps.forEach((g) => paint(g[0], g[1], "gap"));
  return bar;
}

function nameEditor(d) {
  const box = el("div", null, "namebox");
  if (d.name === "This computer") return box;
  const input = document.createElement("input");
  input.value = d.name === "NEW" ? "" : (d.name || "");
  input.placeholder = "Give this device a name";
  input.setAttribute("aria-label", "Device name");
  const btn = el("button", "Save name");
  btn.type = "button";
  btn.addEventListener("click", async () => {
    await saveName(d.mac, input.value);
    input.blur();
    loadDevice();
  });
  box.appendChild(input);
  box.appendChild(btn);
  return box;
}

function paintDevice(d) {
  deviceData = d;
  const root = document.getElementById("deviceView");
  const now = Date.now() / 1000;
  const a = analyse(d, now);
  const ips = d.ips || [];
  const log = fullLog(d);
  const name = d.name && d.name !== "NEW" ? d.name : (d.hostname || "Unnamed device");
  const open = a.sessions.length && a.sessions[a.sessions.length - 1].open ? a.sessions[a.sessions.length - 1] : null;
  const privateMac = "26AE".indexOf(devMac.charAt(1)) >= 0;
  root.textContent = "";

  const top = section(name);
  const back = el("button", "< Back");
  back.type = "button";
  back.addEventListener("click", () => showView(backView));
  top.insertBefore(back, top.firstChild);
  top.appendChild(el("p", d.online ? "ONLINE - connected now" : "OFFLINE - last seen " + ago(d.last_seen), d.online ? "online" : "offline"));
  top.appendChild(el("p", devMac, "label"));
  top.appendChild(nameEditor(d));
  root.appendChild(top);

  const cards = el("div", null, "cards");
  cards.appendChild(card("First seen", stamp(d.first_seen), ago(d.first_seen)));
  cards.appendChild(card("Last connected", a.lastConnect ? stamp(a.lastConnect) : "No reconnect yet", ago(a.lastConnect)));
  cards.appendChild(card("Last disconnected", a.lastDisconnect ? stamp(a.lastDisconnect) : "Never", ago(a.lastDisconnect)));
  cards.appendChild(card("Last seen", stamp(d.last_seen), ago(d.last_seen)));
  cards.appendChild(card("Connected for now", open ? lasted(open.seconds) : "-", open ? "since " + stamp(open.start) : ""));
  cards.appendChild(card("Total connected time", lasted(a.totalSeconds), "longest session " + lasted(a.longest)));
  cards.appendChild(card("Connects / Disconnects", a.connects + " / " + a.disconnects, a.drops + " short drops"));
  cards.appendChild(card("IP address", d.ip || "-", Math.max(0, ips.length - 1) + " IP changes"));
  root.appendChild(cards);

  const info = section("Device details");
  const gateway = d.net ? d.net.split("/")[0].replace(/[0-9]+$/, "1") : "";
  info.appendChild(tableOf(["Detail", "Value"], [
    ["MAC address", devMac],
    ["MAC kind", privateMac ? "Private / random (can change)" : "Hardware address"],
    ["Vendor", d.vendor],
    ["Device type", d.type],
    ["Hostname", d.hostname],
    ["Open ports", (d.ports || []).join(", ") || "None found"],
    ["First IP", ips.length ? ips[0].ip : d.ip],
    ["Current / last IP", d.ip],
    ["Role", d.ip === d.my_ip && d.online ? "This computer (runs the scanner)" : (d.ip === gateway ? "Probably the router" : "Device on the network")],
    ["Network", [d.ssid, d.net].filter(Boolean).join("  ")]
  ]));
  const ping = el("button", "Check connection now (ping)", "more");
  ping.type = "button";
  ping.addEventListener("click", checkPing);
  info.appendChild(ping);
  info.appendChild(el("p", pingText, "label"));
  root.appendChild(info);

  const line = section("Day by day timeline", "Each bar is one day, 00:00 to 24:00. Green = connected. Striped = scanner was off, so nothing is known.");
  a.days.slice(0, 14).forEach((row) => {
    const item = el("div", null, "dayrow");
    item.appendChild(el("span", dayName(row.start)));
    item.appendChild(dayBar(row, d, a.gaps, now));
    item.appendChild(el("span", lasted(row.seconds)));
    line.appendChild(item);
  });
  line.appendChild(tableOf(["Day", "Connected time", "Connects", "Disconnects", "IP changes"],
    a.days.map((r) => [dayName(r.start), lasted(r.seconds), r.connects, r.disconnects, r.ipChanges])));
  root.appendChild(line);

  const ipSec = section("IP address history", "Which IP this device had, and when. Newest first.");
  const ipRows = [];
  for (let i = ips.length - 1; i >= 0; i--) {
    const next = ips[i + 1];
    const until = next ? next.at : (d.online ? now : d.last_seen);
    const tag = [i === 0 ? "First IP" : "Changed from " + ips[i - 1].ip, next ? "" : (d.online ? "Current" : "Last")];
    ipRows.push([ips[i].ip, stamp(ips[i].at), next ? stamp(next.at) : (d.online ? "Still using" : stamp(d.last_seen)),
      lasted(until - ips[i].at), tag.filter(Boolean).join(", ")]);
  }
  ipSec.appendChild(tableOf(["IP address", "Got it on", "Kept until", "For", "Note"], ipRows));
  root.appendChild(ipSec);

  const ses = section("Connection sessions", "One row per stay on the network. A gap of 2 minutes or less is counted as a short drop, not a new session.");
  const sesRows = a.sessions.slice().reverse().slice(0, sessionLimit).map((x) => [
    stamp(x.start) + (x.firstSeen ? " (first seen)" : ""),
    x.open ? "Connected now" : stamp(x.end),
    x.seconds ? lasted(x.seconds) : "-",
    x.ipText,
    x.offBefore ? lasted(x.offBefore) : "-",
    x.drops
  ]);
  ses.appendChild(tableOf(["Connected", "Disconnected", "Stayed", "IP", "Was away before", "Short drops"], sesRows));
  moreButton(ses, sessionLimit, a.sessions.length, () => { sessionLimit += 30; });
  root.appendChild(ses);

  const all = section("Every event", "Full record, newest first.");
  const words = { connect: "Connected", disconnect: "Disconnected", ip: "IP changed" };
  const css = { connect: "online", disconnect: "new", ip: "" };
  const evRows = log.slice().reverse().slice(0, eventLimit).map((ev) => [
    dayName(ev.at), timeOnly(ev.at), el("span", words[ev.action] || ev.action, css[ev.action]),
    ev.action === "ip" ? ev.old_ip + " to " + ev.ip : ev.ip, ago(ev.at)
  ]);
  if (!evRows.length) all.appendChild(el("p", "No connect, disconnect or IP change recorded yet.", "label"));
  else all.appendChild(tableOf(["Day", "Time", "What happened", "IP", "How long ago"], evRows));
  moreButton(all, eventLimit, log.length, () => { eventLimit += 50; });
  root.appendChild(all);

  if (a.gaps.length) {
    const off = section("When the scanner was off", "Nothing could be recorded during these times.");
    off.appendChild(tableOf(["Stopped", "Started again", "Off for"],
      a.gaps.slice().reverse().slice(0, 20).map((g) => [stamp(g[0]), stamp(g[1]), lasted(g[1] - g[0])])));
    root.appendChild(off);
  }
}

async function loadDevice() {
  const want = devMac;
  const root = document.getElementById("deviceView");
  let data = null;
  try {
    const res = await fetch("/api/device?mac=" + encodeURIComponent(want), { cache: "no-store" });
    if (res.status === 401) { location.replace("/"); return; }
    if (res.ok) data = await res.json();
  } catch (e) {}
  if (view !== "device" || devMac !== want) return;
  const typing = root.contains(document.activeElement) && document.activeElement.tagName === "INPUT";
  if (data && data.first_seen) {
    if (!typing) paintDevice(data);
    return;
  }
  root.textContent = "";
  const box = section(want, data ? "No history for this MAC yet." : "Could not load history.");
  const back = el("button", "< Back");
  back.type = "button";
  back.addEventListener("click", () => showView(backView));
  box.appendChild(back);
  root.appendChild(box);
}

async function checkPing() {
  const want = devMac;
  pingText = "Checking...";
  paintDevice(deviceData);
  let r = null;
  try {
    const res = await fetch("/api/ping?mac=" + encodeURIComponent(want), { cache: "no-store" });
    if (res.ok) r = await res.json();
  } catch (e) {}
  if (devMac !== want) return;
  if (!r || !r.ip) pingText = "Could not run the check.";
  else if (r.avg == null) pingText = r.ip + " did not reply at " + timeOnly(Date.now() / 1000) + ". Sleeping phones often ignore ping.";
  else pingText = r.ip + " replied at " + timeOnly(Date.now() / 1000) + ": average " + r.avg + " ms (best " + r.min + ", worst " + r.max + "), " + r.loss + "% lost.";
  paintDevice(deviceData);
}

function showHistory(mac) {
  const want = String(mac || "").toUpperCase();
  if (view !== "device") backView = view === "internal" ? "wifi" : view;
  if (want !== devMac) {
    pingText = "";
    sessionLimit = 30;
    eventLimit = 50;
  }
  devMac = want;
  closeGate();
  showView("device");
  document.getElementById("deviceView").textContent = "Loading...";
  location.hash = "device=" + want;
  window.scrollTo(0, 0);
  loadDevice();
}

// 2 minute ke andar wapas aa gaya to woh disconnect/connect jodi list mein mat dikhao.
function quietEvents(events) {
  const back = new Map();
  const hidden = new Set();
  events.forEach((ev, i) => {
    if (ev.action === "ip") return;
    const id = ev.mac && ev.mac !== "?" && ev.mac !== "-" ? ev.mac : ev.ip;
    if (ev.action === "connect") {
      back.set(id, i);
      return;
    }
    const j = back.get(id);
    if (j !== undefined && events[j].at - ev.at <= 120) {
      hidden.add(i);
      hidden.add(j);
    }
    back.delete(id);
  });
  return events.filter((ev, i) => !hidden.has(i));
}

function activityRow(ev) {
  const row = logLine(ev, false);
  if (ev.mac && ev.mac !== "?" && ev.mac !== "-") {
    row.appendChild(document.createTextNode("   "));
    row.appendChild(macButton(ev.mac));
  }
  return row;
}

function fillLog(id, events) {
  const box = document.getElementById(id);
  box.textContent = "";
  if (!events.length) box.appendChild(el("div", "No connect or disconnect yet."));
  events.forEach((ev) => box.appendChild(activityRow(ev)));
}

function renderLog(events) {
  historyEvents = events || [];
  const key = JSON.stringify(historyEvents) + logLimit;
  if (key === logKey) return;
  logKey = key;
  const quiet = quietEvents(historyEvents);
  fillLog("recent", quiet.slice(0, 5));
  fillLog("log", quiet.slice(0, logLimit));
  document.getElementById("logMore").hidden = quiet.length <= logLimit;
}

function renderSeen(list) {
  const key = JSON.stringify(list);
  if (key === seenKey) return;
  seenKey = key;
  document.getElementById("histCount").textContent = String(list.length);
  document.getElementById("onlineCount").textContent = String(list.filter((d) => d.online).length);
  const body = document.getElementById("seenRows");
  body.textContent = "";
  list.forEach((d) => {
    const tr = el("tr");
    tr.appendChild(el("td", d.online ? "Online" : "Offline", d.online ? "online" : "offline"));
    tr.appendChild(el("td", d.name && d.name !== "NEW" ? d.name : ""));
    tr.appendChild(el("td", d.ip || ""));
    const mac = el("td");
    if (d.mac && d.mac !== "-") mac.appendChild(macButton(d.mac));
    else mac.textContent = "?";
    tr.appendChild(mac);
    tr.appendChild(el("td", d.vendor || ""));
    tr.appendChild(el("td", d.hostname || ""));
    tr.appendChild(el("td", clockText(d.first_seen)));
    tr.appendChild(el("td", clockText(d.last_seen)));
    body.appendChild(tr);
  });
}

function paintPublic(data) {
  const title = data.ssid || data.net || "WiFi";
  const sub = title === "WiFi" ? "The scan on this system is starting." : "Devices connected to this system.";
  paintChrome(data, title, sub, "The scan on this system is starting.");
}

function paintInternal() {
  const data = internalData || {};
  const devices = data.server_devices || [];
  paintChrome({
    devices: devices,
    events: data.events || [],
    history: data.history || [],
    scanning: !!data.scanning,
    updated: data.updated,
    error: "",
    warning: ""
  }, "Internal", data.ssid || "Devices on the deploy system.", "No scan from this system yet.");
}

function showView(next) {
  view = next;
  document.getElementById("tabWifi").classList.toggle("on", view === "wifi");
  document.getElementById("tabSystem").classList.toggle("on", view === "system");
  document.getElementById("tabHistory").classList.toggle("on", view === "history");
  document.getElementById("wifiView").hidden = view !== "wifi";
  document.getElementById("historyView").hidden = view !== "history";
  document.getElementById("systemView").hidden = view !== "system";
  document.getElementById("deviceView").hidden = view !== "device";
  if (view !== "device" && location.hash) history.replaceState(null, "", location.pathname);
  if ((view === "wifi" || view === "history") && publicData) paintPublic(publicData);
  if (view === "system") {
    ssidEl.textContent = "System";
    subEl.textContent = "Battery on this system.";
    loadBattery();
  }
}

function paintBattery(data) {
  const pctEl = document.getElementById("battPct");
  const fill = document.getElementById("battFill");
  const statusEl = document.getElementById("battStatus");
  const sourceEl = document.getElementById("battSource");
  const remainEl = document.getElementById("battRemain");
  fill.className = "";
  if (!data || !data.present) {
    pctEl.textContent = "—";
    statusEl.textContent = "This system has no battery.";
    sourceEl.textContent = data && data.source === "AC" ? "AC power" : "";
    remainEl.textContent = "";
    fill.style.width = "0";
    return;
  }
  const pct = Math.max(0, Math.min(100, Number(data.percent) || 0));
  pctEl.textContent = pct + "%";
  statusEl.textContent = data.status || "";
  sourceEl.textContent = data.source === "AC" ? "AC power" : (data.source === "Battery" ? "Battery" : "");
  remainEl.textContent = data.remaining ? (data.remaining + " left") : "";
  fill.style.width = pct + "%";
  if (data.status === "Charging") fill.className = "charge";
  else if (pct <= 20) fill.className = "low";
  else if (pct <= 50) fill.className = "mid";
}

async function loadBattery() {
  try {
    const res = await fetch("/api/battery");
    if (res.status === 401) { location.replace("/"); return; }
    paintBattery(await res.json());
  } catch (e) {
    paintBattery({ present: false });
  }
}

async function refreshInternal() {
  if (!unlockCode) return;
  try {
    const res = await fetch("/api/networks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: unlockCode })
    });
    if (!res.ok) return;
    internalData = await res.json();
    if (view === "internal") paintInternal();
  } catch (e) {}
}

async function tick() {
  let data;
  stateFrom = "";
  try {
    const res = await fetch("/api/state");
    if (res.status === 401) { location.replace("/"); return; }
    data = await res.json();
  } catch (e) {
    if (view === "wifi") document.getElementById("status").textContent = "Cannot reach the server";
    return;
  }
  publicData = data;
  if (view === "wifi" || view === "history") paintPublic(data);
  else if (view === "system") loadBattery();
  if (typeof data.generation === "number" && data.generation !== seenGen) {
    if (seenGen !== -1 && data.connected) {
      alertEl.textContent = "List updated. Devices: " + (data.devices || []).length;
      alertEl.classList.add("show");
    }
    seenGen = data.generation;
  }
}

const gate = document.getElementById("gate");
const gateForm = document.getElementById("gateForm");
const gateList = document.getElementById("gateList");
const gateMsg = document.getElementById("gateMsg");
const gateCode = document.getElementById("gateCode");
let dotClicks = 0;
let dotAt = 0;

function sheet() {
  return document.querySelector("#gate .sheet");
}

function openGate() {
  gate.classList.add("show");
  sheet().classList.remove("wide");
  gateList.textContent = "";
  gateMsg.textContent = "";
  gateForm.hidden = false;
  document.getElementById("gateTitle").textContent = "Code";
  gateCode.value = "";
  gateCode.focus();
}

function closeGate() {
  gate.classList.remove("show");
  sheet().classList.remove("wide");
}

document.getElementById("dot").addEventListener("click", () => {
  const now = Date.now();
  dotClicks = now - dotAt < 1200 ? dotClicks + 1 : 1;
  dotAt = now;
  if (dotClicks >= 3) {
    dotClicks = 0;
    openGate();
  }
});
document.getElementById("gateClose").addEventListener("click", closeGate);
gate.addEventListener("click", (event) => { if (event.target === gate) closeGate(); });
function fromHash() {
  const mac = decodeURIComponent(location.hash.split("device=")[1] || "").toUpperCase();
  if (mac && (view !== "device" || mac !== devMac)) showHistory(mac);
  else if (!mac && view === "device") showView(backView);
}
window.addEventListener("hashchange", fromHash);
setTimeout(fromHash, 0);
setInterval(() => { if (view === "device") loadDevice(); }, 10000);
document.getElementById("tabWifi").addEventListener("click", () => showView("wifi"));
document.getElementById("tabHistory").addEventListener("click", () => showView("history"));
document.getElementById("logMore").addEventListener("click", () => { logLimit += 20; renderLog(historyEvents); });
document.getElementById("tabSystem").addEventListener("click", () => showView("system"));
document.getElementById("logout").addEventListener("click", async () => {
  await fetch("/api/logout", { method: "POST" });
  location.replace("/");
});

gateForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  gateMsg.textContent = "Loading...";
  gateList.textContent = "";
  document.getElementById("gateGo").disabled = true;
  try {
    const res = await fetch("/api/networks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: gateCode.value })
    });
    const data = await res.json();
    if (!res.ok) {
      gateMsg.textContent = "Wrong code";
      return;
    }
    gateMsg.textContent = "";
    closeGate();
  } catch (e) {
    gateMsg.textContent = "Cannot reach the server";
  } finally {
    document.getElementById("gateGo").disabled = false;
  }
});

tick();
setInterval(tick, 2000);
</script>
</body>
</html>
"""


def wifi_name():
    """Abhi jis WiFi se ye computer juda hai, uska naam. Na mile to khaali."""
    system = wifi_scanner.SYSTEM
    try:
        if system == "Darwin":
            return wifi_scanner.wifi_ssid()
        elif system == "Linux":
            return linux_ssid()
        elif system == "Windows":
            out = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                stripped = line.strip()
                if stripped.startswith("SSID") and not stripped.startswith("BSSID") and ":" in stripped:
                    return stripped.split(":", 1)[1].strip()
    except Exception:
        return ""
    return ""


def _read_text(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except Exception:
        return ""


def _battery_payload(percent, status, source, remaining):
    return {
        "present": percent is not None,
        "percent": percent,
        "status": status or "",
        "source": source or "",
        "remaining": remaining or "",
    }


def darwin_battery():
    try:
        out = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return _battery_payload(None, "", "", "")
    source = "AC" if "AC Power" in out else ("Battery" if "Battery Power" in out else "")
    percent, status, remaining = None, "", ""
    for line in out.splitlines():
        match = re.search(r"(\d+)\s*%", line)
        if not match:
            continue
        percent = int(match.group(1))
        low = line.lower()
        if "discharging" in low:
            status = "Discharging"
        elif "charging" in low:
            status = "Charging"
        elif "charged" in low or "finishing" in low:
            status = "Full"
        clock = re.search(r"(\d+:\d+)", line)
        if clock and clock.group(1) != "0:00":
            remaining = clock.group(1)
    return _battery_payload(percent, status, source, remaining)


def linux_battery():
    root = "/sys/class/power_supply"
    if not os.path.isdir(root):
        return _battery_payload(None, "", "", "")
    chosen = None
    source = ""
    for name in sorted(os.listdir(root)):
        base = os.path.join(root, name)
        kind = _read_text(os.path.join(base, "type"))
        if kind in ("Mains", "USB") and _read_text(os.path.join(base, "online")) == "1":
            source = "AC"
        if kind != "Battery":
            continue
        cap = _read_text(os.path.join(base, "capacity"))
        if not cap.isdigit():
            continue
        status_raw = _read_text(os.path.join(base, "status"))
        status = {
            "Charging": "Charging",
            "Discharging": "Discharging",
            "Full": "Full",
            "Not charging": "Full",
        }.get(status_raw, status_raw)
        energy = _read_text(os.path.join(base, "energy_now")) or _read_text(os.path.join(base, "charge_now"))
        power = _read_text(os.path.join(base, "power_now")) or _read_text(os.path.join(base, "current_now"))
        remaining = ""
        try:
            if energy and power and float(power) > 0 and status == "Discharging":
                minutes = int(float(energy) / float(power) * 60)
                remaining = "%d:%02d" % (minutes // 60, minutes % 60)
        except ValueError:
            remaining = ""
        chosen = _battery_payload(int(cap), status, source or ("Battery" if status == "Discharging" else "AC"), remaining)
    return chosen or _battery_payload(None, "", source, "")


def windows_battery():
    script = (
        "(Get-CimInstance Win32_Battery | "
        "Select-Object -First 1 EstimatedChargeRemaining,BatteryStatus | ConvertTo-Json)"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True, text=True, timeout=8,
        ).stdout
        data = json.loads(out) if out.strip() else None
    except Exception:
        data = None
    if not isinstance(data, dict) or data.get("EstimatedChargeRemaining") is None:
        return _battery_payload(None, "", "", "")
    code = int(data.get("BatteryStatus") or 0)
    status = {1: "Discharging", 2: "Full", 3: "Full", 6: "Charging", 7: "Charging"}.get(code, "")
    source = "Battery" if status == "Discharging" else "AC"
    return _battery_payload(int(data["EstimatedChargeRemaining"]), status, source, "")


def battery_info():
    """Jis system pe ye server chal raha hai, uski battery."""
    system = wifi_scanner.SYSTEM
    try:
        if system == "Darwin":
            return darwin_battery()
        if system == "Linux":
            return linux_battery()
        if system == "Windows":
            return windows_battery()
    except Exception:
        pass
    return _battery_payload(None, "", "", "")


def linux_ssid():
    """Container Linux hota hai, isliye SSID yahin se padho."""
    try:
        out = subprocess.run(["iwgetid", "-r"], capture_output=True, text=True, timeout=3)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:
        pass
    try:
        out = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return ""
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("ssid "):
            return stripped.split(None, 1)[1].strip()
    return ""


def docker_bridge_warning(ip):
    """Bridge network WiFi nahi dekhti. Host network ke bina galat list mat dikhao."""
    if not os.path.exists("/.dockerenv"):
        return ""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    bridges = (ipaddress.ip_network("172.17.0.0/16"), ipaddress.ip_network("172.18.0.0/16"),
               ipaddress.ip_network("192.168.65.0/24"))
    if any(addr in net for net in bridges):
        return "Docker is on a bridge network, so this WiFi's devices will not appear. On Linux run: docker compose up -d --build"
    return ""


def code_ok(value):
    import hmac
    got = str(value or "").strip().encode("utf-8")
    return hmac.compare_digest(got, UNLOCK_CODE.encode("utf-8"))


def _clip(value, limit=60):
    return " ".join(str(value or "").split())[:limit]


def _signal_rank(text):
    match = re.search(r"-?\d+", text or "")
    return int(match.group()) if match else -999


def _add_network(found, ssid, signal, security, current):
    ssid = _clip(ssid, 40)
    if not ssid or ssid.lower().startswith("spairport"):
        return
    row = {
        "ssid": ssid,
        "signal": _clip(str(signal or "").split("/")[0], 24),
        "security": _clip(str(security or "").replace("spairport_security_mode_", "").replace("_", " "), 40),
        "current": bool(current),
    }
    key = ssid.casefold()
    old = found.get(key)
    if old:
        row["current"] = row["current"] or old["current"]
        if not row["signal"]:
            row["signal"] = old["signal"]
        if not row["security"]:
            row["security"] = old["security"]
        if not row["current"] and _signal_rank(row["signal"]) < _signal_rank(old["signal"]):
            return
    found[key] = row


def _darwin_wifi(found):
    try:
        out = subprocess.run(
            ["system_profiler", "SPAirPortDataType", "-json"],
            capture_output=True, text=True, timeout=25,
        ).stdout
        data = json.loads(out) if out.strip() else None
    except Exception:
        data = None

    def walk(node, current=False):
        if isinstance(node, dict):
            name = node.get("_name")
            radio = any(k in node for k in ("spairport_signal_noise", "spairport_security_mode", "spairport_network_channel"))
            if name and (radio or current):
                _add_network(found, name, node.get("spairport_signal_noise"), node.get("spairport_security_mode"), current)
            for key, value in node.items():
                child_current = key == "spairport_current_network_information"
                if child_current and isinstance(value, dict):
                    for ssid, info in value.items():
                        if ssid.startswith("spairport") or ssid.startswith("_") or not isinstance(info, dict):
                            continue
                        _add_network(found, ssid, info.get("spairport_signal_noise"), info.get("spairport_security_mode"), True)
                walk(value, child_current)
        elif isinstance(node, list):
            for item in node:
                walk(item, current)

    if data:
        walk(data, False)
    if found:
        return
    iface = "en0"
    try:
        route = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3).stdout
        for line in route.splitlines():
            if "interface:" in line:
                iface = line.split(":", 1)[1].strip() or iface
                break
        out = subprocess.run(
            ["networksetup", "-listpreferredwirelessnetworks", iface],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return
    current = wifi_name()
    for line in out.splitlines():
        name = line.strip()
        if not name or name.lower().startswith("preferred networks"):
            continue
        _add_network(found, name, "", "saved", name == current)


def _linux_wifi(found):
    current = wifi_name()
    try:
        out = subprocess.run(
            ["nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list"],
            capture_output=True, text=True, timeout=15,
        ).stdout
    except Exception:
        out = ""
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) < 4 or not parts[1].strip():
            continue
        _add_network(found, parts[1], parts[2] + "%", parts[3], parts[0].strip() == "*" or parts[1].strip() == current)
    if found:
        return
    try:
        scan = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return
    iface = ""
    for line in scan.splitlines():
        stripped = line.strip()
        if stripped.startswith("Interface "):
            iface = stripped.split()[1]
            break
    if not iface or not wifi_scanner.IFACE_OK.fullmatch(iface):
        return
    try:
        detail = subprocess.run(["iw", "dev", iface, "scan"], capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return
    ssid, signal = "", ""
    for line in detail.splitlines():
        stripped = line.strip()
        if stripped.startswith("BSS "):
            _add_network(found, ssid, signal, "", ssid == current)
            ssid, signal = "", ""
        elif stripped.lower().startswith("ssid "):
            ssid = stripped.split(None, 1)[1]
        elif stripped.lower().startswith("signal:"):
            signal = stripped.split(":", 1)[1].strip()
    _add_network(found, ssid, signal, "", ssid == current)


def _windows_wifi(found):
    current = wifi_name()
    try:
        out = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return
    ssid, signal, security = "", "", ""
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("SSID") and ":" in stripped and "BSSID" not in stripped:
            _add_network(found, ssid, signal, security, ssid == current)
            ssid = stripped.split(":", 1)[1].strip()
            signal, security = "", ""
        elif stripped.startswith("Authentication") and ":" in stripped:
            security = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("Signal") and ":" in stripped:
            signal = stripped.split(":", 1)[1].strip()
    _add_network(found, ssid, signal, security, ssid == current)


def host_interfaces():
    system = wifi_scanner.SYSTEM
    rows = []
    if system == "Linux":
        try:
            out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=3).stdout
        except Exception:
            return rows
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[2] != "inet":
                continue
            iface = parts[1].split("@")[0]
            ip = parts[3].split("/")[0]
            if iface == "lo" or ip.startswith("127.") or not wifi_scanner.IFACE_OK.fullmatch(iface):
                continue
            mac = ""
            try:
                with open(os.path.join("/sys/class/net", iface, "address"), encoding="utf-8") as handle:
                    mac = handle.read().strip().upper()
            except Exception:
                mac = ""
            rows.append({"name": iface, "ip": ip, "mac": mac})
        return rows[:12]
    if system == "Windows":
        return rows
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return rows
    name, ip, mac = "", "", ""

    def flush():
        if name and ip and not ip.startswith("127.") and not name.startswith(("lo", "awdl", "llw", "gif", "stf", "utun", "bridge", "ap")):
            rows.append({"name": name, "ip": ip, "mac": mac})

    for line in out.splitlines():
        if line and not line[0].isspace():
            flush()
            name, ip, mac = line.split(":", 1)[0], "", ""
            continue
        stripped = line.strip()
        if stripped.startswith("ether "):
            bits = stripped.split()
            mac = bits[1].upper() if len(bits) > 1 else ""
        elif stripped.startswith("inet ") and len(stripped.split()) > 1:
            ip = stripped.split()[1]
    flush()
    return rows[:12]


def host_networks():
    """Jis computer pe ye server chal raha hai, uske WiFi aur interfaces."""
    found = {}
    system = wifi_scanner.SYSTEM
    if system == "Darwin":
        _darwin_wifi(found)
    elif system == "Windows":
        _windows_wifi(found)
    else:
        _linux_wifi(found)
    networks = sorted(found.values(), key=lambda row: (not row["current"], -_signal_rank(row["signal"]), row["ssid"].lower()))
    return {
        "ok": True,
        "scanner_mac": wifi_scanner.scanner_mac(),
        "my_ip": wifi_scanner.local_ip(),
        "ssid": wifi_name(),
        "networks": networks[:40],
        "interfaces": host_interfaces(),
    }


def device_key(row):
    mac = str(row.get("mac") or "").upper().strip()
    if mac and mac not in ("?", "-", "00:00:00:00:00:00") and ":" in mac:
        return "m:" + mac
    ip = str(row.get("ip") or "").strip()
    return ("i:" + ip) if ip else ""


def device_brief(row):
    return {
        "ip": str(row.get("ip") or "")[:45],
        "mac": str(row.get("mac") or "")[:20],
        "name": str(row.get("name") or "")[:40],
        "hostname": str(row.get("hostname") or "")[:60],
    }


HISTORY_MAX = 2000
SEEN_MAX = 1000
DEVICE_LOG_MAX = 1000
DEVICE_IPS_MAX = 200
RUNS_MAX = 500
RUN_GAP = 180


class Presence:
    """Pehli scan baseline hai. Uske baad join aur leave agle probe par. History file mein rehti hai."""

    def __init__(self, path=None):
        self.path = path
        self.known = {}
        self.misses = {}
        self.ready = False
        self.events = []
        self.seen = {}
        self.runs = []
        self.lock = threading.RLock()
        if path:
            self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        events = data.get("events")
        present = data.get("present")
        if isinstance(events, list):
            self.events = [row for row in events if isinstance(row, dict)][:HISTORY_MAX]
        if isinstance(present, dict) and present:
            self.known = present
            self.ready = True
        runs = data.get("runs")
        if isinstance(runs, list):
            self.runs = [r for r in runs if isinstance(r, list) and len(r) == 2][-RUNS_MAX:]
        seen = data.get("seen")
        if isinstance(seen, dict):
            self.seen = {key: row for key, row in seen.items() if isinstance(row, dict)}
        else:
            # Purani file mein "seen" nahi hota: saved events se ek baar bana lo.
            for event in reversed(self.events):
                at = event.get("at")
                if isinstance(at, (int, float)):
                    self._remember(device_key(event), event, at)
        self._backfill_logs()

    def _backfill_logs(self):
        """Jis device ka apna log nahi, uska log aur IP history saved events se banao."""
        old = {}
        for event in reversed(self.events):
            if isinstance(event.get("at"), (int, float)):
                old.setdefault(device_key(event), []).append(event)
        for key, item in self.seen.items():
            if "log" in item:
                continue
            item["log"] = []
            if key in old:
                item["ips"] = []
                for event in old[key]:
                    self._add_log(item, event)
                    self._add_ip(item, event.get("ip"), event["at"])
                self._add_ip(item, item.get("ip"), item.get("last_seen"))

    def _add_log(self, item, event):
        entry = {field: event[field] for field in ("at", "action", "ip", "old_ip") if event.get(field)}
        item["log"] = (item.get("log") or [])[-(DEVICE_LOG_MAX - 1):] + [entry]

    def _add_ip(self, item, ip, at):
        ips = item.get("ips") or []
        if ip and (not ips or ips[-1].get("ip") != ip):
            item["ips"] = ips[-(DEVICE_IPS_MAX - 1):] + [{"ip": ip, "at": at}]

    def detail(self, mac):
        with self.lock:
            key = "m:" + mac
            item = self.seen.get(key)
            if not item:
                return None
            row = dict(item)
            row["log"] = list(item.get("log") or [])
            row["ips"] = list(item.get("ips") or [])
            row["online"] = key in self.known
            row["runs"] = [list(run) for run in self.runs]
            return row

    def _remember(self, key, row, at):
        if not key:
            return
        item = self.seen.get(key) or {"first_seen": at}
        for field in ("ip", "mac", "name", "hostname", "vendor", "type"):
            value = str(row.get(field) or "")[:60]
            if value and value != "?":
                item[field] = value
        self._add_ip(item, str(row.get("ip") or "")[:45], at)
        if isinstance(row.get("ports"), list) and row["ports"]:
            item["ports"] = [str(port)[:20] for port in row["ports"][:12]]
        item["last_seen"] = max(at, item.get("last_seen") or 0)
        self.seen[key] = item
        if len(self.seen) > SEEN_MAX:
            oldest = min(self.seen, key=lambda k: self.seen[k].get("last_seen") or 0)
            del self.seen[oldest]

    def history(self, names=None):
        """Har device jo kabhi dikha. Jis IP ka MAC ab pata hai, uski bina-MAC wali entry chhupa do."""
        names = names or {}
        with_mac = {row.get("ip") for key, row in self.seen.items() if key.startswith("m:")}
        rows = []
        for key, item in self.seen.items():
            online = key in self.known
            if key.startswith("i:") and not online and item.get("ip") in with_mac:
                continue
            row = {k: v for k, v in item.items() if k not in ("log", "ips")}
            row["online"] = online
            if row.get("name") != "This computer" and names.get(row.get("mac")):
                row["name"] = names[row["mac"]]
            rows.append(row)
        rows.sort(key=lambda r: (not r["online"], -(r.get("last_seen") or 0)))
        return rows

    def _save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump({"events": self.events[:HISTORY_MAX], "present": self.known, "seen": self.seen, "runs": self.runs}, handle)
            os.replace(tmp, self.path)
        except OSError:
            return

    def reset(self):
        self.known = {}
        self.misses = {}
        self.ready = False

    def seed(self, devices, events=None):
        self.known = {}
        self.misses = {}
        for row in devices or []:
            if not isinstance(row, dict):
                continue
            key = device_key(row)
            if key:
                self.known[key] = device_brief(row)
        if isinstance(events, list):
            self.events = [row for row in events if isinstance(row, dict)][:HISTORY_MAX]
        self.ready = True

    def update(self, devices):
        with self.lock:
            return self._update(devices)

    def _update(self, devices):
        current = {}
        for row in devices or []:
            if not isinstance(row, dict):
                continue
            key = device_key(row)
            # Ek MAC do IP par ho to pichhli IP hi rakho, warna har probe "IP change" banega.
            if key and (key not in current or row.get("ip") == (self.known.get(key) or {}).get("ip")):
                current[key] = device_brief(row)
        fresh = []
        now = time.time()
        if self.runs and now - self.runs[-1][1] <= RUN_GAP:
            self.runs[-1][1] = now
        else:
            self.runs = self.runs[-(RUNS_MAX - 1):] + [[now, now]]
        for row in devices or []:
            if isinstance(row, dict):
                key = device_key(row)
                if key in current and current[key]["ip"] == str(row.get("ip") or "")[:45]:
                    self._remember(key, row, now)
        if not self.ready:
            self.known = current
            self.misses = {}
            self.ready = True
            self._save()
            return fresh
        for key, row in current.items():
            self.misses.pop(key, None)
            if key not in self.known:
                fresh.append(self._event("connect", row, now))
            else:
                before = self.known[key].get("ip")
                if key.startswith("m:") and before and row["ip"] and before != row["ip"]:
                    fresh.append(self._event("ip", row, now, old_ip=before))
            self.known[key] = row
        for key in list(self.known):
            if key in current:
                continue
            self.misses[key] = self.misses.get(key, 0) + 1
            if self.misses[key] >= 1:
                fresh.append(self._event("disconnect", self.known.pop(key), now))
                self.misses.pop(key, None)
        if fresh:
            self.events = (fresh + self.events)[:HISTORY_MAX]
        self._save()
        return fresh

    def _event(self, action, row, now, old_ip=""):
        item = dict(row)
        if old_ip:
            item["old_ip"] = old_ip
        item["action"] = action
        item["at"] = now
        seen = self.seen.get(device_key(row))
        if seen is not None:
            self._add_log(seen, item)
        label = item.get("name") if item.get("name") not in ("", "NEW") else ""
        print("%-12s %-16s %s" % (action.upper(), item.get("ip") or "-", label or item.get("mac") or ""), flush=True)
        return item


def ping_stats(ip):
    """Ek device ko 4 ping. IP sirf apne saved record se aati hai."""
    try:
        ip = str(ipaddress.IPv4Address(ip or ""))
    except ValueError:
        return {}
    count = "-n" if wifi_scanner.SYSTEM == "Windows" else "-c"
    try:
        out = subprocess.run(["ping", count, "4", ip], capture_output=True, text=True, timeout=8).stdout
    except Exception:
        out = ""
    times = re.search(r"= *([0-9.]+)/([0-9.]+)/([0-9.]+)", out)
    loss = re.search(r"([0-9.]+)% packet loss", out)
    return {
        "ip": ip,
        "min": float(times.group(1)) if times else None,
        "avg": float(times.group(2)) if times else None,
        "max": float(times.group(3)) if times else None,
        "loss": float(loss.group(1)) if loss else None,
    }


def events_path():
    return os.path.join(wifi_scanner.DATA_DIR, "events.json")


class Radar:
    def __init__(self, subnet, no_ports, online, interval):
        self.subnet = subnet
        self.no_ports = no_ports
        self.online = online
        self.interval = max(10, int(interval))
        self.fast_pause = 1
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.generation = 0
        self.last_key = None
        self.presence = Presence(events_path())
        self.quiet = {}
        self.gone = {}
        self.state = {
            "scanning": False,
            "connected": False,
            "ssid": "",
            "my_ip": "",
            "net": "",
            "updated": None,
            "elapsed": 0,
            "error": "",
            "warning": "",
            "generation": 0,
            "devices": [],
            "events": list(self.presence.events),
            "history": self.presence.history(),
        }

    def snapshot(self):
        with self.lock:
            return dict(self.state)

    def kick(self):
        self.wake.set()

    def loop(self):
        while True:
            ssid = wifi_name()
            my_ip = wifi_scanner.lan_ip()
            warning = docker_bridge_warning(my_ip)
            if my_ip.startswith("127.") or warning:
                with self.lock:
                    previous = self.state.get("warning") or ""
                    self.state.update({
                        "scanning": False,
                        "connected": False,
                        "ssid": "",
                        "my_ip": my_ip,
                        "net": "",
                        "error": "",
                        "warning": warning,
                        "devices": [],
                    })
                if warning and warning != previous:
                    print(warning, flush=True)
                self.wake.wait(self.interval)
                self.wake.clear()
                continue
            key = (ssid, my_ip.rsplit(".", 1)[0])
            if self.last_key is not None and key != self.last_key:
                self.generation += 1
                self.presence.reset()
                with self.lock:
                    self.state["devices"] = []
                    self.state["ssid"] = ssid
                    self.state["generation"] = self.generation
                    self.state["scanning"] = True
                print("WIFI CHANGE  %s" % (ssid or my_ip), flush=True)
            self.last_key = key
            net = ipaddress.ip_network(self.subnet or ("%s/24" % my_ip), strict=False)
            due = time.time() - getattr(self, "last_full", 0) >= self.interval
            try:
                if due:
                    with self.lock:
                        self.state["scanning"] = True
                        self.state["connected"] = True
                        self.state["ssid"] = ssid
                        self.state["error"] = ""
                    result = wifi_scanner.scan_once(
                        self.subnet, self.no_ports, self.online,
                        previous=self.state.get("devices") or [],
                        holdout=list(self.gone),
                    )
                    devices = []
                    for i, row in enumerate(self._keep(self._cover(result["rows"]))):
                        item = dict(row)
                        item.pop("confirmed", None)
                        item["color"] = i % 7
                        devices.append(item)
                    self.last_full = time.time()
                    fresh = self._apply(devices, ssid, result["my_ip"], result["net"], result.get("scanner_mac") or "", result["elapsed"])
                    print("WiFi: %-20s %s  scanner %s  %s devices" % (
                        ssid or "-", result["net"], result.get("scanner_mac") or "?", len(devices)), flush=True)
                    if devices:
                        threading.Thread(
                            target=publish_live, args=(result, ssid), name="wifi-report", daemon=True
                        ).start()
                else:
                    probed = wifi_scanner.probe_present(
                        net, my_ip, self.state.get("devices") or [], holdout=list(self.gone)
                    )
                    devices = self._rows_from_probe(self._keep(self._cover(probed)), my_ip)
                    fresh = self._apply(devices, ssid, my_ip, str(net), wifi_scanner.scanner_mac(), 0)
                    if fresh:
                        threading.Thread(
                            target=publish_live,
                            args=({"rows": devices, "my_ip": my_ip, "net": str(net), "scanner_mac": wifi_scanner.scanner_mac()}, ssid),
                            name="wifi-report",
                            daemon=True,
                        ).start()
            except Exception as exc:
                with self.lock:
                    self.state["scanning"] = False
                    self.state["error"] = str(exc)
            self.wake.wait(self.fast_pause)
            self.wake.clear()

    def _cover(self, rows):
        """A missed ping is not a disconnect. Keep the last row until three probes fail."""
        rows = [dict(row) for row in rows or []]
        seen = {row.get("ip") for row in rows}
        for old in self.state.get("devices") or []:
            ip = old.get("ip") or ""
            if not ip or ip in seen or ip in self.gone:
                continue
            rows.append({
                "ip": ip,
                "mac": old.get("mac") or "",
                "vendor": old.get("vendor") or "",
                "type": old.get("type") or "",
                "hostname": old.get("hostname") or "",
                "ports": old.get("ports") or [],
                "name": old.get("name") or "",
                "confirmed": False,
            })
        return rows

    def _keep(self, devices):
        """Ping ya port na bole to purani ARP ko 3 probe tak saho, phir Disconnect."""
        now = time.time()
        self.gone = {ip: at for ip, at in self.gone.items() if now - at < 600}
        shown = []
        seen = set()
        for row in devices or []:
            ip = row.get("ip") or ""
            seen.add(ip)
            sure = row.get("confirmed", True) and ip not in self.gone
            if row.get("confirmed", True) and ip in self.gone:
                self.gone.pop(ip, None)
                sure = True
            if sure:
                self.quiet.pop(ip, None)
                shown.append(row)
            else:
                misses = self.quiet.get(ip, 0) + 1
                self.quiet[ip] = misses
                if misses < 3:
                    shown.append(row)
                else:
                    self.gone[ip] = now
        for ip in list(self.quiet):
            if ip not in seen:
                self.quiet.pop(ip, None)
        return shown

    def _rows_from_probe(self, probed, my_ip):
        by_mac = {}
        by_ip = {}
        for device in self.state.get("devices") or []:
            mac = device.get("mac") or ""
            if mac and mac not in ("?", "-"):
                by_mac[mac] = device
            if device.get("ip"):
                by_ip[device["ip"]] = device
        rows = []
        for i, raw in enumerate(probed):
            fresh_mac = wifi_scanner.known_mac(raw.get("mac"))
            prev = by_mac.get(fresh_mac) or by_ip.get(raw.get("ip") or "") or {}
            mac = fresh_mac or wifi_scanner.known_mac(prev.get("mac")) or "?"
            ip = raw.get("ip") or prev.get("ip") or ""
            name = prev.get("name") or ""
            if ip == my_ip:
                name = "This computer"
            elif not name and mac not in ("?", "-"):
                name = "NEW"
            rows.append({
                "ip": ip,
                "mac": mac,
                "vendor": prev.get("vendor") or "",
                "type": prev.get("type") or "",
                "hostname": prev.get("hostname") or "",
                "ports": prev.get("ports") or [],
                "name": name,
                "color": i % 7,
            })
        return rows

    def _apply(self, devices, ssid, my_ip, net, scanner, elapsed):
        fresh = self.presence.update(devices)
        history = self.presence.history(wifi_scanner.load_store("known_devices"))
        with self.lock:
            self.state.update({
                "scanning": False,
                "connected": True,
                "ssid": ssid,
                "scanner_mac": scanner,
                "my_ip": my_ip,
                "net": net,
                "updated": time.time(),
                "elapsed": elapsed,
                "error": "",
                "warning": "",
                "generation": self.generation,
                "devices": devices,
                "events": list(self.presence.events),
                "history": history,
            })
        return fresh

    def set_name(self, mac, name):
        mac = wifi_scanner.norm_mac(mac)
        if not MAC_OK.fullmatch(mac):
            raise ValueError("Invalid MAC")
        name = " ".join(str(name).split())
        if len(name) > 40:
            raise ValueError("Name must be 40 characters or less")
        known = wifi_scanner.load_store("known_devices")
        if name:
            known[mac] = name
        else:
            known.pop(mac, None)
        wifi_scanner.save_store("known_devices", known)
        with self.lock:
            for device in self.state["devices"]:
                if device.get("mac") == mac and device.get("name") not in ("Ye computer", "This computer"):
                    device["name"] = name or "NEW"
            for row in self.state.get("history") or []:
                if row.get("mac") == mac and row.get("name") != "This computer":
                    row["name"] = name or "NEW"
        return mac, name


def inbox_path():
    return os.path.join(wifi_scanner.DATA_DIR, "inbox.json")


def publish_live(result, ssid):
    """Is Mac ka scan website pe chhod do, taaki page bina terminal ke dikhe."""
    if os.path.exists("/.dockerenv"):
        return
    url = os.environ.get("WIFI_REPORT_URL", "").strip()
    if not url:
        return
    label = ssid or result.get("net") or ""
    try:
        wifi_scanner.report_scan(
            url, result, os.environ.get("WIFI_INGEST_TOKEN") or "9199", ssid=label
        )
        publish_live.last_error = ""
    except Exception as exc:
        message = str(exc)
        if message != publish_live.last_error:
            print("Scan did not reach the website: %s" % message, flush=True)
            publish_live.last_error = message


publish_live.last_error = ""


class Inbox:
    """Public page yahi rakhti hai, taaki scanner band hone ke baad bhi list dikhe."""

    def __init__(self):
        self.lock = threading.Lock()
        self.latest = None
        self.seq = 0
        self.presence = Presence()
        self._load()

    def _load(self):
        try:
            with open(inbox_path(), "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception:
            return
        if isinstance(data, dict) and isinstance(data.get("devices"), list):
            self.latest = data
            try:
                self.seq = int(data.get("id") or 0)
            except (TypeError, ValueError):
                self.seq = 0
            self.presence.seed(data.get("devices") or [], data.get("events") or [])

    def _save(self, report):
        path = inbox_path()
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(report, handle)
            os.replace(tmp, path)
        except OSError:
            return

    def add(self, report):
        with self.lock:
            self.presence.update(report.get("devices") or [])
            report["events"] = list(self.presence.events)
            self.seq += 1
            report["id"] = self.seq
            report["at"] = time.time()
            self.latest = report
            self._save(report)
            return self.seq

    def public_state(self):
        with self.lock:
            item = dict(self.latest) if self.latest else None
        if not item:
            return {
                "connected": False,
                "scanning": False,
                "devices": [],
                "updated": None,
                "generation": 0,
                "error": "",
                "warning": "",
                "ssid": "",
                "events": [],
            }
        devices = []
        for i, row in enumerate(item.get("devices") or []):
            shown = dict(row)
            shown["color"] = i % 7
            devices.append(shown)
        return {
            "connected": True,
            "scanning": False,
            "devices": devices,
            "updated": item.get("at"),
            "generation": item.get("id") or 0,
            "error": "",
            "warning": "",
            "ssid": item.get("ssid") or "",
            "net": item.get("net") or "",
            "events": item.get("events") or [],
        }


def clean_report(data):
    mac = wifi_scanner.norm_mac(str(data.get("scanner_mac") or ""))
    if not MAC_OK.fullmatch(mac):
        raise ValueError("Invalid scanner MAC")
    raw_rows = data.get("devices")
    if not isinstance(raw_rows, list):
        raise ValueError("Devices must be a list")
    devices = []
    for row in raw_rows[:400]:
        if not isinstance(row, dict):
            continue
        ip = " ".join(str(row.get("ip") or "").split())[:45]
        if not ip:
            continue
        ports = row.get("ports") if isinstance(row.get("ports"), list) else []
        devices.append({
            "ip": ip,
            "mac": " ".join(str(row.get("mac") or "").split())[:20],
            "vendor": " ".join(str(row.get("vendor") or "").split())[:60],
            "type": " ".join(str(row.get("type") or "").split())[:40],
            "hostname": " ".join(str(row.get("hostname") or "").split())[:60],
            "ports": [" ".join(str(p).split())[:20] for p in ports[:12]],
            "name": " ".join(str(row.get("name") or "").split())[:40],
        })
    return {
        "scanner_mac": mac,
        "ssid": " ".join(str(data.get("ssid") or "").split())[:40],
        "my_ip": " ".join(str(data.get("my_ip") or "").split())[:45],
        "net": " ".join(str(data.get("net") or "").split())[:32],
        "devices": devices,
    }


def public_mode():
    mode = os.environ.get("WIFI_PUBLIC", "").strip().lower()
    if mode in ("live", "radar", "here"):
        return "live"
    if mode in ("inbox", "report"):
        return "inbox"
    if os.path.exists("/.dockerenv"):
        return "inbox"
    return "live"


LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #121611; color: #e7f0df; font: 16px/1.4 ui-sans-serif, system-ui, sans-serif;
  }
  form {
    width: min(360px, calc(100% - 32px)); background: #1b2119;
    border: 1px solid #3d4d38; border-radius: 14px; padding: 22px;
  }
  h1 { margin: 0 0 6px; font-size: 26px; }
  p { margin: 0 0 16px; color: #9aa892; }
  label { display: block; margin: 10px 0 4px; color: #9aa892; font-size: 13px; }
  input {
    width: 100%; background: #121611; color: #e7f0df;
    border: 1px solid #3d4d38; border-radius: 8px; padding: 8px 10px; font: inherit;
  }
  button {
    margin-top: 16px; width: 100%; background: #31461c; color: #d6ff6a;
    border: 1px solid #6d8f32; border-radius: 8px; padding: 10px 12px; font: inherit; cursor: pointer;
  }
  #msg { min-height: 1.2em; margin: 10px 0 0; color: #ff8b8b; }
</style>
</head>
<body>
<form id="login">
  <h1>Login</h1>
  <p>Only the admin can see this data.</p>
  <label for="user">User</label>
  <input id="user" name="user" autocomplete="username" value="admin" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
  <p id="msg"></p>
</form>
<script>
document.getElementById("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const msg = document.getElementById("msg");
  msg.textContent = "";
  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      user: document.getElementById("user").value,
      password: document.getElementById("password").value
    })
  });
  if (res.ok) location.replace("/");
  else msg.textContent = "Wrong user or password";
});
</script>
</body>
</html>
"""

SESSION_SECONDS = max(1, int(os.environ.get("WIFI_SESSION_DAYS") or 30)) * 24 * 3600
_login_lock = threading.Lock()
_login_fails = {}


def _secret_file(name, maker):
    folder = wifi_scanner.DATA_DIR
    path = os.path.join(folder, name)
    try:
        with open(path, encoding="utf-8") as handle:
            saved = handle.read().strip()
        if saved:
            return saved, False
    except Exception:
        pass
    value = maker()
    try:
        os.makedirs(folder, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value + "\n")
    except Exception:
        pass
    return value, True


def load_admin():
    user = (os.environ.get("WIFI_ADMIN_USER") or "admin").strip() or "admin"
    env_pass = (os.environ.get("WIFI_ADMIN_PASSWORD") or "").strip()
    if env_pass:
        password, created = env_pass, False
    else:
        password, created = _secret_file("admin_password", lambda: secrets.token_urlsafe(9))
    # Env mein diya ho to deploy ke baad bhi login bana rehta hai.
    secret = (os.environ.get("WIFI_SESSION_SECRET") or "").strip()
    if not secret:
        secret, _ = _secret_file("session_secret", lambda: secrets.token_hex(32))
    # Password badalte hi purane login band ho jayein.
    secret = hashlib.sha256((secret + chr(0) + password).encode("utf-8")).hexdigest()
    return user, password, secret.encode("utf-8"), created


def make_session(secret):
    exp = int(time.time()) + SESSION_SECONDS
    msg = str(exp).encode("utf-8")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return "%s.%s" % (exp, sig)


def session_ok(token, secret):
    try:
        exp_s, sig = str(token).split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < time.time() or exp > time.time() + SESSION_SECONDS + 60:
        return False
    good = hmac.new(secret, exp_s.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, good)


def login_blocked(ip):
    with _login_lock:
        item = _login_fails.get(ip)
        if not item:
            return False
        count, until = item
        if until and time.time() < until:
            return True
        if until and time.time() >= until:
            _login_fails.pop(ip, None)
        return False


def login_failed(ip):
    with _login_lock:
        count, _until = _login_fails.get(ip, (0, 0))
        count += 1
        until = time.time() + 60 if count >= 8 else 0
        _login_fails[ip] = (count, until)


def login_ok(ip):
    with _login_lock:
        _login_fails.pop(ip, None)


class Handler(BaseHTTPRequestHandler):
    radar = None
    inbox = None
    public_mode = "live"
    admin_user = "admin"
    admin_password = ""
    session_secret = b""

    def log_message(self, fmt, *args):
        return

    def _cors(self):
        origin = (self.headers.get("Origin") or "").rstrip("/")
        allowed = os.environ.get("WIFI_SITE_ORIGIN", "").rstrip("/")
        if origin and origin in (allowed, "http://127.0.0.1:8765", "http://localhost:8765"):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send(self, code, content_type, body, set_cookie="", clear_cookie=False):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if set_cookie:
            self.send_header(
                "Set-Cookie",
                "sid=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d" % (set_cookie, SESSION_SECONDS),
            )
        if clear_cookie:
            self.send_header("Set-Cookie", "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    def _client_ip(self):
        forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
        if forwarded and env_flag("WIFI_TRUST_PROXY"):
            return forwarded[:64]
        return self.client_address[0]

    def logged_in(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("sid="):
                return session_ok(part[4:], self.session_secret)
        return False

    def _require_login(self):
        if self.logged_in():
            return True
        self._send(401, "application/json; charset=utf-8", b'{"ok":false}')
        return False

    def _json_body(self, limit=4096):
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            n = 0
        if n < 0 or n > limit:
            if 0 < n <= 2000000:
                self.rfile.read(n)
            return None
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self._cors()
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            page = PAGE if self.logged_in() else LOGIN_PAGE
            self._send(200, "text/html; charset=utf-8", page)
            return
        if path == "/api/health":
            self._send(200, "application/json; charset=utf-8", b'{"ok":true}')
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        if not self._require_login():
            return
        if path == "/api/state":
            self._send(200, "application/json; charset=utf-8", json.dumps(self.radar.snapshot()))
        elif path == "/api/device":
            mac = urlparse(self.path).query.partition("mac=")[2].replace("%3A", ":").upper()
            found = self.radar.presence.detail(mac) if MAC_OK.fullmatch(mac) else None
            if found and found.get("name") != "This computer":
                found["name"] = wifi_scanner.load_store("known_devices").get(mac) or found.get("name") or ""
            if found:
                snap = self.radar.snapshot()
                found.update({"mac": mac, "net": snap.get("net"), "ssid": snap.get("ssid"), "my_ip": snap.get("my_ip")})
            self._send(200, "application/json; charset=utf-8", json.dumps(found or {}))
        elif path == "/api/ping":
            mac = urlparse(self.path).query.partition("mac=")[2].replace("%3A", ":").upper()
            found = self.radar.presence.detail(mac) if MAC_OK.fullmatch(mac) else None
            self._send(200, "application/json; charset=utf-8", json.dumps(ping_stats((found or {}).get("ip"))))
        elif path == "/api/battery":
            self._send(200, "application/json; charset=utf-8", json.dumps(battery_info()))
        else:
            self.send_error(404)

    def do_POST(self):
        path = urlparse(self.path).path
        data = self._json_body(500000 if path == "/api/ingest" else 4096) or {}
        if path == "/api/login":
            ip = self._client_ip()
            if login_blocked(ip):
                self._send(429, "application/json; charset=utf-8", b'{"ok":false}')
                return
            user = str(data.get("user") or "").strip()
            password = str(data.get("password") or "")
            user_ok = hmac.compare_digest(user.encode("utf-8"), self.admin_user.encode("utf-8"))
            pass_ok = hmac.compare_digest(password.encode("utf-8"), self.admin_password.encode("utf-8"))
            if not (user_ok and pass_ok):
                login_failed(ip)
                self._send(401, "application/json; charset=utf-8", b'{"ok":false}')
                return
            login_ok(ip)
            self._send(200, "application/json; charset=utf-8", b'{"ok":true}', set_cookie=make_session(self.session_secret))
            return
        if path == "/api/logout":
            self._send(200, "application/json; charset=utf-8", b'{"ok":true}', clear_cookie=True)
            return
        if path == "/api/ingest":
            expected = os.environ.get("WIFI_INGEST_TOKEN") or ""
            if not expected:
                self._send(403, "application/json; charset=utf-8", b'{"ok":false}')
                return
            got = str(data.get("token") or "").strip().encode("utf-8")
            if not hmac.compare_digest(got, expected.encode("utf-8")):
                self._send(401, "application/json; charset=utf-8", b'{"ok":false}')
                return
            try:
                report = clean_report(data)
            except ValueError as exc:
                self._send(400, "application/json; charset=utf-8", json.dumps({"ok": False, "error": str(exc)}))
                return
            self.inbox.add(report)
            print("REPORT  %-18s %-20s %s devices" % (
                report["scanner_mac"], report["ssid"] or "-", len(report["devices"])), flush=True)
            self._send(200, "application/json; charset=utf-8", b'{"ok":true}')
            return
        if not self._require_login():
            return
        if path == "/api/scan":
            self.radar.kick()
            self._send(200, "application/json; charset=utf-8", b'{"ok":true}')
            return
        if path == "/api/networks":
            if not code_ok(data.get("code")):
                self._send(401, "application/json; charset=utf-8", b'{"ok":false}')
                return
            payload = host_networks()
            snap = self.radar.snapshot()
            payload["server_devices"] = snap.get("devices") or []
            payload["scanning"] = bool(snap.get("scanning"))
            payload["updated"] = snap.get("updated")
            payload["events"] = snap.get("events") or []
            payload["history"] = snap.get("history") or []
            self._send(200, "application/json; charset=utf-8", json.dumps(payload))
            return
        if path != "/api/name":
            self.send_error(404)
            return
        if "mac" not in data:
            self.send_error(400)
            return
        try:
            mac, name = self.radar.set_name(str(data.get("mac", "")), data.get("name", ""))
        except ValueError as exc:
            self._send(400, "application/json; charset=utf-8", json.dumps({"ok": False, "error": str(exc)}))
            return
        self._send(200, "application/json; charset=utf-8", json.dumps({"ok": True, "mac": mac, "name": name}))


def serve(host="0.0.0.0", port=8765, interval=20, subnet=None, no_ports=False, online=False):
    port = int(port)
    if not 1 <= port <= 65535:
        raise SystemExit("Port must be between 1 and 65535.")
    host = (host or "0.0.0.0").strip()
    radar = Radar(subnet, no_ports, online, interval)
    user, password, secret, created = load_admin()
    Handler.radar = radar
    Handler.inbox = Inbox()
    Handler.public_mode = public_mode()
    Handler.admin_user = user
    Handler.admin_password = password
    Handler.session_secret = secret
    threading.Thread(target=radar.loop, name="wifi-scan", daemon=True).start()
    try:
        httpd = ThreadingHTTPServer((host, port), Handler)
    except OSError as exc:
        raise SystemExit("Server did not start on port %s: %s" % (port, exc))
    lan = wifi_scanner.local_ip()
    print("Website is running.", flush=True)
    print("On this computer: http://127.0.0.1:%s" % port, flush=True)
    if not lan.startswith("127."):
        print("From a phone on this WiFi: http://%s:%s" % (lan, port), flush=True)
    print("The page shows this system's WiFi, devices, and log.", flush=True)
    print("Login user: %s" % user, flush=True)
    if os.environ.get("WIFI_ADMIN_PASSWORD", "").strip():
        print("Password comes from WIFI_ADMIN_PASSWORD.", flush=True)
    elif created:
        print("Admin password: %s" % password, flush=True)
        print("Saved in: %s" % os.path.join(wifi_scanner.DATA_DIR, "admin_password"), flush=True)
    else:
        print("Password file: %s" % os.path.join(wifi_scanner.DATA_DIR, "admin_password"), flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if os.path.exists("/.dockerenv") and not os.environ.get("WIFI_ADMIN_PASSWORD", "").strip():
        print("WARNING: WIFI_ADMIN_PASSWORD is not set. Without a persistent /data volume "
              "the password changes on every deploy.", flush=True)
    if os.path.exists("/.dockerenv"):
        print("Running in Docker. Devices appear only with host networking.", flush=True)

    def stop(signum, _frame):
        print("\nStopping.", flush=True)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


def env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def main():
    import argparse
    ap = argparse.ArgumentParser(description="Current WiFi ke saare connected devices")
    ap.add_argument("--host", default=os.environ.get("WIFI_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")))
    ap.add_argument("--interval", type=int, default=int(os.environ.get("WIFI_INTERVAL", "20")))
    ap.add_argument("--subnet", default=os.environ.get("WIFI_SUBNET") or None)
    ap.add_argument("--no-ports", action="store_true")
    ap.add_argument("--online", action="store_true")
    a = ap.parse_args()
    serve(
        a.host,
        a.port,
        a.interval,
        a.subnet or None,
        a.no_ports or env_flag("WIFI_NO_PORTS"),
        a.online or env_flag("WIFI_ONLINE"),
    )


if __name__ == "__main__":
    main()
