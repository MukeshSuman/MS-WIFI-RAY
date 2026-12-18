const $ = (id) => document.getElementById(id);
const WORDS = { connect: "Connected", disconnect: "Disconnected", ip: "IP changed" };
const CSS = { connect: "online", disconnect: "bad", ip: "" };
let view = "now", backView = "now", devMac = "", deviceData = null, pingText = "", limit = 30, lastKey = "";

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function tableOf(heads, rows) {
  if (!rows.length) return el("p", "Nothing yet.", "label");
  const table = el("table"), head = el("tr");
  heads.forEach((h) => head.appendChild(el("th", h)));
  table.appendChild(head);
  rows.forEach((cells) => {
    const tr = el("tr");
    cells.forEach((c) => {
      const td = el("td");
      if (c instanceof Node) td.appendChild(c);
      else td.textContent = c === 0 ? "0" : (c || "-");
      tr.appendChild(td);
    });
    table.appendChild(tr);
  });
  return table;
}

function stamp(at) {
  return at ? new Date(at * 1000).toLocaleString("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "-";
}

function lasted(seconds) {
  const m = Math.floor(Math.max(0, seconds) / 60);
  if (m < 60) return m + "m";
  const h = Math.floor(m / 60);
  return h < 24 ? h + "h " + (m % 60) + "m" : Math.floor(h / 24) + "d " + (h % 24) + "h";
}

async function api(url, options) {
  const res = await fetch(url, options);
  if (res.status === 401) location.replace("/");
  if (!res.ok) throw new Error(res.status);
  return res.json();
}

function button(text, onClick, cls) {
  const b = el("button", text, cls);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

const macButton = (mac) => button(mac, () => { location.hash = "device=" + mac; }, "link");

function nameEditor(d, after) {
  const box = el("div", null, "row"), input = el("input");
  input.value = d.name || "";
  input.placeholder = "Name";
  input.setAttribute("aria-label", "Name for " + d.mac);
  box.appendChild(input);
  box.appendChild(button("Save", async () => {
    await api("/api/name", { method: "POST", body: JSON.stringify({ mac: d.mac, name: input.value }) });
    input.blur();
    after();
  }));
  return box;
}

const typing = () => document.activeElement && document.activeElement.tagName === "INPUT";

function fill(id, content) {
  $(id).textContent = "";
  $(id).appendChild(content);
}

async function refresh(force) {
  let data;
  try { data = await api("/api/state"); }
  catch (e) { $("status").textContent = "Cannot reach the server"; return; }
  const online = data.devices.filter((d) => d.online);
  $("onlineCount").textContent = online.length;
  $("allCount").textContent = data.devices.length;
  $("status").textContent = data.error || (data.updated ? "Last scan " + Math.round(Date.now() / 1000 - data.updated) + "s ago" : "Scanning...");
  const key = JSON.stringify([data.devices.map((d) => [d.mac, d.ip, d.online, d.name, d.hostname]), data.events.length && data.events[0].at]);
  if (!force && (key === lastKey || typing())) return;
  lastKey = key;
  fill("now", tableOf(["Name", "IP", "MAC", "Vendor", "Type", "Hostname", "Ports", "First seen"], online.map((d) =>
    [nameEditor(d, () => refresh(true)), d.ip, macButton(d.mac), d.vendor, d.type, d.hostname, d.ports.join(", "), stamp(d.first_seen)])));
  fill("all", tableOf(["Status", "Name", "IP", "MAC", "Hostname", "First seen", "Last seen"], data.devices.map((d) =>
    [el("span", d.online ? "Online" : "Offline", d.online ? "online" : "offline"), d.name, d.ip, macButton(d.mac), d.hostname, stamp(d.first_seen), stamp(d.last_seen)])));
  fill("log", tableOf(["Time", "What", "Name", "IP", "MAC"], data.events.map((e) =>
    [stamp(e.at), el("span", WORDS[e.action], CSS[e.action]), e.name, e.action === "ip" ? e.old_ip + " to " + e.ip : e.ip, macButton(e.mac)])));
}

// --- ek device ka page ---
function sessions(d, now) {
  const list = [];
  d.log.forEach((ev) => {
    const last = list[list.length - 1];
    if (ev.action === "connect" && (!last || last.end)) list.push({ start: ev.at, end: null, ip: ev.ip });
    else if (ev.action === "disconnect" && last && !last.end) last.end = ev.at;
    else if (ev.action === "disconnect") list.push({ start: d.first_seen, end: ev.at, ip: ev.ip });
    else if (ev.action === "ip" && last && !last.end) last.ip = ev.ip;
  });
  if (!list.length) list.push({ start: d.first_seen, end: d.online ? null : d.last_seen, ip: d.ip });
  const gaps = d.runs.slice(1).map((run, i) => [d.runs[i][1], run[0]]);
  list.forEach((s) => {
    // Scanner band tha to woh samay connected mein mat gino.
    const end = s.end || (d.online ? now : d.last_seen);
    let from = s.start;
    s.parts = [];
    gaps.forEach((g) => {
      if (g[1] <= from || g[0] >= end) return;
      if (g[0] > from) s.parts.push([from, g[0]]);
      from = g[1];
    });
    if (end > from) s.parts.push([from, end]);
    s.seconds = s.parts.reduce((sum, p) => sum + p[1] - p[0], 0);
  });
  return { list: list, gaps: gaps };
}

function dayStart(at) {
  return new Date(at * 1000).setHours(0, 0, 0, 0) / 1000;
}

function days(list) {
  const map = new Map();
  list.forEach((s) => s.parts.forEach((p) => {
    let from = p[0];
    while (from < p[1]) {
      const start = dayStart(from), next = dayStart(start + 36 * 3600), to = Math.min(p[1], next);
      if (!map.has(start)) map.set(start, { start: start, seconds: 0, parts: [] });
      map.get(start).seconds += to - from;
      map.get(start).parts.push([from, to]);
      from = to;
    }
  }));
  return Array.from(map.values()).sort((a, b) => b.start - a.start);
}

function dayBar(day, gaps) {
  const bar = el("div", null, "bar");
  const paint = (from, to, cls) => {
    const a = Math.max(from, day.start), b = Math.min(to, day.start + 86400);
    if (b <= a) return;
    const piece = el("i", null, cls);
    piece.style.left = (a - day.start) / 864 + "%";
    piece.style.width = Math.max(0.25, (b - a) / 864) + "%";
    piece.title = (cls === "on" ? "Connected " : "Scanner off ") + stamp(a) + " to " + stamp(b);
    bar.appendChild(piece);
  };
  day.parts.forEach((p) => paint(p[0], p[1], "on"));
  gaps.forEach((g) => paint(g[0], g[1], "gap"));
  return bar;
}

function section(title) {
  const box = el("div", null, "panel");
  box.appendChild(el("h2", title));
  $("deviceView").appendChild(box);
  return box;
}

function paintDevice() {
  const d = deviceData, now = Date.now() / 1000, root = $("deviceView");
  root.textContent = "";
  const top = section(d.name || d.hostname || "Unnamed device");
  top.appendChild(button("< Back", () => { location.hash = ""; }));
  top.appendChild(el("p", d.online ? "ONLINE" : "OFFLINE, last seen " + lasted(now - d.last_seen) + " ago", d.online ? "online" : "offline"));
  top.appendChild(nameEditor(d, () => loadDevice(true)));
  const info = sessions(d, now);
  const cards = el("div", null, "cards");
  [["First seen", stamp(d.first_seen)], ["Last seen", stamp(d.last_seen)], ["IP address", d.ip],
   ["Total connected", lasted(info.list.reduce((n, s) => n + s.seconds, 0))]].forEach((c) => {
    const card = el("div", null, "card");
    card.appendChild(el("span", c[0], "label"));
    card.appendChild(el("b", c[1]));
    cards.appendChild(card);
  });
  root.appendChild(cards);
  const about = section("Details");
  about.appendChild(tableOf(["Detail", "Value"], [["MAC address", d.mac],
    ["MAC kind", "26AE".includes(d.mac[1]) ? "Private / random (can change)" : "Hardware address"],
    ["Vendor", d.vendor], ["Device type", d.type], ["Hostname", d.hostname], ["Open ports", d.ports.join(", ") || "None found"]]));
  about.appendChild(button("Check connection now (ping)", async () => {
    pingText = "Checking...";
    paintDevice();
    let r = {};
    try { r = await api("/api/ping?mac=" + encodeURIComponent(d.mac)); } catch (e) {}
    pingText = r.avg == null ? "No reply. Sleeping phones often ignore ping." : "Average " + r.avg + " ms, " + r.loss + "% lost.";
    paintDevice();
  }));
  about.appendChild(el("p", pingText, "label"));
  const line = section("Day by day (green = connected, striped = scanner was off)");
  days(info.list).slice(0, 14).forEach((day) => {
    const row = el("div", null, "dayrow");
    row.appendChild(el("span", new Date(day.start * 1000).toDateString()));
    row.appendChild(dayBar(day, info.gaps));
    row.appendChild(el("span", lasted(day.seconds)));
    line.appendChild(row);
  });
  section("Sessions").appendChild(tableOf(["Connected", "Disconnected", "Stayed", "IP"], info.list.slice().reverse().slice(0, limit).map((s) =>
    [stamp(s.start), s.end ? stamp(s.end) : (d.online ? "Connected now" : "-"), lasted(s.seconds), s.ip])));
  section("IP address history").appendChild(tableOf(["IP", "First used"], d.ips.slice().reverse().map((i) => [i.ip, stamp(i.at)])));
  const every = section("Every event");
  every.appendChild(tableOf(["Time", "What", "IP"], d.log.slice().reverse().slice(0, limit).map((e) =>
    [stamp(e.at), el("span", WORDS[e.action], CSS[e.action]), e.action === "ip" ? e.old_ip + " to " + e.ip : e.ip])));
  if (Math.max(d.log.length, info.list.length) > limit) every.appendChild(button("Show more", () => { limit += 50; paintDevice(); }));
}

async function loadDevice(force) {
  const want = devMac;
  let data = {};
  try { data = await api("/api/device?mac=" + encodeURIComponent(want)); } catch (e) {}
  if (want !== devMac || view !== "device" || (!force && typing())) return;
  if (data.mac) { deviceData = data; paintDevice(); }
  else {
    $("deviceView").textContent = "";
    section("No history for " + want).appendChild(button("< Back", () => { location.hash = ""; }));
  }
}

function show(next) {
  view = next;
  ["now", "history", "device"].forEach((name) => { $(name + "View").hidden = name !== view; });
  $("tabNow").classList.toggle("on", view === "now");
  $("tabHistory").classList.toggle("on", view === "history");
}

function fromHash() {
  const mac = decodeURIComponent(location.hash.split("device=")[1] || "").toUpperCase();
  if (!mac) { show(backView); return; }
  if (view !== "device") backView = view;
  devMac = mac;
  pingText = "";
  limit = 30;
  show("device");
  $("deviceView").textContent = "Loading...";
  loadDevice(true);
}

$("tabNow").addEventListener("click", () => { backView = "now"; location.hash = ""; show("now"); });
$("tabHistory").addEventListener("click", () => { backView = "history"; location.hash = ""; show("history"); });
$("logout").addEventListener("click", async () => { await fetch("/api/logout", { method: "POST" }); location.replace("/"); });
window.addEventListener("hashchange", fromHash);
refresh(true);
if (location.hash) fromHash();
setInterval(() => { refresh(false); if (view === "device") loadDevice(false); }, 10000);
