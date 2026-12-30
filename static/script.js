/*
 * Copyright (C) 2026  Fabsgb (https://github.com/Fabsgb, https://codeberg.org/Fabsgb)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
const $ = id => document.getElementById(id);
let S = null;
let busy = false;
let authed = false;
let loginLoadId = 0;

function setLocked(locked) {
  $("login").hidden = !locked;
  for (const el of [document.querySelector(".topbar"), document.querySelector("main")]) el.inert = locked;
}

async function loadLogin(message) {
  const loadId = ++loginLoadId;
  let setup = false, canSetup = true;
  try {
    const a = await (await fetch("/api/auth")).json();
    if (loadId !== loginLoadId) return;
    if (a.authenticated) { enterApp(); return; }
    setup = a.setup;
    canSetup = a.can_setup;
  } catch {
    if (loadId !== loginLoadId) return;
    message = message || "Cannot reach the server.";
  }
  $("loginTitle").textContent = setup ? "Create account" : "Log in";
  $("loginBtn").textContent = setup ? "Create account" : "Log in";
  $("loginNote").textContent = !setup ? ""
    : canSetup ? "No account exists yet. The username and password you enter now will create it. The password needs at least 12 characters."
    : "No account exists yet. It can only be created from the server (localhost), for example through an SSH tunnel.";
  $("loginBtn").disabled = setup && !canSetup;
  const needsCode = setup && canSetup;
  $("setupField").hidden = !needsCode;
  $("setupField").style.display = needsCode ? "" : "none";  // in case CSS overrides [hidden]
  $("loginPass").autocomplete = setup ? "new-password" : "current-password";
  setPasswordVisibility(false);
  $("loginErr").textContent = message || "";
  setLocked(true);
  $("loginUser").focus();
}

function setPasswordVisibility(visible) {
  $("loginPass").type = visible ? "text" : "password";
  $("togglePassword").setAttribute("aria-label", visible ? "Hide password" : "Show password");
  $("togglePassword").setAttribute("aria-pressed", String(visible));
}

function lockUi(message) {
  authed = false;
  clearInterval(timer);
  loadLogin(message);
}

function enterApp() {
  loginLoadId++;
  authed = true;
  setLocked(false);
  showErr("");
  refreshSlots().catch(e => showErr(e.message));
  schedule();
  tickAll();
}

async function api(path, body) {
  const r = await fetch(path, body ? {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body)
  } : {});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401) lockUi();
    throw new Error(typeof j.detail === "string" ? j.detail : `Error ${r.status}`);
  }
  return j;
}

let slots = [];

// What "Load" would change: "now -> new" for differences, plain values otherwise.
function renderPreview() {
  const slot = slots.find(s => s.id === $("profileSel").value);
  const saved = slot ? slot.settings : {};
  const volt = v => `${v.toFixed(2)} V`, amp = v => `${v.toFixed(3)} A`;
  const onOff = v => v ? "on" : "off";
  const items = [];
  let changes = 0, live = false;
  for (const [label, key, stateKey, fmt] of [
    ["Voltage", "voltage", "vset", volt], ["Current", "current", "iset", amp],
    ["OVP at", "ovp_value", "ovp_value", volt], ["OCP at", "ocp_value", "ocp_value", amp],
    ["OVP", "ovp", "ovp", onOff], ["OCP", "ocp", "ocp", onOff], ["Beeper", "beep", "beep", onOff]
  ]) {
    if (!(key in saved)) continue;
    const now = S ? S[stateKey] : null;
    const next = fmt(saved[key]);
    const before = now === null ? "?" : fmt(now);
    const changed = Boolean(S) && before !== next;
    const item = document.createElement("li");
    item.textContent = changed ? `${label} ${before} \u2192 ${next}` : `${label} ${next}`;
    if (changed) {
      item.className = "changed";
      changes++;
      if (S.output && (key === "voltage" || key === "current")) live = true;
    }
    items.push(item);
  }
  $("preview").replaceChildren(...items);
  $("previewNote").textContent = !items.length ? "This profile is empty."
    : live ? "The output is ON: the new values apply immediately."
    : S && !changes ? "The supply already matches this profile." : "";
  $("previewNote").classList.toggle("warn", live);
}

function renderSlots(data, selected) {
  const sel = $("profileSel");
  sel.replaceChildren();
  slots = data.slots;
  for (const slot of slots) {
    const mark = slot.id === data.active_slot ? " (active)" : "";
    sel.add(new Option(slot.name + mark, slot.id));
  }
  sel.value = slots.some(s => s.id === selected) ? selected : data.active_slot;
  $("deleteProfile").disabled = slots.length <= 1;
  renderPreview();
}

async function refreshSlots() {
  renderSlots(await api("/api/slots"));
}

async function slotAction(body) {
  busy = true;
  try {
    const result = await api("/api/slots", body);
    // Keep the selection after rename; otherwise show the active slot.
    renderSlots(result, body.action === "rename" ? body.slot_id : null);
    if (result.state) render(result.state);
    else showErr("");
  } catch (e) {
    showErr(e.message);
    try {
      await refreshSlots();
    } catch (refreshError) {
      showErr(`${e.message}; could not refresh slots: ${refreshError.message}`);
    }
  } finally {
    busy = false;
  }
}

function showErr(message) {
  $("err").textContent = message || "";
  $("err").hidden = !message;
}

function put(id, value) {
  if (document.activeElement !== $(id)) $(id).value = value;
}

function render(s) {
  S = s;
  showErr("");
  $("dot").className = "connection-dot live";
  $("connectionText").textContent = "Connected";
  $("idn").textContent = s.idn || "Connected";
  $("vout").textContent = s.vout.toFixed(2);
  $("iout").textContent = s.iout.toFixed(3);
  $("vset").textContent = s.vset.toFixed(2);
  $("iset").textContent = s.iset.toFixed(3);
  $("pw").textContent = `${s.power.toFixed(2)} W`;
  $("mode").textContent = s.output ? s.mode : "OFF";
  // Effective limits (--max-voltage / --max-current), not the fixed hardware rating.
  $("brandFact").textContent = `${s.limits.vmax} V · ${s.limits.imax} A`;
  $("brandFact").title =
    s.limits.vmax < s.limits.hw_v || s.limits.imax < s.limits.hw_i
      ? `Software limit; the hardware allows ${s.limits.hw_v} V / ${s.limits.hw_i} A`
      : "Hardware range of the supply";
  $("outputState").textContent = s.output ? "ON" : "OFF";
  for (const id of ["out", "quickOut"]) {
    $(id).textContent = s.output ? "Turn output off" : "Turn output on";
    $(id).className = s.output ? "btn primary danger" : "btn primary";
  }

  put("vin", s.vset.toFixed(2));
  put("iin", s.iset.toFixed(3));
  $("vin").max = s.limits.vmax;
  $("iin").max = s.limits.imax;
  $("vlab").textContent = `Voltage setpoint (V), max. ${s.limits.vmax}`;
  $("ilab").textContent = `Current setpoint (A), max. ${s.limits.imax}`;

  for (const k of ["ovp", "ocp", "beep"]) {
    $(k).checked = s[k];
    $(k).closest(".flag").classList.toggle("active", s[k]);
  }
  put("ovpIn", s.ovp_value === null ? "" : s.ovp_value.toFixed(2));
  put("ocpIn", s.ocp_value === null ? "" : s.ocp_value.toFixed(3));
  const known = (v, digits, unit) => v === null ? "unknown" : `${v.toFixed(digits)} ${unit}`;
  $("protNote").textContent =
    `The supply cannot report these thresholds. Last set/saved by this app: OVP ${known(s.ovp_value, 2, "V")}, OCP ${known(s.ocp_value, 3, "A")}.`;
  document.querySelectorAll("[data-w]").forEach(element => {
    element.disabled = s.read_only;
  });
  $("ro").hidden = !s.read_only;
  syncSettings(s);
  renderPreview();
}

async function act(fn) {
  busy = true;
  try {
    render(await fn());
  } catch (e) {
    showErr(e.message);
  } finally {
    busy = false;
  }
}

async function poll() {
  if (busy) return;
  busy = true;
  try {
    render(await api("/api/state"));
  } catch (e) {
    $("dot").className = "connection-dot";
    $("connectionText").textContent = "Disconnected";
    showErr(e.message);
  } finally {
    busy = false;
  }
}

$("setV").onclick = () => act(() => api("/api/set", {
  voltage: parseFloat($("vin").value)
}));
$("setI").onclick = () => act(() => api("/api/set", {
  current: parseFloat($("iin").value)
}));
$("setOvp").onclick = () => act(() => api("/api/protection", {
  ovp_value: parseFloat($("ovpIn").value)
}));
$("setOcp").onclick = () => act(() => api("/api/protection", {
  ocp_value: parseFloat($("ocpIn").value)
}));
$("out").onclick = $("quickOut").onclick = () => S && act(() => api("/api/output", {
  on: !S.output
}));
const slotName = () => slots.find(s => s.id === $("profileSel").value)?.name || "";
$("profileSel").onchange = renderPreview;  // selecting only previews
$("loadProfile").onclick = () => slotAction({
  action: "switch",
  slot_id: $("profileSel").value
});
$("saveProfile").onclick = () => {
  if (confirm(`Overwrite "${slotName()}" with the current settings?`)) {
    slotAction({action: "save", slot_id: $("profileSel").value});
  }
};
$("newProfile").onclick = () => {
  const name = prompt("Name for the new slot");
  if (name !== null) slotAction({action: "create", name});
};
$("renameProfile").onclick = () => {
  const name = prompt("Rename slot", slotName());
  if (name !== null) slotAction({
    action: "rename",
    slot_id: $("profileSel").value,
    name
  });
};
$("deleteProfile").onclick = () => {
  const name = slotName() || "this slot";
  if (confirm(`Delete "${name}"? This cannot be undone.`)) {
    slotAction({action: "delete", slot_id: $("profileSel").value});
  }
};

const enterActions = {
  vin: "setV",
  iin: "setI",
  ovpIn: "setOvp",
  ocpIn: "setOcp",
};

document.querySelectorAll("input, select").forEach(field => {
  field.addEventListener("keydown", event => {
    if (event.key !== "Enter" || event.repeat || field.disabled) return;
    event.preventDefault();
    field.blur();

    if (enterActions[field.id]) {
      $(enterActions[field.id]).click();
    } else if (field.type === "checkbox") {
      field.checked = !field.checked;
      field.dispatchEvent(new Event("change", {bubbles: true}));
    } else if (field.tagName === "SELECT") {
      field.dispatchEvent(new Event("change", {bubbles: true}));
    }
  });
});

for (const k of ["ovp", "ocp", "beep"]) {
  $(k).onchange = () => act(() => api("/api/flags", {
    [k]: $(k).checked
  }));
}

// ---------- History chart ----------
const store = {
  get(key, fallback) {
    try {
      const v = localStorage.getItem("ka3005p." + key);
      return v === null ? fallback : JSON.parse(v);
    } catch { return fallback; }
  },
  set(key, value) {
    try { localStorage.setItem("ka3005p." + key, JSON.stringify(value)); } catch {}
  }
};
const css = getComputedStyle(document.documentElement);
const col = {
  v: css.getPropertyValue("--action").trim(),
  a: css.getPropertyValue("--warning").trim(),
  line: css.getPropertyValue("--line").trim(),
  muted: css.getPropertyValue("--muted").trim()
};
const WINDOWS = [0, 15, 30, 60, 120, 300, 600, 1800, 3600];
const POLLS = [250, 500, 1000, 2000, 5000];
const SAMPLES = [200, 250, 500, 1000, 2000];
const msLabel = v => v >= 1000 ? `${v / 1000} s` : `${v} ms`;
const secLabel = v => v === 0 ? "Since page opened" : v >= 60 ? `${v / 60} min` : `${v} s`;
const pageOpenedPerf = performance.now();
let pageOpenedAt = Date.now() / 1000;
let chartClock = null;
let pts = [];        // [unix time, volts, amps], newest last
let sinceT = 0;      // time of the newest sample the browser already has
let meta = null;     // last history reply without the points
let hoverX = null;
let hoverPinned = false;
const axisZoom = {voltage: null, current: null, time: null};
let chartAxes = null;
let axisDrag = null;
let chartPaused = false;
let pausedPts = null;
let pausedAt = null;
let winSec = store.get("win", 60);
let pollMs = store.get("poll", 1000);
let histBusy = false;
let timer = null;
let chartFrame = null;
let chartFrameTime = 0;

function chartNow() {
  const perfNow = performance.now();
  return chartClock
    ? chartClock.time + (perfNow - chartClock.perf) / 1000
    : pageOpenedAt + (perfNow - pageOpenedPerf) / 1000;
}

function syncChartClock(serverTime) {
  const perfNow = performance.now();
  if (!chartClock) {
    pageOpenedAt = serverTime - (perfNow - pageOpenedPerf) / 1000;
  }
  const projected = chartClock
    ? chartClock.time + (perfNow - chartClock.perf) / 1000
    : serverTime;
  chartClock = {time: Math.max(projected, serverTime), perf: perfNow};
}

function fillSelect(id, values, current, label) {
  const sel = $(id);
  sel.innerHTML = "";
  for (const v of [...new Set([...values, current])].sort((a, b) => a - b)) {
    sel.add(new Option(label(v), v));
  }
  sel.value = current;
}

function updateNote() {
  if (!S) return;
  let t = `Supply polling: every ${msLabel(S.sample_ms)} requested`;
  if (meta && meta.actual_ms) {
    t += `, measured ${Math.round(meta.actual_ms)} ms`;
    if (meta.actual_ms > S.sample_ms * 1.3) t += " (limited by the serial link)";
  }
  t += `. Server to browser: every ${msLabel(pollMs)}. The sampling rate applies to all connected browsers.`;
  $("rateNote").textContent = t;
}

function syncSettings(s) {
  if (document.activeElement !== $("sampSel") && Number($("sampSel").value) !== s.sample_ms) {
    fillSelect("sampSel", SAMPLES, s.sample_ms, msLabel);
  }
  updateNote();
}

function syncPills() {
  for (const id of ["showV", "showA"]) {
    $(id).closest(".flag").classList.toggle("active", $(id).checked);
  }
}

function applyMeta(m) {
  const first = !meta || meta.history_s !== m.history_s;
  meta = {history_s: m.history_s, sample_ms: m.sample_ms, actual_ms: m.actual_ms};
  if (first) {
    const allowed = WINDOWS.filter(w => w <= m.history_s);
    if (!allowed.includes(winSec)) winSec = allowed.filter(w => w <= winSec).pop() || allowed[0];
    fillSelect("winSel", allowed, winSec, secLabel);
  }
}

function niceStep(max) {
  const raw = Math.max(max, 1e-9) / 4;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const f = raw / mag;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * mag;
}
const fmtTick = v => String(Number(v.toFixed(3)));

function nearestSample(points, time) {
  let low = 0, high = points.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    if (points[mid][0] < time) low = mid + 1;
    else high = mid;
  }
  const before = points[low - 1], after = points[low];
  if (!before) return after;
  if (!after) return before;
  return time - before[0] <= after[0] - time ? before : after;
}

function sampleTime(time) {
  return new Date(time * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    fractionalSecondDigits: 3
  });
}

function draw() {
  const cv = $("chart");
  const w = cv.clientWidth, h = cv.clientHeight;
  if (!w || !h) return;
  const dpr = window.devicePixelRatio || 1;
  if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
    cv.width = Math.round(w * dpr);
    cv.height = Math.round(h * dpr);
  }
  const c = cv.getContext("2d");
  c.setTransform(dpr, 0, 0, dpr, 0, 0);
  c.clearRect(0, 0, w, h);
  const showV = $("showV").checked, showA = $("showA").checked;
  const padL = showV ? 48 : 20, padR = showA ? 48 : 20, padT = 10, padB = 26;
  const pw = w - padL - padR, ph = h - padT - padB;
  if (pw < 40 || ph < 40) return;
  c.font = "12px system-ui, sans-serif";
  c.textBaseline = "middle";

  const chartPts = chartPaused ? pausedPts : pts;
  const allTime = winSec === 0;
  const lastTime = chartPts.length ? chartPts[chartPts.length - 1][0] : pageOpenedAt;
  const autoEnd = chartPaused
    ? Math.max(lastTime, pausedAt || pageOpenedAt)
    : Math.max(lastTime, chartNow());
  const autoStart = allTime ? pageOpenedAt : autoEnd - winSec;
  const timeRange = axisZoom.time || {min: autoStart, max: autoEnd};
  const tStart = timeRange.min, tEnd = timeRange.max;
  const plotSpan = Math.max(tEnd - tStart, 0.001);
  let k = chartPts.findIndex(p => p[0] >= tStart);
  if (k < 0) k = chartPts.length;
  const vis = chartPts.slice(Math.max(0, k - (allTime ? 0 : 1)));
  let vMax = 0, aMax = 0;
  for (const p of vis) {
    if (p[1] > vMax) vMax = p[1];
    if (p[2] > aMax) aMax = p[2];
  }
  const vStep = niceStep(Math.max(vMax * 1.05, 1)), aStep = niceStep(Math.max(aMax * 1.05, 0.1));
  const vRange = axisZoom.voltage || {min: 0, max: vStep * 4};
  const aRange = axisZoom.current || {min: 0, max: aStep * 4};
  chartAxes = {
    w, h, padL, padR, padT, padB, pw, ph,
    showV, showA,
    voltage: vRange,
    current: aRange,
    time: timeRange
  };

  c.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = padT + ph - (ph * i) / 4;
    c.strokeStyle = col.line;
    c.beginPath(); c.moveTo(padL, y); c.lineTo(padL + pw, y); c.stroke();
    if (showV) {
      const value = axisZoom.voltage
        ? vRange.min + ((vRange.max - vRange.min) * i) / 4
        : vStep * i;
      c.textAlign = "right"; c.fillStyle = col.v; c.fillText(`${fmtTick(value)} V`, padL - 6, y);
    }
    if (showA) {
      const value = axisZoom.current
        ? aRange.min + ((aRange.max - aRange.min) * i) / 4
        : aStep * i;
      c.textAlign = "left"; c.fillStyle = col.a; c.fillText(`${fmtTick(value)} A`, padL + pw + 6, y);
    }
  }
  c.textAlign = "center";
  const elapsedLabel = seconds => seconds >= 86400 && seconds % 86400 === 0
    ? `${seconds / 86400} d`
    : seconds >= 3600 && seconds % 3600 === 0
      ? `${seconds / 3600} h`
      : seconds >= 60 && seconds % 60 === 0
        ? `${seconds / 60} min`
        : `${seconds} s`;
  if (axisZoom.time) {
    const steps = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 43200, 86400, 604800, 2592000, 31536000];
    const maxTicks = Math.max(2, Math.floor(pw / 90));
    const step = steps.find(s => plotSpan / s <= maxTicks)
      || Math.ceil(plotSpan / maxTicks / 86400) * 86400;
    const drawTimeTick = (x, time) => {
      c.globalAlpha = 0.5; c.strokeStyle = col.line;
      c.beginPath(); c.moveTo(x, padT); c.lineTo(x, padT + ph); c.stroke();
      c.globalAlpha = 1; c.fillStyle = col.muted;
      const elapsed = Math.max(0, Math.round(time - pageOpenedAt));
      c.fillText(time <= pageOpenedAt ? "opened" : `+${elapsedLabel(elapsed)}`, x, padT + ph + 14);
    };
    const first = Math.ceil(tStart / step) * step;
    for (let time = first; time < tEnd; time += step) {
      drawTimeTick(padL + ((time - tStart) / plotSpan) * pw, time);
    }
    drawTimeTick(padL + pw, tEnd);
  } else if (allTime) {
    const steps = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 43200, 86400, 604800, 2592000, 31536000];
    const maxTicks = Math.max(2, Math.floor(pw / 90));
    const step = steps.find(s => plotSpan / s <= maxTicks)
      || Math.ceil(plotSpan / maxTicks / 86400) * 86400;
    const drawTimeTick = (x, label) => {
      c.globalAlpha = 0.5; c.strokeStyle = col.line;
      c.beginPath(); c.moveTo(x, padT); c.lineTo(x, padT + ph); c.stroke();
      c.globalAlpha = 1; c.fillStyle = col.muted;
      c.fillText(label, x, padT + ph + 14);
    };
    for (let s = 0; s < plotSpan; s += step) {
      drawTimeTick(padL + (s / plotSpan) * pw, s === 0 ? "opened" : `+${elapsedLabel(s)}`);
    }
    drawTimeTick(padL + pw, "now");
  } else {
    const step = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600].find(s => plotSpan / s <= 6);
    for (let s = 0; s <= plotSpan; s += step) {
      const x = padL + pw - (s / plotSpan) * pw;
      c.globalAlpha = 0.5; c.strokeStyle = col.line;
      c.beginPath(); c.moveTo(x, padT); c.lineTo(x, padT + ph); c.stroke();
      c.globalAlpha = 1; c.fillStyle = col.muted;
      c.fillText(s === 0 ? "now" : `-${s >= 120 && s % 60 === 0 ? s / 60 + " min" : s + " s"}`, x, padT + ph + 14);
    }
  }

  if (!showV && !showA) {
    c.fillStyle = col.muted; c.fillText("Select a series above", padL + pw / 2, padT + ph / 2);
    return;
  }
  if (!vis.length) {
    c.fillStyle = col.muted; c.fillText("Waiting for data...", padL + pw / 2, padT + ph / 2);
    return;
  }
  const gap = Math.max(1, 4 * ((meta && (meta.actual_ms || meta.sample_ms)) || 250) / 1000);
  const r = Math.min(3, Math.max(1.3, pw / vis.length / 2.2));
  const list = [];
  if (showV) list.push([1, vRange, col.v]);
  if (showA) list.push([2, aRange, col.a]);
  c.save();
  c.beginPath(); c.rect(padL, padT, pw, ph); c.clip();
  for (const [idx, range, color] of list) {
    const X = p => padL + ((p[0] - tStart) / plotSpan) * pw;
    const Y = p => padT + ph - ((p[idx] - range.min) / (range.max - range.min)) * ph;
    c.strokeStyle = color; c.fillStyle = color; c.lineWidth = 2; c.lineJoin = "round";
    c.beginPath();
    let prev = null;
    for (const p of vis) {
      if (prev === null || p[0] - prev > gap) c.moveTo(X(p), Y(p)); else c.lineTo(X(p), Y(p));
      prev = p[0];
    }
    c.stroke();
    const latest = chartPts[chartPts.length - 1];
    if (!chartPaused && latest && latest[0] >= tStart && tEnd > latest[0]) {
      c.beginPath();
      c.moveTo(X(latest), Y(latest));
      c.lineTo(padL + pw, Y(latest));
      c.stroke();
    }
    for (const p of vis) { c.beginPath(); c.arc(X(p), Y(p), r, 0, Math.PI * 2); c.fill(); }
  }
  c.restore();

  if (hoverX !== null && hoverX >= padL && hoverX <= padL + pw) {
    const hoverTime = tStart + ((hoverX - padL) / pw) * plotSpan;
    const sample = nearestSample(vis, hoverTime);
    if (sample && sample[0] >= tStart && sample[0] <= tEnd) {
      const x = padL + ((sample[0] - tStart) / plotSpan) * pw;
      const tooltipW = Math.min(174, pw), tooltipH = 58, inset = 6;
      const tooltipX = Math.max(
        padL,
        Math.min(x + 10, padL + pw - tooltipW)
      );
      const tooltipY = padT + inset;
      c.save();
      c.beginPath();
      c.rect(padL, padT, pw, ph);
      c.clip();
      c.strokeStyle = col.muted;
      c.globalAlpha = 0.65;
      c.lineWidth = 1;
      c.beginPath();
      c.moveTo(x, padT);
      c.lineTo(x, padT + ph);
      c.stroke();
      c.globalAlpha = 1;

      for (const [idx, range, color] of list) {
        const y = padT + ph - ((sample[idx] - range.min) / (range.max - range.min)) * ph;
        c.fillStyle = color;
        c.beginPath();
        c.arc(x, y, 4, 0, Math.PI * 2);
        c.fill();
      }

      c.fillStyle = "rgba(24, 25, 27, .96)";
      c.strokeStyle = col.line;
      c.beginPath();
      c.roundRect(tooltipX, tooltipY, tooltipW, tooltipH, 4);
      c.fill();
      c.stroke();
      c.textAlign = "left";
      c.textBaseline = "top";
      c.font = "11px system-ui, sans-serif";
      c.fillStyle = col.muted;
      c.fillText(sampleTime(sample[0]), tooltipX + 8, tooltipY + 6, tooltipW - 16);
      c.font = "12px system-ui, sans-serif";
      c.fillStyle = col.v;
      c.fillText(`Voltage  ${sample[1].toFixed(2)} V`, tooltipX + 8, tooltipY + 23, tooltipW - 16);
      c.fillStyle = col.a;
      c.fillText(`Current  ${sample[2].toFixed(3)} A`, tooltipX + 8, tooltipY + 40, tooltipW - 16);
      c.restore();
    }
  }
}

async function pollHistory() {
  if (histBusy) return;
  histBusy = true;
  try {
    const h = await api(`/api/history?since=${sinceT}`);
    if (Number.isFinite(h.server_time)) syncChartClock(h.server_time);
    applyMeta(h);
    if (h.record) onRecord(h.record);
    if (h.points.length) {
      pts = pts.concat(h.points);
      sinceT = pts[pts.length - 1][0];
      const lim = Math.min(pageOpenedAt, sinceT - h.history_s - 5);
      let k = 0;
      while (k < pts.length && pts[k][0] < lim) k++;
      if (k) pts = pts.slice(k);
    }
    updateNote();
    draw();
  } catch (e) {
    // Connection problems are already shown by poll().
  } finally {
    histBusy = false;
  }
}

// ---------- Recording (runs on the server, the CSV is written there) ----------
const REC_INTERVALS = [200, 250, 500, 1000, 2000, 5000, 10000, 30000, 60000, 300000];
const recLabel = v => v >= 60000 ? `${v / 60000} min` : msLabel(v);
const fmtBytes = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
const fmtDur = sec => {
  sec = Math.round(sec);
  const h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), x = sec % 60;
  const p = n => String(n).padStart(2, "0");
  return h ? `${h}:${p(m)}:${p(x)}` : `${m}:${p(x)}`;
};
let rec = {active: false};
let recKey = null;

function syncRecPills() {
  for (const id of ["recV", "recA"]) $(id).closest(".flag").classList.toggle("active", $(id).checked);
  $("recBtn").disabled = !rec.active && !$("recV").checked && !$("recA").checked;
}

function renderRec(r) {
  rec = r;
  const on = r.active;
  $("recBtn").textContent = on ? "Stop recording" : "Start recording";
  $("recBtn").classList.toggle("danger", on);
  for (const id of ["recSel", "recV", "recA"]) $(id).disabled = on;
  if (on) {  // show what the server really records with, also on a second device
    if (Number($("recSel").value) !== r.interval_ms) fillSelect("recSel", REC_INTERVALS, r.interval_ms, recLabel);
    $("recV").checked = r.voltage;
    $("recA").checked = r.current;
  }
  syncRecPills();
  let t = "Not recording. The CSV is written on the server; the interval is limited by the serial link, and the server samples at least this fast while recording.";
  if (on) {
    t = `Recording ${r.name}: ${r.rows} rows, ${fmtDur(r.elapsed_s)}, ${fmtBytes(r.bytes)} of ${fmtBytes(r.max_bytes)}.`;
  } else if (r.name) {
    t = `Last recording ${r.name}: ${r.rows} rows, ${fmtDur(r.elapsed_s)}, ${fmtBytes(r.bytes)}.`;
  }
  $("recNote").textContent = t;
  if (!on && r.error) $("recErr").textContent = r.error;
  else if (on) $("recErr").textContent = "";
}

async function refreshRecFiles() {
  const d = await api("/api/record/files");
  const sel = $("recFile"), keep = sel.value;
  sel.replaceChildren();
  for (const f of d.files) {
    const when = new Date(f.mtime * 1000).toLocaleString();
    sel.add(new Option(`${when} - ${fmtBytes(f.size)}${f.name === d.active ? " (recording)" : ""}`, f.name));
  }
  if (!d.files.length) sel.add(new Option("No recordings yet", ""));
  sel.value = d.files.some(f => f.name === keep) ? keep : (d.files.length ? d.files[0].name : "");
  $("recDl").disabled = !sel.value;
}

function onRecord(r) {
  renderRec(r);
  const key = `${r.name}|${r.active}`;
  if (key !== recKey) {
    recKey = key;
    refreshRecFiles().catch(() => {});
  }
}

async function downloadRec() {
  const name = $("recFile").value;
  if (!name) return;
  const r = await fetch("/api/record/download?name=" + encodeURIComponent(name));
  if (!r.ok) {
    if (r.status === 401) lockUi();
    const j = await r.json().catch(() => ({}));
    throw new Error(typeof j.detail === "string" ? j.detail : `Error ${r.status}`);
  }
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

fillSelect("recSel", REC_INTERVALS, store.get("recMs", 1000), recLabel);
$("recV").checked = store.get("recV", true);
$("recA").checked = store.get("recA", true);
syncRecPills();
$("recSel").onchange = () => store.set("recMs", Number($("recSel").value));
for (const id of ["recV", "recA"]) {
  $(id).onchange = () => { store.set(id, $(id).checked); syncRecPills(); };
}
$("recBtn").onclick = async () => {
  $("recBtn").disabled = true;
  $("recErr").textContent = "";
  try {
    const r = rec.active
      ? await api("/api/record/stop", {})
      : await api("/api/record/start", {
          interval_ms: Number($("recSel").value),
          voltage: $("recV").checked,
          current: $("recA").checked
        });
    onRecord(r);
  } catch (e) {
    $("recErr").textContent = e.message;
  } finally {
    syncRecPills();
  }
};
$("recDl").onclick = () => downloadRec().catch(e => { $("recErr").textContent = e.message; });

function tickAll() { if (authed) { poll(); pollHistory(); } }
function schedule() { clearInterval(timer); timer = setInterval(tickAll, pollMs); }

function animateChart(frameTime) {
  chartFrame = null;
  if (chartPaused || document.hidden) return;
  if (frameTime - chartFrameTime >= 1000 / 30) {
    chartFrameTime = frameTime;
    draw();
  }
  chartFrame = requestAnimationFrame(animateChart);
}
function startChartAnimation() {
  if (!chartPaused && !document.hidden && chartFrame === null) {
    chartFrame = requestAnimationFrame(animateChart);
  }
}
function stopChartAnimation() {
  if (chartFrame !== null) cancelAnimationFrame(chartFrame);
  chartFrame = null;
}

$("chartPause").onclick = () => {
  chartPaused = !chartPaused;
  pausedPts = chartPaused ? pts.slice() : null;
  pausedAt = chartPaused ? chartNow() : null;
  $("chartPause").textContent = chartPaused ? "Resume chart" : "Pause chart";
  $("chartPause").setAttribute("aria-pressed", String(chartPaused));
  if (chartPaused) stopChartAnimation();
  else startChartAnimation();
  draw();
};

$("showV").checked = store.get("showV", true);
$("showA").checked = store.get("showA", true);
syncPills();
for (const id of ["showV", "showA"]) {
  $(id).onchange = () => { store.set(id, $(id).checked); syncPills(); draw(); };
}
fillSelect("winSel", [winSec], winSec, secLabel);
fillSelect("pollSel", POLLS, pollMs, msLabel);
fillSelect("sampSel", SAMPLES, 250, msLabel);
$("winSel").onchange = () => { winSec = Number($("winSel").value); store.set("win", winSec); draw(); };
$("pollSel").onchange = () => {
  pollMs = Number($("pollSel").value);
  store.set("poll", pollMs);
  schedule();
  updateNote();
};
$("sampSel").onchange = () => api("/api/settings", {sample_ms: Number($("sampSel").value)})
  .then(() => poll()).catch(e => showErr(e.message));
const chart = $("chart");
function chartPoint(event) {
  const rect = chart.getBoundingClientRect();
  return {
    x: (event.clientX - rect.left) * chart.clientWidth / rect.width,
    y: (event.clientY - rect.top) * chart.clientHeight / rect.height
  };
}
function chartAxisAt(point) {
  if (!chartAxes) return null;
  const {padL, padT, pw, ph, w, h, showV, showA} = chartAxes;
  if (point.y >= padT && point.y <= padT + ph) {
    if (showV && point.x >= 0 && point.x < padL) return "voltage";
    if (showA && point.x > padL + pw && point.x <= w) return "current";
  }
  if (point.x >= padL && point.x <= padL + pw && point.y > padT + ph && point.y <= h) {
    return "time";
  }
  return null;
}
function setChartCursor(point) {
  const axis = chartAxisAt(point);
  chart.style.cursor = axis === "time" ? "ew-resize"
    : axis ? "ns-resize" : "crosshair";
}
chart.addEventListener("mousedown", event => {
  if (event.button !== 0 || !chartAxes) return;
  const point = chartPoint(event);
  const axis = chartAxisAt(point);
  if (!axis) return;
  const range = chartAxes[axis];
  const ratio = axis === "time"
    ? (point.x - chartAxes.padL) / chartAxes.pw
    : (point.y - chartAxes.padT) / chartAxes.ph;
  const anchorValue = axis === "time"
    ? range.min + ratio * (range.max - range.min)
    : range.max - ratio * (range.max - range.min);
  axisDrag = {
    axis,
    startX: point.x,
    startY: point.y,
    anchorValue,
    startMin: range.min,
    startMax: range.max
  };
  document.documentElement.classList.add("chart-axis-dragging");
  event.preventDefault();
});
window.addEventListener("mousemove", event => {
  if (!axisDrag) return;
  const point = chartPoint(event);
  const delta = axisDrag.axis === "time"
    ? point.x - axisDrag.startX
    : axisDrag.startY - point.y;
  const scale = Math.exp(Math.max(-20, Math.min(20, -delta * 0.01)));
  axisZoom[axisDrag.axis] = {
    min: axisDrag.anchorValue - (axisDrag.anchorValue - axisDrag.startMin) * scale,
    max: axisDrag.anchorValue + (axisDrag.startMax - axisDrag.anchorValue) * scale
  };
  draw();
  event.preventDefault();
});
window.addEventListener("mouseup", () => {
  if (!axisDrag) return;
  axisDrag = null;
  document.documentElement.classList.remove("chart-axis-dragging");
});
chart.addEventListener("dblclick", event => {
  const axis = chartAxisAt(chartPoint(event));
  if (!axis) return;
  axisZoom[axis] = null;
  draw();
  event.preventDefault();
});
chart.addEventListener("pointermove", event => {
  const point = chartPoint(event);
  hoverX = point.x;
  if (!axisDrag) setChartCursor(point);
  draw();
});
chart.addEventListener("pointerdown", event => {
  if (event.pointerType !== "touch" || !chartAxes) return;
  const point = chartPoint(event);
  const {padL, padT, pw, ph} = chartAxes;
  hoverPinned = point.x >= padL && point.x <= padL + pw
    && point.y >= padT && point.y <= padT + ph;
  hoverX = hoverPinned ? point.x : null;
  draw();
});
document.addEventListener("pointerdown", event => {
  if (event.pointerType !== "touch" || chart.contains(event.target) || !hoverPinned) return;
  hoverPinned = false;
  hoverX = null;
  draw();
});
chart.addEventListener("pointerleave", () => {
  if (hoverPinned) return;
  hoverX = null;
  if (!axisDrag) chart.style.cursor = "crosshair";
  draw();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) stopChartAnimation();
  else startChartAnimation();
});
if (window.ResizeObserver) new ResizeObserver(draw).observe($("chart"));
else window.addEventListener("resize", draw);
startChartAnimation();

function handleLoginEnter(ev) {
  if (ev.key !== "Enter" || ev.isComposing) return;
  ev.preventDefault();
  const username = $("loginUser").value.trim();
  const password = $("loginPass").value;
  if (username && password) {
    $("loginForm").requestSubmit();
  } else if (ev.currentTarget === $("loginUser")) {
    $("loginPass").focus();
  } else if (!username) {
    $("loginUser").focus();
  } else {
    $("loginErr").textContent = "Enter a username and a password.";
  }
}

$("loginUser").addEventListener("keydown", handleLoginEnter);
$("loginPass").addEventListener("keydown", handleLoginEnter);
$("loginSetup").addEventListener("keydown", handleLoginEnter);
$("togglePassword").addEventListener("click", () => {
  setPasswordVisibility($("loginPass").type === "password");
});

$("loginForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const username = $("loginUser").value;
  const password = $("loginPass").value;
  if (!username.trim() || !password) {
    $("loginErr").textContent = "Enter a username and a password.";
    return;
  }
  const setup_token = $("loginSetup").value.trim();
  if (!$("setupField").hidden && !setup_token) {
    $("loginErr").textContent = "Enter the setup code from the server log.";
    $("loginSetup").focus();
    return;
  }
  const label = $("loginBtn").textContent;
  $("loginBtn").disabled = true;
  $("loginBtn").textContent = "Checking...";
  $("loginErr").textContent = "";
  try {
    const r = await fetch("/api/login", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({username, password, setup_token})
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : `Error ${r.status}`);
    $("loginUser").value = "";
    $("loginPass").value = "";
    $("loginSetup").value = "";
    setPasswordVisibility(false);
    enterApp();
  } catch (e) {
    $("loginPass").value = "";
    setPasswordVisibility(false);
    $("loginErr").textContent = e.message;
    $("loginPass").focus();
  } finally {
    $("loginBtn").disabled = false;
    $("loginBtn").textContent = label;
  }
});

$("logout").onclick = async () => {
  try { await api("/api/logout", {}); } catch {}
  lockUi();
};

loadLogin();
