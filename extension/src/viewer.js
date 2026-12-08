// Viewer tab: shows one sandbox through noVNC. Nothing from the page runs here; only pixels
// arrive, and only keyboard/mouse events leave. The clipboard is blocked by the gateway.
import RFB from "../vendor/novnc/core/rfb.js";
import { api, getSettings, wsUrl } from "./common.js";

const $ = (id) => document.getElementById(id);
const sid = location.hash.slice(1);
let rfb = null;
let reconnects = 0;
let closing = false;

function overlay(text) {
  $("overlay").hidden = !text;
  $("overlayText").textContent = text || "";
}

async function main() {
  const key = `s:${sid}`;
  const meta = (await chrome.storage.session.get(key))[key];
  if (!sid || !meta) {
    overlay("This sandbox no longer exists. Open the link again from the page or the EZBI menu.");
    $("closeBtn").disabled = true;
    return;
  }
  const host = new URL(meta.url).hostname;
  document.title = `${host} · EZBI sandbox`;
  $("url").textContent = meta.url;
  $("url").title = meta.url;
  $("badge").textContent = meta.profile === "gvisor" ? "Isolated · gVisor" : `Isolated · ${meta.profile}`;
  tick(meta.expiresAt);
  setInterval(() => tick(meta.expiresAt), 1000);
  pollRisk();
  await connect(meta.token, meta.streamPath);
}

let lastRisk = null;
async function pollRisk(tries = 0) {
  try {
    const r = await api(`/api/sessions/${sid}/risk`);
    if (r.level === "pending" && tries < 30) {
      setTimeout(() => pollRisk(tries + 1), 1000);
      return;
    }
    lastRisk = r;
    const label = { low: "Low risk", medium: "Suspicious", high: "Dangerous", unknown: "Not checked" }[r.level];
    const chip = $("risk");
    chip.textContent = label || r.level;
    chip.className = `risk ${r.level}`;
    chip.title = r.signals.length ? r.signals.map((s) => s.detail).join("\n") : "No warning signs found";
    renderRisk();
  } catch {
    /* session ended */
  }
}

function renderRisk() {
  const body = $("riskBody");
  if (!lastRisk) return;
  body.replaceChildren();
  if (!lastRisk.signals.length) {
    body.textContent = "No warning signs found (it is still isolated: unknown sites can be malicious too).";
    return;
  }
  for (const s of lastRisk.signals) {
    const p = document.createElement("p");
    p.className = "signal";
    p.textContent = `• ${s.detail}`;
    body.appendChild(p);
  }
}

async function loadDownloads() {
  const body = $("downloadsBody");
  try {
    const { files } = await api(`/api/sessions/${sid}/downloads`);
    body.replaceChildren();
    if (!files.length) {
      body.textContent = "None";
      body.className = "hint";
      return;
    }
    body.className = "";
    for (const f of files) {
      const d = document.createElement("div");
      d.className = "dl";
      const name = Object.assign(document.createElement("div"), { className: "name", textContent: f.name });
      const meta = document.createElement("div");
      meta.textContent = `${f.type} · ${fmtSize(f.size)}${f.complete ? "" : " · still downloading"}`;
      const code = Object.assign(document.createElement("code"), { textContent: `sha256 ${f.sha256}` });
      const vt = Object.assign(document.createElement("a"), {
        href: `https://www.virustotal.com/gui/file/${f.sha256}`,
        textContent: "Look up hash on VirusTotal",
        target: "_blank",
        rel: "noopener noreferrer",
      });
      d.append(name, meta, code, document.createElement("br"), vt);
      body.appendChild(d);
    }
  } catch (e) {
    body.textContent = `Could not list downloads: ${e.message}`;
  }
}

function fmtSize(n) {
  if (n == null) return "?";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

async function connect(token, streamPath) {
  const { gateway } = await getSettings();
  overlay("Connecting to the sandbox…");
  rfb = new RFB($("screen"), wsUrl(gateway, streamPath, token), { wsProtocols: ["binary"], shared: true });
  rfb.scaleViewport = true;
  rfb.resizeSession = false;
  rfb.focusOnClick = true;
  rfb.background = "#0b1020";
  rfb.addEventListener("connect", () => {
    overlay(null);
    reconnects = 0;
    rfb.focus();
  });
  rfb.addEventListener("disconnect", async (e) => {
    if (closing) return;
    if (reconnects < 3) {
      reconnects += 1;
      overlay("Connection lost, reconnecting…");
      try {
        const t = await api(`/api/sessions/${sid}/token`, { method: "POST" });
        setTimeout(() => connect(t.token, t.stream_path), 500 * reconnects);
        return;
      } catch {
        /* session is gone */
      }
    }
    overlay(e.detail.clean ? "The sandbox was closed." : "The sandbox has ended (closed, idle or expired). You can close this tab.");
  });
}

function tick(expiresAt) {
  const left = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
  const m = Math.floor(left / 60);
  const s = String(left % 60).padStart(2, "0");
  $("timer").textContent = `${m}:${s} left`;
}

$("closeBtn").addEventListener("click", async () => {
  closing = true;
  try {
    await api(`/api/sessions/${sid}`, { method: "DELETE" });
  } catch {
    /* already gone */
  }
  const tab = await chrome.tabs.getCurrent();
  chrome.tabs.remove(tab.id);
});

$("risk").addEventListener("click", () => $("activityBtn").click());

$("activityBtn").addEventListener("click", async () => {
  const panel = $("activity");
  panel.hidden = !panel.hidden;
  if (panel.hidden) return;
  renderRisk();
  loadDownloads();
  const body = $("activityBody");
  body.textContent = "Loading…";
  try {
    const r = await api(`/api/sessions/${sid}/report`);
    body.replaceChildren();
    const ul = document.createElement("ul");
    for (const [h, n] of r.hosts_contacted) {
      const li = document.createElement("li");
      li.textContent = `${h} (${n})`;
      ul.appendChild(li);
    }
    body.append(section("Allowed", ul, r.hosts_contacted.length));
    const bl = document.createElement("ul");
    for (const b of r.blocked) {
      const li = document.createElement("li");
      li.className = "blocked";
      li.textContent = `${b.host}:${b.port} (${b.reason.replaceAll("_", " ")}${b.ip ? `, ${b.ip}` : ""})`;
      bl.appendChild(li);
    }
    body.append(section("Blocked", bl, r.blocked.length));
  } catch (e) {
    body.textContent = `Could not load activity: ${e.message}`;
  }
});

function section(title, list, count) {
  const wrap = document.createElement("div");
  const h = document.createElement("h3");
  h.textContent = `${title} (${count})`;
  wrap.append(h, count ? list : Object.assign(document.createElement("p"), { textContent: "None", className: "hint" }));
  return wrap;
}

main();
