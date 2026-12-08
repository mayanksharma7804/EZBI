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
  await connect(meta.token, meta.streamPath);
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

$("activityBtn").addEventListener("click", async () => {
  const panel = $("activity");
  panel.hidden = !panel.hidden;
  if (panel.hidden) return;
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
