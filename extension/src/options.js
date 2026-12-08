import { api, getSettings } from "./common.js";

const $ = (id) => document.getElementById(id);

async function load() {
  const s = await getSettings();
  $("gateway").value = s.gateway;
  $("apiKey").value = s.apiKey;
  $("interceptMessaging").checked = s.interceptMessaging;
}

async function save() {
  let gateway = $("gateway").value.trim() || "http://localhost:8000";
  gateway = gateway.replace(/\/+$/, "");
  await chrome.storage.local.set({
    gateway,
    apiKey: $("apiKey").value.trim(),
    interceptMessaging: $("interceptMessaging").checked,
  });
  show("Saved.", true);
}

async function test() {
  await save();
  try {
    const { active } = await api("/api/sessions");
    const { gateway } = await getSettings();
    const h = await fetch(`${gateway}/api/health`).then((r) => r.json());
    show(`Connected: ${h.profile} sandboxes, ${active.length} open.`, true);
  } catch (e) {
    show(`Failed: ${e.message}`, false);
  }
}

function show(text, ok) {
  $("result").textContent = text;
  $("result").className = ok ? "ok" : "err";
}

$("save").addEventListener("click", save);
$("test").addEventListener("click", test);
load();
