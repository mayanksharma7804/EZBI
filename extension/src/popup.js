import { api, getSettings } from "./common.js";

const $ = (id) => document.getElementById(id);

async function refresh() {
  const { gateway, apiKey } = await getSettings();
  try {
    const h = await fetch(`${gateway}/api/health`).then((r) => r.json());
    $("status").textContent = "● connected";
    $("status").className = "status ok";
    $("profile").textContent = `sandbox: ${h.profile} · ${h.active}/${h.max_sessions} open`;
  } catch {
    $("status").textContent = "● gateway offline";
    $("status").className = "status err";
    return;
  }
  if (!apiKey) {
    $("status").textContent = "● add API key";
    $("status").className = "status err";
    return;
  }
  try {
    const { active } = await api("/api/sessions");
    const ul = $("sessions");
    ul.replaceChildren();
    for (const s of active) {
      const li = document.createElement("li");
      const span = document.createElement("span");
      span.textContent = s.url;
      span.title = s.url;
      const btn = document.createElement("button");
      btn.className = "danger";
      btn.textContent = "Destroy";
      btn.addEventListener("click", async () => {
        await api(`/api/sessions/${s.id}`, { method: "DELETE" }).catch(() => {});
        refresh();
      });
      li.append(span, btn);
      ul.appendChild(li);
    }
  } catch (e) {
    $("status").textContent = `● ${e.message}`;
    $("status").className = "status err";
  }
}

$("openForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("urlInput").value.trim();
  const r = await chrome.runtime.sendMessage({ type: "ezbi:isolate", url });
  if (r?.ok) window.close();
});

$("optionsLink").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

refresh();
