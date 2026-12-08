// EZBI service worker: creates sandboxes on the gateway and opens/closes viewer tabs.
// Stream tokens are kept in chrome.storage.session (memory only, never in a URL or history).

import { api, getSettings } from "./common.js";

const VIEWER = chrome.runtime.getURL("src/viewer.html");

chrome.runtime.onInstalled.addListener(async (details) => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "ezbi-link",
      title: "Open link in EZBI sandbox",
      contexts: ["link"],
    });
    chrome.contextMenus.create({
      id: "ezbi-page",
      title: "Reopen this page in EZBI sandbox",
      contexts: ["page"],
      documentUrlPatterns: ["http://*/*", "https://*/*"],
    });
  });
  if (details.reason === "install") {
    const { apiKey } = await getSettings();
    if (!apiKey) chrome.runtime.openOptionsPage();
  }
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "ezbi-link" && info.linkUrl) {
    openIsolated(info.linkUrl, "context-menu", tab);
  } else if (info.menuItemId === "ezbi-page" && info.pageUrl) {
    openIsolated(info.pageUrl, "context-menu-page", tab);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "ezbi:isolate" && typeof msg.url === "string") {
    const source = sender.tab ? new URL(sender.tab.url || "about:blank").hostname : "popup";
    openIsolated(msg.url, source, sender.tab).then(sendResponse, (e) =>
      sendResponse({ ok: false, error: String(e.message || e) }),
    );
    return true; // async response
  }
  return false;
});

export async function openIsolated(url, source, openerTab) {
  const win = openerTab
    ? await chrome.windows.get(openerTab.windowId).catch(() => null)
    : await chrome.windows.getLastFocused().catch(() => null);
  const width = Math.max(1280, (win?.width || 1280) - 16);
  const height = Math.max(720, (win?.height || 800) - 120);
  let sess;
  try {
    sess = await api("/api/sessions", { method: "POST", body: { url, width, height, source } });
  } catch (e) {
    await showError(`EZBI could not open a sandbox: ${e.message}`);
    return { ok: false, error: e.message };
  }
  await chrome.storage.session.set({
    [`s:${sess.id}`]: { token: sess.token, streamPath: sess.stream_path, url, profile: sess.profile,
                        createdAt: Date.now(), expiresAt: sess.expires_at * 1000 },
  });
  const tab = await chrome.tabs.create({
    url: `${VIEWER}#${sess.id}`,
    index: openerTab ? openerTab.index + 1 : undefined,
    windowId: openerTab?.windowId,
  });
  await chrome.storage.session.set({ [`t:${tab.id}`]: sess.id });
  return { ok: true, id: sess.id };
}

// Closing the viewer tab destroys the sandbox right away (the gateway's reaper is the backstop).
chrome.tabs.onRemoved.addListener(async (tabId) => {
  const key = `t:${tabId}`;
  const { [key]: sid } = await chrome.storage.session.get(key);
  if (!sid) return;
  await chrome.storage.session.remove([key, `s:${sid}`]);
  try {
    await api(`/api/sessions/${sid}`, { method: "DELETE" });
  } catch {
    /* already gone */
  }
});

async function showError(message) {
  const url = chrome.runtime.getURL(`src/error.html#${encodeURIComponent(message)}`);
  await chrome.tabs.create({ url });
}
