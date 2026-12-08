// Content script for webmail and chat apps (see manifest "matches").
// A click on a link that leaves the app is cancelled *synchronously* (v1 cancelled it after an
// async round trip, which is too late) and the link is opened in an EZBI sandbox instead.
// Shift+click opens the link normally: the user always has a way out.
(() => {
  const ORIGIN_HOST = location.hostname;
  let enabled = true;
  chrome.storage.local.get({ interceptMessaging: true }, (s) => (enabled = s.interceptMessaging));
  chrome.storage.onChanged.addListener((c) => {
    if (c.interceptMessaging) enabled = c.interceptMessaging.newValue;
  });

  function unwrap(href) {
    try {
      const u = new URL(href);
      if ((u.hostname === "www.google.com" || u.hostname === "google.com") && u.pathname === "/url")
        return u.searchParams.get("q") || u.searchParams.get("url") || href;
      if (u.hostname.endsWith("safelinks.protection.outlook.com")) return u.searchParams.get("url") || href;
      if (u.hostname === "l.facebook.com") return u.searchParams.get("u") || href;
      if (u.hostname === "www.linkedin.com" && u.pathname.startsWith("/redir/redirect"))
        return u.searchParams.get("url") || href;
    } catch {
      /* ignore */
    }
    return href;
  }

  function sameSite(a, b) {
    const tail = (h) => h.split(".").slice(-2).join(".");
    return a === b || tail(a) === tail(b);
  }

  function handle(e) {
    if (!enabled || e.defaultPrevented || e.shiftKey) return;
    if (e.type === "auxclick" && e.button !== 1) return;
    const a = e.composedPath().find((n) => n instanceof HTMLAnchorElement && n.href);
    if (!a) return;
    let target;
    try {
      target = new URL(unwrap(a.href), location.href);
    } catch {
      return;
    }
    if (target.protocol !== "http:" && target.protocol !== "https:") return;
    if (sameSite(target.hostname, ORIGIN_HOST)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    toast(`Opening ${target.hostname} in an EZBI sandbox…`);
    chrome.runtime.sendMessage({ type: "ezbi:isolate", url: target.href }, (r) => {
      if (chrome.runtime.lastError || !r?.ok) toast("EZBI: could not open the sandbox (see the new tab)");
    });
  }

  function toast(text) {
    const el = document.createElement("div");
    el.textContent = text;
    el.style.cssText =
      "position:fixed;z-index:2147483647;left:50%;bottom:24px;transform:translateX(-50%);" +
      "background:#111827;color:#fff;font:13px system-ui,sans-serif;padding:10px 14px;" +
      "border-radius:8px;box-shadow:0 6px 20px rgba(0,0,0,.25);pointer-events:none";
    (document.body || document.documentElement).appendChild(el);
    setTimeout(() => el.remove(), 2600);
  }

  window.addEventListener("click", handle, true);
  window.addEventListener("auxclick", handle, true);
})();
