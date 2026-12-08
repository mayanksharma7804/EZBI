// Shared helpers for the service worker, popup, options and viewer pages.

export const DEFAULTS = {
  gateway: "http://localhost:8000",
  apiKey: "",
  interceptMessaging: true, // isolate external links clicked inside webmail/chat apps
};

export async function getSettings() {
  const s = await chrome.storage.local.get(DEFAULTS);
  return { ...DEFAULTS, ...s };
}

export async function api(path, { method = "GET", body } = {}) {
  const { gateway, apiKey } = await getSettings();
  const res = await fetch(gateway.replace(/\/$/, "") + path, {
    method,
    headers: {
      Authorization: `Bearer ${apiKey}`,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* empty body */
  }
  if (!res.ok) {
    const msg = (data && data.detail) || `HTTP ${res.status}`;
    throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return data;
}

export function wsUrl(gateway, streamPath, token) {
  const u = new URL(gateway);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  u.pathname = streamPath;
  u.search = `?token=${encodeURIComponent(token)}`;
  return u.toString();
}

// Gmail, Outlook and others wrap outgoing links in redirectors; isolate the real target.
export function unwrapRedirect(href) {
  try {
    const u = new URL(href);
    const host = u.hostname;
    if ((host === "www.google.com" || host === "google.com") && u.pathname === "/url") {
      return u.searchParams.get("q") || u.searchParams.get("url") || href;
    }
    if (host.endsWith("safelinks.protection.outlook.com")) {
      return u.searchParams.get("url") || href;
    }
    if (host === "l.facebook.com" || host === "lm.facebook.com") {
      return u.searchParams.get("u") || href;
    }
    if (host === "www.linkedin.com" && u.pathname.startsWith("/redir/redirect")) {
      return u.searchParams.get("url") || href;
    }
  } catch {
    /* not a URL */
  }
  return href;
}
