"""Why might this link be dangerous? Signals shown next to the sandbox, never a gate.

EZBI isolates the link whatever the verdict; the verdict only tells the user what to watch for
("this domain was registered 3 days ago"). Signals:

* threat feeds (refreshed hourly): URLhaus online URLs (abuse.ch) and the OpenPhish community
  feed. A listed URL or host is a strong signal.
* domain age from RDAP (the registry's public record of the registration date).
* URL shape: IP-address host, punycode/look-alike characters, a well-known brand in the
  hostname of an unrelated domain, link shorteners that hide the destination, unusual TLDs,
  non-standard ports, plain http, very deep subdomains.

The registrable domain is approximated (last two labels, or three under common second-level
suffixes such as co.in or co.uk); a full public-suffix list is out of scope.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

FEEDS = {
    "URLhaus": "https://urlhaus.abuse.ch/downloads/text_online/",
    "OpenPhish": "https://openphish.com/feed.txt",
}
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "nic", "res", "gen", "firm", "ind"}
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "ow.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "s.id",
    "v.gd",
    "t.ly",
}
ODD_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "country",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "work",
    "rest",
    "cam",
    "icu",
    "buzz",
    "monster",
    "sbs",
    "cfd",
    "lol",
    "quest",
}
# brand -> its real registrable domains
BRANDS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.in"},
    "microsoft": {"microsoft.com"},
    "office365": {"office.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com"},
    "apple": {"apple.com"},
    "icloud": {"icloud.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "flipkart": {"flipkart.com"},
    "irctc": {"irctc.co.in"},
    "incometax": {"incometax.gov.in"},
    "uidai": {"uidai.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "indiapost": {"indiapost.gov.in"},
}


def registrable(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


@dataclass
class Feeds:
    urls: dict[str, str] = field(default_factory=dict)  # url -> feed name
    hosts: dict[str, str] = field(default_factory=dict)  # host -> feed name
    loaded_at: float = 0.0
    errors: dict[str, str] = field(default_factory=dict)

    def load_text(self, name: str, text: str) -> int:
        n = 0
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            self.urls[line.rstrip("/")] = name
            host = urlsplit(line).hostname
            if host:
                self.hosts.setdefault(host.lower(), name)
            n += 1
        return n

    async def refresh(self, client: httpx.AsyncClient) -> dict[str, int]:
        counts = {}
        fresh = Feeds()
        for name, url in FEEDS.items():
            try:
                r = await client.get(url, timeout=30, follow_redirects=True)
                r.raise_for_status()
                counts[name] = fresh.load_text(name, r.text)
            except (httpx.HTTPError, ValueError) as e:
                self.errors[name] = str(e)[:200]
        if counts:
            self.urls, self.hosts, self.loaded_at = fresh.urls, fresh.hosts, time.time()
        return counts


class RDAP:
    def __init__(self, client: httpx.AsyncClient | None, enabled: bool = True) -> None:
        self.client = client
        self.enabled = enabled
        self.cache: dict[str, datetime | None] = {}

    async def registered(self, domain: str) -> datetime | None:
        if not self.enabled or self.client is None:
            return None
        if domain in self.cache:
            return self.cache[domain]
        when = None
        try:
            r = await self.client.get(f"https://rdap.org/domain/{domain}", timeout=6, follow_redirects=True)
            if r.status_code == 200:
                for ev in r.json().get("events", []):
                    if ev.get("eventAction") == "registration":
                        when = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                        break
        except (httpx.HTTPError, ValueError, KeyError):
            when = None
        self.cache[domain] = when
        return when


def shape_signals(url: str) -> list[dict]:
    """Signals that need no network lookups."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    out: list[dict] = []

    def add(signal: str, detail: str, weight: int) -> None:
        out.append({"signal": signal, "detail": detail, "weight": weight})

    try:
        ipaddress.ip_address(host)
        add("ip_host", "the link points to a bare IP address, not a domain name", 30)
    except ValueError:
        pass
    if any(lbl.startswith("xn--") for lbl in host.split(".")):
        add("punycode", f"internationalised hostname ({host}) can imitate another site's letters", 25)
    reg = registrable(host) if host else ""
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in ODD_TLDS:
        add("odd_tld", f".{tld} domains are cheap and common in phishing", 15)
    if reg in SHORTENERS:
        add("shortener", f"{reg} is a link shortener; the real destination is hidden", 10)
    sub = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
    # whole tokens only: "paypal-login.xyz" matches, "pineapple.com" does not match "apple"
    tokens = set(re.split(r"[.-]", host))
    for brand, real in BRANDS.items():
        if brand in tokens and reg not in real:
            where = "subdomain" if brand in sub else "domain"
            add(
                "brand_mismatch",
                f"mentions '{brand}' in the {where}, but the site is {reg}, not {' / '.join(sorted(real))}",
                35,
            )
            break
    if host.count(".") >= 4:
        add("deep_subdomains", f"{host.count('.') + 1} levels of subdomains", 10)
    if parts.port and parts.port not in (80, 443):
        add("odd_port", f"non-standard port {parts.port}", 10)
    if parts.scheme == "http":
        add("no_tls", "plain http: the connection is not encrypted", 10)
    if len(url) > 200:
        add("long_url", f"{len(url)} characters long", 5)
    return out


def verdict(signals: list[dict]) -> str:
    score = sum(s["weight"] for s in signals)
    return "high" if score >= 60 else "medium" if score >= 25 else "low"


class RiskChecker:
    def __init__(self, client: httpx.AsyncClient | None = None, rdap: bool = True) -> None:
        self.client = client
        self.feeds = Feeds()
        self.rdap = RDAP(client, enabled=rdap)

    async def refresh_loop(self, every_s: int = 3600) -> None:
        while True:
            if self.client is not None:
                await self.feeds.refresh(self.client)
            await asyncio.sleep(every_s)

    async def check(self, url: str, now: datetime | None = None) -> dict:
        now = now or datetime.now(UTC)
        signals = shape_signals(url)
        host = (urlsplit(url).hostname or "").lower()
        feed = self.feeds.urls.get(url.rstrip("/"))
        if feed:
            signals.append(
                {"signal": "feed_url", "detail": f"this exact URL is listed by {feed}", "weight": 100}
            )
        elif host in self.feeds.hosts:
            signals.append(
                {
                    "signal": "feed_host",
                    "detail": f"{host} hosts URLs listed by {self.feeds.hosts[host]}",
                    "weight": 60,
                }
            )
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if host and not is_ip:
            reg = registrable(host)
            when = await self.rdap.registered(reg)
            if when:
                days = (now - when).days
                if days < 30:
                    signals.append(
                        {
                            "signal": "new_domain",
                            "detail": f"{reg} was registered {days} days ago",
                            "weight": 40,
                        }
                    )
                elif days < 180:
                    signals.append(
                        {"signal": "young_domain", "detail": f"{reg} is {days} days old", "weight": 15}
                    )
        return {
            "level": verdict(signals),
            "score": sum(s["weight"] for s in signals),
            "signals": signals,
            "feeds_loaded": bool(self.feeds.loaded_at),
            "checked_at": now.isoformat(),
        }
