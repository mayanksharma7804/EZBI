from datetime import UTC, datetime, timedelta

import pytest

from ezbi.risk import Feeds, RiskChecker, registrable, shape_signals, verdict


def sigs(url):
    return {s["signal"] for s in shape_signals(url)}


@pytest.mark.parametrize(
    "host,reg",
    [
        ("www.example.com", "example.com"),
        ("a.b.sbi.co.in", "sbi.co.in"),
        ("x.gov.in", "x.gov.in"),
        ("onlinesbi.sbi", "onlinesbi.sbi"),
        ("login.microsoft.com", "microsoft.com"),
    ],
)
def test_registrable(host, reg):
    assert registrable(host) == reg


def test_benign_urls_are_low():
    for url in [
        "https://www.google.com/search?q=x",
        "https://en.wikipedia.org/wiki/Sandbox",
        "https://www.onlinesbi.sbi/",
        "https://github.com/mayanksharma7804",
    ]:
        assert verdict(shape_signals(url)) == "low", url


def test_brand_in_unrelated_domain():
    assert "brand_mismatch" in sigs("https://paypal.account-verify.xyz/login")
    assert "brand_mismatch" in sigs("https://sbi-kyc-update.top/")
    assert "brand_mismatch" not in sigs("https://www.paypal.com/signin")
    assert "brand_mismatch" not in sigs("https://www.pineapple.com/")  # 'apple' inside a word
    assert "brand_mismatch" not in sigs("https://www.website.in/")  # 'sbi' inside a word
    assert "brand_mismatch" not in sigs("https://lh3.googleusercontent.com/x")


def test_shape_signals():
    assert "ip_host" in sigs("http://185.220.101.4/invoice.exe")
    assert "punycode" in sigs("https://xn--pypal-4ve.com/")
    assert "shortener" in sigs("https://bit.ly/3abc")
    assert "odd_port" in sigs("https://example.com:8443/")
    assert "no_tls" in sigs("http://example.com/")
    assert "deep_subdomains" in sigs("https://a.b.c.d.example.com/")


def test_classic_phish_is_high():
    s = shape_signals("http://paypal.secure-login.xyz/verify")
    assert verdict(s) in ("medium", "high")


class FakeRDAP:
    def __init__(self, when):
        self.when = when

    async def registered(self, domain):
        return self.when


async def test_feed_and_domain_age():
    rc = RiskChecker(client=None)
    rc.feeds = Feeds()
    rc.feeds.load_text("URLhaus", "# comment\nhttp://bad.example/payload.exe\n")
    now = datetime(2026, 12, 8, tzinfo=UTC)
    rc.rdap = FakeRDAP(now - timedelta(days=3))
    r = await rc.check("http://bad.example/payload.exe", now=now)
    names = {s["signal"] for s in r["signals"]}
    assert {"feed_url", "new_domain"} <= names and r["level"] == "high"
    r2 = await rc.check("https://bad.example/other", now=now)
    assert "feed_host" in {s["signal"] for s in r2["signals"]}
    rc.rdap = FakeRDAP(now - timedelta(days=4000))
    r3 = await rc.check("https://example.org/", now=now)
    assert r3["level"] == "low"
