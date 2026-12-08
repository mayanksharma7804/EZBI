import struct
import time

import pytest

from ezbi.api import close_reason, nearest_size
from ezbi.auth import StreamTokens, check_bearer, load_or_create_api_key
from ezbi.config import Settings
from ezbi.hardening import host_config_kwargs, profile, resolve_profile
from ezbi.rfb import ClientStream
from ezbi.sandbox import Session
from ezbi.urlpolicy import BadURL, normalise

# ---------- URL policy ----------


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://Example.COM", "https://example.com/"),
        ("HTTP://example.com/a?b=1#c", "http://example.com/a?b=1#c"),
        ("https://bücher.example/x", "https://xn--bcher-kva.example/x"),
        ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443/"),
    ],
)
def test_normalise_ok(url, expected):
    assert normalise(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "chrome://settings",
        "https://bank.example@evil.example/",
        "https://example.com/'; rm -rf / #",  # space + quote: rejected (spaces)
        "https://example.com/\nfoo",
        "https:///nohost",
        "",
        "https://a.example/" + "x" * 5000,
    ],
)
def test_normalise_rejects(url):
    with pytest.raises(BadURL):
        normalise(url)


def test_shell_metacharacters_without_spaces_survive_as_data():
    # Quotes are legal URL characters; they are safe because the URL is passed as one argv
    # element (no shell). This test documents that the policy is not the injection defence.
    assert normalise("https://example.com/?q=';id;'") == "https://example.com/?q=';id;'"


# ---------- auth ----------


def test_api_key_created_once(tmp_path):
    p = tmp_path / "k"
    k1 = load_or_create_api_key(p)
    assert load_or_create_api_key(p) == k1 and len(k1) >= 40
    assert check_bearer(f"Bearer {k1}", k1)
    assert not check_bearer(f"Bearer {k1}x", k1)
    assert not check_bearer(None, k1)
    assert not check_bearer(k1, k1)


def test_stream_token_single_use_and_bound_to_session():
    t = StreamTokens(ttl_s=60)
    tok = t.issue("s1")
    assert not t.redeem("s2", tok)
    assert t.redeem("s1", tok)
    assert not t.redeem("s1", tok)  # replay


def test_stream_token_expires():
    t = StreamTokens(ttl_s=60)
    tok = t.issue("s1", now=1000.0)
    assert not t.redeem("s1", tok, now=1061.0)


def test_stream_token_forged():
    t = StreamTokens()
    assert not t.redeem("s1", "9999999999.abcd.deadbeef")
    assert not t.redeem("s1", "garbage")


# ---------- RFB client stream ----------

HANDSHAKE = b"RFB 003.008\n" + b"\x01" + b"\x01"


def key_event(down=1, key=0x61):
    return struct.pack(">BBxxI", 4, down, key)


def pointer_event(x=1, y=1):
    return struct.pack(">BBHH", 5, 0, x, y)


def fb_request():
    return struct.pack(">BBHHHH", 3, 1, 0, 0, 1280, 800)


def cut_text(text: bytes):
    return struct.pack(">BxxxI", 6, len(text)) + text


def test_rfb_idle_requests_are_not_input():
    c = ClientStream()
    out, inp = c.feed(HANDSHAKE + struct.pack(">BxH", 2, 2) + b"\x00" * 8 + fb_request() * 5)
    assert not inp and len(out) == 14 + 12 + 50


def test_rfb_key_and_pointer_are_input_even_split():
    c = ClientStream()
    c.feed(HANDSHAKE)
    data = key_event() + pointer_event()
    out1, inp1 = c.feed(data[:3])
    out2, inp2 = c.feed(data[3:])
    assert out1 + out2 == data and not inp1 and inp2


def test_rfb_clipboard_dropped():
    c = ClientStream()
    c.feed(HANDSHAKE)
    out, _ = c.feed(fb_request() + cut_text(b"my-password") + key_event())
    assert out == fb_request() + key_event()
    assert c.dropped_cut_text == 1


def test_rfb_unknown_type_passthrough():
    c = ClientStream()
    c.feed(HANDSHAKE)
    out, inp = c.feed(b"\xfa\x00\x01\x02")
    assert out == b"\xfa\x00\x01\x02" and inp and c.passthrough


# ---------- lifecycle ----------


def mk_session(**kw):
    base = dict(
        id="a",
        profile="gvisor",
        network="n",
        subnet="10.231.0.0/29",
        gateway_ip="10.231.0.2",
        egress_ip="10.231.0.3",
        sandbox_ip="10.231.0.4",
        container_id="c",
        width=1280,
        height=800,
        created=1000.0,
        ready_ms=900,
    )
    base.update(kw)
    return Session(**base)


S = Settings()


def test_close_reasons():
    now = 1000.0 + 10
    s = mk_session(state="active", claimed_at=1000.0, last_input=1000.0)
    assert close_reason(s, S, now) is None  # just opened, waiting for viewer
    assert close_reason(s, S, 1000.0 + S.claim_timeout_s + 1) == "never_viewed"
    s.ever_viewed, s.viewers = True, 1
    assert close_reason(s, S, 1000.0 + S.idle_timeout_s + 1) == "idle"
    s.last_input = 1000.0 + S.max_lifetime_s
    assert close_reason(s, S, 1000.0 + S.max_lifetime_s + 1) == "max_lifetime"
    s2 = mk_session(
        state="active",
        claimed_at=1000.0,
        last_input=1000.0,
        ever_viewed=True,
        viewers=0,
        last_viewer_left=1005.0,
    )
    assert close_reason(s2, S, 1005.0 + S.disconnect_grace_s + 1) == "viewer_gone"
    assert close_reason(mk_session(state="warm"), S, 1000.0 + 1801) == "warm_recycle"


def test_nearest_size():
    assert nearest_size(1920, 1080) == (1920, 1080)
    assert nearest_size(1500, 850) == (1440, 720) or nearest_size(1500, 850)[0] <= 1500
    assert nearest_size(800, 600) == (1280, 720)


# ---------- hardening ----------


def test_profiles_resolve():
    assert resolve_profile("auto", True) == "gvisor"
    assert resolve_profile("auto", False) == "hardened"
    with pytest.raises(RuntimeError):
        resolve_profile("gvisor", False)


def test_hardened_kwargs(tmp_path):
    sc = tmp_path / "s.json"
    sc.write_text('{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}')
    kw = host_config_kwargs(profile("gvisor"), seccomp_path=sc, memory="1g", cpus=1.5, pids=512)
    assert kw["cap_drop"] == ["ALL"] and kw["read_only"] and kw["runtime"] == "runsc"
    assert "no-new-privileges:true" in kw["security_opt"]
    assert all("unconfined" not in o for o in kw["security_opt"])
    assert kw["memswap_limit"] == kw["mem_limit"] and kw["pids_limit"] == 512
    legacy = host_config_kwargs(profile("legacy"), seccomp_path=sc, memory="1g", cpus=1, pids=1)
    assert legacy["cap_add"] == ["SYS_ADMIN"]


def test_cpu_cap_never_exceeds_host():
    from ezbi.hardening import effective_cpus

    assert effective_cpus(4, 2) == 2  # 2-CPU CI runner: Docker rejects nano_cpus above 2
    assert effective_cpus(4, 12) == 4
    assert effective_cpus(1.5, None) == 1.5


def test_apparmor_profile_only_for_runc(tmp_path):
    sc = tmp_path / "s.json"
    sc.write_text('{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}')
    common = dict(seccomp_path=sc, memory="1g", cpus=1, pids=1, apparmor="ezbi-sandbox")
    runc = host_config_kwargs(profile("hardened"), **common)
    assert "apparmor=ezbi-sandbox" in runc["security_opt"]
    gv = host_config_kwargs(profile("gvisor"), **common)
    assert not any(o.startswith("apparmor=") for o in gv["security_opt"])


def test_time_sanity():
    assert time.time() > 1.7e9
