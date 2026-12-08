import asyncio
import ipaddress

import pytest

from ezbi.egress import EgressProxy, Policy, decide, parse_head, rewrite_absolute, split_hostport


def fake_resolver(table):
    async def resolve(host, port):
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]

    return resolve


P = Policy()


@pytest.mark.parametrize(
    "host,addrs,expect",
    [
        ("example.com", ["93.184.215.14"], (True, "ok")),
        ("metadata.attacker.example", ["169.254.169.254"], (False, "non_public_address")),
        ("lan.example", ["192.168.1.1"], (False, "non_public_address")),
        ("loop.example", ["127.0.0.1"], (False, "non_public_address")),
        ("cgnat.example", ["100.64.0.5"], (False, "non_public_address")),
        ("v6loop.example", ["::1"], (False, "non_public_address")),
        ("mapped.example", ["::ffff:10.0.0.1"], (False, "non_public_address")),
        # one public + one private answer: refuse the host entirely (rebinding via round robin)
        ("mixed.example", ["93.184.215.14", "10.0.0.7"], (False, "non_public_address")),
        ("nx.example", None, (False, "dns_failure")),
    ],
)
async def test_decide_by_resolved_address(host, addrs, expect):
    table = {host: addrs} if addrs else {}
    d = await decide(host, 443, P, fake_resolver(table))
    assert (d.allowed, d.reason) == expect


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "10.231.0.2", "169.254.169.254", "[::1]", "0.0.0.0", "172.17.0.1"],
)
async def test_ip_literals_private_denied(host):
    d = await decide(host, 443, P, fake_resolver({}))
    assert not d.allowed and d.reason == "non_public_address"


@pytest.mark.parametrize("host", ["2130706433", "0x7f.1", "127.1", "0177.0.0.1"])
async def test_numeric_shorthands_denied(host):
    d = await decide(host, 80, P, fake_resolver({}))
    assert not d.allowed


async def test_port_not_allowed():
    d = await decide("example.com", 22, P, fake_resolver({"example.com": ["93.184.215.14"]}))
    assert d.reason == "port_not_allowed"


async def test_allow_nets_exception():
    p = Policy(allow_nets=(ipaddress.ip_network("192.168.50.0/24"),))
    d = await decide("evalserver", 443, p, fake_resolver({"evalserver": ["192.168.50.9"]}))
    assert d.allowed


def test_parse_and_rewrite_absolute_form():
    head = (
        b"GET http://example.com:8080/a/b?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n"
        b"Proxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n"
    )
    m, t, v, h = parse_head(head)
    host, port, out = rewrite_absolute(m, t, v, h)
    assert (host, port) == ("example.com", 8080)
    text = out.decode()
    assert text.startswith("GET /a/b?q=1 HTTP/1.1\r\n")
    assert "Proxy-Connection" not in text and "Connection: close" in text


def test_connect_order_prefers_ipv4():
    from ezbi.egress import connect_order

    assert connect_order(["2606:4700::1", "93.184.215.14", "2001:db8::2"]) == [
        "93.184.215.14",
        "2606:4700::1",
        "2001:db8::2",
    ]


async def test_falls_back_to_next_vetted_address():
    # first address refuses, second accepts: the proxy must not give up after one
    events = []
    target = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    tport = target.sockets[0].getsockname()[1]
    p = Policy(ports=frozenset({tport}), allow_nets=(ipaddress.ip_network("127.0.0.0/8"),))
    proxy = EgressProxy(
        p, resolve=fake_resolver({"multi.example": ["127.0.0.2", "127.0.0.1"]}), log=events.append
    )
    # 127.0.0.2 has nothing listening on tport -> connection refused -> fall back to 127.0.0.1
    conn = await proxy._connect_any(["127.0.0.2", "127.0.0.1"], tport)
    assert conn is not None and conn[2] == "127.0.0.1"
    conn[1].close()
    target.close()


def test_split_hostport_ipv6():
    assert split_hostport("[2001:db8::1]:443", 80) == ("2001:db8::1", 443)
    assert split_hostport("example.com", 443) == ("example.com", 443)


async def test_proxy_end_to_end_denies_private_and_logs():
    events = []
    proxy = EgressProxy(
        Policy(), resolve=fake_resolver({"meta.example": ["169.254.169.254"]}), log=events.append
    )
    server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"CONNECT meta.example:443 HTTP/1.1\r\nHost: meta.example:443\r\n\r\n")
        await w.drain()
        resp = await r.read(200)
        w.close()
        await asyncio.sleep(0.05)
    assert resp.startswith(b"HTTP/1.1 403")
    assert events[-1]["decision"] == "deny" and events[-1]["reason"] == "non_public_address"
