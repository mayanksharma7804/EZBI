"""`ezbi gateway | egress | key` entry points (run inside the EZBI containers)."""

from __future__ import annotations

import argparse
import asyncio
import sys

from ezbi.config import Settings


def front_ip(settings: Settings) -> str:
    """The gateway's address on the front network. The API binds only to this address, so
    nothing on a session network (where the gateway also has an address) can reach it."""
    import docker

    client = docker.from_env()
    nets = client.api.inspect_container(settings.gateway_container)["NetworkSettings"]["Networks"]
    try:
        return nets[settings.front_network]["IPAddress"]
    except KeyError:
        sys.exit(f"gateway container is not on network {settings.front_network}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="ezbi")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gateway", help="run the API + stream relay")
    g.add_argument("--host", default="front", help="bind address, or 'front' (default)")
    e = sub.add_parser("egress", help="run the egress proxy")
    e.add_argument("--port", type=int, default=3128)
    sub.add_parser("key", help="print the API key to paste into the extension")
    args = ap.parse_args(argv)

    settings = Settings()
    if args.cmd == "gateway":
        import uvicorn

        from ezbi.api import create_app

        host = front_ip(settings) if args.host == "front" else args.host
        uvicorn.run(
            create_app(settings),
            host=host,
            port=settings.port,
            log_level="warning",
            proxy_headers=False,
            ws_max_size=4 * 1024 * 1024,
        )
    elif args.cmd == "egress":
        from ezbi.egress import serve

        asyncio.run(serve(port=args.port))
    elif args.cmd == "key":
        from ezbi.auth import load_or_create_api_key

        print(load_or_create_api_key(settings.api_key_path))


if __name__ == "__main__":
    main()
