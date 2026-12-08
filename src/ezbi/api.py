"""EZBI gateway: REST API for the extension + WebSocket relay to each sandbox's VNC server.

Threats handled at this layer (see docs/DESIGN.md for the full model):
* any web page in the user's real browser can send requests to localhost:8000.
  -> every state-changing endpoint needs the API key in an Authorization header (a cross-site
     page cannot add that header without a CORS preflight, and no CORS is granted), and the
     Host header must be in EZBI_ALLOWED_HOSTS (blocks DNS rebinding).
* a sandbox trying to reach the gateway: the API listens only on the front network address
  (not on session networks), and requests from the session address pool are refused anyway.
* stream hijack: the VNC WebSocket needs a single-use 60 s token and an allowed Origin.
* resource abuse: max concurrent sessions, creation rate limit, idle/lifetime timeouts.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import time
from collections import Counter, deque
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket
from pydantic import BaseModel, Field
from starlette.types import ASGIApp, Receive, Scope, Send

from ezbi import __version__
from ezbi.audit import Audit
from ezbi.auth import StreamTokens, check_bearer, load_or_create_api_key
from ezbi.config import Settings
from ezbi.rfb import ClientStream
from ezbi.risk import RiskChecker
from ezbi.sandbox import SandboxError, SandboxManager, Session
from ezbi.urlpolicy import BadURL, normalise

log = logging.getLogger("ezbi.api")

SIZES = [(1280, 720), (1280, 800), (1366, 768), (1440, 900), (1600, 900), (1920, 1080)]


def nearest_size(w: int, h: int) -> tuple[int, int]:
    fits = [s for s in SIZES if s[0] <= max(w, 1280) and s[1] <= max(h, 720)]
    return max(fits, key=lambda s: s[0] * s[1]) if fits else SIZES[0]


class CreateRequest(BaseModel):
    url: str = Field(max_length=4096)
    width: int = Field(default=1280, ge=320, le=3840)
    height: int = Field(default=800, ge=240, le=2160)
    source: str | None = Field(default=None, max_length=200)  # e.g. "context-menu", "mail.google.com"


class State:
    def __init__(self, settings: Settings, manager: SandboxManager | None = None) -> None:
        self.s = settings
        self.manager = manager
        self.api_key = load_or_create_api_key(settings.api_key_path)
        self.tokens = StreamTokens()
        self.audit = Audit(settings.audit_path)
        self.sessions: dict[str, Session] = {}
        self.closed: deque[Session] = deque(maxlen=50)
        self.create_times: deque[float] = deque()
        self.lock = asyncio.Lock()
        self.tasks: list[asyncio.Task] = []
        self.http: httpx.AsyncClient | None = None
        self.risk = RiskChecker(None, rdap=False)

    def warm(self) -> list[Session]:
        return [s for s in self.sessions.values() if s.state == "warm"]

    def active(self) -> list[Session]:
        return [s for s in self.sessions.values() if s.state == "active"]


class GuardMiddleware:
    """Host-header allowlist (anti DNS-rebinding) and refusal of sandbox-originated requests."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.allowed_hosts = {h.lower() for h in settings.allowed_hosts}
        self.pool = settings.session_pool

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        host = headers.get("host", "").lower()
        client = (scope.get("client") or ("",))[0]
        reason = None
        if "*" not in self.allowed_hosts and host not in self.allowed_hosts:
            reason = "host_not_allowed"
        else:
            with contextlib.suppress(ValueError):
                if ipaddress.ip_address(client) in self.pool:
                    reason = "from_sandbox_network"
        if reason is None:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        body = f'{{"detail":"{reason}"}}'.encode()
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})


def create_app(
    settings: Settings | None = None, manager: SandboxManager | None = None, start_background: bool = True
) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        st: State = app.state.ezbi
        if st.manager is None:
            st.manager = await asyncio.to_thread(SandboxManager, settings)
        await asyncio.to_thread(st.manager.check_image)
        reaped = await asyncio.to_thread(st.manager.reap_orphans)
        st.audit.emit(
            "gateway_start",
            version=__version__,
            profile=st.manager.profile_name,
            reaped=reaped,
            sandbox_cpus=st.manager.cpus,
        )
        if start_background:
            st.tasks = [asyncio.create_task(_pool_loop(st)), asyncio.create_task(_reaper_loop(st))]
            if settings.risk_lookups:
                st.http = httpx.AsyncClient(headers={"User-Agent": f"ezbi/{__version__}"})
                st.risk = RiskChecker(st.http, rdap=True)
                st.tasks.append(asyncio.create_task(st.risk.refresh_loop()))
        try:
            yield
        finally:
            for t in st.tasks:
                t.cancel()
            if st.http:
                await st.http.aclose()
            for sess in list(st.sessions.values()):
                await _close(st, sess, "gateway_shutdown")

    app = FastAPI(
        title="EZBI gateway",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.ezbi = State(settings, manager)
    app.add_middleware(GuardMiddleware, settings=settings)

    def st_dep(request: Request) -> State:
        return request.app.state.ezbi

    def auth(request: Request, st: State = Depends(st_dep)) -> State:
        if not check_bearer(request.headers.get("authorization"), st.api_key):
            st.audit.emit("auth_failed", path=request.url.path, origin=request.headers.get("origin"))
            raise HTTPException(401, "missing or wrong API key")
        return st

    @app.get("/api/health")
    async def health(st: State = Depends(st_dep)):
        m = st.manager
        return {
            "ok": True,
            "version": __version__,
            "profile": m.profile_name if m else None,
            "active": len(st.active()),
            "warm": len(st.warm()),
            "max_sessions": settings.max_sessions,
        }

    @app.post("/api/sessions", status_code=201)
    async def create_session(req: CreateRequest, st: State = Depends(auth)):
        try:
            url = normalise(req.url)
        except BadURL as e:
            raise HTTPException(400, str(e)) from e
        now = time.time()
        while st.create_times and st.create_times[0] < now - 60:
            st.create_times.popleft()
        if len(st.create_times) >= settings.creates_per_minute:
            st.audit.emit("rate_limited")
            raise HTTPException(429, "too many sandboxes created in the last minute")
        w, h = nearest_size(req.width, req.height)
        async with st.lock:
            if len(st.active()) >= settings.max_sessions:
                raise HTTPException(409, f"limit of {settings.max_sessions} open sandboxes reached")
            st.create_times.append(now)
            sess = next((s for s in st.warm() if (s.width, s.height) == (w, h)), None)
            cold = sess is None
            if sess is None:
                try:
                    sess = await asyncio.to_thread(st.manager.create, w, h, False)
                except SandboxError as e:
                    st.audit.emit("sandbox_failed", error=str(e))
                    raise HTTPException(503, str(e)) from e
                st.sessions[sess.id] = sess
            sess.state = "active"  # reserve it before releasing the lock
        t0 = time.monotonic()
        await asyncio.to_thread(st.manager.open, sess, url)
        st.audit.emit(
            "session_open",
            session=sess.id,
            url=url,
            source=req.source,
            cold=cold,
            ready_ms=sess.ready_ms,
            open_ms=int((time.monotonic() - t0) * 1000),
            profile=sess.profile,
        )
        st.tasks.append(asyncio.create_task(_assess(st, sess)))
        return {
            **sess.public(),
            "cold_start": cold,
            "token": st.tokens.issue(sess.id),
            "stream_path": f"/api/sessions/{sess.id}/vnc",
            "expires_at": sess.created + settings.max_lifetime_s,
        }

    @app.get("/api/sessions")
    async def list_sessions(st: State = Depends(auth)):
        return {"active": [s.public() for s in st.active()], "warm": len(st.warm())}

    @app.post("/api/sessions/{sid}/token")
    async def new_token(sid: str, st: State = Depends(auth)):
        sess = _get_active(st, sid)
        return {"token": st.tokens.issue(sess.id), "stream_path": f"/api/sessions/{sid}/vnc"}

    @app.get("/api/sessions/{sid}/report")
    async def report(sid: str, st: State = Depends(auth)):
        sess = st.sessions.get(sid) or next((s for s in st.closed if s.id == sid), None)
        if not sess:
            raise HTTPException(404, "no such session")
        events = await asyncio.to_thread(st.manager.egress_events, sess)
        allowed = Counter(e.get("host") for e in events if e.get("decision") == "allow")
        denied = [
            {"host": e.get("host"), "port": e.get("port"), "reason": e.get("reason"), "ip": e.get("ip")}
            for e in events
            if e.get("decision") == "deny"
        ]
        return {
            "session": sess.public(),
            "closed_reason": sess.close_reason,
            "hosts_contacted": allowed.most_common(),
            "blocked": denied,
            "bytes_down": sum(e.get("bytes_down", 0) for e in events),
        }

    @app.get("/api/sessions/{sid}/risk")
    async def risk(sid: str, st: State = Depends(auth)):
        sess = st.sessions.get(sid) or next((s for s in st.closed if s.id == sid), None)
        if not sess:
            raise HTTPException(404, "no such session")
        return sess.risk or {"level": "pending", "signals": []}

    @app.get("/api/sessions/{sid}/downloads")
    async def downloads(sid: str, st: State = Depends(auth)):
        sess = _get_active(st, sid)
        files = await asyncio.to_thread(st.manager.downloads, sess)
        return {"files": files, "note": "files stay inside the sandbox and are destroyed with it"}

    @app.delete("/api/sessions/{sid}")
    async def delete_session(sid: str, st: State = Depends(auth)):
        sess = st.sessions.get(sid)
        if not sess:
            raise HTTPException(404, "no such session")
        await _close(st, sess, "user_closed")
        return {"closed": sid}

    @app.websocket("/api/sessions/{sid}/vnc")
    async def vnc(ws: WebSocket, sid: str, token: str = ""):
        st: State = ws.app.state.ezbi
        origin = ws.headers.get("origin", "")
        sess = st.sessions.get(sid)
        ok_origin = any(origin.startswith(p) for p in settings.allowed_origins)
        if not ok_origin or not sess or sess.state != "active" or not st.tokens.redeem(sid, token):
            st.audit.emit(
                "stream_refused",
                session=sid,
                origin=origin,
                reason="origin" if not ok_origin else "token_or_session",
            )
            await ws.close(code=1008)
            return
        proto = "binary" if "binary" in ws.scope.get("subprotocols", []) else None
        await ws.accept(subprotocol=proto)
        try:
            reader, writer = await asyncio.open_connection(sess.sandbox_ip, 5900)
        except OSError:
            await ws.close(code=1011)
            return
        sess.viewers += 1
        sess.ever_viewed = True
        st.audit.emit("viewer_connected", session=sid)
        parser = ClientStream(allow_clipboard=False)

        async def client_to_sandbox():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    return
                data = msg.get("bytes") or (msg.get("text") or "").encode()
                out, user_input = parser.feed(data)
                if user_input:
                    sess.last_input = time.time()
                if out:
                    writer.write(out)
                    await writer.drain()

        async def sandbox_to_client():
            while True:
                data = await reader.read(65536)
                if not data:
                    return
                await ws.send_bytes(data)

        tasks = [asyncio.create_task(client_to_sandbox()), asyncio.create_task(sandbox_to_client())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            with contextlib.suppress(Exception):
                writer.close()
            with contextlib.suppress(Exception):
                await ws.close()
            sess.viewers -= 1
            sess.last_viewer_left = time.time()
            st.audit.emit("viewer_disconnected", session=sid, clipboard_blocked=parser.dropped_cut_text)

    return app


async def _assess(st: State, sess: Session) -> None:
    try:
        sess.risk = await st.risk.check(sess.url or "")
        st.audit.emit(
            "link_assessed",
            session=sess.id,
            level=sess.risk["level"],
            signals=[x["signal"] for x in sess.risk["signals"]],
        )
    except Exception as e:  # risk signals are advisory; never break a session over them
        sess.risk = {"level": "unknown", "signals": [], "error": str(e)[:200]}


def _get_active(st: State, sid: str) -> Session:
    sess = st.sessions.get(sid)
    if not sess or sess.state != "active":
        raise HTTPException(404, "no such active session")
    return sess


async def _close(st: State, sess: Session, reason: str) -> None:
    if sess.state == "closed":
        return
    st.sessions.pop(sess.id, None)
    lifetime = time.time() - (sess.claimed_at or sess.created)
    await asyncio.to_thread(st.manager.destroy, sess, reason)
    st.closed.append(sess)
    if sess.claimed_at:
        st.audit.emit("session_closed", session=sess.id, reason=reason, seconds=round(lifetime, 1))


def close_reason(sess: Session, s: Settings, now: float) -> str | None:
    """Why the reaper should close this session now, or None."""
    if sess.state == "warm":
        return "warm_recycle" if now - sess.created > 1800 else None
    if sess.state != "active":
        return None
    if now - (sess.claimed_at or sess.created) > s.max_lifetime_s:
        return "max_lifetime"
    if now - sess.last_input > s.idle_timeout_s:
        return "idle"
    if sess.viewers == 0:
        if sess.ever_viewed and sess.last_viewer_left and now - sess.last_viewer_left > s.disconnect_grace_s:
            return "viewer_gone"
        if not sess.ever_viewed and sess.claimed_at and now - sess.claimed_at > s.claim_timeout_s:
            return "never_viewed"
    return None


async def _reaper_loop(st: State) -> None:
    while True:
        await asyncio.sleep(5)
        now = time.time()
        for sess in list(st.sessions.values()):
            reason = close_reason(sess, st.s, now)
            if reason:
                try:
                    await _close(st, sess, reason)
                except Exception:
                    log.exception("close failed for %s", sess.id)


async def _pool_loop(st: State) -> None:
    w, h = nearest_size(st.s.default_width, st.s.default_height)
    while True:
        try:
            if len(st.warm()) < st.s.pool_size and len(st.sessions) < st.s.max_sessions + st.s.pool_size:
                sess = await asyncio.to_thread(st.manager.create, w, h)
                st.sessions[sess.id] = sess
                st.audit.emit("pool_ready", session=sess.id, ready_ms=sess.ready_ms)
                continue
        except Exception as e:
            st.audit.emit("pool_failed", error=str(e))
            await asyncio.sleep(10)
        await asyncio.sleep(1)
