"""A tiny RFB (VNC) client over the gateway's WebSocket, for tests and screenshots.

Speaks just enough of RFC 6143: version, security type None, ClientInit, ServerInit,
32-bit raw pixel format, and FramebufferUpdate with Raw encoding.
"""

from __future__ import annotations

import asyncio
import struct
import zlib

import websockets


class RFBClient:
    def __init__(self, ws) -> None:
        self.ws = ws
        self.buf = bytearray()
        self.width = self.height = 0
        self.name = ""

    @classmethod
    async def connect(cls, url: str, origin: str = "chrome-extension://ezbi-eval") -> RFBClient:
        ws = await websockets.connect(
            url,
            subprotocols=["binary"],
            origin=origin,
            max_size=None,
            additional_headers={"Host": "localhost:8000"},
        )
        c = cls(ws)
        await c._handshake()
        return c

    async def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += await asyncio.wait_for(self.ws.recv(), timeout=20)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def _handshake(self) -> None:
        version = await self._read(12)
        if not version.startswith(b"RFB "):
            raise RuntimeError(f"not RFB: {version!r}")
        await self.ws.send(b"RFB 003.008\n")
        (n,) = struct.unpack("B", await self._read(1))
        types = await self._read(n)
        if 1 not in types:
            raise RuntimeError(f"no None security type offered: {list(types)}")
        await self.ws.send(b"\x01")
        (result,) = struct.unpack(">I", await self._read(4))
        if result != 0:
            raise RuntimeError("security handshake failed")
        await self.ws.send(b"\x01")  # shared
        self.width, self.height = struct.unpack(">HH", await self._read(4))
        await self._read(16)  # server pixel format
        (nlen,) = struct.unpack(">I", await self._read(4))
        self.name = (await self._read(nlen)).decode("latin-1")
        # 32bpp, depth 24, little endian, true colour, R at 16, G at 8, B at 0
        pf = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        await self.ws.send(struct.pack(">Bxxx", 0) + pf)
        await self.ws.send(struct.pack(">BxHi", 2, 1, 0))  # SetEncodings: Raw only

    async def screenshot(self) -> bytes:
        """Full (non-incremental) frame as RGB bytes."""
        await self.ws.send(struct.pack(">BBHHHH", 3, 0, 0, 0, self.width, self.height))
        rgb = bytearray(self.width * self.height * 3)
        while True:
            mtype = (await self._read(1))[0]
            if mtype == 0:
                break
            if mtype == 2:  # bell
                continue
            if mtype == 3:  # server cut text
                await self._read(3)
                (ln,) = struct.unpack(">I", await self._read(4))
                await self._read(ln)
                continue
            raise RuntimeError(f"unexpected server message {mtype}")
        await self._read(1)
        (nrect,) = struct.unpack(">H", await self._read(2))
        for _ in range(nrect):
            x, y, w, h, enc = struct.unpack(">HHHHi", await self._read(12))
            if enc != 0:
                raise RuntimeError(f"unexpected encoding {enc}")
            data = await self._read(w * h * 4)
            for row in range(h):
                src = data[row * w * 4 : (row + 1) * w * 4]
                o = ((y + row) * self.width + x) * 3
                line = bytearray(w * 3)
                line[0::3], line[1::3], line[2::3] = src[2::4], src[1::4], src[0::4]
                rgb[o : o + w * 3] = line
        return bytes(rgb)

    async def key(self, keysym: int) -> None:
        for down in (1, 0):
            await self.ws.send(struct.pack(">BBxxI", 4, down, keysym))

    async def close(self) -> None:
        await self.ws.close()


def png(rgb: bytes, width: int, height: int) -> bytes:
    raw = b"".join(b"\x00" + rgb[y * width * 3 : (y + 1) * width * 3] for y in range(height))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 6))
        + chunk(b"IEND", b"")
    )
