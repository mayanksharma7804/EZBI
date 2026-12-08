"""Minimal parser for the client->server half of RFB (VNC), RFC 6143.

The gateway relays the viewer's bytes to the sandbox and needs two things from them:
* real user input (KeyEvent, PointerEvent) for the idle timeout. noVNC keeps sending
  FramebufferUpdateRequests while idle, so "any bytes" would never look idle;
* clipboard policy: ClientCutText (host clipboard -> sandbox) is dropped here, independent of
  the VNC server's own setting.

If the viewer sends a message type this parser does not know, it stops parsing and passes the
rest through unchanged, reporting every later chunk as input (fail open for idleness, never
for clipboard: unknown types cannot carry ClientCutText because that type is known).
"""

from __future__ import annotations

import struct

SET_PIXEL_FORMAT = 0
SET_ENCODINGS = 2
FB_UPDATE_REQUEST = 3
KEY_EVENT = 4
POINTER_EVENT = 5
CLIENT_CUT_TEXT = 6

_FIXED = {SET_PIXEL_FORMAT: 20, FB_UPDATE_REQUEST: 10, KEY_EVENT: 8, POINTER_EVENT: 6}
MAX_CUT_TEXT = 1 << 20


class ClientStream:
    def __init__(self, allow_clipboard: bool = False) -> None:
        self.allow_clipboard = allow_clipboard
        self._buf = bytearray()
        self._stage = "version"  # version -> security -> init -> messages | passthrough
        self.dropped_cut_text = 0
        self.passthrough = False

    def feed(self, data: bytes) -> tuple[bytes, bool]:
        """Returns (bytes to forward, whether this chunk contained user input)."""
        if self.passthrough:
            return data, True
        self._buf += data
        out = bytearray()
        user_input = False
        while True:
            if self._stage == "version":
                if len(self._buf) < 12:
                    break
                out += self._take(12)
                self._stage = "security"
            elif self._stage == "security":
                if len(self._buf) < 1:
                    break
                out += self._take(1)
                self._stage = "init"
            elif self._stage == "init":
                if len(self._buf) < 1:
                    break
                out += self._take(1)
                self._stage = "messages"
            else:
                if not self._buf:
                    break
                mtype = self._buf[0]
                size = self._message_size(mtype)
                if size is None:  # unknown type: give up parsing, relay the rest
                    self.passthrough = True
                    out += self._take(len(self._buf))
                    return bytes(out), True
                if size < 0 or len(self._buf) < size:
                    break  # need more bytes
                msg = self._take(size)
                if mtype == CLIENT_CUT_TEXT and not self.allow_clipboard:
                    self.dropped_cut_text += 1
                    continue
                if mtype in (KEY_EVENT, POINTER_EVENT):
                    user_input = True
                out += msg
        return bytes(out), user_input

    def _message_size(self, mtype: int) -> int | None:
        if mtype in _FIXED:
            return _FIXED[mtype]
        if mtype == SET_ENCODINGS:
            if len(self._buf) < 4:
                return -1
            (n,) = struct.unpack(">H", self._buf[2:4])
            return 4 + 4 * n
        if mtype == CLIENT_CUT_TEXT:
            if len(self._buf) < 8:
                return -1
            (n,) = struct.unpack(">I", self._buf[4:8])
            if n > MAX_CUT_TEXT:
                return None
            return 8 + n
        return None

    def _take(self, n: int) -> bytes:
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk
