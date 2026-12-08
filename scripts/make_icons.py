"""Render the extension icons (a shield holding a closed box) without any image library.

    python scripts/make_icons.py   ->  extension/icons/{16,32,48,128}.png
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

BG = (11, 16, 32)
SHIELD = (34, 197, 94)
BOX = (11, 16, 32)


def inside_shield(x: float, y: float) -> bool:
    # unit square coordinates; flat top, sides go down, then curve to a point at the bottom
    if y < 0.14 or y > 0.90:
        return False
    if y < 0.55:
        return 0.18 <= x <= 0.82
    t = (y - 0.55) / 0.35  # 0..1 down the taper
    half = 0.32 * (1 - t**1.6)
    return abs(x - 0.5) <= half


def inside_box(x: float, y: float) -> bool:
    return 0.36 <= x <= 0.64 and 0.33 <= y <= 0.58 and not (0.41 <= x <= 0.59 and 0.38 <= y <= 0.53)


def inside_round_rect(x: float, y: float, r: float = 0.2) -> bool:
    cx = min(max(x, r), 1 - r)
    cy = min(max(y, r), 1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def render(size: int, ss: int = 4) -> bytes:
    rows = []
    for py in range(size):
        row = bytearray(b"\x00")
        for px in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(ss):
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) / size
                    y = (py + (sy + 0.5) / ss) / size
                    if not inside_round_rect(x, y):
                        continue
                    if inside_shield(x, y):
                        c = BOX if inside_box(x, y) else SHIELD
                    else:
                        c = BG
                    acc[0] += c[0]
                    acc[1] += c[1]
                    acc[2] += c[2]
                    acc[3] += 255
            n = ss * ss
            a = acc[3] // n
            if a:
                cov = acc[3] / 255
                row += bytes((int(acc[0] / cov), int(acc[1] / cov), int(acc[2] / cov), a))
            else:
                row += b"\x00\x00\x00\x00"
        rows.append(bytes(row))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def main() -> None:
    out = Path(__file__).resolve().parents[1] / "extension" / "icons"
    out.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 48, 128):
        (out / f"{size}.png").write_bytes(render(size))
    print("wrote", out)


if __name__ == "__main__":
    main()
