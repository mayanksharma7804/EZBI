"""Append-only JSON-lines audit log (one event per line), also echoed to stdout."""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path


class Audit:
    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: str, **fields) -> dict:
        rec = {"ts": round(time.time(), 3), "event": event, **fields}
        line = json.dumps(rec, separators=(",", ":"), default=str)
        with self._lock:
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        return rec
