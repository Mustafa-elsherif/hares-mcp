"""An append-only log in which every record depends on the one before it.

It stores decisions, never argument values or results, because a log that
copies secrets becomes another leak.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path

_START = "0" * 64


def _digest(record: dict) -> str:
    text = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


class Audit:
    def __init__(self, path: str | Path | None, clock: Callable[[], float] = time.time) -> None:
        self._lock, self._clock = threading.Lock(), clock
        self._number, self._previous, self._file = 0, _START, None
        if path is None:
            return
        if Path(path).exists():
            self._number, self._previous = verify(path)
        # Only the owner may read it, whatever the default file mode is.
        handle = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._file = os.fdopen(handle, "a", encoding="utf-8")

    def record(self, event: str, **details: str | int | list[str]) -> None:
        if self._file is None:
            return
        with self._lock:
            entry = {"n": self._number + 1, "time": round(self._clock(), 3), "event": event,
                     **details, "previous": self._previous}  # fmt: skip
            digest = _digest(entry)
            self._file.write(json.dumps({**entry, "hash": digest}, ensure_ascii=True) + "\n")
            self._file.flush()
            self._number, self._previous = self._number + 1, digest

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


def contains(path: str | Path, digest: str) -> bool:
    """True when a record with this hash is in the log. Use it with a hash kept elsewhere."""
    with Path(path).open(encoding="utf-8") as file:
        return any(json.loads(line).get("hash") == digest for line in file if line.strip())


class BrokenLog(ValueError):
    """The log was edited, reordered or cut in the middle."""


def verify(path: str | Path) -> tuple[int, str]:
    """The number of records and the last hash. Raises ``BrokenLog`` on any mismatch."""
    number, previous = 0, _START
    with Path(path).open(encoding="utf-8") as file:
        for line in file:
            try:
                entry = json.loads(line)
                digest = entry.pop("hash")
                sound = (
                    entry["n"] == number + 1
                    and entry["previous"] == previous
                    and _digest(entry) == digest
                )
            except (ValueError, KeyError, TypeError, AttributeError):
                sound = False
            if not sound:
                raise BrokenLog(f"record {number + 1} does not follow from the one before it")
            number, previous = number + 1, digest
    return number, previous
