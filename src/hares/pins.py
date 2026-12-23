"""Remember approved tool definitions, so a server cannot change them quietly."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any


class LockError(ValueError):
    """The lock file is missing or damaged."""


def fingerprint(tool: dict[str, Any]) -> str:
    """A hash of the whole definition. Any new or changed field counts as a change."""
    text = json.dumps(tool, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def write(path: str | Path, tools: dict[str, dict[str, Any]]) -> None:
    pins = {name: fingerprint(tool) for name, tool in sorted(tools.items())}
    path = Path(path)
    partial = path.with_name(path.name + ".part")
    partial.write_text(json.dumps({"version": 1, "tools": pins}, indent=2) + "\n", "utf-8")
    os.replace(partial, path)


def read(path: str | Path) -> dict[str, str]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        pins = payload["tools"]
        valid = payload["version"] == 1 and all(
            isinstance(k, str) and isinstance(v, str) and len(v) == 64 for k, v in pins.items()
        )
    except FileNotFoundError:
        raise LockError(f"{path} does not exist; review the tools with 'hares lock'") from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise LockError(f"{path} is not a valid lock file") from exc
    if not valid:
        raise LockError(f"{path} is not a valid lock file")
    return pins
