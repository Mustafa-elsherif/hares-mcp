"""Strict reading of newline-delimited JSON-RPC messages.

A guard and the program behind it must agree on what a message says. Repeated
keys are refused because two parsers may each keep a different one.
"""

from __future__ import annotations

import json
from typing import Any

MAX_LINE = 8 * 1024 * 1024
MAX_DEPTH = 64

BLOCKED = -32001


class BadMessage(ValueError):
    """The line is not a message that can be passed on safely."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise BadMessage("a key is repeated")
    return result


def _no_constant(name: str) -> None:
    raise BadMessage(f"{name} is not valid JSON")


def _check_depth(value: Any) -> None:
    level, current = 0, [value]
    while current:
        level += 1
        if level > MAX_DEPTH:
            raise BadMessage("the message is nested too deeply")
        following: list[Any] = []
        for item in current:
            if isinstance(item, dict):
                following.extend(item.values())
            elif isinstance(item, list):
                following.extend(item)
        current = following


def parse(line: bytes) -> dict[str, Any]:
    if len(line) > MAX_LINE:
        raise BadMessage("the message is too large")
    try:
        message = json.loads(
            line.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_no_constant
        )
    except BadMessage:
        raise
    except (ValueError, RecursionError) as exc:
        raise BadMessage("the line is not valid JSON") from exc
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise BadMessage("the line is not a JSON-RPC 2.0 message")
    if "id" in message and (
        isinstance(message["id"], bool) or not isinstance(message["id"], (str, int, type(None)))
    ):
        raise BadMessage("the id must be text or a whole number")
    if "method" in message and not isinstance(message["method"], str):
        raise BadMessage("the method must be text")
    _check_depth(message)
    return message


def dump(message: dict[str, Any]) -> bytes:
    """One line. Serialising again removes anything the parser did not see."""
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def error(request_id: Any, reason: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": BLOCKED, "message": f"Blocked by Hares: {reason}"},
    }
