"""Random messages must never crash the guard or slip a forbidden call through."""

import random

from hares.audit import Audit
from hares.guard import Guard
from hares.jsonrpc import BadMessage, dump, parse
from hares.pins import fingerprint
from hares.policy import Policy, ToolRule

TOOL = {"name": "read", "inputSchema": {}}
PIECES = [None, True, 0, -1, 2**63, 1.5, "", "read", "tools/call", "tools/list", "ping",
          "sampling/createMessage", [], {}, "\u202e", "x" * 50]  # fmt: skip


def value(rng, depth=0):
    if depth > 3 or rng.random() < 0.4:
        return rng.choice(PIECES)
    if rng.random() < 0.5:
        return [value(rng, depth + 1) for _ in range(rng.randrange(3))]
    keys = ["jsonrpc", "id", "method", "params", "result", "error", "name", "arguments", "tools"]
    return {rng.choice(keys): value(rng, depth + 1) for _ in range(rng.randrange(4))}


def message(rng):
    m = {"jsonrpc": "2.0"}
    for key in ("id", "method", "params", "result", "error"):
        if rng.random() < 0.5:
            m[key] = value(rng)
    return m


def test_random_traffic():
    rng = random.Random(0)
    guard = Guard(Policy({"read": ToolRule()}), {"read": fingerprint(TOOL)}, Audit(None))
    for _ in range(20_000):
        try:
            m = parse(dump(message(rng)))
        except (BadMessage, TypeError, ValueError):
            continue
        side = guard.from_client if rng.random() < 0.5 else guard.from_server
        decision = side(m)
        forwarded = decision.forward
        if side == guard.from_client and forwarded and forwarded.get("method") == "tools/call":
            raise AssertionError(f"a call passed before any tool was approved: {forwarded}")
        for out in (decision.forward, decision.reply):
            if out is not None:
                dump(out)
