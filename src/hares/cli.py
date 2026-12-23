"""Command line for Hares.

``init`` drafts a policy, ``lock`` approves tools, ``run`` guards a server and
``verify`` checks a log.
"""

from __future__ import annotations

import argparse
import json
import queue
import subprocess
import sys
import threading
from collections.abc import Sequence
from pathlib import Path

from .audit import Audit, BrokenLog, contains, verify
from .guard import Guard
from .init import draft
from .jsonrpc import BadMessage, dump, parse
from .pins import LockError, read, write
from .policy import Policy, PolicyError, load
from .proxy import child_env, lines, run
from .scan import scan_value


class ServerProblem(RuntimeError):
    """The server did not answer as an MCP server should."""


def list_tools(command: Sequence[str], env: Sequence[str], timeout: float = 30) -> list[dict]:
    """Start the server, read its tool definitions and stop it."""
    child = subprocess.Popen(  # noqa: S603 - the command is what the user asked to inspect
        list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=child_env(env),
    )  # fmt: skip
    inbox: queue.Queue[bytes | None] = queue.Queue()

    def pump() -> None:
        for line in lines(child.stdout):
            inbox.put(line)
        inbox.put(None)

    threading.Thread(target=pump, daemon=True).start()

    def request(number: int, method: str, params: dict) -> dict:
        child.stdin.write(
            dump({"jsonrpc": "2.0", "id": number, "method": method, "params": params})
        )
        child.stdin.flush()
        while True:
            line = inbox.get(timeout=timeout)
            if line is None:
                raise ServerProblem("the server closed the connection")
            message = parse(line)
            if message.get("id") == number and "method" not in message:
                if not isinstance(message.get("result"), dict):
                    raise ServerProblem(f"the server refused {method}")
                return message["result"]

    try:
        hello = {"protocolVersion": "2025-06-18", "capabilities": {},
                 "clientInfo": {"name": "hares", "version": "0.1.0"}}  # fmt: skip
        request(1, "initialize", hello)
        child.stdin.write(dump({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools: list[dict] = []
        cursor = None
        for number in range(2, 102):
            page = request(number, "tools/list", {"cursor": cursor} if cursor else {})
            tools += [t for t in page.get("tools", []) if isinstance(t, dict)]
            cursor = page.get("nextCursor")
            if not cursor:
                return tools
        raise ServerProblem("the tool list never ends")
    except (queue.Empty, OSError, BadMessage) as exc:
        raise ServerProblem("the server did not answer correctly") from exc
    finally:
        child.kill()
        child.wait()


def _printable(value: object) -> str:
    """JSON with every non-ASCII character escaped, so nothing in it can hide."""
    return json.dumps(value, ensure_ascii=True, indent=2)


def lock(command: Sequence[str], policy: Policy, target: Path, yes: bool, accept: set[str]) -> int:
    found = {t.get("name"): t for t in list_tools(command, policy.env)}
    chosen, refused = {}, False
    for name in policy.tools:
        tool = found.get(name)
        if tool is None:
            print(f"{name}: in the policy, but the server does not offer it")
            continue
        print(_printable(tool))
        findings = scan_value(tool)
        for f in findings:
            print(f"  ! {f.rule}: {_printable(f.detail)}")
        if findings and name not in accept:
            print(f"  not approved. If this is harmless, add --accept {_printable(name)}")
            refused = True
            continue
        chosen[name] = tool
    hidden = sorted(str(n) for n in found if n not in policy.tools)
    if hidden:
        print(f"not in the policy, so they stay hidden: {_printable(hidden)}")
    if not chosen:
        print("no tool was approved", file=sys.stderr)
        return 1
    if not yes and input(f"Approve {len(chosen)} definitions? [y/N] ").strip().lower() != "y":
        return 1
    write(target, chosen)
    print(f"wrote {target}")
    return 1 if refused else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hares", description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("lock", "review the tools and approve their definitions"),
        ("run", "guard a server; put this in your MCP client's settings"),
    ):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--policy", type=Path, default=Path("hares.toml"))
        sub.add_argument("--lock", type=Path, default=Path("hares.lock"))
        if name == "run":
            sub.add_argument("--audit", type=Path, help="write a chained log to this file")
        else:
            sub.add_argument("--yes", action="store_true", help="approve without asking")
            sub.add_argument("--accept", action="append", default=[], metavar="TOOL",
                             help="approve this tool although it was flagged")  # fmt: skip
        sub.add_argument("command", nargs=argparse.REMAINDER, metavar="-- command")
    first = commands.add_parser("init", help="write a first policy from the server's tools")
    first.add_argument("--out", type=Path, default=Path("hares.toml"))
    first.add_argument("command", nargs=argparse.REMAINDER, metavar="-- command")
    check_log = commands.add_parser("verify", help="check that a log was not edited")
    check_log.add_argument("log", type=Path)
    check_log.add_argument("--expect", metavar="HASH",
                           help="the last hash you saved earlier; the log must still contain it")  # fmt: skip
    args = parser.parse_args(argv)

    try:
        if args.action == "verify":
            count, last = verify(args.log)
            print(f"{count} records, last hash {last}")
            if args.expect and not contains(args.log, args.expect):
                print("hares: the saved hash is not in the log; records were removed or the "
                      "log was rebuilt", file=sys.stderr)  # fmt: skip
                return 1
            return 0
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command:
            parser.error("give the server command after --")
        if args.action == "init":
            if args.out.exists():
                print(f"hares: {args.out} exists; remove it or choose --out", file=sys.stderr)
                return 2
            args.out.write_text(draft(list_tools(command, [])), encoding="utf-8")
            print(f"wrote {args.out}; enable tools by removing '#' in front of their lines")
            return 0
        policy = load(args.policy)
        if args.action == "lock":
            return lock(command, policy, args.lock, args.yes, set(args.accept))
        audit = Audit(args.audit)
        try:
            return run(command, Guard(policy, read(args.lock), audit), audit, policy.env)
        finally:
            audit.close()
    except (PolicyError, LockError, BrokenLog, ServerProblem, OSError) as exc:
        print(f"hares: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
