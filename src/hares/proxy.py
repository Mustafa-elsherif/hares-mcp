"""Runs the server as a child process and passes messages through the guard."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence
from typing import IO

from .audit import Audit
from .guard import Guard
from .jsonrpc import MAX_LINE, BadMessage, dump, error, parse

_BASIC_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ", "SYSTEMROOT", "TEMP", "TMP",
              "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC")  # fmt: skip


def child_env(names: Sequence[str]) -> dict[str, str]:
    """Only basic variables and the ones the policy names, not every key you have exported."""
    return {n: os.environ[n] for n in (*_BASIC_ENV, *names) if n in os.environ}


def lines(stream: IO[bytes], limit: int = MAX_LINE) -> Iterator[bytes]:
    """Lines of at most ``limit`` bytes. A longer one is skipped and yields ``b""``."""
    while line := stream.readline(limit + 1):
        if len(line) > limit and not line.endswith(b"\n"):
            while (rest := stream.readline(limit)) and not rest.endswith(b"\n"):
                pass
            yield b""
        elif line.strip():
            yield line


class Channel:
    """A stream that several threads write whole messages to."""

    def __init__(self, stream: IO[bytes]) -> None:
        self._stream, self._lock = stream, threading.Lock()

    def send(self, message: dict) -> None:
        with self._lock:
            self._stream.write(dump(message))
            self._stream.flush()


def _forward_errors(source: IO[bytes], target: IO[bytes]) -> None:
    """Pass the server's log on without control characters that could drive a terminal."""
    for line in lines(source, 64 * 1024):
        text = line.decode("utf-8", "replace")
        clean = "".join(c for c in text if c.isprintable() or c == "\t")
        target.write(b"[server] " + clean.encode("utf-8", "replace") + b"\n")
        target.flush()


def run(
    command: Sequence[str],
    guard: Guard,
    audit: Audit,
    env: Sequence[str] = (),
    stdin: IO[bytes] | None = None,
    stdout: IO[bytes] | None = None,
    stderr: IO[bytes] | None = None,
) -> int:
    """Serve one session and return the server's exit code."""
    source = stdin or sys.stdin.buffer
    client = Channel(stdout or sys.stdout.buffer)
    child = subprocess.Popen(  # noqa: S603 - the command is what the user asked to guard
        list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=child_env(env),
    )  # fmt: skip
    server = Channel(child.stdin)
    audit.record("started")

    def from_server() -> None:
        try:
            for line in lines(child.stdout):
                try:
                    decision = guard.from_server(parse(line))
                except BadMessage as exc:
                    audit.record("dropped", reason=f"server: {exc}")
                    continue
                if decision.reply:
                    server.send(decision.reply)
                if decision.forward:
                    client.send(decision.forward)
        except (OSError, ValueError):
            pass  # One side closed its stream; the session is ending.
        finally:
            # A guard that stopped must not leave a server running behind it.
            if child.poll() is None:
                child.stdout.close()

    def from_client() -> None:
        try:
            for line in lines(source):
                try:
                    decision = guard.from_client(parse(line))
                except BadMessage as exc:
                    audit.record("blocked", tool="", reason=f"client: {exc}")
                    client.send(error(None, str(exc)))
                    continue
                if decision.reply:
                    client.send(decision.reply)
                if decision.forward:
                    server.send(decision.forward)
        except (OSError, ValueError):
            pass
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass

    reader = threading.Thread(target=from_server, daemon=True)
    errors = threading.Thread(
        target=_forward_errors, args=(child.stderr, stderr or sys.stderr.buffer), daemon=True
    )
    # The client side may block on input after the server dies, so it must not hold the exit.
    writer = threading.Thread(target=from_client, daemon=True)
    for thread in (reader, errors, writer):
        thread.start()
    try:
        while writer.is_alive() and child.poll() is None:
            writer.join(0.2)
        try:
            code = child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.terminate()
            try:
                code = child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                code = child.wait()
        reader.join(5)
        errors.join(1)
    finally:
        if child.poll() is None:
            child.kill()
    audit.record("stopped", code=code)
    return code
