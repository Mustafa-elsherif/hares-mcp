"""What a server may do, written in one TOML file and denied by default."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class PolicyError(ValueError):
    """The policy file is wrong. Hares refuses to start instead of guessing."""


class Denied(Exception):
    """The call breaks the policy. The message is shown to the model."""


@dataclass(frozen=True)
class ToolRule:
    paths: tuple[str, ...] = ()
    urls: tuple[str, ...] = ()
    roots: tuple[Path, ...] = ()
    hosts: tuple[str, ...] = ()
    patterns: dict[str, re.Pattern[str]] = field(default_factory=dict)
    max_length: int = 100_000
    max_result: int = 1_000_000
    per_minute: int = 60
    reads_untrusted: bool = False
    sensitive: bool = False


@dataclass(frozen=True)
class Policy:
    tools: dict[str, ToolRule]
    on_finding: str = "block"
    mask_secrets: bool = True
    env: tuple[str, ...] = ()


_TOP = {"tools", "on_finding", "mask_secrets", "env"}
_RULE = {"paths", "urls", "roots", "hosts", "patterns", "max_length", "max_result", "per_minute",
         "reads_untrusted", "sensitive"}  # fmt: skip


def _texts(name: str, value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{name} must be a list of text values")
    return tuple(value)


def _positive(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyError(f"{name} must be a positive whole number")
    return value


def _flag(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{name} must be true or false")
    return value


def _rule(tool: str, raw: Any, base: Path) -> ToolRule:
    if not isinstance(raw, dict):
        raise PolicyError(f"tools.{tool} must be a table")
    unknown = set(raw) - _RULE
    if unknown:  # A typo must not silently remove a restriction.
        raise PolicyError(f"tools.{tool} has unknown settings: {', '.join(sorted(unknown))}")
    where = f"tools.{tool}"
    paths = _texts(f"{where}.paths", raw.get("paths", []))
    urls = _texts(f"{where}.urls", raw.get("urls", []))
    roots = _texts(f"{where}.roots", raw.get("roots", []))
    hosts = _texts(f"{where}.hosts", raw.get("hosts", []))
    if bool(paths) != bool(roots):
        raise PolicyError(f"{where} needs both paths and roots, or neither")
    if bool(urls) != bool(hosts):
        raise PolicyError(f"{where} needs both urls and hosts, or neither")
    patterns = {}
    raw_patterns = raw.get("patterns", {})
    if not isinstance(raw_patterns, dict):
        raise PolicyError(f"{where}.patterns must be a table")
    for name, pattern in raw_patterns.items():
        try:
            patterns[name] = re.compile(pattern)
        except (re.error, TypeError) as exc:
            raise PolicyError(f"{where}.patterns.{name} is not a valid pattern") from exc
    return ToolRule(
        paths=paths,
        urls=urls,
        roots=tuple((base / Path(r).expanduser()).resolve() for r in roots),
        hosts=tuple(h.lower() for h in hosts),
        patterns=patterns,
        max_length=_positive(f"{where}.max_length", raw.get("max_length", 100_000)),
        max_result=_positive(f"{where}.max_result", raw.get("max_result", 1_000_000)),
        per_minute=_positive(f"{where}.per_minute", raw.get("per_minute", 60)),
        reads_untrusted=_flag(f"{where}.reads_untrusted", raw.get("reads_untrusted", False)),
        sensitive=_flag(f"{where}.sensitive", raw.get("sensitive", False)),
    )


def load(path: str | Path) -> Policy:
    path = Path(path)
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot read the policy: {exc}") from exc
    unknown = set(raw) - _TOP
    if unknown:
        raise PolicyError(f"unknown settings: {', '.join(sorted(unknown))}")
    on_finding = raw.get("on_finding", "block")
    if on_finding not in {"block", "warn"}:
        raise PolicyError('on_finding must be "block" or "warn"')
    tools = raw.get("tools", {})
    if not isinstance(tools, dict):
        raise PolicyError("tools must be a table")
    base = path.resolve().parent
    return Policy(
        tools={name: _rule(name, rule, base) for name, rule in tools.items()},
        on_finding=on_finding,
        mask_secrets=_flag("mask_secrets", raw.get("mask_secrets", True)),
        env=_texts("env", raw.get("env", [])),
    )


def _leaves(value: Any) -> Iterator[Any]:
    if isinstance(value, list):
        for item in value:
            yield from _leaves(item)
    else:
        yield value


def _check_path(name: str, value: Any, roots: tuple[Path, ...]) -> None:
    if not isinstance(value, str) or not value or "\0" in value:
        raise Denied(f"{name} is not a usable path")
    if value.lower().startswith("file:") or value.startswith("~"):
        raise Denied(f"{name} must be a plain path")
    # The server resolves relative paths itself, so their meaning is not known here.
    if not os.path.isabs(value):
        raise Denied(f"{name} must be a full path")
    resolved = Path(value).resolve()  # Follows links as well as "..".
    if not any(resolved.is_relative_to(root) for root in roots):
        raise Denied(f"{name} is outside the allowed folders")


def _check_url(name: str, value: Any, hosts: tuple[str, ...]) -> None:
    if not isinstance(value, str) or re.search(r"[\s\\\x00-\x1f]", value):
        raise Denied(f"{name} is not a usable address")
    try:
        parts = urlsplit(value)
        host, port = (parts.hostname or "").rstrip(".").lower(), parts.port
    except ValueError:
        raise Denied(f"{name} is not a usable address") from None
    if parts.scheme.lower() != "https" or parts.username is not None or port not in {None, 443}:
        raise Denied(f"{name} must be a plain https address")
    allowed = any(host == h or (h.startswith("*.") and host.endswith(h[1:])) for h in hosts)
    if not allowed:
        raise Denied(f"{name} points to a host that is not allowed")


def check(rule: ToolRule, arguments: Any) -> None:
    """Raise ``Denied`` when the arguments break the rule."""
    if not isinstance(arguments, dict):
        raise Denied("the arguments must be an object")
    for name in rule.paths:
        for leaf in _leaves(arguments[name]) if name in arguments else ():
            _check_path(name, leaf, rule.roots)
    for name in rule.urls:
        for leaf in _leaves(arguments[name]) if name in arguments else ():
            _check_url(name, leaf, rule.hosts)
    for name, pattern in rule.patterns.items():
        for leaf in _leaves(arguments[name]) if name in arguments else ():
            if not isinstance(leaf, str) or not pattern.fullmatch(leaf):
                raise Denied(f"{name} does not have the allowed form")
    stack = [arguments]
    while stack:
        item = stack.pop()
        if isinstance(item, str) and len(item) > rule.max_length:
            raise Denied("an argument is too long")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
