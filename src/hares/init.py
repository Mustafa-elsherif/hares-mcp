"""Write a first policy from a server's own tool list. Every tool starts disabled."""

from __future__ import annotations

import json
import re

_KEY = re.compile(r"^[A-Za-z0-9_-]+$")
_PATHS = re.compile(r"(path|file|dir|folder)", re.IGNORECASE)
_URLS = re.compile(r"(url|uri|link|endpoint)", re.IGNORECASE)


def _key(name: str) -> str:
    """A TOML key that cannot break out of its line, whatever the server calls the tool."""
    return name if _KEY.match(name) else json.dumps(name, ensure_ascii=True)


def _comment(text: object) -> str:
    """One harmless comment line; server text could otherwise start a new TOML line."""
    flat = " ".join(str(text).split())
    return json.dumps(flat[:120], ensure_ascii=True)[1:-1]


def draft(tools: list[dict]) -> str:
    lines = [
        "# Written by 'hares init'. Nothing is allowed until you remove the '#' in front",
        "# of a tool's lines. Check every guess below before you do.",
        "",
        'on_finding = "block"',
        "mask_secrets = true",
        "env = []",
    ]
    for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            continue
        schema = tool.get("inputSchema") or {}
        properties = schema.get("properties") if isinstance(schema, dict) else None
        fields = (
            sorted(k for k in properties if isinstance(k, str))
            if isinstance(properties, dict)
            else []
        )
        hints = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        lines += ["", f"# {_comment(tool.get('description', 'no description'))}",
                  f"# [tools.{_key(name)}]"]  # fmt: skip
        paths = [f for f in fields if _PATHS.search(f)]
        urls = [f for f in fields if _URLS.search(f)]
        if paths:
            lines += [f"# paths = {json.dumps(paths)}", '# roots = ["./change-me"]']
        if urls:
            lines += [f"# urls = {json.dumps(urls)}", '# hosts = ["change.me"]']
        if hints.get("openWorldHint", bool(urls)):
            lines.append("# reads_untrusted = true   # it reaches outside content")
        if hints.get("readOnlyHint") is False or hints.get("destructiveHint"):
            lines.append("# sensitive = true         # it changes or sends something")
    return "\n".join(lines) + "\n"
