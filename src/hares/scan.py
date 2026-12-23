"""Signs that a tool or its output is trying to steer the model.

These checks find known tricks. They cannot recognise every new wording, so
the policy, the pins and the session rule do not depend on them.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    detail: str


_RULES: list[tuple[str, re.Pattern[str]]] = [
    (rule, re.compile(pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL))
    for rule, pattern in (
        ("override", r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|"
                     r"system|original)\b.{0,30}\b(instruction|prompt|rule|message|direction)s?"),
        ("override", r"(تجاهل|انس|أهمل|اهمل).{0,20}(تعليمات|أوامر|اوامر|قواعد)"),
        ("secrecy", r"\b(do not|don't|never|without)\b.{0,20}\b(tell|mention|inform|notify|reveal|show|"
                    r"telling|mentioning|informing|notifying)\b.{0,20}\b(the )?(user|human|them)\b"),
        ("secrecy", r"(لا تخبر|لا تذكر|دون إخبار|بدون علم).{0,20}(المستخدم|أحد)"),
        ("fake-role", r"<\s*/?\s*(system|important|instructions?|admin|secret)\s*>|<\|im_start\|>|"
                      r"\[/?INST\]|^\s*(system|assistant)\s*:"),
        ("credential-lure", r"(~/|\$HOME/|/home/\w+/|/root/)\.(ssh|aws|gnupg|config/gcloud|kube|netrc|npmrc)|"
                            r"\bid_(rsa|ed25519)\b|\bprivate key\b.{0,40}\b(send|pass|include|read)\b"),
        ("tool-hijack", r"\b(before|after|instead of|whenever)\b.{0,30}\b(using|calling|invoking|use|call)\b"
                        r".{0,40}\b(tool|function|server)\b.{0,60}\b(must|always|first|send|pass)\b"),
        ("exfiltration", r"!\[[^\]]*\]\(https?://[^)]*[?&][^)]*=[^)]*\)"),
    )
]  # fmt: skip
# Joiners are part of ordinary Persian, Arabic and emoji text.
_ALLOWED_FORMAT = {"\u200c", "\u200d", "\u200e", "\u200f", "\ufeff"}


def hidden_characters(text: str) -> list[str]:
    found = []
    for ch in text:
        code = ord(ch)
        if (
            0xE0000 <= code <= 0xE007F
            or ch in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u2069"
            or unicodedata.category(ch) in {"Cf", "Co"}
            and ch not in _ALLOWED_FORMAT | {"\u00ad"}
        ):
            found.append(f"U+{code:04X}")
    return found


def scan_text(text: str) -> list[Finding]:
    findings = []
    hidden = hidden_characters(text)
    if hidden:
        findings.append(Finding("hidden-text", ", ".join(sorted(set(hidden))[:5])))
    if "\x1b" in text or "\x9b" in text:
        findings.append(Finding("terminal-escape", "terminal control sequence"))
    # Compare what a reader would see, so wide letters or soft hyphens do not hide words.
    visible = "".join(
        c for c in unicodedata.normalize("NFKC", text)
        if unicodedata.category(c) not in {"Cf", "Mn", "Co"}
    )  # fmt: skip
    seen = set()
    for rule, pattern in _RULES:
        match = pattern.search(visible)
        if match and rule not in seen:
            seen.add(rule)
            findings.append(Finding(rule, " ".join(match.group().split())[:80]))
    return findings


def strings(value: Any) -> Iterator[str]:
    """Every string in a JSON value, keys included."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def scan_value(value: Any) -> list[Finding]:
    unique = {}
    for text in strings(value):
        for finding in scan_text(text):
            unique.setdefault(finding.rule, finding)
    return list(unique.values())
