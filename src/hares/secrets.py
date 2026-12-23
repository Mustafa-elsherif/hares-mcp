"""Find and mask credentials in text that crosses the guard."""

from __future__ import annotations

import re
from typing import Any

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pattern))
    for name, pattern in (
        ("private-key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"
                        r"(?:[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY-----|[\s\S]*)"),
        ("aws-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b"),
        ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
        ("slack-token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
        ("api-key", r"\bsk-(?:[A-Za-z0-9]+-)*[A-Za-z0-9_-]{20,}"),
        ("google-key", r"\bAIza[0-9A-Za-z_-]{35}"),
        ("stripe-key", r"\b[rs]k_live_[0-9A-Za-z]{16,}"),
        ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        ("password-in-url", r"(?<=://)[^\s/:@]{1,100}:[^\s/@]{1,200}(?=@)"),
        ("assigned-secret", r"(?i)(?<![A-Za-z0-9])(?:[a-z0-9]+_){0,4}(?:password|passwd|secret|token|"
                            r"api_?key|access_?key)[\"']?\s{0,3}[:=]\s{0,3}[\"']?"
                            r"(?=[^\s\"']*[0-9])[^\s\"',;]{12,200}"),
    )
]  # fmt: skip


def mask_text(text: str) -> tuple[str, list[str]]:
    """The text with credentials replaced, and the kinds that were found."""
    kinds: list[str] = []
    for name, pattern in _PATTERNS:
        text, count = pattern.subn(f"[{name} removed]", text)
        if count:
            kinds.append(name)
    return text, kinds


def mask_value(value: Any) -> tuple[Any, list[str]]:
    """Mask every string inside a JSON value, keys included."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, list):
        pairs = [mask_value(v) for v in value]
        return [v for v, _ in pairs], [k for _, kinds in pairs for k in kinds]
    if isinstance(value, dict):
        result, found = {}, []
        for key, item in value.items():
            clean_key, a = mask_text(key)
            clean_item, b = mask_value(item)
            result[clean_key] = clean_item
            found += a + b
        return result, found
    return value, []
