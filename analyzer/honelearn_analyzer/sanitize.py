"""Input sanitisation helpers."""

from __future__ import annotations

import re
from typing import Iterable, Mapping

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"\b([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
BASE64_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{16,})(?:==|=)?\b")
TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-]{40,}\b")
MAX_FIELD_LENGTH = 1000


def _redact_base64(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if len(candidate) >= 32:
            return "[BASE64_REDACTED]"
        return candidate

    return BASE64_RE.sub(repl, text)


def _redact_tokens(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if len(candidate) >= 40:
            return "[TOKEN_REDACTED]"
        return candidate

    return TOKEN_RE.sub(repl, text)


def _truncate(text: str) -> str:
    if len(text) <= MAX_FIELD_LENGTH:
        return text
    return text[:MAX_FIELD_LENGTH] + " ...[TRUNCATED]"


def sanitize_text(text: str) -> str:
    """Apply conservative redaction rules to a free-form string."""

    if not text:
        return ""
    working = IPV4_RE.sub("[IP_REDACTED]", text)
    working = IPV6_RE.sub("[IP_REDACTED]", working)
    working = _redact_base64(working)
    working = _redact_tokens(working)
    working = _truncate(working)
    return working


def sanitize_event(event: Mapping[str, object]) -> dict:
    """Return a shallow-sanitised copy of *event*."""

    cleaned = dict(event)
    for key in ("cmd", "message", "details", "summary"):
        value = cleaned.get(key)
        if isinstance(value, str):
            cleaned[key] = sanitize_text(value)
    return cleaned


def sanitize_events(events: Iterable[Mapping[str, object]]) -> list[dict]:
    """Sanitise each event in ``events`` and return a list."""

    return [sanitize_event(event) for event in events]
