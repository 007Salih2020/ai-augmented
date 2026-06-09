"""Regex-driven secret redaction helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any


BEARER_PATTERN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
CONNECTION_STRING_PATTERN = re.compile(
    r"(?i)\b(?:DefaultEndpointsProtocol|AccountKey|SharedAccessKey|Password|Pwd)="
    r"[^;\s]+(?:;[^;\s=]+=[^;\s]+)*"
)
ASSIGNMENT_SECRET_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|token|secret|password|pwd)\b\s*[:=]\s*['\"]?([^\s,'\"]+)"
)
HEX_SECRET_PATTERN = re.compile(r"\b[a-fA-F0-9]{32,}\b")
BASE64_SECRET_PATTERN = re.compile(r"\b[A-Za-z0-9+/=_-]{40,}\b")
EMAIL_PATTERN = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SENSITIVE_KEY_PATTERN = re.compile(r"(?i)(api[_-]?key|token|secret|password|pwd)")


def _mask_email(match: re.Match[str]) -> str:
    return f"<redacted>@{match.group(2)}"


def redact_text(text: str, redact_emails: bool = True) -> str:
    """Redact likely credentials, tokens, and optionally email local parts."""
    redacted = BEARER_PATTERN.sub("Bearer <REDACTED_TOKEN>", text)
    redacted = CONNECTION_STRING_PATTERN.sub("<REDACTED_CONNECTION_STRING>", redacted)
    redacted = ASSIGNMENT_SECRET_PATTERN.sub(r"\1=<REDACTED_SECRET>", redacted)
    redacted = HEX_SECRET_PATTERN.sub("<REDACTED_HEX_SECRET>", redacted)
    redacted = BASE64_SECRET_PATTERN.sub("<REDACTED_BASE64_SECRET>", redacted)
    if redact_emails:
        redacted = EMAIL_PATTERN.sub(_mask_email, redacted)
    return redacted


def redact_object(value: Any, redact_emails: bool = True) -> Any:
    """Recursively redact strings inside dict-like or list-like payloads."""
    if isinstance(value, str):
        return redact_text(value, redact_emails=redact_emails)
    if isinstance(value, Mapping):
        redacted_mapping: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if SENSITIVE_KEY_PATTERN.search(key_text):
                redacted_mapping[key_text] = "<REDACTED_SECRET>"
            else:
                redacted_mapping[key_text] = redact_object(
                    item, redact_emails=redact_emails
                )
        return redacted_mapping
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray, str)):
        return [redact_object(item, redact_emails=redact_emails) for item in value]
    return value


def redact_json(value: Any, redact_emails: bool = True) -> str:
    """Return a pretty JSON string from a redacted object."""
    return json.dumps(redact_object(value, redact_emails=redact_emails), indent=2)
