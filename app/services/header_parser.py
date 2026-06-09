"""Parsers for authentication-related headers."""

from __future__ import annotations

import re
from dataclasses import dataclass


RESULT_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|permerror|temperror)",
    re.IGNORECASE,
)

RESULT_PRIORITY = {
    "fail": 5,
    "softfail": 4,
    "permerror": 4,
    "temperror": 4,
    "neutral": 3,
    "none": 2,
    "pass": 1,
    "unknown": 0,
}


@dataclass(slots=True)
class ParsedAuthResults:
    spf_result: str = "unknown"
    dkim_result: str = "unknown"
    dmarc_result: str = "unknown"
    auth_summary: str = "No authentication results found."


def _select_result(existing: str, candidate: str) -> str:
    if RESULT_PRIORITY.get(candidate, 0) > RESULT_PRIORITY.get(existing, 0):
        return candidate
    return existing


def parse_authentication_results(headers: list[str] | str | None) -> ParsedAuthResults:
    """Parse Authentication-Results header values into a compact view."""
    if headers is None:
        return ParsedAuthResults()

    values = headers if isinstance(headers, list) else [headers]
    parsed = ParsedAuthResults()

    for value in values:
        for mechanism, result in RESULT_PATTERN.findall(value):
            result = result.lower()
            mechanism = mechanism.lower()
            if mechanism == "spf":
                parsed.spf_result = _select_result(parsed.spf_result, result)
            elif mechanism == "dkim":
                parsed.dkim_result = _select_result(parsed.dkim_result, result)
            elif mechanism == "dmarc":
                parsed.dmarc_result = _select_result(parsed.dmarc_result, result)

    parsed.auth_summary = (
        f"SPF={parsed.spf_result}, DKIM={parsed.dkim_result}, DMARC={parsed.dmarc_result}"
    )
    return parsed
