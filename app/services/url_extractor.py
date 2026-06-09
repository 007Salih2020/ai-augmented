"""URL extraction helpers."""

from __future__ import annotations

import re


URL_PATTERN = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)


def extract_urls(text: str | None) -> list[str]:
    """Extract unique URLs while preserving order."""
    if not text:
        return []

    seen: set[str] = set()
    results: list[str] = []
    for match in URL_PATTERN.findall(text):
        normalized = match.rstrip(".,);]>")
        if normalized not in seen:
            seen.add(normalized)
            results.append(normalized)
    return results
