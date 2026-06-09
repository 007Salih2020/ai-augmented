"""Browser analysis interface and safe local stub implementation."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Protocol

from app.config import Settings


@dataclass(slots=True)
class BrowserAnalysisResult:
    url: str
    final_url: str | None = None
    page_title: str | None = None
    screenshot_path: str | None = None
    screenshot_taken: bool = False
    notes: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class BrowserAnalyzer(Protocol):
    """Contract for safe, isolated URL observation."""

    def analyze(self, url: str, correlation_id: str) -> BrowserAnalysisResult:
        """Observe a URL without unsafe interaction."""


class LocalStubBrowserAnalyzer:
    """No-op browser analyzer for local-safe development."""

    def analyze(self, url: str, correlation_id: str) -> BrowserAnalysisResult:
        return BrowserAnalysisResult(
            url=url,
            final_url=url,
            page_title=None,
            screenshot_path=None,
            screenshot_taken=False,
            notes=(
                "Stub analysis only. Use the isolated Playwright worker module for "
                "real screenshot capture."
            ),
        )


def get_browser_analyzer(settings: Settings) -> BrowserAnalyzer:
    """Return the configured browser analyzer implementation."""
    _ = settings
    return LocalStubBrowserAnalyzer()
