"""Optional Playwright worker intended for isolated container execution."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4


def capture_screenshot(url: str, output_dir: str) -> dict:
    """
    Capture a passive screenshot for a URL in an isolated worker context.

    This module is not imported by the main API path. It is intended to run inside a
    hardened container or job where Playwright and browser dependencies are installed.
    """

    from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    screenshot_file = output_path / f"{uuid4()}.png"

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=15000)
        page.screenshot(path=str(screenshot_file), full_page=False)
        result = {
            "url": url,
            "final_url": page.url,
            "page_title": page.title(),
            "screenshot_path": str(screenshot_file),
            "screenshot_taken": True,
            "notes": "Passive navigation only. No interactive clicks performed.",
        }
        browser.close()
        return result
