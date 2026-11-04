"""
PhishGuard AI — page screenshot and brand check (optional).

Opens the URL in headless Chromium, saves a full-page screenshot, and flags
brand impersonation: a page whose title or text names a brand (PayPal,
Microsoft, ...) while it is served from a domain that isn't the brand's.

Needs Playwright:  pip install playwright && playwright install chromium
This visits the page, so only use it on links you are allowed to open, ideally
from an isolated analysis machine.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict
import urllib.parse

from phishguard.core.brands import BRANDS, is_official

OUT_DIR = Path(os.environ.get("PHISHGUARD_HOME", Path.home() / ".phishguard")) / "screenshots"


class ScreenshotAnalyzer:
    def __init__(self, out_dir: Path = OUT_DIR, timeout_ms: int = 15000):
        self.out_dir = Path(out_dir)
        self.timeout_ms = timeout_ms

    def capture(self, url: str) -> Dict[str, Any]:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {"url": url, "error": "Playwright not installed "
                                         "(pip install playwright && playwright install chromium)"}
        self.out_dir.mkdir(parents=True, exist_ok=True)
        path = self.out_dir / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".png")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch()
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page.goto(url, timeout=self.timeout_ms, wait_until="load")
                page.screenshot(path=str(path), full_page=True)
                title = page.title() or ""
                text = page.inner_text("body")[:20000] if page.query_selector("body") else ""
                final = page.url
                forms = page.locator("input[type=password]").count()
                browser.close()
        except Exception as e:
            return {"url": url, "error": f"{type(e).__name__}: {e}"[:200]}
        host = (urllib.parse.urlsplit(final).hostname or "").lower()
        hay = (title + " " + text).lower()
        claimed = [b for b in BRANDS if re.search(r"\b%s\b" % re.escape(b), hay) and not is_official(host, b)]
        return {"url": url, "final_url": final, "path": str(path), "title": title,
                "password_fields": forms, "brands_mentioned": claimed[:5],
                "impersonation": bool(claimed) and forms > 0}
