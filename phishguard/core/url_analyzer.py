"""
PhishGuard AI — URL analysis.

Looks only at the URL itself unless asked to follow a shortener: brand
impersonation in the domain (typosquatting, look-alike characters, IDN
homographs), a brand hidden in the subdomain, raw IP hosts, missing HTTPS,
URL shorteners and phishing keywords.
"""
from __future__ import annotations

import ipaddress
import os
import urllib.parse
from typing import Any, Dict, List

from phishguard.core.brands import brand_in_subdomain, decode_idn, impersonation, registered_domain

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "bl.ink", "t.ly", "s.id", "v.gd",
    "lnkd.in", "trib.al", "shorte.st", "adf.ly",
}
KEYWORDS = ["login", "signin", "sign-in", "verify", "verification", "secure", "account",
            "update", "confirm", "password", "banking", "wallet", "invoice", "unlock",
            "suspend", "billing", "webscr", "recover", "authenticate", "credential"]
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
              "work", "support", "rest", "fit", "cam", "icu", "monster", "live", "buzz"}


class URLAnalyzer:
    def __init__(self, url: str, follow_redirects: bool = None, timeout: float = 6.0):
        self.url = (url or "").strip()
        if follow_redirects is None:
            follow_redirects = os.environ.get("PHISHGUARD_FOLLOW_REDIRECTS") == "1"
        self.follow_redirects = follow_redirects
        self.timeout = timeout

    def analyze(self) -> Dict[str, Any]:
        raw = self.url if "://" in self.url else "http://" + self.url
        p = urllib.parse.urlsplit(raw)
        host = (p.hostname or "").lower()
        reg = registered_domain(decode_idn(host))
        tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
        out: Dict[str, Any] = {
            "url": self.url,
            "domain": host,
            "registered_domain": reg,
            "is_https": p.scheme == "https",
            "ip_in_url": self._is_ip(host),
            "punycode": any(lbl.startswith("xn--") for lbl in host.split(".")),
            "unicode_domain": decode_idn(host) if "xn--" in host else host,
            "subdomain_count": max(0, host.count(".") - reg.count(".")) if reg else 0,
            "has_at_sign": "@" in (p.netloc or ""),
            "risky_tld": tld in RISKY_TLDS,
            "suspicious_keywords": self._keywords(host, p.path + "?" + (p.query or "")),
        }
        matches = impersonation(host)
        out["typosquatting"] = {"detected": bool(matches), "matches": matches[:3]}
        brand = brand_in_subdomain(host)
        out["subdomain_abuse"] = {
            "detected": bool(brand) or out["subdomain_count"] >= 4,
            "technique": (f"'{brand}' placed in the subdomain of {reg}" if brand
                          else f"{out['subdomain_count']} nested subdomains"),
            "brand": brand,
        }
        svc = reg if reg in SHORTENERS else (host if host in SHORTENERS else "")
        out["is_url_shortener"] = {"detected": bool(svc), "service": svc}
        out["redirect_chain"] = self._redirects() if (svc and self.follow_redirects) else []
        out["risk_score"], out["reasons"] = self._score(out)
        return out

    # ── helpers ───────────────────────────────────────────────────────────
    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host.strip("[]"))
            return True
        except ValueError:
            return False

    @staticmethod
    def _keywords(host: str, rest: str) -> List[str]:
        text = (host + " " + rest).lower()
        return [k for k in KEYWORDS if k in text]

    def _redirects(self) -> List[str]:
        """Unshorten with HEAD requests only (no page body, no scripts)."""
        try:
            import requests
            r = requests.head(self.url, allow_redirects=True, timeout=self.timeout,
                              headers={"User-Agent": "PhishGuard-AI"})
            return [h.url for h in r.history[1:]] + [r.url]
        except Exception as e:  # network errors are reported, not raised
            return [f"(could not follow: {type(e).__name__})"]

    @staticmethod
    def _score(u: Dict[str, Any]):
        score, why = 0, []

        def add(points, reason):
            nonlocal score
            score += points
            why.append(reason)

        if u["typosquatting"]["detected"]:
            m = u["typosquatting"]["matches"][0]
            add(45, f"imitates {m['brand']} ({m['technique']})")
        if u["subdomain_abuse"]["detected"]:
            # a brand in the subdomain of someone else's domain is a classic phishing trick
            add(45 if u["subdomain_abuse"].get("brand") else 15, u["subdomain_abuse"]["technique"])
        if u["ip_in_url"]:
            add(25, "raw IP address instead of a domain")
        if u["punycode"]:
            add(15, "internationalized (punycode) domain")
        if u["has_at_sign"]:
            add(20, "'@' in the address hides the real host")
        if u["is_url_shortener"]["detected"]:
            add(10, f"URL shortener ({u['is_url_shortener']['service']}) hides the destination")
        if u["risky_tld"]:
            add(10, "top-level domain often used for abuse")
        if not u["is_https"]:
            add(5, "no HTTPS")
        if u["suspicious_keywords"]:
            add(min(15, 5 * len(u["suspicious_keywords"])),
                "phishing keywords: " + ", ".join(u["suspicious_keywords"][:4]))
        return min(100, score), why
