"""
PhishGuard AI — email (.eml) analysis.

Works offline on the message itself:

* SPF / DKIM / DMARC as the **receiving server recorded them** in
  Authentication-Results / Received-SPF (PhishGuard doesn't re-verify
  signatures, which needs the sender's DNS at delivery time).
* Spoofing signs: a display name that claims a brand or another address, a
  From domain that imitates a brand, a Reply-To on a different domain.
* Links: every URL in the text and HTML parts, and links whose visible text
  shows one domain while the link goes to another.
* Attachments: risky types (scripts, executables, HTML, disk images, macro
  documents) and double extensions like invoice.pdf.exe.
* Pressure language ("verify within 24 hours", "account suspended").
"""
from __future__ import annotations

import email
import hashlib
import re
from email import policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse

from phishguard.core.brands import BRANDS, impersonation, is_official, registered_domain

URGENCY = ["urgent", "immediately", "action required", "verify your account", "verify your identity",
           "account will be", "suspended", "locked", "unusual activity", "unauthorized",
           "within 24 hours", "within 48 hours", "final notice", "password expires",
           "password will expire", "confirm your", "update your payment", "payment failed",
           "security alert", "click here", "limited time", "wire transfer", "gift card",
           "invoice attached", "your mailbox is full", "reactivate"]

DANGEROUS_EXT = {"exe", "scr", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
                 "bat", "cmd", "ps1", "lnk", "iso", "img", "vhd", "vhdx", "msi", "dll", "jar",
                 "html", "htm", "shtml", "xhtml", "svg", "one", "chm", "cpl", "reg", "docm",
                 "xlsm", "pptm", "xlam", "dotm", "appx", "msix"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png", "rtf"}

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]\}]+", re.I)
_DOMAINISH = re.compile(r"^(?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?:[/:?#]|$)", re.I)


class _HTMLLinks(HTMLParser):
    """Collect (href, visible text) for every link, and the page's plain text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[Tuple[str, str]] = []
        self.text: List[str] = []
        self._href: Optional[str] = None
        self._anchor: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor = []
        if tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._anchor).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor.append(data)


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in address else ""


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


class EmailAnalyzer:
    def __init__(self, path: str):
        self.path = Path(path)

    def analyze(self) -> Dict[str, Any]:
        if not self.path.is_file():
            raise FileNotFoundError(f"email file not found: {self.path}")
        msg = email.message_from_bytes(self.path.read_bytes(), policy=policy.default)
        return self.analyze_message(msg)

    # Separate so tests and callers can pass a parsed message.
    def analyze_message(self, msg) -> Dict[str, Any]:
        from_name, from_addr = parseaddr(str(msg.get("From", "")))
        _, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
        _, return_path = parseaddr(str(msg.get("Return-Path", "")))
        sender_domain = _domain_of(from_addr)
        headers = {
            "from": str(msg.get("From", "")) or "N/A",
            "reply_to": str(msg.get("Reply-To", "")) or "N/A",
            "return_path": return_path or "N/A",
            "to": ", ".join(a for _, a in getaddresses(msg.get_all("To", []) or [])) or "N/A",
            "subject": str(msg.get("Subject", "")) or "N/A",
            "date": str(msg.get("Date", "")) or "N/A",
            "message_id": str(msg.get("Message-ID", "")) or "N/A",
        }

        plain, html_parts = [], []
        for part in msg.walk():
            if part.is_multipart() or part.get_content_disposition() == "attachment":
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except (LookupError, ValueError, AssertionError):
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", "replace")
            if ctype == "text/plain":
                plain.append(content)
            elif ctype == "text/html":
                html_parts.append(content)

        parser = _HTMLLinks()
        for h in html_parts:
            parser.feed(h)
        html_text = re.sub(r"[ \t]+", " ", "".join(parser.text))
        body = "\n".join(plain).strip() or html_text.strip()

        urls: List[str] = []
        for u in [h for h, _ in parser.links] + _URL_RE.findall("\n".join(plain) + "\n" + html_text):
            u = u.rstrip(".,;:!")
            if u.lower().startswith(("http://", "https://")) and u not in urls:
                urls.append(u)

        auth = self._auth_results(msg)
        reply_mismatch = bool(reply_addr) and bool(sender_domain) and \
            registered_domain(_domain_of(reply_addr)) != registered_domain(sender_domain)
        spoofing = self._spoofing(from_name, from_addr, sender_domain)
        link_mismatches = self._link_mismatches(parser.links)
        attachments = self._attachments(msg)
        text_for_words = (headers["subject"] + "\n" + body).lower()
        urgency = [w for w in URGENCY if w in text_for_words]

        out = {
            "file": str(self.path),
            "headers": headers,
            "sender": from_addr,
            "sender_domain": sender_domain,
            "spf": auth["spf"],
            "dkim": auth["dkim"],
            "dmarc": auth["dmarc"],
            "reply_to_mismatch": reply_mismatch,
            "return_path_mismatch": bool(return_path) and bool(sender_domain) and
                registered_domain(_domain_of(return_path)) != registered_domain(sender_domain),
            "spoofing": spoofing,
            "urls": urls,
            "link_mismatches": link_mismatches,
            "attachments": attachments,
            "urgency_keywords": urgency,
            "body": body,
        }
        out["risk_indicators"] = self._risk(out)
        return out

    # ── authentication results ───────────────────────────────────────────
    @staticmethod
    def _auth_results(msg) -> Dict[str, Dict[str, str]]:
        ar = " ; ".join(str(h) for h in (msg.get_all("Authentication-Results") or [])[:1])
        rspf = str(msg.get("Received-SPF", "") or "")

        def find(key):
            m = re.search(r"\b%s=([a-z]+)" % key, ar, re.I)
            return m.group(1).lower() if m else ""

        spf = find("spf") or (rspf.split()[0].lower() if rspf.split() else "") or "unknown"
        dkim = find("dkim")
        if dkim == "none":
            dkim = "missing"                          # no signature on the message
        if not dkim:
            dkim = "unverified" if msg.get("DKIM-Signature") else "missing"
        dmarc = find("dmarc") or "unknown"
        if dmarc == "none":
            dmarc = "missing"                         # no DMARC policy published
        pol = re.search(r"\bdmarc=[a-z]+\s*\(([^)]*)\)", ar, re.I)
        policy_ = ""
        if pol:
            p = re.search(r"\bp=([a-z]+)", pol.group(1), re.I)
            policy_ = p.group(1).lower() if p else ""
        source = "Authentication-Results" if ar else ("Received-SPF" if rspf else "not recorded")
        return {"spf": {"result": spf, "source": source},
                "dkim": {"result": dkim, "source": source},
                "dmarc": {"result": dmarc, "policy": policy_ or "none", "source": source}}

    # ── spoofing ─────────────────────────────────────────────────────────
    @staticmethod
    def _spoofing(from_name: str, from_addr: str, domain: str) -> Dict[str, Any]:
        ind = []
        name = (from_name or "").lower()
        embedded = re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name)
        for d in embedded:
            if domain and registered_domain(d) != registered_domain(domain):
                ind.append(f"display name shows {d} but the mail comes from {domain}")
        words = set(re.findall(r"[a-z0-9]+", name.replace(" ", "")) + re.findall(r"[a-z0-9]+", name))
        for brand in BRANDS if not ind else ():     # one display-name finding is enough
            if brand in words and domain and not is_official(domain, brand):
                ind.append(f"display name claims '{brand}' but the sender domain is {domain}")
                break
        for m in impersonation(domain)[:1]:
            ind.append(f"sender domain {domain} imitates {m['brand']} ({m['technique']})")
        return {"detected": bool(ind), "indicators": ind}

    @staticmethod
    def _link_mismatches(links) -> List[Dict[str, str]]:
        out = []
        for href, text in links:
            m = _DOMAINISH.match(text.strip())
            if not m or not href.lower().startswith(("http://", "https://")):
                continue
            shown, real = m.group(1).lower(), _host(href)
            if real and registered_domain(shown) != registered_domain(real):
                out.append({"shown": shown, "actual": real, "href": href})
        return out

    @staticmethod
    def _attachments(msg) -> List[Dict[str, Any]]:
        out = []
        for part in msg.iter_attachments():
            name = part.get_filename() or "(unnamed)"
            data = part.get_payload(decode=True) or b""
            exts = [e.lower() for e in name.split(".")[1:]]
            ext = exts[-1] if exts else ""
            double = len(exts) >= 2 and exts[-2] in DOC_EXT and ext in DANGEROUS_EXT
            out.append({
                "filename": name,
                "extension": "." + ext if ext else "",
                "content_type": part.get_content_type(),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "dangerous": ext in DANGEROUS_EXT,
                "double_extension": double,
                "archive": ext in ARCHIVE_EXT,
            })
        return out

    @staticmethod
    def _risk(e: Dict[str, Any]) -> Dict[str, Any]:
        score, why = 0, []

        def add(points, reason):
            nonlocal score
            score += points
            why.append(reason)

        if e["spf"]["result"] in ("fail", "softfail"):
            add(20, f"SPF {e['spf']['result']}")
        if e["dkim"]["result"] in ("fail", "missing"):
            add(10, f"DKIM {e['dkim']['result']}")
        if e["dmarc"]["result"] in ("fail", "missing"):
            add(15, f"DMARC {e['dmarc']['result']}")
        if e["spoofing"]["detected"]:
            add(30, "sender spoofing signs")
        if e["reply_to_mismatch"]:
            add(15, "Reply-To goes to a different domain")
        if e["link_mismatches"]:
            add(25, f"{len(e['link_mismatches'])} link(s) show one domain but go to another")
        if any(a["dangerous"] for a in e["attachments"]):
            add(30, "dangerous attachment type")
        if any(a["double_extension"] for a in e["attachments"]):
            add(20, "attachment with a double extension")
        if e["urgency_keywords"]:
            add(min(15, 5 * len(e["urgency_keywords"])), "pressure language")
        return {"score": min(100, score), "reasons": why}
