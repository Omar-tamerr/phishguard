"""
PhishGuard AI — domain reputation.

* Look-alike check against well-known brands (offline).
* Domain age and registrar from RDAP (the registries' public JSON service,
  via rdap.org) — no API key.
* DNS: resolves the domain; MX / DMARC records when dnspython is installed.
* DNS blocklists: Spamhaus DBL and SURBL. Public resolvers are often refused
  by these lists; a refusal is reported as "not checked", never as clean.
* TLS certificate: valid, issuer, days left, self-signed.

Every network step has a timeout and degrades to "unknown". Set
``offline=True`` (or PHISHGUARD_OFFLINE=1, or --offline) to skip all of them.
"""
from __future__ import annotations

import os
import socket
import ssl
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from phishguard.core.brands import decode_idn, impersonation, registered_domain

_SPAMHAUS = {"127.0.1.2": "Spamhaus DBL (spam)", "127.0.1.4": "Spamhaus DBL (phishing)",
             "127.0.1.5": "Spamhaus DBL (malware)", "127.0.1.6": "Spamhaus DBL (botnet C&C)",
             "127.0.1.102": "Spamhaus DBL (abused legit, spam)",
             "127.0.1.103": "Spamhaus DBL (abused legit, redirector)",
             "127.0.1.104": "Spamhaus DBL (abused legit, phishing)",
             "127.0.1.105": "Spamhaus DBL (abused legit, malware)",
             "127.0.1.106": "Spamhaus DBL (abused legit, botnet C&C)"}
_SURBL_BITS = {8: "SURBL (phishing)", 16: "SURBL (malware)", 64: "SURBL (abuse)", 128: "SURBL (cracked site)"}


def _clean(domain: str) -> str:
    d = (domain or "").strip().lower()
    if "://" in d or "/" in d:
        d = urllib.parse.urlsplit(d if "://" in d else "http://" + d).hostname or d
    return d.strip(".")


class DomainReputation:
    def __init__(self, domain: str, offline: Optional[bool] = None, timeout: float = 6.0):
        self.domain = _clean(domain)
        self.reg = registered_domain(decode_idn(self.domain))
        self.offline = (os.environ.get("PHISHGUARD_OFFLINE") == "1") if offline is None else offline
        self.timeout = timeout

    def analyze(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"domain": self.domain, "registered_domain": self.reg,
                               "offline": self.offline}
        m = impersonation(self.domain)
        out["lookalike"] = ({"detected": True, "similarity_score": int(m[0]["similarity"] * 100),
                             "target_brand": m[0]["brand"], "technique": m[0]["technique"]}
                            if m else {"detected": False})
        if self.offline:
            out.update(ip=None, dns={}, whois={}, blacklists={"listed": False, "lists": [],
                       "checked": [], "note": "offline: not checked"}, ssl={})
        else:
            out["ip"] = self._resolve()
            out["dns"] = self._dns()
            out["whois"] = self._rdap()
            out["blacklists"] = self._dnsbl()
            out["ssl"] = self._ssl() if out["ip"] else {"valid": False, "error": "domain does not resolve"}
        out["risk_score"], out["reasons"] = self._score(out)
        return out

    # ── lookups ──────────────────────────────────────────────────────────
    def _resolve(self) -> Optional[str]:
        try:
            socket.setdefaulttimeout(self.timeout)
            return socket.gethostbyname(self.domain)
        except (OSError, UnicodeError):
            return None
        finally:
            socket.setdefaulttimeout(None)

    def _dns(self) -> Dict[str, Any]:
        try:
            import dns.resolver  # optional: pip install dnspython
        except ImportError:
            return {"note": "install dnspython for MX and DMARC records"}
        r = dns.resolver.Resolver()
        r.lifetime = self.timeout
        out: Dict[str, Any] = {}
        try:
            out["mx"] = sorted(str(x.exchange).rstrip(".") for x in r.resolve(self.reg, "MX"))
        except Exception:
            out["mx"] = []
        try:
            txt = [b"".join(x.strings).decode("utf-8", "replace") for x in r.resolve("_dmarc." + self.reg, "TXT")]
            rec = next((t for t in txt if t.lower().startswith("v=dmarc1")), "")
            pol = [kv.split("=", 1)[1] for kv in rec.replace(" ", "").split(";") if kv.startswith("p=")]
            out["dmarc_policy"] = pol[0].lower() if pol else ("none" if rec else None)
        except Exception:
            out["dmarc_policy"] = None
        return out

    def _rdap(self) -> Dict[str, Any]:
        try:
            import requests
            resp = requests.get(f"https://rdap.org/domain/{self.reg}", timeout=self.timeout,
                                headers={"Accept": "application/rdap+json", "User-Agent": "PhishGuard-AI"})
            if resp.status_code != 200:
                return {"source": "rdap", "error": f"RDAP HTTP {resp.status_code}"}
            data = resp.json()
        except Exception as e:
            return {"source": "rdap", "error": type(e).__name__}
        out: Dict[str, Any] = {"source": "rdap"}
        for ev in data.get("events", []) or []:
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                created = self._date(ev["eventDate"])
                if created:
                    out["created"] = created.date().isoformat()
                    out["age_days"] = (datetime.now(timezone.utc) - created).days
            if ev.get("eventAction") == "expiration" and ev.get("eventDate"):
                exp = self._date(ev["eventDate"])
                if exp:
                    out["expires"] = exp.date().isoformat()
        for ent in data.get("entities", []) or []:
            roles = ent.get("roles", []) or []
            vcard = (ent.get("vcardArray") or [None, []])[1] or []
            if "registrar" in roles:
                fn = next((v[3] for v in vcard if v and v[0] == "fn"), None)
                if fn:
                    out["registrar"] = fn
            if "registrant" in roles:
                adr = next((v for v in vcard if v and v[0] == "adr"), None)
                if adr and isinstance(adr[3], list) and adr[3] and adr[3][-1]:
                    out["country"] = adr[3][-1]
        return out

    @staticmethod
    def _date(s: str) -> Optional[datetime]:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    def _dnsbl(self) -> Dict[str, Any]:
        listed: List[str] = []
        checked: List[str] = []
        refused: List[str] = []
        for zone in ("dbl.spamhaus.org", "multi.surbl.org"):
            try:
                ip = socket.gethostbyname(f"{self.reg}.{zone}")
            except OSError:
                checked.append(zone)          # NXDOMAIN: not listed
                continue
            if zone.startswith("dbl"):
                if ip in _SPAMHAUS:
                    listed.append(_SPAMHAUS[ip]); checked.append(zone)
                else:
                    refused.append(zone)      # 127.255.255.x: query refused
            else:
                last = int(ip.rsplit(".", 1)[-1]) if ip.startswith("127.0.0.") else 0
                if last <= 1:
                    refused.append(zone)      # 127.0.0.1: query blocked
                else:
                    checked.append(zone)
                    listed += [name for bit, name in _SURBL_BITS.items() if last & bit] or ["SURBL"]
        note = ("refused by: " + ", ".join(refused) + " (public DNS resolvers are often blocked)"
                if refused else "")
        return {"listed": bool(listed), "lists": listed, "checked": checked, "note": note}

    def _ssl(self) -> Dict[str, Any]:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((self.domain, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain) as s:
                    cert = s.getpeercert()
        except ssl.SSLCertVerificationError as e:
            msg = getattr(e, "verify_message", "") or str(e)
            return {"valid": False, "error": f"certificate not trusted: {msg}",
                    "self_signed": "self signed" in msg.lower() or "self-signed" in msg.lower()}
        except (OSError, ssl.SSLError) as e:
            return {"valid": False, "error": f"no HTTPS on port 443 ({type(e).__name__})"}
        issuer = {k: v for part in cert.get("issuer", ()) for k, v in part}
        not_after = cert.get("notAfter")
        days = None
        if not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
        return {"valid": True, "issued_by": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
                "days_remaining": days, "self_signed": False}

    @staticmethod
    def _score(d: Dict[str, Any]):
        score, why = 0, []
        age = (d.get("whois") or {}).get("age_days")
        if age is not None and age < 30:
            score += 35; why.append(f"registered {age} days ago")
        elif age is not None and age < 90:
            score += 15; why.append(f"registered {age} days ago")
        if (d.get("blacklists") or {}).get("listed"):
            score += 50; why.append("on a blocklist: " + ", ".join(d["blacklists"]["lists"]))
        if d["lookalike"].get("detected"):
            score += 40; why.append(f"looks like {d['lookalike']['target_brand']}")
        tls = d.get("ssl") or {}
        if tls and not tls.get("valid") and "not trusted" in tls.get("error", ""):
            score += 15; why.append("untrusted TLS certificate")
        return min(100, score), why
