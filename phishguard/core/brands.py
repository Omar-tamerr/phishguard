"""
PhishGuard AI — brand impersonation helpers shared by the URL, domain and
email checks.

A host impersonates a brand when its *registered* domain isn't one of the
brand's own, yet its name reads like the brand: the same word after undoing
look-alike characters (paypa1 → paypal, Cyrillic а → a), a near-miss spelling
(paypai, micros0ft), or the brand plus extra words (paypal-secure-login).
"""
from __future__ import annotations

from typing import Dict, List, Optional

# brand keyword -> the registered domains that genuinely belong to it
BRANDS: Dict[str, List[str]] = {
    "paypal": ["paypal.com", "paypal.me"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"],
    "office365": ["office.com", "microsoft.com", "office365.com"],
    "outlook": ["outlook.com", "live.com", "microsoft.com"],
    "onedrive": ["onedrive.com", "live.com", "microsoft.com"],
    "sharepoint": ["sharepoint.com", "microsoft.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "goo.gl"],
    "gmail": ["gmail.com", "google.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.eg", "amazonaws.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "linkedin": ["linkedin.com", "lnkd.in"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "adobe": ["adobe.com"],
    "github": ["github.com", "github.io"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citibank.com", "citi.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "usps": ["usps.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "spotify": ["spotify.com"],
    "yahoo": ["yahoo.com"],
    "ebay": ["ebay.com"],
    "telegram": ["telegram.org", "t.me"],
}

# Suffixes with two labels, so "evil.co.uk" registers as "evil.co.uk", not "co.uk".
_TWO_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz",
    "com.br", "com.eg", "com.sa", "com.tr", "co.jp", "co.in", "co.za", "com.mx",
    "com.cn", "com.hk", "com.sg", "co.kr", "com.ar", "com.pl", "co.il",
}

# Characters people use to look like letters.
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
                       "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l"})
_CYRILLIC = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
                           "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g",
                           "ӏ": "l", "һ": "h", "ν": "v", "ο": "o", "α": "a"})


def registered_domain(host: str) -> str:
    """'login.paypal.com.evil.io' -> 'evil.io' (approximate public-suffix rule)."""
    labels = [x for x in (host or "").lower().strip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def decode_idn(host: str) -> str:
    """Punycode labels (xn--...) back to Unicode; anything undecodable is kept."""
    out = []
    for label in (host or "").lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def normalize(label: str) -> str:
    """Undo look-alike characters: 'paypa1' -> 'paypal', 'mіcrosoft' (Cyrillic і) -> 'microsoft'."""
    s = (label or "").lower().translate(_CYRILLIC).translate(_LEET)
    return s.replace("rn", "m").replace("vv", "w")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return 1.0 - levenshtein(a, b) / max(len(a), len(b))


def is_official(host: str, brand: str) -> bool:
    reg = registered_domain(decode_idn(host))
    return any(reg == d or reg.endswith("." + d) for d in BRANDS.get(brand, []))


def impersonation(host: str) -> List[Dict]:
    """Brands this host's registered domain imitates, best match first.
    Each match: {brand, similarity (0-1), technique}."""
    host = (host or "").lower().strip(".")
    if not host:
        return []
    unicode_host = decode_idn(host)
    reg = registered_domain(unicode_host)
    name = reg.split(".")[0] if reg else ""
    punycode = any(lbl.startswith("xn--") for lbl in host.split("."))
    matches: Dict[str, Dict] = {}

    def add(brand: str, sim: float, technique: str):
        if is_official(host, brand):
            return
        cur = matches.get(brand)
        if cur is None or sim > cur["similarity"]:
            matches[brand] = {"brand": brand, "similarity": round(sim, 2), "technique": technique}

    norm = normalize(name)
    for brand in BRANDS:
        if name == brand:
            add(brand, 1.0, "brand name on an unrelated top-level domain")
        elif norm == brand:
            add(brand, 0.97, "IDN homograph (look-alike Unicode letters)" if punycode
                else "look-alike characters")
        elif len(brand) >= 5 and brand in norm.replace("-", ""):
            add(brand, 0.9, "brand name plus extra words")
        elif len(brand) >= 5 and abs(len(norm) - len(brand)) <= 2:
            d = levenshtein(norm, brand)
            if 0 < d <= (1 if len(brand) < 7 else 2):
                add(brand, similarity(norm, brand), "misspelling (edit distance %d)" % d)
    return sorted(matches.values(), key=lambda m: (-m["similarity"], m["brand"]))


def brand_in_subdomain(host: str) -> Optional[str]:
    """A brand named in the subdomain of a domain that isn't the brand's:
    'paypal.com.secure-login.io' -> 'paypal'."""
    unicode_host = decode_idn(host)
    reg = registered_domain(unicode_host)
    sub = unicode_host[: -len(reg)].strip(".") if reg and unicode_host.endswith(reg) else ""
    if not sub:
        return None
    words = {normalize(w) for part in sub.split(".") for w in part.split("-") if w}
    for brand in BRANDS:
        if brand in words and not is_official(host, brand):
            return brand
    return None
