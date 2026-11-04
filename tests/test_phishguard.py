"""PhishGuard AI tests. Everything runs offline."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from phishguard.core.brands import brand_in_subdomain, impersonation, registered_domain
from phishguard.core.domain_reputation import DomainReputation
from phishguard.core.email_analyzer import EmailAnalyzer
from phishguard.core.url_analyzer import URLAnalyzer
from phishguard.utils.report import ReportGenerator

FIX = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]


# ── brand impersonation ──────────────────────────────────────────────────────
@pytest.mark.parametrize("host,brand,technique", [
    ("paypa1.example", "paypal", "look-alike characters"),
    ("rnicrosoft.example", "microsoft", "look-alike characters"),
    ("paypal-secure-login.example", "paypal", "brand name plus extra words"),
    ("micorsoft.example", "microsoft", "misspelling"),
    ("netflix.example", "netflix", "brand name on an unrelated top-level domain"),
])
def test_impersonation_techniques(host, brand, technique):
    m = impersonation(host)
    assert m and m[0]["brand"] == brand and m[0]["technique"].startswith(technique)


def test_idn_homograph_with_cyrillic_letter():
    host = "pаypal.com".encode("idna").decode()          # Cyrillic 'а' → xn--...
    assert host.startswith("xn--")
    m = impersonation(host)
    assert m[0]["brand"] == "paypal" and "homograph" in m[0]["technique"]


@pytest.mark.parametrize("host", ["www.paypal.com", "login.microsoftonline.com", "github.com",
                                  "accounts.google.com", "mail.example.org"])
def test_official_and_unrelated_domains_are_not_flagged(host):
    assert impersonation(host) == []


def test_registered_domain_and_subdomain_brand():
    assert registered_domain("a.b.shop.co.uk") == "shop.co.uk"
    assert registered_domain("login.paypal.com.evil.example") == "evil.example"
    assert brand_in_subdomain("paypal.com.secure-login.example") == "paypal"
    assert brand_in_subdomain("www.paypal.com") is None


# ── URL analysis ─────────────────────────────────────────────────────────────
def test_url_with_ip_host_and_keywords():
    u = URLAnalyzer("http://192.0.2.10/secure/login.php").analyze()
    assert u["ip_in_url"] and not u["is_https"]
    assert {"secure", "login"} <= set(u["suspicious_keywords"])
    assert u["risk_score"] >= 40


def test_shortener_is_flagged_but_not_followed_by_default():
    u = URLAnalyzer("https://bit.ly/3abcXYZ").analyze()
    assert u["is_url_shortener"] == {"detected": True, "service": "bit.ly"}
    assert u["redirect_chain"] == []


def test_brand_in_subdomain_scores_high():
    u = URLAnalyzer("https://paypal.com.secure-login.example/verify").analyze()
    assert u["subdomain_abuse"]["detected"] and u["subdomain_abuse"]["brand"] == "paypal"
    assert u["risk_score"] >= 50


def test_clean_url_scores_low():
    u = URLAnalyzer("https://github.com/Omar-tamerr").analyze()
    assert not u["typosquatting"]["detected"] and not u["subdomain_abuse"]["detected"]
    assert u["risk_score"] < 15


# ── email analysis ───────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def phish():
    return EmailAnalyzer(str(FIX / "phish.eml")).analyze()


def test_auth_results_are_read_from_the_receiving_server(phish):
    assert phish["spf"]["result"] == "fail"
    assert phish["dkim"]["result"] == "missing"            # dkim=none
    assert phish["dmarc"] == {"result": "fail", "policy": "reject", "source": "Authentication-Results"}


def test_spoofing_reply_to_and_link_mismatch(phish):
    assert phish["sender_domain"] == "paypa1-secure.example"
    assert phish["reply_to_mismatch"] is True
    assert phish["spoofing"]["detected"]
    assert any("display name shows paypal.com" in i for i in phish["spoofing"]["indicators"])
    assert any("imitates paypal" in i for i in phish["spoofing"]["indicators"])
    assert phish["link_mismatches"][0]["shown"] == "www.paypal.com"
    assert phish["link_mismatches"][0]["actual"] == "paypa1-secure.example"


def test_urls_attachments_and_pressure_language(phish):
    assert "http://paypa1-secure.example/login/verify?id=8812" in phish["urls"]
    att = phish["attachments"][0]
    assert att["filename"] == "invoice.pdf.html" and att["dangerous"] and att["double_extension"]
    assert len(att["sha256"]) == 64
    assert {"suspended", "within 24 hours", "verify your account"} <= set(phish["urgency_keywords"])
    assert phish["risk_indicators"]["score"] >= 80
    assert "unusual activity" in phish["body"]


def test_legitimate_email_is_clean():
    e = EmailAnalyzer(str(FIX / "benign.eml")).analyze()
    assert (e["spf"]["result"], e["dkim"]["result"], e["dmarc"]["result"]) == ("pass", "pass", "pass")
    assert not e["spoofing"]["detected"] and not e["reply_to_mismatch"]
    assert not e["link_mismatches"] and not e["attachments"]
    assert e["risk_indicators"]["score"] == 0


def test_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        EmailAnalyzer(str(FIX / "nope.eml")).analyze()


# ── domain reputation (offline) ──────────────────────────────────────────────
def test_domain_offline_still_flags_lookalikes():
    d = DomainReputation("https://paypa1-secure.example/login", offline=True).analyze()
    assert d["domain"] == "paypa1-secure.example" and d["offline"] is True
    assert d["lookalike"]["detected"] and d["lookalike"]["target_brand"] == "paypal"
    assert d["ip"] is None and d["ssl"] == {} and d["blacklists"]["listed"] is False
    assert d["risk_score"] >= 40


# ── overall verdict ──────────────────────────────────────────────────────────
def _results(email_file):
    e = EmailAnalyzer(str(FIX / email_file)).analyze()
    return {"scan_date": "2026-11-04T00:00:00", "email": e,
            "urls": [URLAnalyzer(u).analyze() for u in e["urls"]],
            "domain": DomainReputation(e["sender_domain"], offline=True).analyze(),
            "virustotal": {}, "abuseipdb": {}, "ai_detection": {}, "ml_classifier": {}}


def test_strong_evidence_is_not_averaged_away():
    r = ReportGenerator(_results("phish.eml"))
    assert r.overall_score >= 90 and r.results["verdict"].startswith("LIKELY PHISHING")
    assert r.results["signals"][0]["score"] >= 80


def test_legitimate_email_verdict():
    r = ReportGenerator(_results("benign.eml"))
    assert r.overall_score < 25 and r.results["verdict"] == "LIKELY LEGITIMATE"


def test_report_prints_and_exports(tmp_path, capsys):
    r = ReportGenerator(_results("phish.eml"))
    r.print_rich_report()
    out = tmp_path / "r.json"
    r.export_json(str(out))
    data = json.loads(out.read_text())
    assert data["risk_score"] == r.overall_score and data["email"]["spf"]["result"] == "fail"


# ── ML classifier ────────────────────────────────────────────────────────────
def test_rule_based_classifier_without_a_model(monkeypatch, tmp_path):
    import phishguard.ml.url_classifier as uc
    monkeypatch.setattr(uc, "MODEL_PATH", tmp_path / "none.pkl")
    res = uc.URLClassifier().classify("http://192.0.2.10/secure/login/verify/account/update")
    assert res["method"] == "rule_based" and res["verdict"] in ("MALICIOUS", "SUSPICIOUS")


def test_training_reports_held_out_metrics(tmp_path, monkeypatch):
    pytest.importorskip("sklearn")
    import random
    from phishguard.ml import train as t
    import phishguard.ml.url_classifier as uc
    rows = ["url,label"]
    rng = random.Random(1)
    for i in range(60):
        rows.append(f"https://www.site{i}.example/about,0")
        rows.append(f"http://192.0.2.{i % 250}/secure-login/verify/{rng.randint(1000, 9999)}.php?acct=x,1")
    csv = tmp_path / "urls.csv"
    csv.write_text("\n".join(rows))
    model = tmp_path / "model.pkl"
    m = t.train_model(str(csv), out_path=model)
    assert m["rows"] == 120 and m["test_rows"] == 24 and 0 <= m["f1"] <= 1
    monkeypatch.setattr(uc, "MODEL_PATH", model)
    assert uc.URLClassifier().classify("http://192.0.2.7/secure-login/verify/1234.php?acct=x")["method"] == "ml_model"


def test_training_without_a_dataset_explains_what_to_do(tmp_path):
    from phishguard.ml.train import train_model
    with pytest.raises(FileNotFoundError, match="url,label"):
        train_model(str(tmp_path / "missing.csv"))


# ── CLI end to end ───────────────────────────────────────────────────────────
def _cli(*args):
    env = dict(os.environ, PHISHGUARD_FAST="1", PHISHGUARD_HOME=str(ROOT / ".pytest_cache" / "pg"),
               PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, "-m", "phishguard", *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, encoding="utf-8", timeout=120)


def test_cli_email_scan_offline_writes_a_report(tmp_path):
    out = tmp_path / "report.json"
    r = _cli("--email", str(FIX / "phish.eml"), "--offline", "--report", str(out))
    assert r.returncode == 0, r.stdout[-1500:] + r.stderr[-1500:]
    data = json.loads(out.read_text())
    assert data["offline"] is True and data["risk_score"] >= 90
    assert data["email"]["link_mismatches"] and data["urls"]


def test_cli_url_scan_offline():
    r = _cli("--url", "https://paypal.com.secure-login.example/verify", "--offline")
    assert r.returncode == 0 and "Subdomain Abuse" in r.stdout


def test_cli_without_target_fails_cleanly():
    r = _cli()
    assert r.returncode == 1 and "specify a scan target" in r.stdout


def test_rdap_response_gives_age_and_registrar(monkeypatch):
    import datetime as dt
    created = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sample = {
        "objectClassName": "domain", "ldhName": "PAYPA1-SECURE.EXAMPLE",
        "events": [{"eventAction": "registration", "eventDate": created},
                   {"eventAction": "expiration", "eventDate": "2027-11-01T00:00:00Z"}],
        "entities": [{"roles": ["registrar"],
                      "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                               ["fn", {}, "text", "Example Registrar, Inc."]]]}],
    }

    class Resp:
        status_code = 200
        def json(self):
            return sample

    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: Resp())
    w = DomainReputation("paypa1-secure.example", offline=False)._rdap()
    assert w["registrar"] == "Example Registrar, Inc."
    assert w["age_days"] in (2, 3) and w["expires"] == "2027-11-01"
    d = {"whois": w, "blacklists": {}, "lookalike": {"detected": False}, "ssl": {}}
    score, why = DomainReputation._score(d)
    assert score >= 35 and "registered" in why[0]
