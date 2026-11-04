<div align="center">

# 🛡️ PhishGuard AI

**Phishing detection for emails, URLs and domains, from the command line.**

[![CI](https://github.com/Omar-tamerr/phishguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Omar-tamerr/phishguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.9+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Tests](https://img.shields.io/badge/tests-32%20passing-brightgreen?style=flat-square)

</div>

Give PhishGuard a suspicious `.eml`, URL, domain or attachment, and it tells you **why** it's suspicious: failed SPF/DKIM/DMARC, a spoofed sender, a link that shows one domain but goes to another, a look-alike domain (`paypa1`, Cyrillic `а`), a brand hidden in a subdomain, a two-day-old registration, a blocklist hit, or an `invoice.pdf.html` attachment. Each check gives its reasons, and they combine into one risk score and a verdict with next steps.

Built for SOC analysts and blue teams triaging reported emails, and for red teams checking whether their phishing simulations would be caught.

---

## What it checks

| Area | Checks |
|---|---|
| 📧 **Email** (`.eml`) | SPF / DKIM / DMARC as recorded by the receiving server (`Authentication-Results`), DMARC policy · display name showing another address or brand · sender domain imitating a brand · Reply-To and Return-Path on other domains · links whose text shows one domain but go to another · risky attachments (scripts, executables, HTML, disk images, macro documents) and double extensions · pressure language |
| 🔗 **URL** | Look-alike domains: substituted characters (`paypa1`, `rnicrosoft`), IDN homographs (punycode), misspellings, brand plus extra words (`paypal-secure-login`) · brand in the subdomain (`paypal.com.secure-login.example`) · raw IP host · `@` in the address · URL shorteners (optionally unshortened) · risky TLDs · phishing keywords |
| 🌐 **Domain** | Domain age and registrar via RDAP (no API key) · Spamhaus DBL and SURBL blocklists over DNS · TLS certificate (trusted, issuer, days left, self-signed) · MX and DMARC records (with `dnspython`) · look-alike score |
| 🧪 **Threat intel** | VirusTotal (URLs, domains, IPs, files by hash or upload) · AbuseIPDB (IP abuse score, reports, Tor exit), with your own free API keys |
| 🤖 **AI-written text** | Statistical signals (perplexity, burstiness, formality, contraction ratio, typical LLM phrases). A **weak** signal: it only nudges the score |
| 🧠 **ML URL classifier** | Random Forest on 31 URL features, **trained on your own labeled data**, with held-out accuracy, precision, recall and F1 printed. Without a model, a transparent rule-based score is used |
| 📸 **Screenshot** (optional) | Opens the page in headless Chromium, saves a screenshot, and flags a page that names a brand and asks for a password on a domain that isn't the brand's |

**Offline mode** (`--offline`) runs every check that needs only the message or URL, with no DNS, no lookups and no API calls. That's useful on an isolated analysis machine.

---

## Example

```
$ phishguard --email suspicious.eml --offline

────────────────────────────────────── 📧 EMAIL ANALYSIS ───────────────────────────────────────
   From                     "service@paypal.com" <alerts@paypa1-secure.example>
   Reply-To                 help@account-recovery.test
   Subject                  Action required: your account will be suspended
   SPF                      ❌ FAIL
   DKIM                     ❌ MISSING
   DMARC                    ❌ FAIL (policy: reject)
   Reply-To Mismatch        ⚠️  DETECTED — Reply-To domain differs from sender
  🚨 SPOOFING: display name shows paypal.com but the mail comes from paypa1-secure.example
  🚨 SPOOFING: sender domain paypa1-secure.example imitates paypal (brand name plus extra words)
  📎 DANGEROUS ATTACHMENT: invoice.pdf.html (.html) — double extension
  🔗 LINK MISMATCH: shows www.paypal.com → goes to paypa1-secure.example

╭───────────────────────────────────── [ FINAL VERDICT ] ──────────────────────────────────────╮
│    🔴  RISK SCORE: 100 / 100                                                                 │
│    VERDICT: LIKELY PHISHING (HIGH CONFIDENCE)                                                │
│                                                                                              │
│    STRONGEST SIGNALS:                                                                        │
│      • email: SPF fail; DKIM missing; DMARC fail                                             │
│      • URL paypa1-secure.example: imitates paypal (brand name plus extra words); no HTTPS    │
│      • domain paypa1-secure.example: looks like paypal                                       │
```

*Real output on [`tests/fixtures/phish.eml`](tests/fixtures/phish.eml), a synthetic sample using reserved `.example` domains. The legitimate sample [`benign.eml`](tests/fixtures/benign.eml) scores 12/100, "likely legitimate".*

---

## Install

```bash
git clone https://github.com/Omar-tamerr/phishguard
cd phishguard
pip install -e .            # rich + requests only
```

Optional extras:

```bash
pip install -e ".[ml]"          # scikit-learn, for --train
pip install -e ".[dns]"         # dnspython, for MX and DMARC records
pip install -e ".[screenshot]"  # playwright, for --screenshot (then: playwright install chromium)
pip install -e ".[all]"
```

Python 3.9+ on Linux, macOS or Windows. `python -m phishguard` works too.

---

## Usage

```bash
# Email: all the checks above, plus every link and the sender's domain
phishguard --email suspicious.eml --report report.json

# URL / domain / attachment
phishguard --url "http://paypa1-secure.example/login"
phishguard --domain paypa1-secure.example
phishguard --file attachment.pdf --vt-key YOUR_VT_KEY

# No network at all (isolated analysis)
phishguard --email suspicious.eml --offline

# Unshorten short links (HEAD requests to the shortener)
phishguard --url https://bit.ly/xxxx --follow-redirects

# Save API keys once (~/.phishguard/config.json)
phishguard --config --vt-key YOUR_VT_KEY --abuse-key YOUR_ABUSEIPDB_KEY
```

Free keys: [VirusTotal](https://www.virustotal.com/gui/join-us) · [AbuseIPDB](https://www.abuseipdb.com/register).

`--report` writes everything as JSON, including `risk_score`, `verdict` and the `signals` behind them, so it can go into a SIEM or a ticket.

### Train the URL classifier on your data

```bash
phishguard --train --dataset urls.csv     # columns: url,label  (1 = phishing, 0 = legitimate)
```

Use phishing URLs from a feed (PhishTank, OpenPhish, URLhaus) and legitimate ones from a top-sites list (Tranco). 20% of the rows are held out, and the accuracy, precision, recall and F1 measured on them are printed. PhishGuard doesn't ship a pre-trained model or quote an accuracy it can't show you. The model is saved to `~/.phishguard/url_model.pkl` and used automatically from then on.

---

## How the score works

Each check returns a 0–100 score with its reasons. They're combined as independent evidence, `1 − Π(1 − s/100)`, so one strong signal (a spoofed sender with failed DMARC) is enough to score high, and weak ones (the AI-text style) only add a little. Averaging would let quiet checks dilute a decisive one.

| Score | Verdict |
|---|---|
| 75–100 | Likely phishing (high confidence) |
| 50–74 | Highly suspicious |
| 25–49 | Suspicious, review needed |
| 0–24 | Likely legitimate |

---

## Limits (read before trusting a verdict)

- **SPF/DKIM/DMARC come from the receiving server's headers.** PhishGuard doesn't re-verify signatures; that needs the sender's DNS at delivery time. Forwarded mail, or mail without an `Authentication-Results` header, shows as `unknown`.
- **Blocklists:** Spamhaus and SURBL often refuse queries from public DNS resolvers. A refusal is shown as "not checked", never as clean.
- **TLS inspection:** behind a corporate TLS-inspecting proxy, the certificate issuer shows as the proxy.
- **Look-alike detection** covers about 35 commonly impersonated brands (`phishguard/core/brands.py`). Add your own organization's domains there.
- **`--screenshot` and `--follow-redirects` contact the attacker's infrastructure.** Use them only from an isolated machine.
- The AI-text detector is a heuristic, not proof.

---

## Project layout

```
phishguard/
├── cli.py                     # command line
├── core/
│   ├── email_analyzer.py      # headers, auth results, spoofing, links, attachments
│   ├── url_analyzer.py        # URL structure and look-alike checks
│   ├── domain_reputation.py   # RDAP age, DNS, blocklists, TLS
│   ├── brands.py              # brand impersonation (homoglyphs, IDN, misspellings)
│   ├── virustotal.py          # VirusTotal API
│   ├── abuseipdb.py           # AbuseIPDB API
│   ├── ai_text_detector.py    # AI-written text signals
│   └── screenshot_analyzer.py # optional headless screenshot + brand check
├── ml/
│   ├── url_classifier.py      # features + model / rule-based fallback
│   └── train.py               # training with held-out metrics
└── utils/report.py            # terminal report, score, JSON export
tests/                         # 32 tests and sample .eml files, all offline
```

```bash
pip install -e ".[dev]" && pytest -q
```

---

## Legal

For **authorized security work, research and education**. Analyze only messages and infrastructure you're allowed to, and don't open suspicious links outside an isolated environment. The author accepts no liability for misuse.

## Author

**Omar Tamer** · [GitHub](https://github.com/Omar-tamerr) · [LinkedIn](https://www.linkedin.com/in/omar-tamer-ot/) · [Website](https://omar-tamerr.github.io/)

MIT License — see [LICENSE](LICENSE).
