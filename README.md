# URL Lookalike / Phishing Detection (Heuristic)

**Goal**: A simple, transparent cybersecurity tool that flags suspicious and lookalike URLs using rule‑based heuristics (no machine learning).  
**Why**: Peers can understand *why* a URL was flagged, replicate results, and extend rules easily.

> **Keeping it simple**: single Python script, no external dependencies, small dataset, clear HTML report.

---

## Overview

- `analyze_urls.py` – main CLI script with modular heuristic checks
- Heuristics implemented:
  - Typosquatting / brand similarity (string similarity vs. small brand list)
  - Punycode/Unicode detection (IDN homographs, `xn--`)
  - Suspicious TLDs (curated starter list)
  - Excessive subdomains
  - Suspicious keywords in URL (e.g., `login`, `verify`, `update`)
  - Shortener domains
  - IP‑literal hosts and `userinfo@` trick
  - Unusual ports and risky file extensions
  - URL length, digit/hyphen ratios
- Scoring → **Legitimate / Suspicious / Malicious**
- `prepare_dataset.py` – fetch a tiny dataset (OpenPhish + Tranco) and write `data/urls_labeled.csv`
- HTML report with tables and bar visualizations (vanilla CSS)
- `docs/` – method, references, and how to extend

---

## Quickstart

**Prereqs**: Python 3.9+ (no pip installs required).

```bash
# 1) Build a small test dataset
python prepare_dataset.py
# -> outputs data/urls_labeled.csv with ~1,000 rows

# 2) Analyze either a single URL or a file
python analyze_urls.py --url https://secure-update-login.example.com

# or analyze the dataset you built and write an HTML report
python analyze_urls.py --input data/urls_labeled.csv --out reports/report.html --json reports/results.json
```

Open the report at `reports/report.html` in your browser.

> Tip: Try `python analyze_urls.py --input sample_urls.txt --out reports/sample.html`

---

## How it works (high level)

Each URL is parsed and run through independent **signals**. Signals contribute to a **risk score** (0–100) with human‑readable reasons.  
We intentionally keep weights simple and editable; see `analyze_urls.py` for inline comments.

**Verdicts**
- **Legitimate**: score < 40
- **Suspicious**: 40 ≤ score < 70
- **Malicious**: score ≥ 70

> /!\ Heuristics are indicators, not proof. Please consider using alongside threat intel feeds and sandboxing.

---

## Data

To keep everything low‑friction:

- **Phishing**: OpenPhish **community** feed (plain text, free, updated ~12h)  
  Source & details: OpenPhish feed page; default endpoint is `https://openphish.com/feed.txt`.
- **Legitimate**: Tranco **Top Sites** list (CSV in zip). We convert top domains to `http://domain/` for testing.

`prepare_dataset.py` downloads both and writes a small balanced CSV for you.

See **References** for source links.

---

## Project structure

```
phish-heuristics/
├─ analyze_urls.py         # main CLI + report generator
├─ prepare_dataset.py      # downloads OpenPhish + Tranco; writes data/urls_labeled.csv
├─ sample_urls.txt         # tiny mixed sample to sanity-check
├─ data/                   # datasets
└─ reports/                # HTML + JSON outputs
```

---

## Extending the heuristics

- **Registrable domain parsing**: swap the simple `_registrable_parts()` with `tldextract` for PSL‑aware parsing.
- **Brand list**: add your own brands or your university/org domains to `BRAND_KEYWORDS`.
- **Suspicious TLDs**: refresh from Spamhaus/ICANN DAAR reports (see below).
- **Extra signals**: certificate age via CT logs, WHOIS dates, URL path entropy, mixed scripts check, etc.

---

## Limitations

- No Public Suffix List (PSL) awareness.
- Heuristics can both miss clever phish and flag edgy-but-legit URLs.
- Domain popularity/reputation is **not** consulted (no API calls).
- Some feeds (OpenPhish) include non‑phishing infra from time to time; we use a small sample for demonstration.

---

## References & suggested reading

- **OpenPhish (community)**: free text feed, default URL `https://openphish.com/feed.txt` (see vendor docs)  
  Docs confirm community text feed and default endpoint.  
- **Tranco Top Sites**: research‑oriented top list; direct downloadable CSV zip mirror noted here.  
- **Abuse‑prone TLDs**: Spamhaus live reputation stats; ICANN DAAR context.  
- **Homograph/Punycode** background: Wikipedia; vendor explainers and blogs.
