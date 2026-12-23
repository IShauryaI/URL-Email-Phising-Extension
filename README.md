# 🛡️ URL & Email Phishing Detection Extension

<div align="center">

[![Python Version](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Code Style](https://img.shields.io/badge/code%20style-standard-brightgreen.svg)](https://standardjs.com)

**A phishing link detector that combines a trained model with clear, rule-based reasons**

[Features](#-features) • [Quick Start](#-quick-start) • [How It Works](#-how-it-works) • [Documentation](#-documentation) • [Performance](#-performance)

</div>

---

## 🎯 Overview

This project scores a link from 0 to 100 and explains why it looks risky. A trained model decides the verdict, and the original rules supply the reasons. The detector runs on the Python standard library alone. Links are only read as text and are never opened.

### Why This Approach?

| Challenge | Our Solution |
|-----------|--------------|
| **Blacklist Lag** | Zero-day URL detection through pattern analysis |
| **ML Opacity** | Every verdict comes with rule-based reasons and the words that raised the score |
| **Dependency Hell** | Pure Python 3.9+ standard library—no external packages |
| **Slow Analysis** | Sub-millisecond URL processing for real-time protection |
| **Complex Deployment** | 5-minute setup with single-script architecture |

---

## ✨ Features

### 🔍 **10 Detection Heuristics**

- **Typosquatting Detection**: String similarity analysis against known brand keywords (e.g., `paypai.com`)
- **Punycode/IDN Detection**: Identifies internationalized domain homograph attacks (`xn--` prefix)
- **Suspicious TLD Analysis**: Flags abuse-prone top-level domains (`.tk`, `.cf`, `.ga`)
- **Subdomain Anomalies**: Detects excessive subdomain nesting (`a.b.c.d.example.com`)
- **Social Engineering Keywords**: Identifies suspicious terms (`login`, `verify`, `secure`, `update`)
- **URL Shortener Recognition**: Flags obfuscated destinations (`bit.ly`, `tinyurl.com`)
- **IP Address Detection**: Identifies raw IP hosts instead of domain names
- **Userinfo Trick Detection**: Catches `@` symbol URL obfuscation (`http://user@evil.com`)
- **Port Anomaly Analysis**: Flags non-standard ports (not 80, 443, 8080, 8443)
- **Structural Analysis**: Length, digit ratio, and special character density checks

### 📊 **Risk Scoring System**

```
Legitimate:  Score < 45   (Low Risk)
Suspicious:  45 ≤ Score < 80   (Medium Risk)
Malicious:   Score ≥ 80   (High Risk)
```

The score is the model's estimate that a link is phishing. The points shown next to each reason come from the original rules. Run with `--rules-only` to use those rules alone.

### 🎨 **Multi-Format Reporting**

- **Console**: Real-time color-coded verdicts during analysis
- **HTML**: Interactive reports with sortable tables and visual charts
- **JSON**: Programmatic output for SIEM/API integration

---

## 🚀 Quick Start

### Prerequisites

- Python 3.9+ (no external dependencies required)

### Installation

```bash
# Clone the repository
git clone https://github.com/IShauryaI/URL-Email-Phising-Extension.git
cd URL-Email-Phising-Extension
```

### Usage

#### 1️⃣ **Build Dataset**

```bash
python prepare_dataset.py
```
Downloads OpenPhish phishing feed + Tranco top sites → creates `data/urls_labeled.csv` (~1,000 balanced URLs)

#### 2️⃣ **Analyze URLs**

**Single URL:**
```bash
python analyze_urls.py --url https://secure-update-login.example.com
```

**Batch Analysis:**
```bash
# From file
python analyze_urls.py --input sample_urls.txt --out reports/sample.html

# Full dataset with JSON export
python analyze_urls.py --input data/urls_labeled.csv \
                       --out reports/report.html \
                       --json reports/results.json
```

#### 3️⃣ **View Results**

Open `reports/report.html` in your browser to see:
- Visual verdict distribution charts
- Detailed per-URL risk breakdowns
- Sortable analysis tables with inline explanations

---

## 🔬 How It Works

### Architecture

```
┌─────────────────────────────────────────────────────┐
│                   INPUT LAYER                       │
│  Single URL  │  File (TXT/CSV)  │  Full Dataset     │
└───────────────────────┬─────────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────────┐
│               PROCESSING LAYER                      │
│                                                     │
│  ┌─────────────┐      ┌──────────────────────┐      │
│  │ URL Parser  │─────→│  Heuristic Engine    │      │
│  │ (Components)│      │  (10 Parallel Checks)│      │
│  └─────────────┘      └──────────┬───────────┘      │
│                                  │                  │
│                       ┌──────────▼──────────┐       │
│                       │ Risk Scoring (0-100)│       │
│                       └──────────┬──────────┘       │
└──────────────────────────────────┼──────────────────┘
                                   │
┌──────────────────────────────────▼─────────────────┐
│                  OUTPUT LAYER                      │
│  Console (Real-time) │ HTML (Visual) │ JSON (API)  │
└────────────────────────────────────────────────────┘
```

### Detection Examples

| URL | Risk Score | Verdict | Triggered Heuristics |
|-----|------------|---------|---------------------|
| `https://www.google.com` | 5 | ✅ **Legitimate** | Clean structure, known domain |
| `http://paypa1-secure.tk/login` | 55 | ⚠️ **Suspicious** | Brand similarity (`paypal`), TLD (`.tk`), Keywords (`login`, `secure`) |
| `http://user@xn--80ak6aa92e.com:8080` | 85 | 🚨 **Malicious** | Punycode (`xn--`), Userinfo trick (`@`), Unusual port (`:8080`) |

---

## 📂 Project Structure

```
URL-Email-Phising-Extension/
├── analyze_urls.py           # CLI, rules and reports
├── phishing_model.py         # Trained detector (standard library only)
├── train_model.py            # Trains the detector
├── evaluate_model.py         # Measures accuracy on unseen websites
├── link_data.py              # Loads and splits the public datasets
├── model/                    # Trained weights and test results
├── tests/                    # Automated tests
├── prepare_dataset.py        # Dataset builder (OpenPhish + Tranco)
├── sample_urls.txt           # Test URL collection
├── data/
│   └── urls_labeled.csv      # Generated balanced dataset
├── reports/
│   ├── report.html           # Visual analysis report
│   └── results.json          # Programmatic results
├── docs/
│   ├── methodology.md        # Detection approach details
│   ├── references.md         # Academic/industry resources
│   └── extension_guide.md    # How to add custom heuristics
└── README.md
```

---

## 📈 Performance Metrics

Measured on **109,377 links from websites the model never saw in training**. The split is by website, so it cannot pass by remembering a site. Full results are in `model/test_results.json`.

| Metric | Trained model | Original rules (20,000-link sample) |
|--------|--------|-------|
| **Accuracy** | **90.8%** | 55.0% |
| **Phishing caught** | 86.4% | 22.5% |
| **False alarms on safe links** | 3.8% | 5.1% |
| **Precision** | 96.6% | 84.5% |
| **Speed** | About 0.1 ms per link | |

| Part of the test set | Links | Accuracy |
|--------|--------|-------|
| Links with a path | 69,013 | 96.1% |
| Homepages only | 40,364 | 81.7% |
| Second public dataset (balanced) | 1,662 | 90.4% |
| This project's first dataset | 143 | 87.4% |

**Where it struggles:** a bare homepage gives very little text to judge. Many phishing entries in the public data are normal sites that were hacked, with the harmful path missing. It can also flag small or unknown homepages by mistake.

### How the model works

1. The link is cut into short pieces of text. Each piece has a learned weight.
2. A set of small decision trees combines that text score with 26 facts about the link, such as its length or whether it uses an IP address.
3. A short list of verified official sites prevents false alarms on real sign-in pages. Places where anyone can publish, such as Google Sites, are not trusted.

The model never sees `http`, `https`, or `www`, because in the public data those give away which dataset a link came from.

### Train and test it again

```bash
pip install -r requirements-train.txt
python train_model.py --data-dir datasets
python evaluate_model.py --data-dir datasets --split test
python -m unittest discover tests
```

---

## 📊 Dataset

### Sources

| Source | Type | Details |
|--------|------|---------|
| **OpenPhish** | Phishing URLs | Community feed updated every 12h ([feed.txt](https://openphish.com/feed.txt)) |
| **Tranco** | Legitimate Sites | Research-oriented top sites list ([tranco-list.eu](https://tranco-list.eu)) |
| **[ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset)** | Both | About 800,000 links, Apache 2.0 |
| **[pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url)** | Both | 11,430 links, CC BY 4.0 |

### Statistics

- **Training links**: 446,488, including 70,000 homepages of safe sites
- **Practice links**, used to choose settings: 54,656
- **Test links**, used once at the end: 109,377
- `data/urls_labeled.csv` holds the project's first 800 links. Its safe links are all bare homepages, so it is too easy to use alone as a test.

---

## 🛠️ Extensibility Guide

### Adding Custom Heuristics

1. **Define Check Function** in `analyze_urls.py`:
```python
def check_custom_pattern(parsed_url):
    """Your custom detection logic."""
    score = 0
    reasons = []

    if your_condition:
        score += 20
        reasons.append("Custom pattern detected")

    return score, reasons
```

2. **Register in Heuristic Engine**:
```python
def analyze_url(url):
    # ... existing checks ...
    custom_score, custom_reasons = check_custom_pattern(parsed)
    total_score += custom_score
    all_reasons.extend(custom_reasons)
```

3. **Test & Tune** risk weight based on validation results

### Enhancement Ideas

- **PSL Integration**: Add `tldextract` for Public Suffix List awareness
- **Certificate Analysis**: Query CT logs for SSL cert age
- **WHOIS Lookup**: Check domain registration date
- **Content Inspection**: Analyze fetched webpage HTML
- **Path Entropy**: Detect random character patterns

---

## 🎓 Use Cases

### Security Teams
- **Fast Triage**: Sub-millisecond URL classification
- **Explainable Decisions**: Clear reasoning for incident reports
- **Audit Compliance**: Transparent, documentable detection logic

### Educational Institutions
- **Cybersecurity Courses**: Teach phishing tactics through code
- **Research Projects**: Extensible framework for heuristic experimentation
- **Student Labs**: No-dependency setup for teaching environments

### Enterprise Integration
- **SIEM Platforms**: JSON output for automated ingestion
- **Email Gateways**: Scan links in incoming messages
- **Browser Extensions**: Real-time URL verification (future roadmap)

---

## ⚠️ Limitations & Disclaimer

- **Not PSL-Aware**: Basic domain parsing may mishandle complex TLDs
- **Not Perfect**: Misses about 14% of phishing links in testing; intended as one layer of defense
- **No Reputation Checks**: Doesn't query external threat intelligence APIs
- **Feed Quality**: OpenPhish may occasionally include false positives

> **⚠️ Important**: This tool provides *indicators*, not proof. Use alongside threat intelligence feeds, sandboxing, and user training as part of a **defense-in-depth** strategy.

---

## 🗺️ Roadmap

### Phase 1: Enhanced Detection (Q1 2026)
- [ ] Certificate Transparency log integration
- [ ] Domain registration age checks (WHOIS)
- [ ] URL path entropy analysis

### Phase 2: Integration & Deployment (Q2 2026)
- [ ] Browser extension (Chrome/Firefox)
- [ ] RESTful API server
- [ ] Docker containerization

### Phase 3: Advanced Features (Q3 2026)
- [ ] Content-based analysis (HTML inspection)
- [ ] VirusTotal API integration
- [ ] Threat intelligence feed aggregation

---

## 📚 References

### Data Sources
- [OpenPhish Community Feed](https://openphish.com/feed.txt) - Real-time phishing URL database
- [Tranco Top Sites](https://tranco-list.eu) - Stable, research-oriented website rankings

### Security Resources
- [Spamhaus TLD Reputation](https://www.spamhaus.org/) - Abuse-prone domain statistics
- [ICANN DAAR](https://www.icann.org/resources/pages/daar) - Domain Abuse Activity Reporting
- [Unicode Homograph Attacks](https://en.wikipedia.org/wiki/IDN_homograph_attack) - IDN security research

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-heuristic`)
3. Commit changes (`git commit -m 'Add URL entropy analysis'`)
4. Push to branch (`git push origin feature/amazing-heuristic`)
5. Open a Pull Request

---

## 📧 Contact & Support

- **GitHub Issues**: [Report bugs or request features](https://github.com/IShauryaI/URL-Email-Phising-Extension/issues)
- **Documentation**: See `/docs` folder for detailed guides
- **Demo**: Check `/reports/sample.html` for live analysis examples

---

<div align="center">

**Built with 🛡️ by Group-4 | University of Windsor**

*A phishing detector that shows its reasons*

</div>
