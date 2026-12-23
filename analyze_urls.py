#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
URL Lookalike/Phishing Detection System
- A trained model decides the verdict. The original rules explain it.
- Main CLI script: analyze_urls.py
- No external dependencies; standard library only.
- Generates an HTML report and prints a compact summary to the console.

Usage examples:
  python analyze_urls.py --url https://secure-update-login.example.com
  python analyze_urls.py --input data/urls_labeled.csv --out reports/report.html
  python analyze_urls.py --input sample_urls.txt --out reports/report.html --sample 200

Author: (you)
License: MIT
"""
from __future__ import annotations
import argparse, csv, json, os, re, sys
from collections import Counter
from dataclasses import dataclass, asdict
from html import escape
from typing import Dict, List, Tuple, Optional
from urllib.parse import urlsplit

import phishing_model

# -----------------------------
# Configurable lists
# -----------------------------

BRAND_KEYWORDS = [
    # core
    "google", "facebook", "apple", "microsoft", "paypal", "amazon",
    "bankofamerica", "chase", "wellsfargo", "netflix", "instagram",
    "linkedin", "github", "outlook", "office", "dropbox", "icloud",
    "coinbase", "binance", "x", "twitter", "whatsapp", "wechat",
    "tiktok", "roblox", "spotify", "steam", "trezor", "kucoin", "visa",
    "meta", "rbfcu"
]

PHISH_KEYWORDS = [
    "login", "signin", "verify", "update", "account", "secure",
    "confirm", "password", "reset", "invoice", "payment", "bank",
    "wallet", "gift", "bonus", "free", "auth", "portal", "sso",
    "support", "helpdesk", "wp-admin", "credential", "unlock",
    "reactivate", "re-activate", "region", "assistance", "service", "client", "notification", "giris"
]

SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "v.gd", "cl.ly", "s.id", "u.to", "rb.gy", "lnkd.in"
}

SUSPICIOUS_TLDS = {
    # baseline
    "icu", "top", "xyz", "gq", "tk", "cf", "ml", "work", "click", "link",
    "quest", "shop", "cam", "rest", "buzz", "country", "fit", "ga", "mom", "men",
    "cc", "vip", "life", "site", "cfd", "ink", "lol"
}

SUSPICIOUS_EXT = {".exe", ".scr", ".zip", ".rar", ".7z", ".bat", ".ps1", ".jar", ".apk"}

# Hosting/app platforms commonly abused (not malicious by themselves)
HOSTING_BASES = {
    "github.io", "pages.dev", "vercel.app", "web.app", "netlify.app", "r2.dev",
    "azurewebsites.net", "surge.sh", "godaddysites.com", "webflow.io", "blogspot.com"
}

# -----------------------------
# Helpers
# -----------------------------

@dataclass
class HeuristicResult:
    url: str
    score: int
    verdict: str
    reasons: List[str]
    features: Dict[str, object]

def _registrable_parts(host: str) -> Tuple[str, str]:
    if not host:
        return "", ""
    labels = host.split(".")
    if len(labels) >= 2:
        return labels[-2], labels[-1]
    return labels[0], ""

def _base_label(host: str) -> str:
    sld, _ = _registrable_parts(host)
    return sld

def _base_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host

def _tld_from_host(host: str) -> str:
    parts = host.split(".")
    return parts[-1] if len(parts) > 1 else ""

def _has_non_ascii(s: str) -> bool:
    try:
        s.encode("ascii")
        return False
    except UnicodeEncodeError:
        return True

def _is_ipv4(host: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host or ""))

def _is_ipv6(host: str) -> bool:
    return ":" in (host or "")

def _has_userinfo(netloc: str) -> bool:
    return "@" in (netloc or "")

def _digit_ratio(s: str) -> float:
    if not s: return 0.0
    d = sum(ch.isdigit() for ch in s)
    return d / max(1, len(s))

def _hyphen_ratio(s: str) -> float:
    if not s: return 0.0
    return s.count("-") / max(1, len(s))

def _best_similarity(a: str, b_list: List[str]) -> float:
    import difflib
    return max((difflib.SequenceMatcher(None, a, b).ratio() for b in b_list), default=0.0)

def _fuzzy_brand_in_text(text: str, brands: List[str], threshold: float = 0.88):
    import difflib, re
    tokens = re.split(r'[^a-z0-9]+', text.lower())
    tokens = [t for t in tokens if len(t) >= 5]
    best_name, best_ratio = None, 0.0
    for t in tokens:
        for b in brands:
            r = difflib.SequenceMatcher(None, t, b).ratio()
            if r > best_ratio:
                best_ratio, best_name = r, b
    return best_name if best_ratio >= threshold else None


# -----------------------------
# Core analysis
# -----------------------------

def analyze_with_rules(url: str) -> HeuristicResult:
    """The original rule-based check. It now supplies the reasons for each verdict."""
    url = url.strip()
    if not url:
        return HeuristicResult(url=url, score=0, verdict="Invalid", reasons=["Empty URL"], features={})

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlsplit(url)
    netloc = parsed.netloc.lower()
    host = netloc.split("@")[-1].split(":")[0]
    path_q = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    full = parsed.geturl()

    reasons: List[str] = []
    score = 0
    features: Dict[str, object] = {}

    # 1) IDN/Punycode
    puny = "xn--" in host
    non_ascii = _has_non_ascii(host) or _has_non_ascii(path_q)
    if puny or non_ascii:
        add = 30; score += add
        reasons.append(f"IDN/Punycode or non‑ASCII characters (+{add})")
    features["punycode"] = puny
    features["non_ascii"] = non_ascii

    # 2) userinfo@ trick
    if _has_userinfo(netloc):
        add = 25; score += add
        reasons.append(f"Contains userinfo before host '@' (+{add})")
        features["has_userinfo"] = True
    else:
        features["has_userinfo"] = False

    # 3) IP literal
    ip_lit = _is_ipv4(host) or _is_ipv6(host)
    if ip_lit:
        add = 25; score += add
        reasons.append(f"Host is an IP address (+{add})")
    features["ip_literal"] = ip_lit

    # 4) Unusual port
    port = parsed.port
    if port and port not in (80, 443):
        add = 15; score += add
        reasons.append(f"Unusual port :{port} (+{add})")
    features["port"] = port or ""

    # 5) Suspicious TLD
    tld = _tld_from_host(host)
    if tld in SUSPICIOUS_TLDS:
        add = 20; score += add
        reasons.append(f"Frequently abused TLD '.{tld}' (+{add})")
    features["tld"] = tld

    # 6) Subdomains (count)
    labels = host.split(".") if host else []
    subdomain_count = max(0, len(labels) - 2)
    if subdomain_count >= 3:
        add = 15; score += add
        reasons.append(f"Excessive subdomains ({subdomain_count}) (+{add})")
    features["subdomains"] = subdomain_count

    # 7) Shortener
    is_shortener = host in SHORTENERS
    if is_shortener:
        add = 20; score += add
        reasons.append(f"URL shortener domain '{host}' (+{add})")
    features["shortener"] = is_shortener

    # 8) Suspicious keywords (slightly higher weight)
    lower_full = (host + "/" + path_q).lower()
    found_keywords = [kw for kw in PHISH_KEYWORDS if kw in lower_full]
    if found_keywords:
        add = min(40, 10 * len(found_keywords))
        score += add
        reasons.append(f"Suspicious keywords: {', '.join(sorted(set(found_keywords)))} (+{add})")
    features["keywords"] = sorted(set(found_keywords))

    # 9) Length
    url_len = len(full)
    if url_len > 120:
        add = 15; score += add
        reasons.append(f"Very long URL ({url_len} chars) (+{add})")
    elif url_len > 75:
        add = 10; score += add
        reasons.append(f"Long URL ({url_len} chars) (+{add})")
    features["length"] = url_len

    # 10) Digit/hyphen ratios (base label)
    base = _base_label(host)
    d_ratio = _digit_ratio(base); h_ratio = _hyphen_ratio(base)
    if d_ratio > 0.3:
        add = 10; score += add
        reasons.append(f"Digit‑heavy brand label ({d_ratio:.0%}) (+{add})")
    if h_ratio > 0.3:
        add = 10; score += add
        reasons.append(f"Hyphen‑heavy brand label ({h_ratio:.0%}) (+{add})")
    features["digit_ratio_base"] = round(d_ratio, 3)
    features["hyphen_ratio_base"] = round(h_ratio, 3)

    # 11) File extension
    ext = ""
    m = re.search(r"\.([a-zA-Z0-9]{1,6})(?:$|\?|#)", (parsed.path or ""))
    if m:
        ext = "." + m.group(1).lower()
        if ext in SUSPICIOUS_EXT:
            add = 20; score += add
            reasons.append(f"Suspicious file extension '{ext}' (+{add})")
    features["file_ext"] = ext

    # 11b) Hosting provider baseline & combo boost
    base_domain = _base_domain(host)
    if base_domain in HOSTING_BASES or _base_label(host) == "blogspot":
        add = 10; score += add
        reasons.append(f"Hosted on common app platform '{base_domain}' (+{add})")
        if found_keywords:
            add2 = 15; score += add2
            reasons.append(f"Platform + lure keywords combo (+{add2})")

    # 11c) Brand mention appears outside registrable domain
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
    brand_hits = [b for b in BRAND_KEYWORDS if (b in subdomain.lower() or b in path_q.lower())]
    # 11c-2) Fuzzy brand in subdomain/path tokens (e.g., "instgaramn" ~ "instagram")
    fuzzy_hit = _fuzzy_brand_in_text(subdomain + " " + path_q, BRAND_KEYWORDS, threshold=0.88)
    if fuzzy_hit and _base_label(host) != fuzzy_hit:
        add = 20
        score += add
        reasons.append(f"Fuzzy brand lookalike in subdomain/path ('{fuzzy_hit}'≈) (+{add})")

    if brand_hits and _base_label(host) not in brand_hits:
        add = 20; score += add
        reasons.append(f"Brand mentioned outside base domain ({', '.join(sorted(set(brand_hits)))}) (+{add})")

    # 11d) Hyphen/noise-heavy subdomain (longest label)
    if subdomain:
        longest = max(subdomain.split("."), key=len)
        h_sub = _hyphen_ratio(longest)
        if h_sub > 0.4:
            add = 10; score += add
            reasons.append(f"Hyphen-heavy subdomain label ({h_sub:.0%}) (+{add})")

    # 12) Brand similarity (base label)
    best_sim = _best_similarity(base, BRAND_KEYWORDS)
    features["brand_similarity"] = round(best_sim, 3)
    if best_sim >= 0.88 and base not in BRAND_KEYWORDS:
        add = 25; score += add
        reasons.append(f"Looks like a known brand ('{base}'≈) (+{add})")

    # Final verdict
    score = max(0, min(100, score))
    verdict = "Legitimate"
    if score >= 60:
        verdict = "Malicious"
    elif score >= 30:
        verdict = "Suspicious"

    return HeuristicResult(url=url.strip(), score=score, verdict=verdict, reasons=reasons or ["No strong signals found"], features=features)

def analyze_single_url(url: str, rules_only: bool = False) -> HeuristicResult:
    try:
        result = analyze_with_rules(url)
    except ValueError:  # A malformed port or IPv6 address
        result = HeuristicResult(url=url.strip(), score=0, verdict="Legitimate", reasons=["The address is not formed correctly"], features={})
    if rules_only or result.verdict == "Invalid":
        return result

    chance = phishing_model.phishing_chance(url)
    flagged = chance >= phishing_model.flag_level()
    result.features["rule_score"] = result.score
    result.features["model_chance"] = round(chance, 3)
    result.score = round(chance * 100)
    result.verdict = "Malicious" if chance >= 0.8 else "Suspicious" if flagged else "Legitimate"
    if flagged:
        words = phishing_model.telling_text(url)
        if words:
            result.reasons = [r for r in result.reasons if r != "No strong signals found"]
            result.reasons.append("Wording often seen in phishing links: " + ", ".join(words))
    elif phishing_model.is_official(phishing_model.normalize(url)):
        result.reasons = ["Verified official site"]
    return result

# -----------------------------
# Reporting
# -----------------------------

def _inline_css() -> str:
    return """
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 24px; }
    h1 { margin-bottom: 0; }
    .muted { color: #666; }
    table { border-collapse: collapse; width: 100%; margin: 18px 0; }
    th, td { border: 1px solid #ddd; padding: 8px 10px; font-size: 14px; }
    th { background: #f7f7f7; text-align: left; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; }
    .malicious { background: #fee2e2; color: #991b1b; }
    .suspicious { background: #fff3cd; color: #92400e; }
    .legitimate { background: #dcfce7; color: #166534; }
    .bar { background: #e5e7eb; height: 16px; border-radius: 8px; overflow: hidden; }
    .bar > span { display: block; height: 100%; background: #3b82f6; }
    .small { font-size: 12px; }
    .reasons { color: #374151; }
    footer { margin-top: 32px; color: #6b7280; font-size: 12px; }
    code { background: #f3f4f6; padding: 1px 4px; border-radius: 4px; }
    """

def _pill(verdict: str) -> str:
    cls = "legitimate"
    if verdict.lower() == "suspicious": cls = "suspicious"
    if verdict.lower() == "malicious": cls = "malicious"
    return f'<span class="pill {cls}">{escape(verdict)}</span>'

def render_html(results: List[HeuristicResult], title: str, sources: Optional[List[Tuple[str, str]]] = None) -> str:
    total = len(results)
    counts = Counter(r.verdict for r in results)
    mal, sus, leg = counts.get("Malicious", 0), counts.get("Suspicious", 0), counts.get("Legitimate", 0)
    top = sorted(results, key=lambda r: r.score, reverse=True)[:15]

    def bar_html(p):
        return f'<div class="bar"><span style="width:{p:.1f}%"></span></div><div class="small">{p:.1f}%</div>'

    rows = []
    for r in top:
        reasons_html = "<ul class='small reasons'>" + "".join(f"<li>{escape(reason)}</li>" for reason in r.reasons) + "</ul>"
        rows.append("<tr>"
                    f"<td>{_pill(r.verdict)}</td>"
                    f"<td class='small'>{escape(r.url)}</td>"
                    f"<td>{r.score}</td>"
                    f"<td>{reasons_html}</td>"
                    "</tr>")

    sources_html = ""
    if sources:
        sources_html = "<p class='small'><strong>Data sources:</strong> " + " • ".join(
            f'<a href="{escape(u)}">{escape(name)}</a>' for name, u in sources
        ) + "</p>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{escape(title)}</title>
<style>{_inline_css()}</style>
</head>
<body>
  <h1>{escape(title)}</h1>
  <div class="muted">Heuristic URL Analysis Report (v2 rules)</div>
  {sources_html}
  <h2>Summary</h2>
  <table>
    <tr><th>Total URLs</th><th>Malicious</th><th>Suspicious</th><th>Legitimate</th></tr>
    <tr>
      <td>{total}</td>
      <td>{mal} ({(mal*100/total if total else 0):.1f}%)</td>
      <td>{sus} ({(sus*100/total if total else 0):.1f}%)</td>
      <td>{leg} ({(leg*100/total if total else 0):.1f}%)</td>
    </tr>
  </table>
  <h3>Class Distribution</h3>
  <table>
    <tr><th>Malicious</th><th>Suspicious</th><th>Legitimate</th></tr>
    <tr>
      <td>{bar_html(mal*100/total if total else 0)}</td>
      <td>{bar_html(sus*100/total if total else 0)}</td>
      <td>{bar_html(leg*100/total if total else 0)}</td>
    </tr>
  </table>
  <h2>Top 15 by Risk Score</h2>
  <table>
    <tr><th>Verdict</th><th>URL</th><th>Score</th><th>Reasons</th></tr>
    {"".join(rows)}
  </table>
  <footer>
    <p>Generated by <code>analyze_urls.py</code>. Heuristics are demonstrative; tune weights with your class.</p>
  </footer>
</body>
</html>"""
    return html

# -----------------------------
# IO & CLI
# -----------------------------

def _read_urls(input_path: str) -> List[str]:
    urls: List[str] = []
    if input_path.lower().endswith(".csv"):
        with open(input_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            if "url" not in (reader.fieldnames or []):
                raise SystemExit("CSV must contain a 'url' column")
            for row in reader:
                u = (row.get("url") or "").strip()
                if u: urls.append(u)
    else:
        with open(input_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    urls.append(line)
    return urls

def save_html_report(html: str, out_path: str) -> None:
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

def main():
    ap = argparse.ArgumentParser(description="URL Lookalike/Phishing Detector (v3)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--url", help="Analyze a single URL")
    g.add_argument("--input", help="Path to a file (TXT or CSV with 'url' column)")
    ap.add_argument("--out", default="reports/report.html", help="Path to output HTML report")
    ap.add_argument("--sample", type=int, default=None, help="Randomly sample N URLs (when using --input)")
    ap.add_argument("--json", default=None, help="Optional: path to save raw JSON results")

    ap.add_argument("--rules-only", action="store_true", help="Use only the original rules, without the trained model")

    args = ap.parse_args()

    if args.url:
        urls = [args.url]
    else:
        urls = _read_urls(args.input)
        if args.sample and args.sample < len(urls):
            import random; urls = random.sample(urls, args.sample)

    results = [analyze_single_url(u, args.rules_only) for u in urls]

    if args.json:
        with open(args.json, "w", encoding="utf-8") as jf:
            json.dump([asdict(r) for r in results], jf, indent=2, ensure_ascii=False)

    html = render_html(results, title="URL Heuristic Analysis", sources=None)
    save_html_report(html, args.out)

    counts = Counter(r.verdict for r in results)
    print(f"Analyzed {len(results)} URLs → Malicious={counts.get('Malicious',0)}, "
          f"Suspicious={counts.get('Suspicious',0)}, Legitimate={counts.get('Legitimate',0)}")
    print(f"Report: {args.out}")
    if args.json:
        print(f"JSON: {args.json}")

if __name__ == "__main__":
    main()
