#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
prepare_dataset.py
Download a simple, no‑auth dataset of phishing and legitimate URLs,
then build a small labeled CSV for testing the heuristics.

Sources (free):
- OpenPhish community feed (text): https://openphish.com/feed.txt
- Tranco top domains (CSV): https://tranco-list.eu/top-1m.csv.zip (see README for mirrors)

This script:
  1) Downloads OpenPhish feed (phishing URLs)
  2) Downloads Tranco top 1M list and converts top N domains into URLs (http://<domain>/)
  3) Writes data/urls_labeled.csv with columns: url,label (label in {phishing, benign})

No external Python dependencies required.
"""
import csv
import io
import os
import random
import ssl
import sys
import zipfile
from urllib.request import urlopen, Request

ssl._create_default_https_context = ssl._create_unverified_context

OPENPHISH_URL = "https://openphish.com/feed.txt"
TRANCO_ZIP = "https://tranco-list.eu/top-1m.csv.zip"

def _download_text(url: str) -> str:
    req = Request(url, headers={"User-Agent": "Mozilla/5.0 (dataset-builder)"})
    with urlopen(req, timeout=60) as resp:
        data = resp.read()
    return data.decode("utf-8", errors="ignore")

def _download_bytes(url: str) -> bytes:
    req = Request(url, headers={"User-Agent": "Mozilla/5.0 (dataset-builder)"})
    with urlopen(req, timeout=60) as resp:
        return resp.read()

def build_dataset(out_csv: str, phishing_n: int = 500, benign_n: int = 500) -> None:
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)

    # 1) Phishing URLs (OpenPhish community feed)
    print("Downloading OpenPhish community feed...")
    try:
        phish_text = _download_text(OPENPHISH_URL)
        phish_urls = [line.strip() for line in phish_text.splitlines() if line.strip() and not line.startswith("#")]
    except Exception as e:
        print("ERROR: could not download OpenPhish feed:", e)
        phish_urls = []

    if len(phish_urls) == 0:
        print("No phishing URLs fetched. Exiting.")
        sys.exit(1)

    if phishing_n and len(phish_urls) > phishing_n:
        random.seed(42)
        phish_urls = random.sample(phish_urls, phishing_n)

    # 2) Legitimate URLs (Tranco list → domains to http://domain/)
    print("Downloading Tranco top-1m list...")
    try:
        zbytes = _download_bytes(TRANCO_ZIP)
        with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
            # Tranco zip usually contains a single CSV top-1m.csv with columns: rank,domain
            names = zf.namelist()
            target = [n for n in names if n.endswith(".csv")]
            if not target:
                raise RuntimeError("No CSV found inside ZIP")
            with zf.open(target[0]) as f:
                text = f.read().decode("utf-8", errors="ignore").splitlines()
                # skip header if any; extract domains
                domains = []
                for line in text:
                    parts = line.split(",")
                    if len(parts) >= 2 and parts[0].isdigit():
                        domains.append(parts[1].strip())
    except Exception as e:
        print("ERROR: could not download Tranco list:", e)
        domains = []

    if len(domains) == 0:
        print("No domains fetched from Tranco. Exiting.")
        sys.exit(1)

    if benign_n and len(domains) > benign_n:
        random.seed(43)
        domains = random.sample(domains[:200000], benign_n)  # sample from top 200k

    benign_urls = [f"http://{d}/" for d in domains]

    # 3) Write labeled CSV
    rows = []
    for u in phish_urls:
        rows.append({"url": u, "label": "phishing"})
    for u in benign_urls:
        rows.append({"url": u, "label": "benign"})

    random.seed(99)
    random.shuffle(rows)

    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["url", "label"])
        w.writeheader()
        w.writerows(rows)

    print(f"Wrote {len(rows)} rows to {out_csv}")

if __name__ == "__main__":
    out = os.path.join("data", "urls_labeled.csv")
    build_dataset(out_csv=out, phishing_n=500, benign_n=500)
