#!/usr/bin/env python3
"""Measure the shipped detector on websites it has never seen.

    python evaluate_model.py --data-dir datasets --split test
"""
from __future__ import annotations

import argparse
import json
import time
from multiprocessing import Pool
from pathlib import Path

from link_data import load
from phishing_model import MODEL_DIR, flag_level, phishing_chance, split_link


def summary(rows):
    phish, safe = rows[rows.phish == 1], rows[rows.phish == 0]
    out = {"links": len(rows), "accuracy": round((rows.flagged == (rows.phish == 1)).mean() * 100, 1)}
    if len(phish):
        out["phishing_caught"] = round(phish.flagged.mean() * 100, 1)
    if len(safe):
        out["false_alarms"] = round(safe.flagged.mean() * 100, 1)
    if len(phish) and len(safe) and rows.flagged.any():
        out["precision"] = round((rows[rows.flagged].phish == 1).mean() * 100, 1)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("datasets"))
    parser.add_argument("--split", choices=["practice", "test"], default="practice")
    args = parser.parse_args()
    data = load(args.data_dir)
    rows = data[data.split == args.split].copy()
    with Pool(4) as pool:
        rows["chance"] = pool.map(phishing_chance, rows.link.tolist(), chunksize=500)
    rows["flagged"] = rows.chance >= flag_level()
    homepage = rows.link.map(lambda x: split_link(x)[2] in ("", "/"))
    timed = rows.link.sample(min(2000, len(rows)), random_state=0).tolist()
    start = time.perf_counter()
    for link in timed:
        phishing_chance(link)
    result = {"split": args.split, "all": summary(rows)}
    result.update({f"source_{name}": summary(group) for name, group in rows.groupby("source")})
    result["links_with_a_path"] = summary(rows[~homepage])
    result["homepages_only"] = summary(rows[homepage])
    result["milliseconds_per_link"] = round((time.perf_counter() - start) / len(timed) * 1000, 2)
    print(json.dumps(result, indent=2))
    if args.split == "test":
        (MODEL_DIR / "test_results.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
