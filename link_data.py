#!/usr/bin/env python3
"""Load the public datasets and split them so that no website is in two splits."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.request import Request, urlopen
from zlib import crc32

import pandas as pd

from phishing_model import normalize, split_link

HUB = "https://huggingface.co/datasets"
FILES = {
    "big_urls.json": f"{HUB}/ealvaradob/phishing-dataset/resolve/main/urls.json",
    "small_train.parquet": f"{HUB}/pirocheto/phishing-url/resolve/main/data/train.parquet",
    "small_test.parquet": f"{HUB}/pirocheto/phishing-url/resolve/main/data/test.parquet",
}
SECOND_LEVEL = {"co", "com", "ac", "gov", "org", "net", "edu", "gob", "go", "or", "ne", "in", "nom", "ltd", "gen", "mil"}
MAX_PER_SITE = 25


def download(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, address in FILES.items():
        target = folder / name
        if target.exists():
            continue
        print("Downloading", name)
        with urlopen(Request(address, headers={"User-Agent": "dataset-builder"}), timeout=120) as response:
            target.write_bytes(response.read())


def website(host: str) -> str:
    if re.fullmatch(r"[\d.]+", host):
        return host
    labels = host.split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


def split_name(site: str) -> str:
    bucket = crc32(("split1:" + site).encode()) % 100
    return "train" if bucket < 70 else "practice" if bucket < 80 else "test"


def load(folder: Path) -> pd.DataFrame:
    big = pd.DataFrame(json.loads((folder / "big_urls.json").read_text())).rename(columns={"text": "url", "label": "phish"}).assign(source="big")
    frames = [big]
    for name in ("small_train.parquet", "small_test.parquet"):
        part = pd.read_parquet(folder / name, columns=["url", "status"])
        frames.append(pd.DataFrame({"url": part.url, "phish": (part.status == "phishing").astype(int), "source": "small"}))
    original = pd.read_csv(Path(__file__).resolve().parent / "data" / "urls_labeled.csv")
    frames.append(pd.DataFrame({"url": original.url, "phish": (original.label == "phishing").astype(int), "source": "original"}))
    feed = folder / "openphish_feed.txt"
    if feed.exists():
        frames.append(pd.DataFrame({"url": [x.strip() for x in feed.read_text().splitlines() if x.strip()], "phish": 1, "source": "feed"}))

    data = pd.concat(frames, ignore_index=True)
    data["link"] = data.url.map(normalize)
    data["key"] = data.link.str.lower().str.rstrip("/")
    data["host"] = data.link.map(lambda x: split_link(x)[1])
    data = data[data.host.str.contains(r"^[^\s]+\.[^\s]+$") & (data.link.str.len() <= 2000)]
    data = data[data.groupby("key").phish.transform("nunique") == 1]
    order = {"feed": 0, "original": 1, "small": 2, "big": 3}
    data = data.assign(rank=data.source.map(order)).sort_values("rank", kind="stable").drop_duplicates("key")
    data["site"] = data.host.map(website)
    data["split"] = data.site.map(split_name)
    # Limit each website so that one busy site cannot decide the score.
    data = data.sample(frac=1, random_state=7)
    data = data[data.groupby(["site", "phish"]).cumcount() < MAX_PER_SITE]
    return data[["link", "host", "site", "phish", "source", "split"]].reset_index(drop=True)
