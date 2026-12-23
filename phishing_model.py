#!/usr/bin/env python3
"""Trained phishing link detector. Runs on the Python standard library only.

It works in two stages:
  1. The link is cut into short pieces of text. Each piece has a learned weight,
     and the weights add up to a text score.
  2. A set of small decision trees combines the text score with 26 facts about
     the link, such as its length or whether it uses an IP address.

The detector never sees http, https or www, because those give away which
dataset a link came from. Links are only read as text and are never opened.
"""
from __future__ import annotations

import json
import math
import re
from array import array
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Tuple
from zlib import crc32

MODEL_DIR = Path(__file__).resolve().parent / "model"
SIZE = 1 << 18
MASK = SIZE - 1
MAX_PATH = 200

RISKY_ENDINGS = set("icu top xyz gq tk cf ml work click link quest shop cam rest buzz country fit ga mom men cc vip life site cfd ink lol".split())
SHORTENERS = set("bit.ly t.co tinyurl.com goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly v.gd cl.ly s.id u.to rb.gy lnkd.in".split())
APP_HOSTS = set("github.io pages.dev vercel.app web.app netlify.app r2.dev azurewebsites.net surge.sh godaddysites.com webflow.io blogspot.com".split())
LURE_WORDS = "login signin verify update account secure confirm password reset invoice payment bank wallet gift bonus free auth portal sso support helpdesk wp-admin credential unlock webmail".split()
BRANDS = "google facebook apple microsoft paypal amazon bankofamerica chase wellsfargo netflix instagram linkedin github outlook office dropbox icloud coinbase binance twitter whatsapp roblox spotify steam trezor visa".split()

# Official sites whose own pages often use words like "login" and "account".
OFFICIAL_SITES = set("""google.com youtube.com github.com microsoft.com microsoftonline.com live.com office.com apple.com icloud.com
paypal.com amazon.com amazon.ca amazon.co.uk netflix.com instagram.com facebook.com linkedin.com twitter.com x.com whatsapp.com
spotify.com roblox.com steampowered.com coinbase.com binance.com visa.com chase.com wellsfargo.com bankofamerica.com
rbcroyalbank.com td.com scotiabank.com bmo.com cibc.com canada.ca wikipedia.org openai.com""".split())
# Parts of those sites where anyone can publish, so the name alone proves nothing.
OPEN_HOSTS = {"docs.google.com", "sites.google.com", "drive.google.com", "forms.office.com", "script.google.com", "gist.github.com"}


def normalize(url: str) -> str:
    """Remove the scheme and www so the detector judges only the address itself."""
    text = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", str(url).strip().strip("'\""))
    return re.sub(r"^www\.", "", text, flags=re.I)


def split_link(link: str) -> Tuple[str, str, str]:
    """Return (network part, host, everything after the host)."""
    match = re.match(r"([^/?#]*)(.*)", link, flags=re.S)
    network, rest = match.group(1), match.group(2)
    return network, network.split("@")[-1].split(":")[0].lower().strip("."), rest


def text_pieces(link: str) -> Dict[int, str]:
    """Map each piece's slot number to a readable version of that piece."""
    _, host, rest = split_link(link)
    rest = rest.lower()[:MAX_PATH]
    if rest in ("", "/"):
        rest = ""
    pieces: Dict[int, str] = {}
    for prefix, text in (("h", f"<{host}>"), ("p", rest)):
        for length in (3, 4, 5):
            for start in range(len(text) - length + 1):
                part = text[start:start + length]
                pieces[crc32((prefix + part).encode("utf-8", "replace")) & MASK] = part
    words = [("H", part) for part in host.split(".")]
    words += [("P", part) for part in re.split(r"[^a-z0-9]+", rest) if part]
    words.append(("T", host.rsplit(".", 1)[-1]))
    for prefix, part in words:
        pieces[crc32((prefix + part).encode("utf-8", "replace")) & MASK] = part
    return pieces


def link_facts(link: str) -> List[float]:
    network, host, rest = split_link(link)
    labels = host.split(".")
    base = labels[-2] if len(labels) > 1 else host
    subdomain = ".".join(labels[:-2])
    lower_rest = rest.lower()
    everything = (host + rest).lower()
    host_size, rest_size = max(1, len(host)), max(1, len(rest))
    return [
        len(host) / 50,
        min(len(rest), 300) / 100,
        len(labels) / 5,
        host.count("-") / 3,
        sum(c.isdigit() for c in host) / host_size,
        sum(c.isdigit() for c in rest) / rest_size,
        float(bool(re.fullmatch(r"[\d.]+", host))),
        float(":" in network),
        float("@" in network),
        float("xn--" in host),
        float(labels[-1] in RISKY_ENDINGS),
        float(host in SHORTENERS),
        float(".".join(labels[-2:]) in APP_HOSTS),
        min(4, sum(word in everything for word in LURE_WORDS)) / 2,
        float(any(b in subdomain or b in lower_rest for b in BRANDS) and base not in BRANDS),
        float(any(b in base for b in BRANDS) and base not in BRANDS),
        float(rest in ("", "/")),
        rest.count("/") / 5,
        float("?" in rest),
        rest.count("=") / 3,
        len(set(base)) / max(1, len(base)),
        float(bool(re.search(r"\.(exe|scr|zip|rar|7z|bat|ps1|jar|apk)$", lower_rest))),
        float(".php" in lower_rest),
        float(bool(re.search(r"\.html?$", lower_rest))),
        sum(c.isupper() for c in rest) / rest_size,
        max((len(part) for part in re.split(r"[^a-z0-9]+", everything)), default=0) / 30,
    ]


@lru_cache(maxsize=1)
def _load():
    info = json.loads((MODEL_DIR / "model.json").read_text())
    weights = array("b")
    weights.frombytes((MODEL_DIR / "weights.bin").read_bytes())
    if len(weights) != SIZE:
        raise ValueError("model/weights.bin has the wrong size. Run train_model.py again.")
    return info, weights


def text_score(link: str) -> float:
    info, weights = _load()
    pieces = text_pieces(link)
    total = sum(weights[slot] for slot in pieces) * info["weight_step"]
    return total / math.sqrt(len(pieces)) + info["text_bias"]


def phishing_chance(url: str) -> float:
    """Return a number from 0 (looks safe) to 1 (looks like phishing)."""
    info, _ = _load()
    link = normalize(url)
    values = [text_score(link)] + link_facts(link)
    total = info["tree_bias"]
    for tree in info["trees"]:
        node = tree[0]
        while len(node) > 1:
            node = tree[node[2] if values[node[0]] <= node[1] else node[3]]
        total += node[0]
    chance = 1 / (1 + math.exp(-total))
    return min(chance, 0.05) if is_official(link) else chance


def is_official(link: str) -> bool:
    """True for a verified site's own pages. Redirect links are never trusted."""
    network, host, rest = split_link(link)
    labels = host.split(".")
    site = next((".".join(labels[-n:]) for n in (2, 3) if ".".join(labels[-n:]) in OFFICIAL_SITES), None)
    redirect = re.search(r"://|%3a%2f%2f|/url\?|redirect", rest.lower())
    return bool(site) and host not in OPEN_HOSTS and "@" not in network and not redirect


def flag_level() -> float:
    return _load()[0]["flag_level"]


def is_phishing(url: str) -> bool:
    return phishing_chance(url) >= flag_level()


def telling_text(url: str, limit: int = 3) -> List[str]:
    """Return the words in the link that raised the text score the most."""
    _, weights = _load()
    _, host, rest = split_link(normalize(url))
    scores: Dict[str, int] = {}
    for prefix, text in (("h", host), ("p", rest.lower()[:MAX_PATH])):
        for word in re.findall(r"[a-z0-9-]{4,30}", text):
            parts = [word[i:i + n] for n in (3, 4, 5) for i in range(len(word) - n + 1)]
            scores[word] = sum(weights[crc32((prefix + part).encode()) & MASK] for part in parts)
    ranked = sorted((-score, word) for word, score in scores.items() if score > 0)
    return [word for _, word in ranked[:limit]]
