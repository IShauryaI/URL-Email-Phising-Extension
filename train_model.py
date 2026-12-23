#!/usr/bin/env python3
"""Train the detector and write model/weights.bin and model/model.json.

    pip install -r requirements-train.txt
    python train_model.py --data-dir datasets

Settings were chosen on the practice split. The test split is never read here.
"""
from __future__ import annotations

import argparse
import json
import warnings
from multiprocessing import Pool
from pathlib import Path
from zlib import crc32

import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression

from link_data import download, load
from phishing_model import MODEL_DIR, SIZE, link_facts, text_pieces

FLAG_LEVEL = 0.45
TRUSTED_WEIGHT_TEXT, TRUSTED_WEIGHT_TREES = 4, 20
CUT_OFF_WEIGHT = 0.6  # Phishing entries that are only a homepage, with the bad path missing.
HOMEPAGES = 70000


def _describe(links):
    slots, counts, facts = [], [], []
    for link in links:
        pieces = text_pieces(link)
        slots.extend(pieces)
        counts.append(len(pieces))
        facts.append(link_facts(link))
    return np.array(slots, np.int32), np.array(counts, np.int64), np.array(facts, np.float32)


def describe(links):
    chunks = [links[i:i + 4000] for i in range(0, len(links), 4000)]
    with Pool(4) as pool:
        parts = pool.map(_describe, chunks)
    slots, counts, facts = (np.concatenate([p[i] for p in parts]) for i in range(3))
    values = (1 / np.sqrt(np.repeat(counts, counts))).astype(np.float32)
    matrix = sp.csr_matrix((values, slots, np.r_[0, np.cumsum(counts)]), shape=(len(links), SIZE))
    matrix.sort_indices()
    return matrix, facts


def fit_text(matrix, phish, weight):
    return LogisticRegression(C=3, solver="liblinear", tol=3e-2, max_iter=40).fit(matrix, phish, sample_weight=weight)


def export(text_model, trees):
    MODEL_DIR.mkdir(exist_ok=True)
    weights = text_model.coef_[0]
    step = float(np.abs(weights).max() / 127)
    (MODEL_DIR / "weights.bin").write_bytes(np.round(weights / step).astype(np.int8).tobytes())
    packed = []
    for (tree,) in trees._predictors:
        packed.append([[round(float(n["value"]), 5)] if n["is_leaf"] else [int(n["feature_idx"]), round(float(n["num_threshold"]), 6), int(n["left"]), int(n["right"])] for n in tree.nodes])
    info = {"flag_level": FLAG_LEVEL, "weight_step": step, "text_bias": float(text_model.intercept_[0]), "tree_bias": float(np.ravel(trees._baseline_prediction)[0]), "trees": packed}
    (MODEL_DIR / "model.json").write_text(json.dumps(info, separators=(",", ":")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("datasets"))
    folder = parser.parse_args().data_dir
    warnings.filterwarnings("ignore", category=FutureWarning)
    download(folder)
    data = load(folder)
    train = data[data.split == "train"]
    # A safe site's homepage is safe too. This stops "no path" from looking like a warning sign.
    homes = train[train.phish == 0].drop_duplicates("host").sample(HOMEPAGES, random_state=2).assign(source="home")
    homes["link"] = homes.host
    train = pd.concat([train, homes]).sample(frac=1, random_state=3)
    print("Training links:", len(train))
    matrix, facts = describe(train.link.tolist())
    phish, trusted = train.phish.to_numpy(), train.source.isin(["small", "original", "feed"]).to_numpy()
    cut_off = (train.source == "big").to_numpy() & (facts[:, 16] == 1) & (phish == 1)

    text_weight = np.where(trusted, TRUSTED_WEIGHT_TEXT, 1.0)
    text_model = fit_text(matrix, phish, text_weight)
    # The trees must learn from text scores for websites the text stage has not seen.
    fold = np.array([crc32(("fold" + s).encode()) % 2 for s in train.site])
    scores = np.zeros(len(train))
    for part in (0, 1):
        seen, unseen = fold == part, fold != part
        scores[unseen] = fit_text(matrix[seen], phish[seen], text_weight[seen]).decision_function(matrix[unseen])
    tree_weight = np.where(trusted, TRUSTED_WEIGHT_TREES, 1.0)
    tree_weight[cut_off] = CUT_OFF_WEIGHT
    trees = HistGradientBoostingClassifier(max_iter=250, max_leaf_nodes=31, learning_rate=0.08, random_state=0)
    trees.fit(np.c_[scores, facts], phish, sample_weight=tree_weight)
    export(text_model, trees)
    print("Saved the model to", MODEL_DIR)


if __name__ == "__main__":
    main()
