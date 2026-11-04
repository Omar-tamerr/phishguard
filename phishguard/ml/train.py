"""
PhishGuard AI — train the ML URL classifier on your own labeled data.

    phishguard --train --dataset urls.csv

The CSV needs two columns, ``url`` and ``label`` (1 / phishing / malicious =
phishing; 0 / legitimate / benign = legitimate). Good sources: a phishing feed
(PhishTank, OpenPhish, URLhaus) for positives and a top-sites list (Tranco) for
negatives. 20% of the rows are held out, and the real accuracy, precision,
recall and F1 on them are printed: PhishGuard doesn't ship a pre-trained model
or quote an accuracy it can't show you.

Needs scikit-learn:  pip install scikit-learn
"""
from __future__ import annotations

import csv
import os
import pickle
from pathlib import Path
from typing import Dict, Optional

from phishguard.ml.url_classifier import MODEL_PATH, URLFeatureExtractor

DEFAULT_DATASET = Path(os.environ.get("PHISHGUARD_DATASET", "data/phishing_urls.csv"))
_POS = {"1", "phishing", "malicious", "bad", "phish", "true", "yes"}
_NEG = {"0", "legitimate", "benign", "good", "safe", "false", "no"}


def load_dataset(path: Path):
    urls, labels = [], []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            url = (row.get("url") or "").strip()
            lab = (row.get("label") or "").strip().lower()
            if not url or (lab not in _POS and lab not in _NEG):
                continue
            urls.append(url)
            labels.append(1 if lab in _POS else 0)
    return urls, labels


def train_model(dataset: Optional[str] = None, out_path: Path = MODEL_PATH,
                console=None) -> Dict[str, float]:
    say = console.print if console else print
    path = Path(dataset) if dataset else DEFAULT_DATASET
    if not path.is_file():
        raise FileNotFoundError(
            f"dataset not found: {path}. Give a CSV with url,label columns via --dataset "
            f"(phishing URLs from PhishTank/OpenPhish/URLhaus, legitimate ones from Tranco).")
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
        from sklearn.model_selection import train_test_split
    except ImportError as e:
        raise ImportError("training needs scikit-learn: pip install scikit-learn") from e

    urls, labels = load_dataset(path)
    if len(set(labels)) < 2 or len(urls) < 20:
        raise ValueError(f"need at least 20 labeled rows with both classes (got {len(urls)})")
    ext = URLFeatureExtractor()
    X = [ext.extract(u) for u in urls]
    X_tr, X_te, y_tr, y_te = train_test_split(X, labels, test_size=0.2, random_state=42, stratify=labels)
    model = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
    model.fit(X_tr, y_tr)
    pred = model.predict(X_te)
    metrics = {"rows": len(urls), "test_rows": len(y_te),
               "accuracy": round(accuracy_score(y_te, pred), 4),
               "precision": round(precision_score(y_te, pred, zero_division=0), 4),
               "recall": round(recall_score(y_te, pred, zero_division=0), 4),
               "f1": round(f1_score(y_te, pred, zero_division=0), 4)}
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as f:
        pickle.dump(model, f)
    say(f"Trained on {metrics['rows'] - metrics['test_rows']} URLs, tested on {metrics['test_rows']} held out: "
        f"accuracy {metrics['accuracy']:.1%}, precision {metrics['precision']:.1%}, "
        f"recall {metrics['recall']:.1%}, F1 {metrics['f1']:.1%}")
    say(f"Model saved to {out_path}")
    return metrics
