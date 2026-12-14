#!/usr/bin/env python3
"""
Train the Random Forest used by the app and save it to models/.

Data (see README, "Data"):
  data/malicious_phish.csv  - Kaggle "Malicious URLs dataset" (url,type)
  data/tranco.csv           - Tranco top-1M list (rank,domain), optional

Popular sites from Tranco are added as extra benign examples, because the
Kaggle data has almost no plain home pages among its benign URLs: without
them every short "site.com" address looks like phishing to the model.

The test split is made by registered domain (all URLs of one site are on the
same side), so the score is not inflated by near-duplicate URLs.

Usage:
  python src/train_model.py            (reads data/, writes models/ and results/metrics.json)
"""

import argparse
import json
import os
import sys
import zlib

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import LabelEncoder

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
from config import current_config  # noqa: E402
from src.utils import FEATURE_NAMES, canonical_url, extract_features, registered_domain  # noqa: E402


def load_data(args):
    df = pd.read_csv(args.dataset)
    df = df.dropna(subset=['url', 'type'])
    df['url'] = df['url'].astype(str)
    df['type'] = df['type'].astype(str).str.lower()
    df['source'] = 'kaggle'

    if args.tranco and os.path.exists(args.tranco) and args.tranco_top > 0:
        tr = pd.read_csv(args.tranco, header=None, names=['rank', 'domain'], nrows=args.tranco_top)
        domains = tr['domain'].astype(str)
        if args.holdout and os.path.exists(args.holdout):
            held = pd.read_csv(args.holdout)['url'].astype(str).map(registered_domain)
            domains = domains[~domains.map(registered_domain).isin(set(held))]
        extra = pd.DataFrame({'url': domains, 'type': 'benign', 'source': 'tranco'})
        df = pd.concat([df, extra], ignore_index=True)

    df['canon'] = df['url'].map(canonical_url)
    df = df[df['canon'].str.len() > 0]
    # The same address written two ways ("http://x.com" and "x.com") is one example.
    df = df.drop_duplicates(subset=['canon'])
    conflict = df.duplicated(subset=['canon'], keep=False)
    df = df[~conflict]
    return df.reset_index(drop=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dataset', default=os.path.join(BASE_DIR, 'data', 'malicious_phish.csv'))
    parser.add_argument('--tranco', default=os.path.join(BASE_DIR, 'data', 'tranco.csv'))
    parser.add_argument('--tranco-top', type=int, default=100000, help='how many top sites to add as benign')
    parser.add_argument('--holdout', default=os.path.join(BASE_DIR, 'data', 'real_world.csv'),
                        help='external test file (url,label); its sites are kept out of training')
    # Small trees: a 16 MB file that fits a free hosting plan and generalises
    # better to new sites than deeper, larger forests did in our tests.
    parser.add_argument('--trees', type=int, default=60)
    parser.add_argument('--max-depth', type=int, default=16)
    parser.add_argument('--min-leaf', type=int, default=5)
    parser.add_argument('--test-share', type=float, default=0.2)
    parser.add_argument('--out', default=os.path.join(BASE_DIR, 'models'))
    parser.add_argument('--results', default=os.path.join(BASE_DIR, 'results'))
    args = parser.parse_args()

    if not os.path.exists(args.dataset):
        sys.exit(f'Dataset not found: {args.dataset} (see README, "Data")')

    print('Loading data...')
    df = load_data(args)
    print(df.groupby(['source', 'type']).size().to_string())

    print('Extracting features...')
    kw = current_config.SUSPICIOUS_KEYWORDS
    X = pd.DataFrame([extract_features(u, kw) for u in df['canon']], columns=FEATURE_NAMES)
    encoder = LabelEncoder()
    y = encoder.fit_transform(df['type'])

    # Split by site so that one site's URLs never sit in both train and test.
    sites = df['canon'].map(registered_domain)
    bucket = sites.map(lambda s: zlib.crc32(s.encode()) % 1000 / 1000)
    test = (bucket < args.test_share).to_numpy()

    model = RandomForestClassifier(
        n_estimators=args.trees, max_depth=args.max_depth, min_samples_leaf=args.min_leaf,
        max_features='sqrt', class_weight='balanced_subsample', random_state=42, n_jobs=-1,
    )
    print(f'Training on {(~test).sum()} URLs, testing on {test.sum()} URLs from other sites...')
    model.fit(X[~test], y[~test])
    pred = model.predict(X[test])
    acc = accuracy_score(y[test], pred)
    report = classification_report(y[test], pred, target_names=encoder.classes_, output_dict=True)
    print(f'Test accuracy (unseen sites): {acc:.4f}')
    print(classification_report(y[test], pred, target_names=encoder.classes_, digits=3))
    cm = confusion_matrix(y[test], pred)

    benign = list(encoder.classes_).index('benign')
    is_bad, said_bad = y[test] != benign, pred != benign
    binary = {
        'accuracy': float(((is_bad == said_bad)).mean()),
        'malicious_caught': float(said_bad[is_bad].mean()),
        'benign_wrongly_flagged': float(said_bad[~is_bad].mean()),
    }
    print('Safe vs. unsafe:', json.dumps(binary))

    print('Refitting on all data...')
    model.fit(X, y)

    real_world = None
    if args.holdout and os.path.exists(args.holdout):
        # Separate, newer data (2026): Tranco sites (label 0) and URLhaus /
        # OpenPhish links (label 1). Its sites were kept out of training.
        rw = pd.read_csv(args.holdout)
        rx = pd.DataFrame([extract_features(u, kw) for u in rw['url'].astype(str)], columns=FEATURE_NAMES)
        flagged = model.predict(rx) != benign
        bad = rw['label'].to_numpy() == 1
        real_world = {
            'rows': int(len(rw)),
            'accuracy': float((flagged == bad).mean()),
            'malicious_caught': float(flagged[bad].mean()),
            'benign_wrongly_flagged': float(flagged[~bad].mean()),
            'caught_by_source': {src: float(flagged[(rw['source'] == src).to_numpy()].mean())
                                 for src in sorted(rw['source'].unique()) if src != 'tranco'},
        }
        print('Real-world test set:', json.dumps(real_world))
    os.makedirs(args.out, exist_ok=True)
    joblib.dump(model, os.path.join(args.out, 'rf_model_v3.pkl'), compress=3)
    joblib.dump(encoder, os.path.join(args.out, 'label_encoder_v3.pkl'))

    os.makedirs(args.results, exist_ok=True)
    summary = {
        'model': 'RandomForestClassifier',
        'params': {'n_estimators': args.trees, 'max_depth': args.max_depth, 'min_samples_leaf': args.min_leaf},
        'training_rows': int(len(df)), 'tranco_top': args.tranco_top,
        'test_rows': int(test.sum()), 'split': 'by registered domain, 80/20',
        'classes': list(encoder.classes_),
        'test_accuracy': acc, 'safe_vs_unsafe': binary, 'real_world': real_world,
        'per_class': {c: {k: round(v, 4) for k, v in report[c].items()} for c in encoder.classes_},
        'confusion_matrix': cm.tolist(),
        'feature_importance': dict(sorted(
            ((n, round(float(i), 4)) for n, i in zip(FEATURE_NAMES, model.feature_importances_)),
            key=lambda t: -t[1])),
    }
    with open(os.path.join(args.results, 'metrics.json'), 'w') as f:
        json.dump(summary, f, indent=2)
    print(f'Saved model to {args.out}, metrics to {args.results}/metrics.json')
    print('Classes:', list(encoder.classes_))


if __name__ == '__main__':
    main()
