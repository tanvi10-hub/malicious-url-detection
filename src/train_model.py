#!/usr/bin/env python3
"""
Train the Random Forest used by the app and save it to models/.

Data in data/ (download links in the README, "Train the model"):
  malicious_phish.csv            Kaggle "Malicious URLs dataset" (url,type), 4 classes
  tranco.csv                     Tranco top-1M sites (rank,domain): extra benign home pages
  PhiUSIIL_Phishing_URL_Dataset.csv
                                 PhiUSIIL (2024): 134k real sites, 101k phishing URLs
  phishtank_verified_online.csv  PhishTank verified phishing, up to Dec 2026
  real_world.csv                 separate 2026 test set (Tranco + URLhaus + OpenPhish)

Optional files are skipped when missing. PhishTank links submitted on or after
--phishtank-cutoff are not trained on: they form a "newest phishing" test set.
Sites in the test sets are removed from the training data.

The internal test split is made by registered domain (all URLs of one site are
on the same side), so the score is not inflated by near-duplicate URLs.

Usage:
  python src/train_model.py            (writes models/ and results/metrics.json)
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


def _host(url):
    return canonical_url(url).split('/', 1)[0].split('?', 1)[0].rsplit('@', 1)[-1]


def _exists(path):
    return bool(path) and os.path.exists(path)


def load_tests(args):
    """External test sets: (real_world DataFrame or None, newest PhishTank DataFrame or None)."""
    real_world = pd.read_csv(args.holdout) if _exists(args.holdout) else None
    newest = None
    if _exists(args.phishtank):
        pt = pd.read_csv(args.phishtank, usecols=['url', 'submission_time'])
        newest = pt[pd.to_datetime(pt['submission_time'], utc=True) >= pd.Timestamp(args.phishtank_cutoff, tz='UTC')]
    return real_world, newest


def load_data(args, real_world, newest):
    parts = []
    df = pd.read_csv(args.dataset).dropna(subset=['url', 'type'])
    parts.append(pd.DataFrame({'url': df['url'].astype(str), 'type': df['type'].astype(str).str.lower(),
                               'source': 'kaggle'}))

    if _exists(args.tranco) and args.tranco_top > 0:
        tr = pd.read_csv(args.tranco, header=None, names=['rank', 'domain'], nrows=args.tranco_top)
        parts.append(pd.DataFrame({'url': tr['domain'].astype(str), 'type': 'benign', 'source': 'tranco'}))

    if _exists(args.phiusiil):
        ph = pd.read_csv(args.phiusiil, usecols=['URL', 'label'])
        # PhiUSIIL convention: label 1 = legitimate, 0 = phishing.
        parts.append(pd.DataFrame({'url': ph['URL'].astype(str),
                                   'type': ph['label'].map({1: 'benign', 0: 'phishing'}), 'source': 'phiusiil'}))

    if _exists(args.phishtank):
        pt = pd.read_csv(args.phishtank, usecols=['url', 'submission_time'])
        old = pt[pd.to_datetime(pt['submission_time'], utc=True) < pd.Timestamp(args.phishtank_cutoff, tz='UTC')]
        parts.append(pd.DataFrame({'url': old['url'].astype(str), 'type': 'phishing', 'source': 'phishtank'}))

    df = pd.concat(parts, ignore_index=True).dropna(subset=['url', 'type'])
    df['canon'] = df['url'].map(canonical_url)
    df = df[df['canon'].str.len() > 0]

    # Keep the test sets' sites out of training: whole sites for benign home
    # pages, exact hosts for malicious links (many share free-hosting domains).
    held_sites, held_hosts = set(), set()
    if real_world is not None:
        held_sites |= set(real_world.loc[real_world['label'] == 0, 'url'].astype(str).map(registered_domain))
        held_hosts |= set(real_world.loc[real_world['label'] == 1, 'url'].astype(str).map(_host))
    if newest is not None:
        held_hosts |= set(newest['url'].astype(str).map(_host))
    site = df['canon'].map(registered_domain)
    host = df['canon'].map(_host)
    leak = (df['source'].isin(['tranco', 'phiusiil']) & site.isin(held_sites)) | host.isin(held_hosts)
    df = df[~leak]

    # One example per address; drop addresses that carry two different labels.
    labels_per_url = df.groupby('canon')['type'].nunique()
    df = df[~df['canon'].isin(labels_per_url[labels_per_url > 1].index)]
    df = df.drop_duplicates(subset=['canon'])
    return df.reset_index(drop=True)


def evaluate_external(model, encoder, real_world, newest, kw):
    benign = list(encoder.classes_).index('benign')
    out = {}

    def flags(urls):
        X = pd.DataFrame([extract_features(u, kw) for u in urls], columns=FEATURE_NAMES)
        return model.predict(X) != benign

    if real_world is not None:
        flagged = flags(real_world['url'].astype(str))
        bad = real_world['label'].to_numpy() == 1
        out['real_world'] = {
            'rows': int(len(real_world)),
            'accuracy': float((flagged == bad).mean()),
            'malicious_caught': float(flagged[bad].mean()),
            'benign_wrongly_flagged': float(flagged[~bad].mean()),
            'caught_by_source': {src: float(flagged[(real_world['source'] == src).to_numpy()].mean())
                                 for src in sorted(real_world['source'].unique()) if src != 'tranco'},
        }
    if newest is not None and len(newest):
        out['newest_phishtank'] = {
            'rows': int(len(newest)),
            'submitted_from': str(newest['submission_time'].min())[:10],
            'submitted_to': str(newest['submission_time'].max())[:10],
            'phishing_caught': float(flags(newest['url'].astype(str)).mean()),
        }
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dataset', default=os.path.join(BASE_DIR, 'data', 'malicious_phish.csv'))
    parser.add_argument('--tranco', default=os.path.join(BASE_DIR, 'data', 'tranco.csv'))
    parser.add_argument('--tranco-top', type=int, default=100000, help='how many top sites to add as benign')
    parser.add_argument('--phiusiil', default=os.path.join(BASE_DIR, 'data', 'PhiUSIIL_Phishing_URL_Dataset.csv'))
    parser.add_argument('--phishtank', default=os.path.join(BASE_DIR, 'data', 'phishtank_verified_online.csv'))
    parser.add_argument('--phishtank-cutoff', default='2026-11-01',
                        help='PhishTank links from this date on are only used for testing')
    parser.add_argument('--holdout', default=os.path.join(BASE_DIR, 'data', 'real_world.csv'),
                        help='external test file (url,label,source); its sites are kept out of training')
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
    real_world, newest = load_tests(args)
    df = load_data(args, real_world, newest)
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
    src_test = df['source'].to_numpy()[test]
    binary['phishing_caught_by_source'] = {
        src: float(said_bad[is_bad & (src_test == src) & (y[test] == list(encoder.classes_).index('phishing'))].mean())
        for src in sorted(set(src_test))
        if (is_bad & (src_test == src) & (y[test] == list(encoder.classes_).index('phishing'))).any()}
    print('Safe vs. unsafe:', json.dumps(binary))

    print('Refitting on all data...')
    model.fit(X, y)

    print('Testing on the separate test sets...')
    external = evaluate_external(model, encoder, real_world, newest, kw)
    print(json.dumps(external, indent=1))

    os.makedirs(args.out, exist_ok=True)
    joblib.dump(model, os.path.join(args.out, 'rf_model_v4.pkl'), compress=3)
    joblib.dump(encoder, os.path.join(args.out, 'label_encoder_v4.pkl'))

    os.makedirs(args.results, exist_ok=True)
    summary = {
        'model': 'RandomForestClassifier',
        'params': {'n_estimators': args.trees, 'max_depth': args.max_depth, 'min_samples_leaf': args.min_leaf},
        'training_rows': int(len(df)), 'tranco_top': args.tranco_top,
        'rows_by_source': {f'{a}/{b}': int(n) for (a, b), n in df.groupby(['source', 'type']).size().items()},
        'phishtank_cutoff': args.phishtank_cutoff,
        'test_rows': int(test.sum()), 'split': 'by registered domain, 80/20',
        'classes': list(encoder.classes_),
        'test_accuracy': acc, 'safe_vs_unsafe': binary, **external,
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
