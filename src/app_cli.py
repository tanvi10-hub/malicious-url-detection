#!/usr/bin/env python3
"""
Malicious URL Detector - command-line version (no web server).

Usage (from the project folder):
    python src/app_cli.py https://example.com http://paypal-login.xyz/verify
"""

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.predictor import analyze_url, load_models  # noqa: E402

KEY_FEATURES = ['url_length', 'has_https', 'has_ip_address', 'num_dots', 'domain_length',
                'has_suspicious_tld', 'has_risky_extension', 'has_suspicious_keyword', 'url_entropy']


def print_result(result):
    icon = '✅' if result['safe'] else '⚠️'
    print('=' * 70)
    print(f"URL:        {result['url']}")
    print(f"{icon} RESULT:  {result['prediction']}  ({result['confidence']:.1f}%)")
    print(f"REASON:     {result['reason']}")
    print('PROBABILITIES:')
    for label, prob in sorted(result['probabilities'].items(), key=lambda t: -t[1]):
        bar = '█' * int(prob * 20)
        print(f'   {label:11s} {bar:20s} {prob * 100:6.2f}%')
    print('FEATURES:')
    for name in KEY_FEATURES:
        print(f"   {name:24s} = {result['features'][name]}")


def main():
    logging.basicConfig(level=logging.WARNING)
    if len(sys.argv) < 2:
        print(__doc__)
        return 0
    try:
        model, encoder = load_models()
    except Exception as exc:  # noqa: BLE001
        print(f'❌ Could not load the model: {exc}')
        return 1
    failed = 0
    for url in sys.argv[1:]:
        try:
            print_result(analyze_url(url, model, encoder))
        except ValueError as exc:
            print(f'❌ {url}: {exc}')
            failed += 1
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
