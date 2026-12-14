"""
Load the trained model and classify one URL. Used by the web app and the CLI.
"""

import logging
import os

import joblib
import pandas as pd
import requests

from config import current_config
from src.utils import FEATURE_NAMES, extract_features, is_trusted_url, is_valid_url, normalize_url

logger = logging.getLogger(__name__)


def _download(url, destination):
    if not url:
        raise ValueError('Download URL is empty')
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    tmp = destination + '.part'
    with requests.get(url, stream=True, timeout=current_config.MODEL_DOWNLOAD_TIMEOUT) as response:
        response.raise_for_status()
        with open(tmp, 'wb') as fh:
            for chunk in response.iter_content(chunk_size=1 << 16):
                fh.write(chunk)
    os.replace(tmp, destination)


def _ensure_file(path, url, label):
    if os.path.exists(path):
        return
    if not current_config.AUTO_DOWNLOAD_MODELS:
        raise FileNotFoundError(f'{label} file not found: {path} (set AUTO_DOWNLOAD_MODELS=true to download it)')
    logger.info('%s missing, downloading %s', label, url)
    _download(url, path)


def load_models():
    """Return (model, encoder), downloading the files from the GitHub Release if needed."""
    _ensure_file(current_config.MODEL_PATH, current_config.MODEL_URL, 'Model')
    _ensure_file(current_config.ENCODER_PATH, current_config.ENCODER_URL, 'Encoder')
    model = joblib.load(current_config.MODEL_PATH)
    encoder = joblib.load(current_config.ENCODER_PATH)
    expected = list(getattr(model, 'feature_names_in_', FEATURE_NAMES))
    if expected != FEATURE_NAMES:
        raise RuntimeError(
            'The model file was trained with different features than src/utils.py. '
            'Delete the old .pkl files in models/ (or retrain with src/train_model.py).'
        )
    logger.info('Models loaded')
    return model, encoder


def analyze_url(url, model, encoder):
    """Classify one URL.

    Returns a dict with url, prediction (BENIGN / PHISHING / MALWARE /
    DEFACEMENT), confidence (0-100), reason, safe, probabilities and features.
    Raises ValueError for empty, malformed or too long input.
    """
    url = (url or '').strip()
    if not url:
        raise ValueError('Please enter a URL')
    normalized = normalize_url(url)
    if len(normalized) > current_config.MAX_URL_LENGTH:
        raise ValueError('URL is too long')
    if not is_valid_url(normalized):
        raise ValueError('Invalid URL format')

    features = extract_features(normalized, current_config.SUSPICIOUS_KEYWORDS)
    shown = dict(features)
    shown['has_https'] = int(normalized.lower().startswith('https://'))

    if is_trusted_url(normalized, current_config.TRUSTED_DOMAINS):
        return {
            'url': normalized,
            'prediction': 'BENIGN',
            'confidence': 100.0,
            'reason': 'On the trusted-sites list (exact domain match)',
            'safe': True,
            'probabilities': {c: float(c == 'benign') for c in encoder.classes_},
            'features': shown,
        }

    probs = model.predict_proba(pd.DataFrame([features], columns=FEATURE_NAMES))[0]
    best = int(probs.argmax())
    label = str(encoder.classes_[best])
    return {
        'url': normalized,
        'prediction': label.upper(),
        'confidence': float(probs[best]) * 100,
        'reason': 'Machine-learning prediction (Random Forest)',
        'safe': label == 'benign',
        'probabilities': {str(c): float(p) for c, p in zip(encoder.classes_, probs)},
        'features': shown,
    }
