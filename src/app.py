"""
Malicious URL Detector - Flask web app.
Built by Tanvi Gode, Astha Singh and Gayatri Tasalwar.

Run from the project folder:  python src/app.py   (then open http://localhost:5000)
"""

import logging
import os
import sys

from flask import Flask, jsonify, render_template, request

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
from config import current_config  # noqa: E402
from src.predictor import analyze_url, load_models  # noqa: E402

logging.basicConfig(level=current_config.LOG_LEVEL, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, 'templates'),
            static_folder=os.path.join(BASE_DIR, 'static'))
app.config['SECRET_KEY'] = current_config.SECRET_KEY

_models = {'model': None, 'encoder': None, 'error': None}


def get_models():
    """Load the model once; retry on the next request if loading failed."""
    if _models['model'] is None:
        try:
            _models['model'], _models['encoder'] = load_models()
            _models['error'] = None
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            _models['error'] = str(exc)
            logger.error('Could not load models: %s', exc)
    return _models['model'], _models['encoder']


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/health')
def health():
    model, _ = get_models()
    if model is None:
        return jsonify({'status': 'unhealthy', 'error': f"Models not loaded: {_models['error']}"}), 500
    return jsonify({'status': 'healthy'}), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    model, encoder = get_models()
    if model is None:
        return jsonify({'error': 'Service unavailable: the model could not be loaded'}), 503

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Invalid request: JSON body required'}), 400
    url = data.get('url', '')
    if not isinstance(url, str):
        return jsonify({'error': 'URL must be text'}), 400

    try:
        result = analyze_url(url, model, encoder)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except Exception:  # noqa: BLE001
        logger.exception('Prediction failed')
        return jsonify({'error': 'Internal server error'}), 500

    logger.info('Classified a URL as %s', result['prediction'])  # the URL itself is not logged
    return jsonify(result), 200


@app.errorhandler(404)
def not_found(_error):
    return jsonify({'error': 'Endpoint not found'}), 404


@app.errorhandler(500)
def internal_error(_error):
    return jsonify({'error': 'Internal server error'}), 500


# Load at start-up so the first request is fast (failures are retried later).
get_models()

if __name__ == '__main__':
    logger.info('Starting Flask app in %s mode', current_config.FLASK_ENV)
    app.run(debug=current_config.DEBUG, host=current_config.HOST, port=current_config.PORT, use_reloader=False)
