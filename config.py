"""
Configuration management for Malicious URL Detector
Supports environment variables and default values
"""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Model files live on the repo's 'model-files' branch (kept out of main).
RELEASE_URL = 'https://raw.githubusercontent.com/tanvi10-hub/malicious-url-detection/model-files'


class Config:
    """Base configuration"""

    # Flask
    FLASK_ENV = os.getenv('FLASK_ENV', 'production')
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')
    DEBUG = FLASK_ENV == 'development'

    # Server
    HOST = os.getenv('HOST', '0.0.0.0')
    PORT = int(os.getenv('PORT', 5000))

    # Models (paths are relative to the project folder)
    MODEL_PATH = os.path.join(BASE_DIR, os.getenv('MODEL_PATH', 'models/rf_model_v3.pkl'))
    ENCODER_PATH = os.path.join(BASE_DIR, os.getenv('ENCODER_PATH', 'models/label_encoder_v3.pkl'))
    # If the files are missing they are downloaded from the model-files branch.
    MODEL_URL = os.getenv('MODEL_URL', f'{RELEASE_URL}/rf_model_v3.pkl')
    ENCODER_URL = os.getenv('ENCODER_URL', f'{RELEASE_URL}/label_encoder_v3.pkl')
    AUTO_DOWNLOAD_MODELS = os.getenv('AUTO_DOWNLOAD_MODELS', 'true').lower() == 'true'
    MODEL_DOWNLOAD_TIMEOUT = int(os.getenv('MODEL_DOWNLOAD_TIMEOUT', 120))
    MAX_URL_LENGTH = int(os.getenv('MAX_URL_LENGTH', 2000))

    # Logging
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')

    # Trusted sites: matched on the full registered domain, so "google.com" and
    # "mail.google.com" are trusted but "google.tk" or "google.com.evil.xyz" are not.
    TRUSTED_DOMAINS = {
        'google.com', 'google.co.in', 'youtube.com', 'facebook.com', 'twitter.com',
        'x.com', 'instagram.com', 'linkedin.com', 'microsoft.com', 'live.com',
        'office.com', 'apple.com', 'icloud.com', 'amazon.com', 'amazon.in',
        'netflix.com', 'github.com', 'wikipedia.org', 'reddit.com', 'yahoo.com',
        'bing.com', 'adobe.com', 'dropbox.com', 'spotify.com', 'paypal.com',
        'ebay.com', 'whatsapp.com', 'telegram.org', 'zoom.us', 'slack.com',
        'wordpress.com', 'shopify.com', 'salesforce.com', 'stackoverflow.com',
        'python.org', 'flipkart.com', 'sbi.co.in', 'irctc.co.in', 'gov.in',
    }

    # Suspicious keywords for URL analysis
    SUSPICIOUS_KEYWORDS = [
        'login', 'verify', 'secure', 'account', 'update', 'banking',
        'confirm', 'password', 'signin', 'wallet', 'free', 'lucky',
        'winner', 'click', 'setup', 'install'
    ]


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    FLASK_ENV = 'development'


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    FLASK_ENV = 'production'


class TestingConfig(Config):
    """Testing configuration"""
    DEBUG = True
    TESTING = True


# Configuration selection
config_name = os.getenv('FLASK_ENV', 'production')
config_map = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig
}

current_config = config_map.get(config_name, ProductionConfig)
