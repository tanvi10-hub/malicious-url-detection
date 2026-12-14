"""Tests that use the trained model (downloaded from the GitHub Release if missing)."""

import pytest

from config import current_config


@pytest.fixture(scope='module')
def models():
    from src.predictor import load_models
    try:
        return load_models()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f'model not available: {exc}')


@pytest.fixture
def no_trusted_list(monkeypatch):
    """Test the model on its own, without the trusted-sites shortcut."""
    monkeypatch.setattr(current_config, 'TRUSTED_DOMAINS', set())


@pytest.mark.parametrize('url', ['https://www.irctc.co.in', 'https://www.sbi.co.in', 'https://www.google.com'])
def test_real_sites_are_benign_without_the_trusted_list(models, no_trusted_list, url):
    from src.predictor import analyze_url
    # The old model called almost every site that was not on the list "phishing".
    assert analyze_url(url, *models)['prediction'] == 'BENIGN'


@pytest.mark.parametrize('url', [
    'https://google.tk/login',
    'https://paypal.com.secure-login.xyz/verify',
    'http://google.verify-account.tk/login',
    'https://microsoft-365-login.framer.app/',      # phishing on a free website builder
    'https://qrco.de/rh6il879txju',                 # link shortener
    'https://sites.google.com/view/kundenservicenotice/login',
])
def test_lookalike_sites_are_not_safe(models, url):
    from src.predictor import analyze_url
    result = analyze_url(url, *models)
    assert not result['safe']
    assert 'trusted' not in result['reason'].lower()


def test_malware_download(models):
    from src.predictor import analyze_url
    assert analyze_url('http://110.37.26.193:54956/bin.sh', *models)['prediction'] == 'MALWARE'


def test_trusted_site(models):
    from src.predictor import analyze_url
    result = analyze_url('https://mail.google.com/mail/u/0', *models)
    assert result['prediction'] == 'BENIGN' and result['confidence'] == 100.0


def test_result_shape(models):
    from src.predictor import analyze_url
    result = analyze_url('example.org/about', *models)
    assert set(result) == {'url', 'prediction', 'confidence', 'reason', 'safe', 'probabilities', 'features'}
    assert abs(sum(result['probabilities'].values()) - 1) < 1e-6
    assert result['url'] == 'https://example.org/about'


@pytest.fixture(scope='module')
def client(models):
    from src.app import app
    return app.test_client()


def test_health(client):
    assert client.get('/health').get_json() == {'status': 'healthy'}


@pytest.mark.parametrize('payload,status', [
    ({'url': 'https://example.com'}, 200),
    ({'url': ''}, 400),
    ({'url': 'not a url'}, 400),
    ({'url': 123}, 400),
    ({'url': 'https://a.com/' + 'x' * 3000}, 400),
    (['https://example.com'], 400),
])
def test_analyze_endpoint(client, payload, status):
    assert client.post('/analyze', json=payload).status_code == status


def test_analyze_needs_json(client):
    assert client.post('/analyze', data='url=x').status_code == 400
