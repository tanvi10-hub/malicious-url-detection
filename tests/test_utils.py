"""Tests for URL parsing, features and the trusted-sites check (no model needed)."""

import pytest

from config import current_config
from src.utils import (FEATURE_NAMES, canonical_url, extract_features, is_trusted_url,
                       is_valid_url, normalize_url, registered_domain)

KW = current_config.SUSPICIOUS_KEYWORDS
TRUSTED = current_config.TRUSTED_DOMAINS


@pytest.mark.parametrize('url', [
    'example.com', 'http://example.com', 'https://example.com', 'https://www.example.com/',
    'HTTP://WWW.EXAMPLE.COM', 'www.example.com',
])
def test_scheme_and_www_do_not_change_features(url):
    # The training data writes benign and malicious URLs differently; the
    # model must not be able to see that difference.
    assert canonical_url(url) == 'example.com'
    assert extract_features(url, KW) == extract_features('example.com', KW)


def test_feature_names_and_order():
    assert list(extract_features('https://a.com/x?y=1', KW)) == FEATURE_NAMES


def test_ip_port_and_risky_file():
    f = extract_features('http://110.37.26.193:54956/bin.sh', KW)
    assert f['has_ip_address'] == 1
    assert f['has_port'] == 1
    assert f['has_risky_extension'] == 1
    assert f['domain_length'] == 0


def test_suspicious_tld_and_keyword():
    f = extract_features('https://secure-login.xyz/verify', KW)
    assert f['has_suspicious_tld'] == 1
    assert f['has_suspicious_keyword'] == 1
    assert f['has_prefix_suffix'] == 1


@pytest.mark.parametrize('url', ['https://google.com', 'https://mail.google.com/x', 'www.github.com',
                                 'https://en.wikipedia.org/wiki/Cat'])
def test_trusted_sites(url):
    assert is_trusted_url(normalize_url(url), TRUSTED)


@pytest.mark.parametrize('url', [
    'https://google.tk/login',            # same name, other ending
    'https://google.com.evil.xyz/login',  # trusted name used as a subdomain
    'https://paypal-login.com',           # trusted name inside another name
    'https://evil.com/?r=google.com',     # trusted name in the query
    'https://google.com@evil.com/',       # user-info trick: the real host is evil.com
    'http://142.250.183.14/',             # bare IP
    'https://sites.google.com/view/x/login',  # anyone can publish on Google Sites
    'https://docs.google.com/forms/d/e/x/viewform',
])
def test_lookalikes_are_not_trusted(url):
    assert not is_trusted_url(normalize_url(url), TRUSTED)


def test_registered_domain():
    assert registered_domain('https://a.b.example.co.uk/x') == 'example.co.uk'
    assert registered_domain('google.com.evil.xyz') == 'evil.xyz'


@pytest.mark.parametrize('url,ok', [
    ('https://example.com', True), ('http://1.2.3.4/x', True), ('https://localhost', False),
    ('https://exa mple.com', False), ('ftp://example.com', False), ('https://', False),
])
def test_is_valid_url(url, ok):
    assert is_valid_url(url) is ok


def test_normalize_url_adds_https_only_when_missing():
    assert normalize_url('example.com') == 'https://example.com'
    assert normalize_url('http://example.com') == 'http://example.com'


def test_free_hosting_and_shortener():
    f = extract_features('https://microsoft-365-login.framer.app/', KW)
    assert f['is_free_hosting'] == 1 and f['brand_outside_domain'] == 1
    assert extract_features('https://xolvi.web.app/', KW)['is_free_hosting'] == 1
    assert extract_features('https://qrco.de/rh6il879txju', KW)['is_shortener'] == 1
    assert extract_features('https://www.zomato.com', KW)['is_free_hosting'] == 0


def test_brand_features():
    assert extract_features('https://paypal.com.secure-login.xyz/verify', KW)['brand_outside_domain'] == 1
    assert extract_features('https://paypal-secure-login.com', KW)['brand_in_domain_with_extra'] == 1
    real = extract_features('https://www.paypal.com/in/home', KW)
    assert real['brand_outside_domain'] == 0 and real['brand_in_domain_with_extra'] == 0
