"""
URL feature extraction shared by training (src/train_model.py), the web app
(src/app.py) and the command-line tool (src/app_cli.py).

Every URL is first put into one canonical form (no "http://", "https://" or
"www.", lower-case host). The training data writes benign and malicious URLs
differently (most benign URLs have no scheme, almost all defacement/malware
URLs start with "http://"), so a model that sees the scheme learns that
writing style instead of what makes a URL dangerous.
"""

import ipaddress
import math
import re
from urllib.parse import urlsplit

import tldextract

# Use the public-suffix list bundled with tldextract: no network call at start-up.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

RISKY_EXTENSIONS = (
    '.exe', '.scr', '.bat', '.cmd', '.msi', '.dll', '.jar', '.apk', '.bin',
    '.sh', '.ps1', '.vbs', '.zip', '.rar', '.7z', '.iso', '.img', '.dmg',
    '.mips', '.mpsl', '.arm', '.arm5', '.arm6', '.arm7', '.x86', '.m68k',
    '.ppc', '.sh4', '.spc', '.i686', '.i486',
)

# Free or cheap TLDs that are over-represented in abuse reports.
SUSPICIOUS_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'zip', 'mov', 'click', 'country',
    'kim', 'work', 'support', 'gdn', 'rest', 'fit', 'loan', 'men', 'date',
    'racing', 'win', 'review', 'stream', 'download', 'accountant', 'science',
    'party', 'cricket', 'faith', 'bid', 'trade', 'webcam', 'icu', 'buzz', 'cyou',
    'cfd', 'sbs', 'monster', 'shop', 'online', 'site', 'live', 'su',
}

FEATURE_NAMES = [
    'url_length', 'num_dots', 'num_hyphens', 'num_underscores', 'num_slashes',
    'num_at', 'num_question', 'num_equals', 'num_ampersand', 'num_percent',
    'num_digits', 'num_special_chars', 'url_entropy',
    'host_length', 'host_digits', 'host_entropy', 'has_ip_address', 'has_port',
    'has_prefix_suffix', 'domain_length', 'subdomain_length', 'tld_length',
    'num_subdomains', 'has_suspicious_tld', 'is_punycode',
    'path_length', 'num_path_segments', 'query_length', 'has_double_slash',
    'has_risky_extension', 'has_suspicious_keyword',
]


def _entropy(text):
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def _split(url):
    """Split a URL into (host, port, rest) without relying on a scheme."""
    url = url.strip().strip('\'"')
    url = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', '', url)
    url = url.lstrip('/')
    netloc = re.split(r'[/?#\\]', url, maxsplit=1)[0]
    rest = url[len(netloc):]
    hostport = netloc.rsplit('@', 1)[-1].lower()
    if hostport.startswith('['):  # IPv6 literal
        host, _, port_text = hostport[1:].partition(']')
        port_text = port_text.lstrip(':')
    else:
        host, _, port_text = hostport.partition(':')
    port = int(port_text) if port_text.isdigit() and len(port_text) <= 5 else None
    return host, port, rest, netloc


def canonical_url(url):
    """Lower-case host, without scheme, "www." or a lone trailing slash.

    >>> canonical_url('HTTPS://WWW.Example.com/')
    'example.com'
    """
    if not url:
        return ''
    host, port, rest, netloc = _split(url)
    userinfo = netloc.rsplit('@', 1)[0] + '@' if '@' in netloc else ''
    if host.startswith('www.'):
        host = host[4:]
    host = host.rstrip('.')
    if ':' in host:  # IPv6 literal keeps its brackets
        host = f'[{host}]'
    port_part = f':{port}' if port else ''
    if rest == '/':
        rest = ''
    return f'{userinfo}{host}{port_part}{rest}'


def registered_domain(url):
    """'login.paypal.com.evil.xyz/a' -> 'evil.xyz'."""
    host = _split(url)[0]
    ext = _EXTRACT(host)
    if not ext.suffix:
        return ext.domain
    return f'{ext.domain}.{ext.suffix}'


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip('[]'))
        return True
    except ValueError:
        return bool(re.fullmatch(r'0x[0-9a-f]+|\d{8,10}', host))  # hex / decimal IPs


def extract_features(url, suspicious_keywords):
    """Return the model's input features for one URL (a dict, FEATURE_NAMES order)."""
    if not url or not isinstance(url, str):
        raise ValueError('URL must be a non-empty string')

    c = canonical_url(url)
    host, port, rest, _ = _split(c)
    path = rest.split('?', 1)[0].split('#', 1)[0]
    query = rest.split('?', 1)[1] if '?' in rest else ''
    ip = is_ip(host)
    ext = _EXTRACT(host)
    domain = '' if ip else ext.domain
    subdomain = '' if ip else ext.subdomain
    suffix = '' if ip else ext.suffix
    lower = c.lower()

    features = {
        'url_length': len(c),
        'num_dots': c.count('.'),
        'num_hyphens': c.count('-'),
        'num_underscores': c.count('_'),
        'num_slashes': c.count('/'),
        'num_at': c.count('@'),
        'num_question': c.count('?'),
        'num_equals': c.count('='),
        'num_ampersand': c.count('&'),
        'num_percent': c.count('%'),
        'num_digits': sum(ch.isdigit() for ch in c),
        'num_special_chars': len(re.findall(r'[^a-zA-Z0-9]', c)),
        'url_entropy': round(_entropy(c), 4),
        'host_length': len(host),
        'host_digits': sum(ch.isdigit() for ch in host),
        'host_entropy': round(_entropy(host), 4),
        'has_ip_address': int(ip),
        'has_port': int(port is not None),
        'has_prefix_suffix': int('-' in domain),
        'domain_length': len(domain),
        'subdomain_length': len(subdomain),
        'tld_length': len(suffix),
        'num_subdomains': len(subdomain.split('.')) if subdomain else 0,
        'has_suspicious_tld': int(suffix.rsplit('.', 1)[-1] in SUSPICIOUS_TLDS),
        'is_punycode': int('xn--' in host),
        'path_length': len(path),
        'num_path_segments': len([s for s in path.split('/') if s]),
        'query_length': len(query),
        'has_double_slash': int('//' in rest),
        'has_risky_extension': int(path.lower().endswith(RISKY_EXTENSIONS)),
        'has_suspicious_keyword': int(any(kw in lower for kw in suspicious_keywords)),
    }
    return features


def is_trusted_url(url, trusted_domains):
    """True only when the URL's registered domain is exactly on the list.

    'google.com' and 'mail.google.com' are trusted; 'google.tk',
    'google.com.evil.xyz' and 'paypal-login.com' are not.
    """
    host = _split(url)[0]
    if not host or is_ip(host):
        return False
    return registered_domain(host) in trusted_domains


def is_valid_url(url):
    """A URL is valid when it has a scheme and a host that looks like a host."""
    if not url or not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname or ''
    except ValueError:
        return False
    if parts.scheme not in ('http', 'https') or not host:
        return False
    return is_ip(host) or ('.' in host and not host.startswith('.') and ' ' not in host)


def normalize_url(url):
    """Add https:// when the user typed no scheme (only for validation and display)."""
    if not url:
        return url
    url = url.strip()
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):
        url = 'https://' + url
    return url
