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

# Free website builders and hosting where anyone can publish a page in minutes.
FREE_HOSTING = {
    'web.app', 'firebaseapp.com', 'framer.app', 'framer.website', 'webflow.io', 'weebly.com',
    'wixsite.com', 'wix.com', 'godaddysites.com', 'vercel.app', 'netlify.app', 'pages.dev',
    'workers.dev', 'r2.dev', 'github.io', 'gitbook.io', 'glitch.me', 'herokuapp.com',
    'blogspot.com', '000webhostapp.com', 'repl.co', 'replit.app', 'replit.dev', 'bolt.host',
    'square.site', 'mystrikingly.com', 'strikingly.com', 'carrd.co', 'ngrok-free.app',
    'ngrok.io', 'ngrok.app', 'surge.sh', 'onrender.com', 'azurewebsites.net', 'appspot.com',
    'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'jotform.com', 'yolasite.com',
    'webnode.page', 'site123.me', 'jimdosite.com', 'myshopify.com', 'typedream.app',
    'notion.site', 'canva.site', 'my.canva.site', 'wordpress.com', 'tilda.ws', 'webcindario.com',
    'lovable.app', 'gamma.site', 'start.page', 'hpage.com', 'awardspace.info', 'bubbleapps.io',
}
URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'qrco.de', 'surl.li',
    'q-r.to', 'rb.gy', 'shorturl.at', 'rebrand.ly', 's.id', 't.ly', 'tiny.cc', 'bit.do',
    'short.gy', 'urlz.fr', 'u.to', 'v.gd', 'shorturl.asia', 'lnkd.in', 'qr.codes', 'l.ead.me',
    'linktr.ee', 'tinyurl.is', 'kutt.it', 'bl.ink', 'snip.ly', '2u.pm', 'urlr.me', 'qrco.io',
}
# Often-impersonated brands. A brand name outside the registered domain
# (paypal.com.secure-login.xyz, login-microsoft.web.app/...) is a phishing sign.
BRANDS = {
    'paypal', 'apple', 'icloud', 'microsoft', 'office365', 'outlook', 'hotmail', 'onedrive',
    'sharepoint', 'netflix', 'amazon', 'facebook', 'instagram', 'whatsapp', 'google', 'gmail',
    'dhl', 'fedex', 'usps', 'chase', 'wellsfargo', 'bankofamerica', 'citibank', 'hsbc',
    'santander', 'allegro', 'optus', 'verizon', 'comcast', 'xfinity', 'coinbase', 'binance',
    'metamask', 'trezor', 'steamcommunity', 'linkedin', 'dropbox', 'docusign',
    'adobe', 'hdfc', 'icici', 'paytm', 'americanexpress', 'amex', 'ebay', 'yahoo', 'roblox',
    'telegram', 'bnpparibas', 'dkb', 'auspost', 'royalmail', 'laposte', 'swisscom',
    'irs', 'hmrc', 'mygov', 'sbi', 'kotak', 'airtel', 'jio', 'walmart', 'costco', 'spotify',
    'discord', 'tiktok', 'twitter', 'airbnb', 'evri', 'postnl', 'correos',
    'revolut', 'venmo', 'cashapp', 'zelle', 'westpac', 'commbank', 'anz', 'nab',
}

# Parts of trusted sites where anyone can publish content.
USER_CONTENT_HOSTS = {
    'sites.google.com', 'docs.google.com', 'drive.google.com', 'forms.google.com',
    'script.google.com', 'storage.googleapis.com', 'firebasestorage.googleapis.com',
    'onedrive.live.com', '1drv.ms', 'forms.office.com', 'sway.office.com',
    'gist.github.com', 'raw.githubusercontent.com', 'dl.dropboxusercontent.com',
    'express.adobe.com', 'new.express.adobe.com', 'spark.adobe.com', 'telegra.ph',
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
    'is_free_hosting', 'is_shortener', 'brand_outside_domain', 'brand_in_domain_with_extra',
    'host_tokens', 'longest_host_token', 'host_digit_ratio', 'host_vowel_ratio',
    'longest_path_token', 'path_has_html_or_php',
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
    features.update(_platform_and_brand_features(host, ip, domain, suffix, path, query))
    return features


def _tokens(text):
    return [t for t in re.split(r'[^a-z0-9]+', text.lower()) if t]


def _platform_and_brand_features(host, ip, domain, suffix, path, query):
    reg = f'{domain}.{suffix}' if suffix else domain
    host_tokens = _tokens(host)
    letters = [ch for ch in host if ch.isalpha()]
    vowels = sum(ch in 'aeiou' for ch in letters)
    path_tokens = _tokens(path)

    # Brand names written somewhere other than the registered domain.
    outside = _tokens(host[:-len(reg)] if reg and host.endswith(reg) else host) + path_tokens + _tokens(query)
    brand_outside = any(t in BRANDS or (len(t) > 5 and any(b in t for b in BRANDS if len(b) >= 5))
                        for t in outside) if not ip else 0
    # e.g. "paypal-secure-login" or "microsoftsupport": a brand plus extra words.
    brand_extra = int(not ip and domain not in BRANDS and any(len(b) >= 4 and b in domain for b in BRANDS))

    return {
        'is_free_hosting': int(reg in FREE_HOSTING or host in FREE_HOSTING),
        'is_shortener': int(reg in URL_SHORTENERS or host in URL_SHORTENERS),
        'brand_outside_domain': int(bool(brand_outside)),
        'brand_in_domain_with_extra': brand_extra,
        'host_tokens': len(host_tokens),
        'longest_host_token': max((len(t) for t in host_tokens), default=0),
        'host_digit_ratio': round(sum(ch.isdigit() for ch in host) / len(host), 4) if host else 0.0,
        'host_vowel_ratio': round(vowels / len(letters), 4) if letters else 0.0,
        'longest_path_token': max((len(t) for t in path_tokens), default=0),
        'path_has_html_or_php': int(bool(re.search(r'\.(html?|php|aspx?)$', path.lower()))),
    }


def is_trusted_url(url, trusted_domains):
    """True only when the URL's registered domain is exactly on the list.

    'google.com' and 'mail.google.com' are trusted; 'google.tk',
    'google.com.evil.xyz' and 'paypal-login.com' are not. Pages that any user
    can publish on a trusted site (Google Sites, Docs, Forms...) are not
    trusted either: phishing kits use them.
    """
    host = _split(url)[0]
    if not host or is_ip(host):
        return False
    if host.removeprefix('www.') in USER_CONTENT_HOSTS:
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
