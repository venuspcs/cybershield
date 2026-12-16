"""Basic link check: offline warning signs in a web address (no lookups, nothing is sent anywhere).
Link Guard checks links opened from other apps on GNU/Linux."""
import ipaddress, re
from urllib.parse import urlsplit

RISKY_TLDS = {'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'country', 'kim', 'work', 'support', 'rest', 'cam', 'lol', 'icu', 'buzz', 'monster'}
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'cutt.ly', 'rebrand.ly', 'shorturl.at', 'rb.gy', 'tiny.cc'}
BRANDS = {'paypal': 'paypal.com', 'amazon': 'amazon.com', 'apple': 'apple.com', 'microsoft': 'microsoft.com', 'google': 'google.com', 'netflix': 'netflix.com',
          'facebook': 'facebook.com', 'chase': 'chase.com', 'wellsfargo': 'wellsfargo.com', 'bankofamerica': 'bankofamerica.com', 'usaa': 'usaa.com',
          'irs': 'irs.gov', 'va': 'va.gov', 'coinbase': 'coinbase.com', 'steam': 'steampowered.com', 'usps': 'usps.com', 'fedex': 'fedex.com', 'ups': 'ups.com'}
BAIT = ('login', 'signin', 'verify', 'account', 'secure', 'update', 'wallet', 'unlock', 'suspend', 'confirm', 'billing', 'gift', 'prize')


def check(url):
    u = url.strip()
    if not re.match(r'^[a-z][a-z0-9+.-]*://', u, re.I):
        u = 'http://' + u
    p = urlsplit(u)
    host = (p.hostname or '').lower()
    warn = []
    if not host:
        return {'url': url, 'host': '', 'level': 'bad', 'reasons': ['This is not a valid web address.']}
    if p.scheme == 'http':
        warn.append((1, 'Not encrypted (http, not https): anyone on the network can read or change it.'))
    if p.scheme in ('javascript', 'data', 'file'):
        warn.append((3, 'Runs code or opens a local file instead of a website.'))
    if '@' in (p.netloc or ''):
        warn.append((3, 'Contains "@" before the site name, a classic trick to hide the real site.'))
    try:
        ipaddress.ip_address(host); warn.append((2, 'Goes to a bare number address instead of a named website.'))
    except ValueError:
        pass
    if 'xn--' in host:
        warn.append((3, 'Uses look-alike foreign letters in the site name (punycode).'))
    tld = host.rsplit('.', 1)[-1]
    if tld in RISKY_TLDS:
        warn.append((2, 'Ends in .%s, an ending scammers use a lot.' % tld))
    if host in SHORTENERS:
        warn.append((1, 'A link shortener: the real destination is hidden.'))
    if host.count('.') >= 4:
        warn.append((1, 'Has an unusually long chain of sub-names.'))
    if host.count('-') >= 3:
        warn.append((1, 'Has many dashes in the site name.'))
    reg = '.'.join(host.split('.')[-2:])
    for b, real in BRANDS.items():
        if re.search(r'(^|[.-])%s([.-]|$)' % re.escape(b), host) and reg != real and not host.endswith('.' + real):
            warn.append((3, 'Mentions %s but the site is really %s, not %s.' % (b, reg, real)))
    if any(w in (p.path + p.query).lower() for w in BAIT) and any(s >= 2 for s, _ in warn):
        warn.append((1, 'Asks you to log in or verify on a site that already looks wrong.'))
    score = sum(s for s, _ in warn)
    level = 'bad' if score >= 3 else 'caution' if score >= 1 else 'ok'
    return {'url': url, 'host': host, 'level': level, 'reasons': [t for _, t in warn] or ['No warning signs found. That does not prove the site is safe.']}
