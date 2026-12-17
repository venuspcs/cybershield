"""CyberShield Shared Threat Memory client (1.4.0): CyberShield's own public, multi-source verified threat feed.

Optional and OFF by default: with it off, this module makes no network calls at all. No account, no API key, no third
party. The service (a Cloudflare Worker run by Veteran Prepper) only publishes a threat after at least 3 independent
CyberShield machines on 2+ separate networks and 2+ providers reported it (or 2 plus an outside public threat feed),
it is not on the protected list (DNS resolvers, update servers, CDNs, big sites, private ranges), and an AI review
found no sign of a false positive or a poisoning attempt.

Every feed and lookup answer is signed with Ed25519. This client checks the signature against the public key built in
below and refuses anything unsigned, tampered, expired, replayed (older than the last feed it accepted, or a lookup
answer for a different question or nonce) or marked as test data. HTTPS only, certificate checks on, redirects
refused, replies capped at 2 MB. The verified feed is saved to disk with its signature and checked again every time it
is loaded, so editing the file on disk cannot add or remove threats.

"Contribute anonymized threat signals" (also off by default, and only possible while the feature is on) sends just the
indicator (an internet address, a file's SHA-256, or a domain), a fixed signal kind and a few counts. Never file names,
paths, user names, host names, your own addresses, or anything from your home network."""
import base64, hashlib, ipaddress, json, os, re, secrets, socket, ssl, threading, time, urllib.error, urllib.parse, urllib.request

from . import VERSION, ed25519

SERVICE_URL = 'https://cybershield-threat-memory.venuspcs.workers.dev'
PUBLIC_KEY_B64 = 'F2XZkKgSGFjLN/mQulwnIjwHjVk2NXOjgZLUZkpiy+I='
PUBLIC_KEY = base64.b64decode(PUBLIC_KEY_B64)
KEY_FINGERPRINT = hashlib.sha256(PUBLIC_KEY).hexdigest()[:32]
SIG_CONTEXT = b'CSTM1\n'
SERVICE = 'cybershield-threat-memory'
UA = 'CyberShield/%s (free security suite; +https://github.com/venuspcs/cybershield)' % VERSION
MAX_REPLY = 2 * 1024 * 1024          # bytes; a bigger reply is refused instead of filling memory
MAX_SKEW = 600                       # seconds a signed answer may claim to come from the future (clock drift)
MAX_VALIDITY = 7 * 86400             # a signed answer may never claim to be valid for longer than this
SYNC_EVERY = 3600
REPORTS_PER_HOUR = 20
REPORT_AGAIN_AFTER = 24 * 3600
KINDS = {'ip': ('ssh_bruteforce', 'auth_bruteforce', 'port_scan', 'exploit_attempt', 'c2_traffic'),
         'sha256': ('malware_file', 'malicious_download'), 'domain': ('phishing', 'malware_host', 'c2_domain')}
SHA_RE = re.compile(r'^[0-9a-f]{64}$')
LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
TLD_RE = re.compile(r'^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$')
NONCE_RE = re.compile(r'^[A-Za-z0-9_-]{16,64}$')
# Never reported and never blocked, whatever the feed says (defence in depth; the service has the same list)
PROTECTED_IPS = frozenset(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220',
                           '94.140.14.14', '94.140.15.15', '76.76.2.0', '76.76.10.0', '185.228.168.9', '185.228.169.9', '64.6.64.6', '64.6.65.6',
                           '2606:4700:4700::1111', '2606:4700:4700::1001', '2001:4860:4860::8888', '2001:4860:4860::8844', '2620:fe::fe', '2620:fe::9'])
PROTECTED_NETS = [ipaddress.ip_network(n) for n in (
    '173.245.48.0/20', '103.21.244.0/22', '141.101.64.0/18', '108.162.192.0/18', '188.114.96.0/20', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14',
    '172.64.0.0/13', '151.101.0.0/16', '199.232.0.0/16', '146.75.0.0/16', '140.82.112.0/20', '185.199.108.0/22', '192.30.252.0/22',
    '142.250.0.0/15', '172.217.0.0/16', '13.107.0.0/16', '17.0.0.0/8', '2606:4700::/32', '2400:cb00::/32', '2a04:4e42::/32')]
PROTECTED_DOMAINS = ('microsoft.com', 'windowsupdate.com', 'windows.com', 'apple.com', 'ubuntu.com', 'debian.org', 'flathub.org', 'github.com',
                     'githubusercontent.com', 'cloudflare.com', 'google.com', 'googleapis.com', 'mozilla.org', 'veteranprepper.org', 'workers.dev')


class FeedError(Exception):
    def __init__(self, msg, net=False):
        super().__init__(str(msg)[:300]); self.net = net


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The service is never followed to another address (a redirect could point at a look-alike or plain-http host)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'redirect refused (CyberShield never follows threat-feed redirects)', headers, fp)


def tls_context():
    ctx = ssl.create_default_context()          # certificate + hostname verification on
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


_OPENER = None


def opener():
    global _OPENER
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()), _NoRedirect())
    return _OPENER


# ---------- indicators ----------
def normalize(kind, value):
    """(type, normalized value) or None. type is ip, sha256 or domain."""
    v = str(value or '').strip().lower()
    if len(v) > 253:
        return None
    if kind == 'ip':
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            return None
        if a.version == 4 and str(a) != v:     # no leading zeros or odd spellings
            return None
        return ('ip', str(a))
    if kind == 'sha256':
        return ('sha256', v) if SHA_RE.match(v) else None
    if kind == 'domain':
        v = v[:-1] if v.endswith('.') else v
        labels = v.split('.')
        if len(v) < 4 or len(labels) < 2 or not all(LABEL_RE.match(x) for x in labels) or not TLD_RE.match(labels[-1]):
            return None
        return ('domain', v)
    return None


def guess(q):
    """What the user typed in the Lookup box: (type, value) or None."""
    q = str(q or '').strip()
    for k in ('ip', 'sha256'):
        n = normalize(k, q)
        if n:
            return n
    q = re.sub(r'^[a-z]+://', '', q.lower()).split('/')[0].split('?')[0].split(':')[0]
    return normalize('domain', q)


def protected(kind, value):
    """True for anything CyberShield must never report or block: home/private/reserved addresses, public DNS resolvers,
    shared CDN and platform front ends, and the big update/download sites."""
    if kind == 'ip':
        try:
            a = ipaddress.ip_address(value)
        except ValueError:
            return True
        if not a.is_global or a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_private:
            return True
        return value in PROTECTED_IPS or any(a in n for n in PROTECTED_NETS if n.version == a.version)
    if kind == 'domain':
        return any(value == d or value.endswith('.' + d) for d in PROTECTED_DOMAINS) or value.rsplit('.', 1)[-1] in (
            'local', 'lan', 'home', 'internal', 'localhost', 'test', 'example', 'invalid', 'arpa')
    if kind == 'sha256':
        return value == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    return True


# ---------- signatures ----------
def verify_envelope(env, kind, now=None, public_key=PUBLIC_KEY):
    """Check one signed answer from the service. Returns its payload dict or raises FeedError."""
    now = time.time() if now is None else now
    if not isinstance(env, dict) or env.get('v') != 1 or env.get('alg') != 'Ed25519':
        raise FeedError('The threat feed answer is not in the signed format; it was ignored.')
    payload, sig = env.get('payload'), env.get('signature')
    if not isinstance(payload, str) or not isinstance(sig, str) or len(payload) > MAX_REPLY or len(sig) > 200:
        raise FeedError('The threat feed answer is not signed; it was ignored.')
    try:
        raw_sig = base64.b64decode(sig, validate=True)
    except (ValueError, TypeError):
        raise FeedError('The threat feed signature is damaged; the answer was ignored.')
    if not ed25519.verify(public_key, SIG_CONTEXT + payload.encode('utf-8'), raw_sig):
        raise FeedError('The threat feed signature does not match CyberShield\'s key: the answer may have been tampered with and was ignored.')
    try:
        p = json.loads(payload)
    except ValueError:
        raise FeedError('The signed threat feed answer could not be read.')
    if not isinstance(p, dict) or p.get('kind') != kind or p.get('service') != SERVICE:
        raise FeedError('The signed answer is for something else; it was ignored.')
    if p.get('test') is not False:
        raise FeedError('The signed answer is test data; it was ignored.')
    iss, exp = p.get('issued_at'), p.get('expires_at')
    if not isinstance(iss, int) or not isinstance(exp, int) or iss > now + MAX_SKEW or exp <= now or exp - iss > MAX_VALIDITY or exp <= iss:
        raise FeedError('The signed answer is expired or has bad dates (check this computer\'s clock); it was ignored.')
    return p


def _clean_threat(t):
    """One threat from a verified feed, with only the expected fields and sane values."""
    if not isinstance(t, dict):
        return None
    n = normalize(t.get('type'), t.get('indicator'))
    if not n or protected(*n):
        return None
    try:
        conf = float(t.get('confidence'))
        out = {'type': n[0], 'indicator': n[1], 'confidence': max(0.0, min(1.0, conf)), 'source_count': int(t.get('source_count')),
               'network_count': int(t.get('network_count')), 'corroborated_by': str(t.get('corroborated_by') or '')[:120],
               'first_seen': int(t.get('first_seen')), 'last_seen': int(t.get('last_seen')), 'expires_at': int(t.get('expires_at')),
               'decision_trace': str(t.get('decision_trace') or '')[:1200]}
    except (TypeError, ValueError):
        return None
    if out['source_count'] < 2 or out['network_count'] < 2:
        return None
    return out


SIGNAL_KIND = {'ssh_fail': ('ip', 'ssh_bruteforce'), 'auth_fail': ('ip', 'auth_bruteforce'), 'port_scan': ('ip', 'port_scan'),
               'malware_found': ('sha256', 'malware_file'), 'download': ('sha256', 'malicious_download'), 'exec': ('sha256', 'malware_file'),
               'autorun': ('sha256', 'malware_file'), 'link_click': ('domain', 'phishing')}


class ThreatFeed:
    """One client per process. cfg is a callable returning the settings dict (tm_enabled, tm_contribute)."""

    def __init__(self, cfg=None, data_dir=None, url=SERVICE_URL, transport=None, public_key=PUBLIC_KEY, clock=time.time):
        if data_dir is None:
            from .paths import data_dir as dd
            data_dir = dd()
        if not str(url).lower().startswith('https://'):
            raise ValueError('The threat feed must be reached over HTTPS.')
        self.cfg = cfg or (lambda: {}); self.dir = data_dir; self.url = url.rstrip('/'); self.transport = transport
        self.public_key = public_key; self.clock = clock
        self.cache_file = os.path.join(data_dir, 'threat-feed.json'); self.state_file = os.path.join(data_dir, 'threat-feed-state.json')
        self.lock = threading.RLock(); self.syncing = False
        self.threats = {}; self.feed_issued = 0; self.feed_expires = 0; self.etag = ''
        self.live = {'ok': None, 'verified': None, 'last_error': '', 'last_sync': 0, 'last_try': 0, 'calls': 0, 'reports_sent': 0, 'lookups': 0}
        st = self._read_json(self.state_file)
        st = st if isinstance(st, dict) else {}
        rep = st.get('reported') if isinstance(st.get('reported'), dict) else {}
        sent = st.get('sent') if isinstance(st.get('sent'), list) else []
        self.state = {'reported': {str(k)[:300]: float(v) for k, v in list(rep.items())[:5000] if isinstance(v, (int, float))},
                      'sent': [float(t) for t in sent[:100] if isinstance(t, (int, float))]}
        self._load_cache()

    # ---------- settings ----------
    def settings(self):
        try:
            return self.cfg() or {}
        except Exception:
            return {}

    def enabled(self):
        return self.settings().get('tm_enabled') is True

    def contributing(self):
        return self.enabled() and self.settings().get('tm_contribute') is True

    # ---------- files ----------
    @staticmethod
    def _read_json(path):
        try:
            if os.path.getsize(path) > MAX_REPLY + 4096:
                return None
            with open(path, encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _write_json(self, path, obj):
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            tmp = '%s.%d.tmp' % (path, os.getpid())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(obj, f)
            os.replace(tmp, path)
        except OSError:
            pass

    def _apply(self, payload):
        threats = {}
        for t in payload.get('threats') or []:
            c = _clean_threat(t)
            if c and c['expires_at'] > self.clock():
                threats[(c['type'], c['indicator'])] = c
        with self.lock:
            self.threats = threats; self.feed_issued = payload['issued_at']; self.feed_expires = payload['expires_at']

    def _load_cache(self):
        """The saved feed is checked again on every load: a file edited on disk is thrown away."""
        env = self._read_json(self.cache_file)
        if not env:
            return
        try:
            p = verify_envelope(env.get('envelope'), 'feed', self.clock(), self.public_key)
        except (FeedError, AttributeError):
            self.live['verified'] = False
            self.live['last_error'] = 'The saved threat feed failed its signature check and was ignored.'
            return
        self._apply(p); self.etag = str(env.get('etag') or '')[:80]; self.live['verified'] = True
        self.live['last_sync'] = int(env.get('saved_at') or 0)

    # ---------- transport ----------
    def _http(self, method, path, params=None, body=None, headers=None, timeout=15):
        if not self.enabled():
            raise FeedError('CyberShield Shared Threat Memory is off.')       # off = no network calls, ever
        url = self.url + path + ('?' + urllib.parse.urlencode(params) if params else '')
        if not url.lower().startswith('https://'):
            raise FeedError('The threat feed must be reached over HTTPS.')
        h = {'user-agent': UA, 'accept': 'application/json'}
        h.update(headers or {})
        self.live['calls'] += 1
        if self.transport:
            return self.transport(method, url, body, h, timeout)
        req = urllib.request.Request(url, data=body, headers=h, method=method)
        try:
            with opener().open(req, timeout=timeout) as r:
                data = r.read(MAX_REPLY + 1)
                if len(data) > MAX_REPLY:
                    raise FeedError('The threat feed sent a reply that is too big; it was ignored.', net=True)
                return r.status, {k.lower(): v for k, v in r.headers.items()}, data.decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            try:
                txt = e.read(65536).decode('utf-8', 'replace')
            except Exception:
                txt = ''
            return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, txt
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
            raise FeedError('The CyberShield threat feed is not reachable (%s).' % str(e)[:120], net=True)

    def _note(self, e):
        self.live['ok'] = False; self.live['last_error'] = str(e)[:200]

    # ---------- public API ----------
    def test(self):
        """Test connection: health check plus a signed lookup that must verify. Returns a plain-English result."""
        st, _h, txt = self._http('GET', '/v1/health')
        if st != 200:
            raise FeedError('The threat feed answered HTTP %s.' % st, net=True)
        try:
            h = json.loads(txt)
        except ValueError:
            raise FeedError('The threat feed health answer could not be read.')
        if h.get('public_key_b64') != base64.b64encode(self.public_key).decode():
            raise FeedError('The service is using a different signing key than this CyberShield expects; nothing from it will be trusted.')
        self.lookup('domain', 'cybershield-connection-test.net')
        self.live['ok'] = True; self.live['last_error'] = ''
        return 'Connected. Signatures verified with key %s.' % KEY_FINGERPRINT[:16]

    def sync(self, force=False):
        """Download the verified feed if it changed. Returns the number of verified threats held. Raises FeedError."""
        with self.lock:
            if self.syncing:
                return len(self.threats)
            self.syncing = True
        try:
            hdr = {'if-none-match': self.etag} if self.etag and not force and self.threats else {}
            try:
                st, h, txt = self._http('GET', '/v1/feed', headers=hdr)
            except FeedError as e:
                self._note(e); raise
            if st == 304:
                self.live.update(ok=True, last_sync=int(self.clock()), last_error='')
                return len(self.threats)
            if st != 200:
                e = FeedError('The threat feed answered HTTP %s.' % st, net=True); self._note(e); raise e
            try:
                env = json.loads(txt)
                p = verify_envelope(env, 'feed', self.clock(), self.public_key)
            except ValueError:
                e = FeedError('The threat feed answer could not be read.'); self._note(e); self.live['verified'] = False; raise e
            except FeedError as e:
                self._note(e); self.live['verified'] = False; raise
            if p['issued_at'] < self.feed_issued:
                e = FeedError('The threat feed sent an older copy than the one already saved (possible replay); it was ignored.')
                self._note(e); raise e
            self._apply(p)
            self.etag = str(h.get('etag') or '')[:80]
            self._write_json(self.cache_file, {'envelope': env, 'etag': self.etag, 'saved_at': int(self.clock())})
            self.live.update(ok=True, verified=True, last_sync=int(self.clock()), last_error='')
            return len(self.threats)
        finally:
            with self.lock:
                self.syncing = False

    def maybe_sync_async(self):
        """Background refresh when the feature is on and the saved feed is over an hour old. Never raises, never blocks."""
        now = self.clock()
        if not self.enabled() or self.syncing or now - self.live['last_sync'] < SYNC_EVERY or now - self.live['last_try'] < SYNC_EVERY:
            return False
        self.live['last_try'] = int(now)                     # one attempt per hour even when offline
        threading.Thread(target=lambda: self._quiet(self.sync), daemon=True).start()
        return True

    @staticmethod
    def _quiet(fn):
        try:
            fn()
        except Exception:
            pass

    def lookup(self, kind, value):
        """Signed verdict for one indicator: dict(verdict, decision_trace, threat). Raises FeedError."""
        n = normalize(kind, value)
        if not n:
            raise FeedError('That is not a valid address, domain or SHA-256 hash.')
        nonce = secrets.token_urlsafe(18)
        st, _h, txt = self._http('GET', '/v1/lookup', params={'type': n[0], 'value': n[1], 'nonce': nonce})
        if st != 200:
            raise FeedError('The threat feed answered HTTP %s.' % st, net=st >= 500 or st == 429)
        try:
            p = verify_envelope(json.loads(txt), 'lookup', self.clock(), self.public_key)
        except ValueError:
            raise FeedError('The threat feed answer could not be read.')
        q = p.get('query') or {}
        if p.get('nonce') != nonce or q.get('type') != n[0] or q.get('value') != n[1]:
            raise FeedError('The signed answer was for a different question (possible replay); it was ignored.')
        if p.get('verdict') not in ('verified_threat', 'not_listed', 'protected'):
            raise FeedError('The signed answer had an unknown verdict; it was ignored.')
        self.live['lookups'] += 1
        threat = _clean_threat(p.get('threat')) if p['verdict'] == 'verified_threat' else None
        if p['verdict'] == 'verified_threat' and not threat:
            raise FeedError('The signed answer listed a threat CyberShield will never block; it was ignored.')
        return {'type': n[0], 'indicator': n[1], 'verdict': p['verdict'], 'threat': threat,
                'decision_trace': str(p.get('decision_trace') or '')[:1200], 'signature_ok': True}

    def match(self, kind, value):
        """A verified threat from the saved, signature-checked feed (no network). None when not listed or off."""
        if not self.enabled():
            return None
        n = normalize(kind, value)
        if not n or protected(*n):
            return None
        with self.lock:
            t = self.threats.get(n)
        return t if t and t['expires_at'] > self.clock() else None

    def verified_list(self):
        with self.lock:
            return sorted(self.threats.values(), key=lambda t: -t['last_seen'])

    def report(self, kind, value, signal_kind, attempts=None, platform=None):
        """Send one anonymized signal (only when Contribute is on). Returns True when the service accepted it."""
        if not self.contributing():
            return False
        n = normalize(kind, value)
        if not n or protected(*n) or signal_kind not in KINDS[n[0]]:
            return False
        now = self.clock()
        key = '%s:%s' % n
        with self.lock:
            if now - float(self.state['reported'].get(key, 0)) < REPORT_AGAIN_AFTER:
                return False
            self.state['sent'] = [t for t in self.state['sent'] if now - t < 3600]
            if len(self.state['sent']) >= REPORTS_PER_HOUR:
                return False
            self.state['sent'].append(now); self.state['reported'][key] = now
            if len(self.state['reported']) > 5000:
                self.state['reported'] = dict(sorted(self.state['reported'].items(), key=lambda kv: -kv[1])[:2500])
            self._write_json(self.state_file, self.state)
        ev = {}
        if isinstance(attempts, int) and 1 <= attempts <= 100000:
            ev['attempts'] = attempts
        if platform in ('linux', 'windows'):
            ev['platform'] = platform
        body = json.dumps({'indicator_type': n[0], 'indicator': n[1], 'signal_kind': signal_kind, 'client': 'cybershield/' + VERSION,
                           'evidence': ev}).encode()
        try:
            st, _h, _t = self._http('POST', '/v1/report', body=body, headers={'content-type': 'application/json'}, timeout=10)
        except FeedError as e:
            self._note(e); return False
        if st == 202:
            self.live['reports_sent'] += 1
            return True
        return False

    def status(self):
        with self.lock:
            n = len(self.threats)
        return dict(self.live, enabled=self.enabled(), contribute=self.contributing(), count=n, feed_issued=self.feed_issued,
                     feed_expires=self.feed_expires, fingerprint=hashlib.sha256(self.public_key).hexdigest()[:32], url=self.url)


_CLIENT = None


def client():
    global _CLIENT
    if _CLIENT is None:
        from . import settings as S
        _CLIENT = ThreatFeed(cfg=S.load)
    return _CLIENT


LEGACY_FILES = ('meko-key', 'meko-state.json', 'meko-outbox.jsonl')


def remove_legacy(data_dir=None):
    """1.4.0 dropped the old third-party memory service: delete its saved key, state and outbox from the app folder."""
    if data_dir is None:
        from .paths import data_dir as dd
        data_dir = dd()
    gone = []
    for n in LEGACY_FILES:
        p = os.path.join(data_dir, n)
        try:
            if os.path.islink(p) or os.path.isfile(p):
                os.unlink(p); gone.append(n)
        except OSError:
            pass
    return gone
