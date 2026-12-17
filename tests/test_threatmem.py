"""Threat Memory tests (no network, no PyQt): python3 -m unittest tests/test_threatmem.py
Covers the local engine and the CyberShield Shared Threat Memory client (threatfeed.py): off by default with zero network
calls, Ed25519 signature checks, tamper/replay/expiry rejection, HTTPS-only/no-redirect/2 MB cap, the protected list,
anonymized contributions and the signed on-disk cache."""
import base64, json, os, socket, sys, tempfile, time, types, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cybershield import ed25519, settings, threatfeed as F, threatmem as T  # noqa: E402
import ed25519_testsign as S  # noqa: E402

KP = S.keypair(b'\x07' * 32)
NOW = 1797500000
RFC = [('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '',
        'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
       ('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72',
        '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00')]


def threat(ind='45.95.147.20', typ='ip', **k):
    t = {'type': typ, 'indicator': ind, 'confidence': 0.82, 'source_count': 4, 'network_count': 3, 'corroborated_by': '',
         'first_seen': NOW - 3600, 'last_seen': NOW - 60, 'expires_at': NOW + 7 * 86400, 'decision_trace': 'Verified threat: 4 machines on 3 networks.',
         'record_signature': 'x'}
    t.update(k); return t


def envelope(payload, kp=KP, raw=None):
    p = raw if raw is not None else json.dumps(payload)
    return {'v': 1, 'alg': 'Ed25519', 'key_id': 'k', 'payload': p, 'signature': base64.b64encode(S.sign(kp, F.SIG_CONTEXT + p.encode())).decode()}


def feed_payload(threats, issued=NOW, **k):
    p = {'kind': 'feed', 'service': F.SERVICE, 'version': '1.0.0', 'test': False, 'issued_at': issued, 'expires_at': issued + 6 * 3600,
         'count': len(threats), 'threats': threats}
    p.update(k); return p


class FakeService:
    """Plays the Cloudflare Worker: serves signed answers made with a throwaway test key, records every request."""
    def __init__(self, threats=(), kp=KP):
        self.threats = list(threats); self.kp = kp; self.calls = []; self.feed = None; self.lookup_hook = None; self.status = 200

    def __call__(self, method, url, body, headers, timeout):
        self.calls.append((method, url, body, headers))
        assert url.startswith('https://'), url
        path = url.split('workers.dev', 1)[-1].split('?')[0] if 'workers.dev' in url else '/' + url.split('/', 3)[-1].split('?')[0]
        if path == '/v1/health':
            return 200, {}, json.dumps({'status': 'ok', 'public_key_b64': base64.b64encode(self.kp['public']).decode()})
        if path == '/v1/feed':
            return self.status, {'etag': '"e1"'}, json.dumps(self.feed or envelope(feed_payload(self.threats)))
        if path == '/v1/lookup':
            q = dict(x.split('=', 1) for x in url.split('?', 1)[1].split('&'))
            p = {'kind': 'lookup', 'service': F.SERVICE, 'version': '1.0.0', 'test': False, 'issued_at': NOW, 'expires_at': NOW + 300,
                 'nonce': q['nonce'], 'query': {'type': q['type'], 'value': q['value'].replace('%3A', ':')}, 'verdict': 'not_listed', 'threat': None,
                 'decision_trace': 'No verified community reports.'}
            for t in self.threats:
                if t['indicator'] == p['query']['value']:
                    p.update(verdict='verified_threat', threat=t, decision_trace=t['decision_trace'])
            if self.lookup_hook:
                self.lookup_hook(p)
            return 200, {}, json.dumps(envelope(p, self.kp))
        if path == '/v1/report':
            return 202, {}, '{"status":"accepted"}'
        return 404, {}, '{}'


def client(svc, cfg=None, d=None, clock=lambda: NOW):
    c = {'tm_enabled': True}; c.update(cfg or {})
    return F.ThreatFeed(cfg=lambda: c, data_dir=d or tempfile.mkdtemp(), transport=svc, public_key=KP['public'], clock=clock), c


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vectors_and_tampering(self):
        for pk, m, s in RFC:
            pk, m, s = bytes.fromhex(pk), bytes.fromhex(m), bytes.fromhex(s)
            self.assertTrue(ed25519.verify(pk, m, s))
            bad = bytearray(s); bad[0] ^= 1
            self.assertFalse(ed25519.verify(pk, m, bytes(bad))); self.assertFalse(ed25519.verify(pk, m + b'!', s))
        pk, m, s = bytes.fromhex(RFC[0][0]), b'', bytes.fromhex(RFC[0][2])
        hi = s[:32] + (int.from_bytes(s[32:], 'little') + ed25519._L).to_bytes(32, 'little')    # non-canonical S (malleability)
        self.assertFalse(ed25519.verify(pk, m, hi))
        self.assertFalse(ed25519.verify(pk[:31], m, s)); self.assertFalse(ed25519.verify(pk, m, s[:63])); self.assertFalse(ed25519.verify(None, m, s))

    def test_embedded_key_is_the_deployed_service_key(self):
        self.assertEqual(len(F.PUBLIC_KEY), 32)
        self.assertEqual(F.KEY_FINGERPRINT, '1c273069eb09cea34f0a7bb7e88cc7ce')
        self.assertTrue(F.SERVICE_URL.startswith('https://') and F.SERVICE_URL.endswith('.workers.dev'))


class OffByDefaultTests(unittest.TestCase):
    def test_defaults_are_off(self):
        self.assertIs(settings.DEFAULTS['tm_enabled'], False); self.assertIs(settings.DEFAULTS['tm_contribute'], False)

    def test_off_means_zero_network_calls(self):
        boom = mock.Mock(side_effect=AssertionError('network call while Shared Threat Memory is off'))
        svc = mock.Mock(side_effect=AssertionError('transport used while off'))
        d = tempfile.mkdtemp()
        c = F.ThreatFeed(cfg=lambda: dict(settings.DEFAULTS), data_dir=d)
        c2 = F.ThreatFeed(cfg=lambda: {'tm_enabled': False, 'tm_contribute': True}, data_dir=d, transport=svc)
        with mock.patch('urllib.request.urlopen', boom), mock.patch.object(F, 'opener', boom), mock.patch.object(socket, 'create_connection', boom), \
                mock.patch.object(socket, 'getaddrinfo', boom):
            for x in (c, c2):
                self.assertFalse(x.enabled()); self.assertFalse(x.contributing())
                with self.assertRaises(F.FeedError):
                    x.sync()
                with self.assertRaises(F.FeedError):
                    x.lookup('ip', '45.95.147.20')
                with self.assertRaises(F.FeedError):
                    x.test()
                self.assertFalse(x.report('ip', '45.95.147.20', 'ssh_bruteforce'))
                self.assertIsNone(x.match('ip', '45.95.147.20')); self.assertFalse(x.maybe_sync_async())
            tr = {'action': T.BLOCK, 'local_action': T.BLOCK, 'text': 't', 'entity': '45.95.147.20'}
            ev = {'type': 'ssh_fail', 'ip': '45.95.147.20', 'host': 'h', 'agent': 'ids_agent', 'ts': NOW}
            self.assertIs(T.community(tr, ev, feed=c2), tr); self.assertFalse(T.contribute(tr, ev, feed=c2))
        boom.assert_not_called(); svc.assert_not_called()


class SignatureTests(unittest.TestCase):
    def test_sync_verifies_and_loads_threats(self):
        svc = FakeService([threat(), threat('d' * 64, 'sha256'), threat('evil-login.top', 'domain')])
        c, _ = client(svc)
        self.assertEqual(c.sync(), 3)
        self.assertEqual(c.match('ip', '45.95.147.20')['source_count'], 4); self.assertTrue(c.match('sha256', 'D' * 64))
        self.assertTrue(c.status()['verified'])
        self.assertEqual(svc.calls[0][0], 'GET'); self.assertIn('/v1/feed', svc.calls[0][1])

    def test_tampered_wrong_key_test_expired_future_and_wrong_kind_are_rejected(self):
        good = envelope(feed_payload([threat()]))
        other = S.keypair(b'\x09' * 32)
        cases = {
            'tampered payload': dict(good, payload=good['payload'].replace('45.95.147.20', '45.95.147.21')),
            'tampered signature': dict(good, signature=base64.b64encode(bytes([good['signature'].encode()[0] ^ 0]) and
                                                                         bytes(b ^ (1 if i == 7 else 0) for i, b in enumerate(base64.b64decode(good['signature'])))).decode()),
            'wrong key': envelope(feed_payload([threat()]), kp=other),
            'unsigned': {'v': 1, 'alg': 'Ed25519', 'payload': good['payload']},
            'not base64': dict(good, signature='***'),
            'alg none': dict(good, alg='none'),
            'test data': envelope(feed_payload([threat()], test=True)),
            'expired': envelope(feed_payload([threat()], issued=NOW - 10 * 3600)),
            'from the future': envelope(feed_payload([threat()], issued=NOW + 3600)),
            'too long validity': envelope(feed_payload([threat()], expires_at=NOW + 30 * 86400)),
            'lookup served as feed': envelope(dict(feed_payload([threat()]), kind='lookup')),
            'other service': envelope(dict(feed_payload([threat()]), service='evil')),
        }
        for name, env in cases.items():
            svc = FakeService(); svc.feed = env
            c, _ = client(svc)
            with self.assertRaises(F.FeedError, msg=name):
                c.sync()
            self.assertEqual(c.verified_list(), [], name)
            self.assertIsNone(c.match('ip', '45.95.147.20'), name)

    def test_replayed_older_feed_is_rejected(self):
        svc = FakeService(); svc.feed = envelope(feed_payload([threat()], issued=NOW))
        c, _ = client(svc)
        self.assertEqual(c.sync(), 1)
        svc.feed = envelope(feed_payload([], issued=NOW - 600))
        with self.assertRaises(F.FeedError):
            c.sync(force=True)
        self.assertEqual(len(c.verified_list()), 1)      # the newer verified copy stays

    def test_lookup_is_signed_and_bound_to_its_nonce_and_question(self):
        svc = FakeService([threat()])
        c, _ = client(svc)
        r = c.lookup('ip', '45.95.147.20')
        self.assertEqual(r['verdict'], 'verified_threat'); self.assertTrue(r['signature_ok']); self.assertIn('4 machines', r['decision_trace'])
        self.assertEqual(c.lookup('ip', '45.95.147.99')['verdict'], 'not_listed')
        nonces = [x[1].split('nonce=')[1] for x in svc.calls if 'nonce=' in x[1]]
        self.assertEqual(len(set(nonces)), 2); self.assertTrue(all(F.NONCE_RE.match(n) for n in nonces))
        for hook in (lambda p: p.update(nonce='A' * 24), lambda p: p['query'].update(value='45.95.147.21'), lambda p: p.update(verdict='allow_all'),
                     lambda p: p.update(test=True), lambda p: p.update(kind='feed')):
            svc.lookup_hook = hook
            with self.assertRaises(F.FeedError):
                c.lookup('ip', '45.95.147.20')
        svc.lookup_hook = None
        with self.assertRaises(F.FeedError):
            c.lookup('ip', 'not an ip')

    def test_protected_entries_in_a_signed_feed_are_still_never_used(self):
        svc = FakeService([threat('8.8.8.8'), threat('192.168.1.1'), threat('1.1.1.1'), threat('151.101.1.140'), threat('github.com', 'domain'),
                           threat('45.95.147.20', source_count=1), threat('45.95.147.21', network_count=1)])
        c, _ = client(svc)
        self.assertEqual(c.sync(), 0)
        for ip in ('8.8.8.8', '192.168.1.1', '10.0.0.1', '1.1.1.1', '151.101.1.140'):
            self.assertTrue(F.protected('ip', ip), ip)
        self.assertTrue(F.protected('domain', 'download.windowsupdate.com')); self.assertTrue(F.protected('domain', 'nas.lan'))
        self.assertFalse(F.protected('ip', '45.95.147.20'))

    def test_saved_feed_is_rechecked_and_a_tampered_file_is_ignored(self):
        d = tempfile.mkdtemp(); svc = FakeService([threat()])
        c, _ = client(svc, d=d); c.sync()
        c2, _ = client(FakeService(), d=d)
        self.assertTrue(c2.match('ip', '45.95.147.20'))                    # signed cache reloads
        if os.name != 'nt':
            self.assertEqual(os.stat(os.path.join(d, 'threat-feed.json')).st_mode & 0o077, 0)
        with open(os.path.join(d, 'threat-feed.json')) as f:
            saved = json.load(f)
        saved['envelope']['payload'] = saved['envelope']['payload'].replace('45.95.147.20', '45.95.147.66')
        with open(os.path.join(d, 'threat-feed.json'), 'w') as f:
            json.dump(saved, f)
        c3, _ = client(FakeService(), d=d)
        self.assertIsNone(c3.match('ip', '45.95.147.66')); self.assertIsNone(c3.match('ip', '45.95.147.20'))
        self.assertIs(c3.status()['verified'], False)


class TransportTests(unittest.TestCase):
    def test_https_only_verified_tls_and_no_redirects(self):
        with self.assertRaises(ValueError):
            F.ThreatFeed(cfg=lambda: {}, data_dir=tempfile.mkdtemp(), url='http://cybershield-threat-memory.venuspcs.workers.dev')
        import ssl, urllib.error, urllib.request
        ctx = F.tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED); self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        req = urllib.request.Request(F.SERVICE_URL + '/v1/feed')
        with self.assertRaises(urllib.error.HTTPError):
            F._NoRedirect().redirect_request(req, None, 302, 'Found', {}, 'http://evil.example/feed')

    def test_replies_over_2mb_are_refused(self):
        class Resp:
            status = 200; headers = {}
            def read(self, n=-1):
                return b'x' * (n if n > 0 else 10)
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        seen = []
        fake = types.SimpleNamespace(open=lambda req, timeout=0: seen.append(req) or Resp())
        c = F.ThreatFeed(cfg=lambda: {'tm_enabled': True}, data_dir=tempfile.mkdtemp())
        with mock.patch.object(F, '_OPENER', fake):
            with self.assertRaises(F.FeedError):
                c.sync()
        self.assertTrue(seen[0].full_url.startswith('https://')); self.assertEqual(F.MAX_REPLY, 2 * 1024 * 1024)


class ContributeTests(unittest.TestCase):
    def test_only_anonymized_fields_and_only_when_opted_in(self):
        svc = FakeService()
        c, cfg = client(svc)
        self.assertFalse(c.report('ip', '45.95.147.20', 'ssh_bruteforce'))          # contribute is off
        self.assertEqual(svc.calls, [])
        cfg['tm_contribute'] = True
        self.assertTrue(c.report('ip', '45.95.147.20', 'ssh_bruteforce', attempts=12, platform='linux'))
        body = json.loads(svc.calls[-1][2])
        self.assertEqual(set(body), {'indicator_type', 'indicator', 'signal_kind', 'client', 'evidence'})
        self.assertEqual(set(body['evidence']), {'attempts', 'platform'})
        self.assertFalse(c.report('ip', '45.95.147.20', 'ssh_bruteforce'))          # same indicator once a day
        for bad in (('ip', '192.168.12.140', 'ssh_bruteforce'), ('ip', '8.8.8.8', 'port_scan'), ('domain', 'github.com', 'phishing'),
                    ('ip', '45.95.147.30', 'phishing'), ('sha256', 'zz', 'malware_file')):
            self.assertFalse(c.report(*bad), bad)
        self.assertEqual(len(svc.calls), 1)
        sent = sum(c.report('ip', '45.95.148.%d' % i, 'port_scan') for i in range(1, 40))
        self.assertEqual(sent, F.REPORTS_PER_HOUR - 1)                               # 20 per hour in total

    def test_engine_contributes_only_its_own_strong_evidence(self):
        svc = FakeService(); c, cfg = client(svc, {'tm_contribute': True})
        ev = {'type': 'ssh_fail', 'ip': '45.95.147.20', 'host': 'h', 'agent': 'ids_agent', 'ts': NOW}
        with mock.patch('threading.Thread') as th:
            self.assertFalse(T.contribute({'local_action': T.WARN}, ev, feed=c))
            self.assertFalse(T.contribute({'local_action': T.BLOCK}, dict(ev, ip='192.168.1.5'), feed=c))
            self.assertFalse(T.contribute({'local_action': T.BLOCK}, {'type': 'link_click', 'domain': 'odd-site.top'}, feed=c))
            self.assertTrue(T.contribute({'local_action': T.BLOCK}, ev, feed=c))
            self.assertTrue(T.contribute({'local_action': T.ALLOW}, {'type': 'malware_found', 'hash': 'a' * 64, 'known_bad': True}, feed=c))
        self.assertEqual(th.call_count, 2)


class CommunityTests(unittest.TestCase):
    def test_verified_threat_raises_decision_and_explains_it(self):
        svc = FakeService([threat()]); c, _ = client(svc); c.sync()
        e = T.Engine(T.LocalMemory('shared'))
        ev = {'type': 'auth_fail', 'ip': '45.95.147.20', 'host': 'Cyberdeck-Mini', 'agent': 'ids_agent', 'ts': NOW}
        tr = e.observe(dict(ev)); tr['local_action'] = tr['action']
        self.assertEqual(tr['action'], T.ALLOW)
        tr2 = T.community(tr, ev, feed=c)
        self.assertEqual(tr2['action'], T.BLOCK); self.assertTrue(tr2['community_verified'])
        self.assertIn('Community (signature verified)', tr2['text']); self.assertIn('4 machines on 3 networks', tr2['text'])
        low = FakeService([threat(confidence=0.4)]); cl, _ = client(low); cl.sync()
        self.assertEqual(T.community(tr, ev, feed=cl)['action'], T.WARN)
        self.assertEqual(T.community(tr, dict(ev, ip='45.95.147.99'), feed=c)['action'], T.ALLOW)
        known = T.community(tr, dict(ev, known_device=True), feed=c)
        self.assertNotEqual(known['action'], T.BLOCK)                              # owner's known device is never locked out

    def test_legacy_files_and_settings_are_removed(self):
        d = tempfile.mkdtemp()
        for n in F.LEGACY_FILES:
            open(os.path.join(d, n), 'w').write('old')
        open(os.path.join(d, 'keep.txt'), 'w').write('x')
        self.assertEqual(sorted(F.remove_legacy(d)), sorted(F.LEGACY_FILES))
        self.assertEqual(os.listdir(d), ['keep.txt'])
        with mock.patch.dict(os.environ, {'CYBERSHIELD_DATA': d}):
            with open(os.path.join(d, 'settings.json'), 'w') as f:
                json.dump({settings.LEGACY_PREFIX + 'enabled': True, 'theme': 'high', 'tm_enabled': True}, f)
            s = settings.load()
            self.assertNotIn(settings.LEGACY_PREFIX + 'enabled', s); self.assertEqual(s['theme'], 'high'); self.assertIs(s['tm_enabled'], True)

    def test_lookup_box_parsing(self):
        self.assertEqual(F.guess('45.95.147.20'), ('ip', '45.95.147.20'))
        self.assertEqual(F.guess('https://Evil-Login.top/path?q=1'), ('domain', 'evil-login.top'))
        self.assertEqual(F.guess('A' * 64), ('sha256', 'a' * 64))
        self.assertIsNone(F.guess('<script>')); self.assertIsNone(F.normalize('ip', '045.1.2.3'))


class EngineTests(unittest.TestCase):
    def ev(self, **k):
        k.setdefault('ts', 1797206400); return k

    def test_noise_is_never_saved_or_searched(self):
        mem = T.LocalMemory('shared'); e = T.Engine(mem)
        tr = e.observe(self.ev(host='A', agent='firewall_agent', type='conn_probe', ip='45.1.2.3'))
        self.assertEqual(tr['action'], T.ALLOW); self.assertEqual(mem.signals, []); self.assertEqual(mem.calls, 0)

    def test_cross_machine_correlation_blocks_early(self):
        mem = T.LocalMemory('shared'); e = T.Engine(mem); t = 1797206400
        e.observe(self.ev(ts=t, host='A', agent='firewall_agent', type='port_scan', ip='45.1.2.3', ports=20))
        for i in range(3):
            e.observe(self.ev(ts=t + 60 + i, host='B', agent='ids_agent', type='ssh_fail', ip='45.1.2.3'))
        tr = e.observe(self.ev(ts=t + 200, host='C', agent='ids_agent', type='ssh_fail', ip='45.1.2.3'))
        self.assertEqual(tr['action'], T.BLOCK)
        self.assertIn('A', tr['cross_hosts']); self.assertIn('Decision: BLOCK', tr['text']); self.assertIn('firewall_agent', tr['text'])
        self.assertEqual(len(mem.patterns), 1)

    def test_baseline_does_not_see_other_agents(self):
        mem = T.LocalMemory('agent'); e = T.Engine(mem); t = 1797206400
        e.observe(self.ev(ts=t, host='A', agent='firewall_agent', type='port_scan', ip='45.1.2.3', ports=20))
        tr = e.observe(self.ev(ts=t + 5, host='C', agent='ids_agent', type='ssh_fail', ip='45.1.2.3'))
        self.assertEqual(tr['hits'], 0)

    def test_owner_on_known_device_is_never_blocked(self):
        mem = T.LocalMemory('shared'); e = T.Engine(mem); t = 1797206400
        for i in range(12):
            e.observe(self.ev(ts=t + i, host='A', agent='ids_agent', type='ssh_fail', ip='172.58.1.2'))
        tr = e.observe(self.ev(ts=t + 20, host='A', agent='ids_agent', type='ssh_success', ip='172.58.1.2', known_device=True))
        self.assertNotEqual(tr['action'], T.BLOCK)

    def test_lan_vs_internet(self):
        self.assertTrue(T.is_private('192.168.12.248')); self.assertTrue(T.is_private('100.70.1.2'))
        self.assertFalse(T.is_private('198.51.100.77')); self.assertIn('net:198.51.100.0/24', T.entities({'type': 'ssh_fail', 'ip': '198.51.100.77'}))

    def test_big_shared_domains_never_link(self):
        self.assertEqual(T.entities({'type': 'download', 'domain': 'github.com', 'hash': 'ab'}), ['hash:ab'])
        self.assertEqual(T.entities({'type': 'ssh_fail', 'ip': '10.0.0.5', 'account': 'root'}), ['ip:10.0.0.5'])

class BenchTests(unittest.TestCase):
    def test_challenge3_shared_beats_baseline(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bench'))
        import challenge3 as B
        ev, camps = B.stream(3)
        self.assertTrue(1500 <= len(ev) <= 2000)
        base, _, _ = B.run_mode('baseline', T.LocalMemory('agent'), ev, camps, '')
        shared, _, _ = B.run_mode('shared', T.LocalMemory('shared'), ev, camps, '')
        self.assertGreater(shared['stopped'], base['stopped']); self.assertGreater(shared['caught_early'], base['caught_early'])
        self.assertLessEqual(shared['false_positive_blocks'], 1)


if __name__ == '__main__':
    unittest.main()
