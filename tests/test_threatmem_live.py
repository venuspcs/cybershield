"""Live checks against the deployed CyberShield Shared Threat Memory service (skipped unless CYBERSHIELD_LIVE=1):
    CYBERSHIELD_LIVE=1 python3 -m unittest tests/test_threatmem_live.py
Uses the real HTTPS path (certificate checks, no redirects, 2 MB cap) and the signing key built into CyberShield.
With CS_TEST_TOKEN set (maintainers only, temporary), it also checks that the client's pure-Python Ed25519 code verifies a
real multi-source promotion signed by the live service, and that the client refuses test-mode answers."""
import base64, json, os, secrets, sys, tempfile, unittest, urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cybershield import ed25519, threatfeed as F  # noqa: E402

LIVE = os.environ.get('CYBERSHIELD_LIVE') == '1'


@unittest.skipUnless(LIVE, 'set CYBERSHIELD_LIVE=1 to run against the deployed service')
class LiveServiceTests(unittest.TestCase):
    def setUp(self):
        self.c = F.ThreatFeed(cfg=lambda: {'tm_enabled': True}, data_dir=tempfile.mkdtemp())

    def test_connection_and_pinned_key(self):
        self.assertIn(F.KEY_FINGERPRINT[:16], self.c.test())

    def test_public_feed_is_signed_and_verifies(self):
        n = self.c.sync(force=True)
        self.assertTrue(self.c.status()['verified']); self.assertGreaterEqual(n, 0)

    def test_signed_lookups(self):
        self.assertEqual(self.c.lookup('ip', '8.8.8.8')['verdict'], 'protected')
        self.assertEqual(self.c.lookup('domain', 'github.com')['verdict'], 'protected')
        self.assertEqual(self.c.lookup('sha256', secrets.token_hex(32))['verdict'], 'not_listed')

    def test_a_different_key_rejects_the_live_service(self):
        other = F.ThreatFeed(cfg=lambda: {'tm_enabled': True}, data_dir=tempfile.mkdtemp(), public_key=b'\x01' * 32)
        with self.assertRaises(F.FeedError):
            other.sync(force=True)
        with self.assertRaises(F.FeedError):
            other.lookup('ip', '45.95.147.1')

    @unittest.skipUnless(os.environ.get('CS_TEST_TOKEN'), 'needs the temporary maintainer test token')
    def test_live_promotion_signature_verifies_in_python_and_test_data_is_refused(self):
        tok = os.environ['CS_TEST_TOKEN']; value = secrets.token_hex(32)
        def call(method, path, body=None, sim='81.2.69.1'):
            req = urllib.request.Request(F.SERVICE_URL + path, data=json.dumps(body).encode() if body else None, method=method,
                                         headers={'content-type': 'application/json', 'user-agent': F.UA, 'X-CS-Test-Token': tok, 'X-CS-Test-Reporter-IP': sim})
            with F.opener().open(req, timeout=30) as r:
                return json.loads(r.read(F.MAX_REPLY))
        last = None
        for sim in ('81.2.69.31', '91.198.174.31', '81.2.69.32'):
            last = call('POST', '/v1/report', {'indicator_type': 'sha256', 'indicator': value, 'signal_kind': 'malware_file', 'client': 'cybershield/1.4.0'}, sim)
        self.assertEqual(last['test_evaluation']['decision'], 'promote')
        env = call('GET', '/v1/lookup?type=sha256&value=%s&nonce=%s' % (value, secrets.token_urlsafe(18)))
        self.assertTrue(ed25519.verify(F.PUBLIC_KEY, F.SIG_CONTEXT + env['payload'].encode(), base64.b64decode(env['signature'])))
        p = json.loads(env['payload'])
        self.assertEqual(p['verdict'], 'verified_threat'); self.assertTrue(p['test'])
        with self.assertRaises(F.FeedError):
            F.verify_envelope(env, 'lookup')                     # signed, but test data: the app never uses it
        bad = dict(env, payload=env['payload'].replace('verified_threat', 'not_listed'))
        self.assertFalse(ed25519.verify(F.PUBLIC_KEY, F.SIG_CONTEXT + bad['payload'].encode(), base64.b64decode(env['signature'])))


if __name__ == '__main__':
    unittest.main()
