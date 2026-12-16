"""Shared Threat Memory tests (no network, no PyQt): python3 -m unittest tests/test_threatmem.py"""
import json, os, stat, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cybershield import meko, threatmem as T  # noqa: E402

FAKE = meko.KEY_PFX + 'TESTKEY0123456789abcdef'


class FakeMeko:
    """A tiny in-memory Meko MCP server speaking JSON-RPC (SSE-framed like the real one)."""

    def __init__(self, packs=('CyberShield',), can_create=True, down=False):
        self.packs = {n: 'pk-%d' % i for i, n in enumerate(packs)}; self.can_create = can_create; self.down = down
        self.mem = []; self.calls = []; self.msgs = []; self.auth = []; self.convs = {}

    def __call__(self, url, body, headers, timeout):
        if self.down:
            raise meko.MekoError('Meko is not reachable (test).', net=True)
        self.auth.append(headers.get('authorization'))
        m = json.loads(body); self.calls.append(m.get('method'))
        if 'id' not in m:
            return 202, {}, ''
        if m['method'] == 'initialize':
            res = {'serverInfo': {'name': 'fake'}}
        else:
            name, a = m['params']['name'], m['params']['arguments']; self.calls.append(name)
            if name == 'conversation_create':
                out = {'id': self.convs.setdefault(a.get('session_id') or str(len(self.calls)), 'conv-%d' % len(self.convs))}
            elif name == 'datapack_list':
                out = {'datapacks': [{'name': n, 'datapack_id': i} for n, i in self.packs.items() if a.get('query', '').lower() in n.lower()]}
            elif name == 'datapack_create':
                if not self.can_create:
                    out = {'error': 'datapack_limit_reached'}
                else:
                    self.packs[a['name']] = 'pk-%d' % len(self.packs); out = {'datapack_id': self.packs[a['name']]}
            elif name == 'memory_add':
                self.mem.append(dict(a)); out = {'id': 'm%d' % len(self.mem)}
            elif name in ('memory_search', 'context_search'):
                rows = [{'memory': x['text'], 'metadata': x.get('metadata'), 'score': 0.7} for x in self.mem if x['datapack_id'] == a['datapack_id']
                        and (x['conversation_id'] == a['run_id'] if a.get('run_id') else set(a['query'].split()) & set(x['text'].split()))]
                out = {'results': rows} if name == 'memory_search' else {'results': {'memory': rows}, 'token_savings': {'tokens_saved': 42}}
            elif name == 'conversation_add_message':
                self.msgs.append(dict(a)); out = {'id': 'msg'}
            else:
                out = {}
            res = {'content': [{'type': 'text', 'text': json.dumps(out)}]}
        return 200, {'mcp-session-id': 'sess'}, 'event: message\ndata: ' + json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': res}) + '\n\n'


def client(fake, d, **cfg):
    c = {'meko_enabled': True}; c.update(cfg)
    meko.save_key(FAKE, meko.key_path(d))
    return meko.Meko(cfg=lambda: c, data_dir=d, transport=fake, node='test-host')


class KeyTests(unittest.TestCase):
    def test_key_file_is_private_and_masked(self):
        d = tempfile.mkdtemp(); p = meko.key_path(d)
        meko.save_key(FAKE, p)
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        self.assertEqual(meko.read_key(p), FAKE)
        self.assertNotIn(meko.KEY_PFX, meko.mask(FAKE)); self.assertNotIn(FAKE[-4:], meko.mask(FAKE)); self.assertEqual(meko.redact('x ' + FAKE + ' y'), 'x [hidden key] y')
        with self.assertRaises(ValueError):
            meko.save_key('not-a-key', p)

    def test_off_means_no_network(self):
        d = tempfile.mkdtemp(); fake = FakeMeko()
        meko.save_key(FAKE, meko.key_path(d))
        c = meko.Meko(cfg=lambda: {'meko_enabled': False}, data_dir=d, transport=fake)
        self.assertEqual(c.add_signal('CS-SIGNAL ip:1.2.3.4', 'ids_agent', {}), {'skipped': True})
        self.assertEqual(c.recall('ip:1.2.3.4'), [])
        self.assertEqual(fake.calls, [])

    def test_key_never_in_settings_or_state(self):
        d = tempfile.mkdtemp(); fake = FakeMeko(); c = client(fake, d)
        c.add_signal('CS-SIGNAL ids_agent ip:9.9.9.9', 'ids_agent', {'entities': ['ip:9.9.9.9']})
        for f in os.listdir(d):
            if f != 'meko-key':
                with open(os.path.join(d, f)) as fh:
                    self.assertNotIn(FAKE, fh.read())


class ClientTests(unittest.TestCase):
    def test_two_datapacks_created_only_if_needed(self):
        d = tempfile.mkdtemp(); fake = FakeMeko(packs=('CyberShield',)); c = client(fake, d)
        t = c.test()
        self.assertEqual(t['signals'], 'CyberShield'); self.assertEqual(t['patterns'], 'CyberShield-Patterns'); self.assertFalse(t['fallback'])
        self.assertEqual(fake.calls.count('datapack_create'), 1)   # signals pack existed; only the patterns pack was made
        c2 = client(fake, d); c2.test()
        self.assertEqual(fake.calls.count('datapack_create'), 1)   # cached and found: never created twice

    def test_patterns_fall_back_to_signals_pack(self):
        d = tempfile.mkdtemp(); fake = FakeMeko(packs=('CyberShield',), can_create=False); c = client(fake, d)
        t = c.test()
        self.assertTrue(t['fallback']); self.assertEqual(t['patterns_id'], t['signals_id'])
        c.add_pattern('CS-PATTERN confirmed attacker: ip:5.5.5.5', {'entities': ['ip:5.5.5.5']})
        hits = c.recall('ip:5.5.5.5')
        self.assertEqual([h['pack'] for h in hits], ['patterns'])

    def test_signals_and_patterns_go_to_separate_packs_and_recall_both(self):
        d = tempfile.mkdtemp(); fake = FakeMeko(); c = client(fake, d)
        c.add_signal('CS-SIGNAL ids_agent on A saw ip:7.7.7.7', 'ids_agent', {'entities': ['ip:7.7.7.7']})
        c.add_pattern('CS-PATTERN confirmed attacker: ip:7.7.7.7', {'entities': ['ip:7.7.7.7']})
        self.assertNotEqual(fake.mem[0]['datapack_id'], fake.mem[1]['datapack_id'])
        self.assertEqual(fake.mem[0]['agent_id'], 'ids_agent')
        hits = c.recall('ip:7.7.7.7')
        self.assertEqual(sorted(h['pack'] for h in hits), ['patterns', 'signals'])
        self.assertEqual(c.status()['tokens_saved'], 42)
        self.assertTrue(all(a == 'Bearer ' + FAKE for a in fake.auth))

    def test_offline_outbox_then_flush(self):
        d = tempfile.mkdtemp(); fake = FakeMeko(); c = client(fake, d)
        c.test(); fake.down = True
        r = c.add_signal('CS-SIGNAL ip:8.8.4.4', 'ids_agent', {})
        self.assertEqual(r, {'queued': True}); self.assertEqual(c.queued(), 1)
        self.assertEqual(stat.S_IMODE(os.stat(c.outbox).st_mode), 0o600)
        with open(c.outbox) as fh:
            self.assertNotIn(FAKE, fh.read())
        fake.down = False
        self.assertEqual(c.flush(), 1); self.assertEqual(c.queued(), 0); self.assertEqual(len(fake.mem), 1)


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

    def test_meko_memory_filters_by_entity_and_run(self):
        d = tempfile.mkdtemp(); fake = FakeMeko(); c = client(fake, d)
        m1 = T.MekoMemory(c, run='r1'); m2 = T.MekoMemory(c, run='r2'); t = 1797206400
        e1 = T.Engine(m1, run='r1')
        e1.observe(self.ev(ts=t, host='A', agent='firewall_agent', type='port_scan', ip='45.1.2.3', ports=20))
        self.assertTrue(m1.recall(['ip:45.1.2.3', 'net:45.1.2.0/24'], 'B', 'ids_agent', t + 10))
        self.assertEqual(m2.recall(['ip:45.1.2.3', 'net:45.1.2.0/24'], 'B', 'ids_agent', t + 10), [])
        self.assertEqual(m1.recall(['ip:45.1.3.4', 'net:45.1.3.0/24'], 'B', 'ids_agent', t + 10), [])
        # the signal was filed under its /24 bucket conversation and found again through that bucket only
        self.assertTrue(any(x['conversation_id'] == fake.convs.get('cybershield-bucket-' + meko.sha('%s:%s' % (x['datapack_id'], 'net:45.1.2.0/24'), 32)) for x in fake.mem))
        self.assertEqual(m1.recall(['ip:9.9.9.9', 'net:9.9.9.0/24'], 'B', 'ids_agent', t + 10), [])


class BenchTests(unittest.TestCase):
    def test_challenge3_shared_beats_baseline(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bench'))
        import challenge3 as B
        ev, camps = B.stream(3)
        self.assertTrue(1500 <= len(ev) <= 2000)
        base, _, _ = B.run_mode('baseline', T.LocalMemory('agent'), ev, camps, '')
        shared, _, _ = B.run_mode('shared-mock', T.LocalMemory('shared'), ev, camps, '')
        self.assertGreater(shared['stopped'], base['stopped']); self.assertGreater(shared['caught_early'], base['caught_early'])
        self.assertLessEqual(shared['false_positive_blocks'], 1)


if __name__ == '__main__':
    unittest.main()
