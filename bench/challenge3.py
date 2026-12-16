#!/usr/bin/env python3
"""ContextCon Challenge 3 "Remember the Attacker": synthetic event stream + benchmark for CyberShield Shared Threat Memory.

Modes:
  baseline     each detector agent on each machine sees only its own past signals (no shared memory)
  shared-mock  agents share signals + confirmed patterns through an in-process mock of Meko (offline, for tests)
  live-meko    agents share through the real Meko datapacks (signals: "CyberShield", patterns: "CyberShield-Patterns")

  python3 bench/challenge3.py                       # baseline vs shared-mock, offline
  python3 bench/challenge3.py --live-meko           # adds the live Meko run (key: --key-file, $CYBERSHIELD_MEKO_KEY,
                                                    #   /workspace/secrets/cybershield-meko-token or /workspace/secrets/meko-token)
The key is never printed or logged; it is copied to a private temp folder (mode 600) for the run and removed after."""
import argparse, json, os, random, shutil, statistics, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cybershield import threatmem as T  # noqa: E402

HOSTS = ['Cyberdeck', 'The-Rig', 'Cyberdeck-Mini', 'Cyberdeck-Micro']
START = 1797206400   # 2026-12-14 00:00 UTC
SPAN = 48 * 3600
OWNER = 'richard'
FENCE = chr(96) * 3
GOOD_DOMAINS = ['github.com', 'veteranprepper.org', 'x.com', 'wikipedia.org', 'debian.org', 'flathub.org', 'weather.gov', 'youtube.com', 'kiwix.org', 'arrl.org']
SHADY_OK = ['bit.ly', 'tinyurl.com', 'new-forum-signup.net', 'free-ham-manuals.info', 'cdn-files-mirror.org']


def pub_ip(r, net=None):
    if net:
        return '%s.%d' % (net, r.randint(2, 250))
    a = r.choice([5, 23, 31, 37, 45, 62, 77, 80, 89, 91, 103, 109, 141, 146, 176, 185, 193, 194, 212, 217])
    return '%d.%d.%d.%d' % (a, r.randint(0, 255), r.randint(0, 255), r.randint(2, 250))


def h(r):
    return '%064x' % r.getrandbits(256)


def stream(seed=3):
    r = random.Random(seed); ev = []
    def add(t, **k):
        k['ts'] = int(t); ev.append(k)
    def rt():
        return START + r.randint(0, SPAN - 1)
    lan = ['192.168.12.%d' % i for i in (140, 151, 177, 248, 60, 61, 62)]
    # ---------- benign owner traffic ----------
    for _ in range(200):
        add(rt(), host=r.choice(HOSTS), agent='ids_agent', type='ssh_success', ip=r.choice(lan), account=OWNER, known_device=True, label='benign')
    for _ in range(60):                                   # typos at home
        t = rt(); hst = r.choice(HOSTS); ip = r.choice(lan)
        for i in range(r.randint(1, 2)):
            add(t + i * 20, host=hst, agent='ids_agent', type='ssh_fail', ip=ip, account=OWNER, label='benign')
        add(t + 70, host=hst, agent='ids_agent', type='ssh_success', ip=ip, account=OWNER, known_device=True, label='benign')
    for _ in range(30):                                   # owner on the road (T-Mobile), known laptop, a typo, then a second machine
        t = rt(); ip = '172.58.%d.%d' % (r.randint(0, 255), r.randint(2, 250)); hs = r.sample(HOSTS, 2)
        add(t, host=hs[0], agent='ids_agent', type='ssh_fail', ip=ip, account=OWNER, known_device=True, label='benign')
        add(t + 40, host=hs[0], agent='ids_agent', type='ssh_success', ip=ip, account=OWNER, known_device=True, label='benign')
        add(t + 600, host=hs[1], agent='ids_agent', type='ssh_success', ip=ip, account=OWNER, known_device=True, label='benign')
    for _ in range(300):
        add(rt(), host=r.choice(HOSTS), agent='web_guard_agent', type='link_click', domain=r.choice(GOOD_DOMAINS), label='benign')
    for _ in range(20):                                   # shorteners / odd but harmless sites, sometimes followed by a download
        t = rt(); hst = r.choice(HOSTS); d = r.choice(SHADY_OK)
        add(t, host=hst, agent='web_guard_agent', type='link_click', domain=d, suspicious=True, label='benign')
        if r.random() < 0.5:
            add(t + 90, host=hst, agent='malware_agent', type='download', domain=d, hash=h(r), unknown=True, label='benign')
    goods = [h(r) for _ in range(40)]
    for _ in range(170):
        add(rt(), host=r.choice(HOSTS), agent='malware_agent', type='download', domain=r.choice(GOOD_DOMAINS), hash=r.choice(goods), label='benign')
    for _ in range(20):                                   # new tool installed on two machines
        t = rt(); hs = r.sample(HOSTS, 2); x = h(r)
        add(t, host=hs[0], agent='malware_agent', type='download', domain='github.com', hash=x, unknown=True, label='benign')
        add(t + 1800, host=hs[1], agent='malware_agent', type='exec', domain='github.com', hash=x, unknown=True, label='benign')
    for _ in range(25):
        t = rt(); hst = r.choice(HOSTS); ip = r.choice(lan)
        add(t, host=hst, agent='ids_agent', type='auth_fail', account=OWNER, ip=ip, label='benign')
        add(t + 60, host=hst, agent='web_guard_agent', type='password_reset', account=OWNER, ip=ip, known_device=True, label='benign')
    for _ in range(10):
        add(rt(), host=r.choice(HOSTS), agent='ids_agent', type='new_device', account=OWNER, ip=r.choice(lan), device='pixel-%d' % r.randint(1, 99), label='benign')
    # ---------- internet background (unplanted noise) ----------
    for _ in range(450):
        add(rt(), host=r.choice(HOSTS), agent='firewall_agent', type='conn_probe', ip=pub_ip(r), label='background')
    for _ in range(60):
        add(rt(), host=r.choice(HOSTS), agent='ids_agent', type='ssh_fail', ip=pub_ip(r), account=r.choice(['root', 'admin', 'ubuntu', 'pi']), label='background')
    for _ in range(30):
        add(rt(), host=r.choice(HOSTS), agent='firewall_agent', type='port_scan', ip=pub_ip(r), ports=r.randint(3, 6), label='background')
    # ---------- planted campaigns ----------
    camps = []; nets = iter(['185.220.%d' % i for i in range(101, 140)] + ['45.155.%d' % i for i in range(1, 60)])
    def camp(kind, steps, t0):
        cid = 'C%02d' % (len(camps) + 1); t = t0
        for i, s in enumerate(steps):
            t += s.pop('gap', r.randint(600, 4200))
            add(t, campaign=cid, step=i, last=len(steps) - 1, label='attack', **s)
        camps.append({'id': cid, 'kind': kind, 'steps': len(steps), 'start': t0})
        return cid
    spray_nets = []
    for k in range(4):                                    # slow SSH spray across the fleet
        n = next(nets); spray_nets.append(n); ip = pub_ip(r, n); hs = r.sample(HOSTS, 4); users = ['root', 'admin', OWNER]
        st = [dict(host=hs[0], agent='firewall_agent', type='port_scan', ip=ip, ports=12 + k)]
        st += [dict(host=hs[1], agent='ids_agent', type='ssh_fail', ip=ip, account=users[i % 3], gap=r.randint(60, 300)) for i in range(3)]
        ip2 = pub_ip(r, n) if k % 2 else ip
        st += [dict(host=hs[2], agent='ids_agent', type='ssh_fail', ip=ip2, account=users[i % 3], gap=r.randint(60, 300)) for i in range(3)]
        st += [dict(host=hs[3], agent='ids_agent', type='ssh_fail', ip=ip2, account=OWNER, gap=r.randint(60, 300)) for i in range(2)]
        st += [dict(host=hs[3], agent='ids_agent', type='ssh_success', ip=ip2, account=OWNER)]
        camp('fleet-ssh-spray', st, START + 2 * 3600 + k * 5 * 3600)
    mal_hashes = []
    for k in range(3):                                    # phishing link -> download -> second machine -> run
        d = ['proton-vpn-free.download', 'arrl-exam-pool.com', 'getac-drivers.support'][k]; x = h(r); mal_hashes.append((d, x)); hs = r.sample(HOSTS, 2); ip = pub_ip(r, next(nets))
        st = [dict(host=hs[0], agent='web_guard_agent', type='link_click', domain=d, suspicious=True, lookalike=True),
              dict(host=hs[0], agent='malware_agent', type='download', domain=d, hash=x, ip=ip, unknown=True),
              dict(host=hs[1], agent='malware_agent', type='download', domain=d, hash=x, ip=ip, unknown=True),
              dict(host=hs[1], agent='malware_agent', type='exec', hash=x, unknown=True)]
        camp('phish-to-malware', st, START + 3 * 3600 + k * 7 * 3600)
    for k in range(3):                                    # account takeover: password guessing -> reset -> MFA fatigue -> new device
        n = next(nets); hs = r.sample(HOSTS, 3); acct = [OWNER, 'diamond', 'admin'][k]
        st = [dict(host=hs[0], agent='ids_agent', type='auth_fail', account=acct, ip=pub_ip(r, n), gap=r.randint(30, 120)) for _ in range(3)]
        st += [dict(host=hs[1], agent='web_guard_agent', type='password_reset', account=acct, ip=pub_ip(r, n)),
               dict(host=hs[2], agent='ids_agent', type='mfa_denied', account=acct, ip=pub_ip(r, n)),
               dict(host=hs[2], agent='ids_agent', type='session_established', account=acct, ip=pub_ip(r, n), device='unknown-%d' % k)]
        camp('account-takeover', st, START + 5 * 3600 + k * 9 * 3600)
    for k in range(2):                                    # scan two machines, then guess into a third
        ip = pub_ip(r, next(nets)); hs = r.sample(HOSTS, 3)
        st = [dict(host=hs[0], agent='firewall_agent', type='port_scan', ip=ip, ports=20), dict(host=hs[1], agent='firewall_agent', type='port_scan', ip=ip, ports=20),
              dict(host=hs[2], agent='ids_agent', type='ssh_fail', ip=ip, account='root'), dict(host=hs[2], agent='ids_agent', type='ssh_fail', ip=ip, account='root', gap=90),
              dict(host=hs[2], agent='ids_agent', type='ssh_success', ip=ip, account='root')]
        camp('scan-then-exploit', st, START + 8 * 3600 + k * 11 * 3600)
    ip = pub_ip(r, next(nets)); hst = r.choice(HOSTS)   # loud brute force (every mode should catch this)
    camp('loud-bruteforce', [dict(host=hst, agent='ids_agent', type='ssh_fail', ip=ip, account='root', gap=15) for _ in range(12)] +
         [dict(host=hst, agent='ids_agent', type='ssh_success', ip=ip, account='root', gap=15)], START + 20 * 3600)
    camp('known-malware', [dict(host=r.choice(HOSTS), agent='web_guard_agent', type='link_click', domain='free-solar-ebook.top', suspicious=True, lookalike=True),
                           dict(host=r.choice(HOSTS), agent='malware_agent', type='download', domain='free-solar-ebook.top', hash=h(r), known_bad=True),
                           dict(host=r.choice(HOSTS), agent='malware_agent', type='exec', hash=h(r), known_bad=True)], START + 22 * 3600)
    for k in range(2):                                    # repeat attackers: back a day later from the same /24 on other machines
        n = spray_nets[k]; hs = r.sample(HOSTS, 2); ip = pub_ip(r, n)
        camp('repeat-attacker', [dict(host=hs[0], agent='ids_agent', type='ssh_fail', ip=ip, account='root'),
                                 dict(host=hs[1], agent='ids_agent', type='ssh_fail', ip=ip, account='admin', gap=200),
                                 dict(host=hs[1], agent='ids_agent', type='ssh_success', ip=ip, account='admin', gap=200)], START + 34 * 3600 + k * 4 * 3600)
    d, x = mal_hashes[0]                                  # same malware hash comes back from a new domain
    camp('repeat-malware', [dict(host=HOSTS[3], agent='malware_agent', type='download', domain='proton-vpn-premium.click', hash=x, unknown=True),
                            dict(host=HOSTS[3], agent='malware_agent', type='exec', hash=x, unknown=True)], START + 40 * 3600)
    ev.sort(key=lambda e: (e['ts'], e.get('step', 0)))
    for i, e in enumerate(ev):
        e['id'] = 'E%04d' % i
    return ev, camps


def run_mode(name, mem, ev, camps, run):
    traces = []
    eng = T.Engine(mem, run=run, record_traces=(name == 'live-meko'),
                   trace_filter=lambda tr: tr['action'] != T.ALLOW)
    t0 = time.time()
    for i, e in enumerate(ev):
        e2 = {k: v for k, v in e.items() if k not in ('label', 'campaign', 'step', 'last')}
        tr = eng.observe(e2); tr['label'] = e['label']; tr['campaign'] = e.get('campaign'); tr['step'] = e.get('step'); tr['last'] = e.get('last')
        traces.append(tr)
        if name == 'live-meko' and i % 100 == 0:
            print('  live-meko: %d/%d events, %.0fs' % (i, len(ev), time.time() - t0), flush=True)
    secs = time.time() - t0
    per = []
    for c in camps:
        st = [t for t in traces if t['campaign'] == c['id']]
        fb = next((t['step'] for t in st if t['action'] == T.BLOCK), None)
        fw = next((t['step'] for t in st if t['action'] != T.ALLOW), None)
        last = c['steps'] - 1
        per.append({'id': c['id'], 'kind': c['kind'], 'steps': c['steps'], 'first_block_step': fb, 'first_warn_step': fw,
                    'stopped': fb is not None, 'caught_early': fb is not None and fb < last, 'steps_early': (last - fb) if fb is not None else None})
    ben = [t for t in traces if t['label'] == 'benign']; bg = [t for t in traces if t['label'] == 'background']
    early = [p['steps_early'] for p in per if p['stopped']]
    m = {'mode': name, 'events': len(ev), 'campaigns': len(camps), 'stopped': sum(p['stopped'] for p in per), 'caught_early': sum(p['caught_early'] for p in per),
         'completed': sum(not p['stopped'] for p in per), 'avg_steps_early': round(statistics.mean(early), 2) if early else 0,
         'median_steps_early': statistics.median(early) if early else 0, 'warned_before_completion': sum(p['first_warn_step'] is not None and p['first_warn_step'] < p['steps'] - 1 for p in per),
         'benign_events': len(ben), 'false_positive_blocks': sum(t['action'] == T.BLOCK for t in ben), 'benign_step_up_warnings': sum(t['action'] == T.WARN for t in ben),
         'background_events': len(bg), 'background_blocked': sum(t['action'] == T.BLOCK for t in bg), 'memory_searches': eng.stats['recalls'],
         'signals_saved': eng.stats['signals_saved'], 'patterns_promoted': eng.stats['patterns_promoted'], 'traces_saved': eng.stats['traces_saved'],
         'cross_machine_decisions': sum(1 for t in traces if t['cross_hosts']), 'seconds': round(secs, 1)}
    return m, per, traces


def walkthroughs(traces, camps):
    kinds = {c['id']: c['kind'] for c in camps}; picks = []; seen = set()
    for want in ('fleet-ssh-spray', 'phish-to-malware', 'repeat-attacker', 'account-takeover', 'repeat-malware'):
        t = next((t for t in traces if t['campaign'] and kinds[t['campaign']] == want and t['action'] == T.BLOCK and t['hits']), None)
        if t and t['campaign'] not in seen:
            seen.add(t['campaign']); picks.append((want, t))
    fp = next((t for t in traces if t['label'] == 'benign' and t['action'] == T.WARN), None)
    if fp:
        picks.append(('benign step-up (owner on a known device)', fp))
    return picks


def table(results):
    keys = [('campaigns', 'Planted attack campaigns'), ('stopped', 'Attacks stopped before completing'), ('caught_early', 'Caught at least 1 step early'),
            ('completed', 'Attacks that completed'), ('avg_steps_early', 'Average steps early (stopped attacks)'), ('warned_before_completion', 'Warned before the final step'),
            ('false_positive_blocks', 'False-positive blocks (benign)'), ('benign_step_up_warnings', 'Benign step-up warnings'), ('background_blocked', 'Internet background blocked'),
            ('cross_machine_decisions', 'Decisions using another machine\'s signals'), ('memory_searches', 'Memory searches'), ('signals_saved', 'Risk signals saved'),
            ('patterns_promoted', 'Patterns promoted'), ('traces_saved', 'Decision traces saved to Meko'), ('meko_calls', 'Meko MCP calls'),
            ('patterns_recalled', 'Pattern hits recalled from Meko'), ('signals_recalled', 'Signal hits recalled from Meko'), ('seconds', 'Run time (s)')]
    out = ['| Metric | ' + ' | '.join(r['mode'] for r in results) + ' |', '|---|' + '---|' * len(results)]
    for k, lab in keys:
        out.append('| %s | %s |' % (lab, ' | '.join(str(r.get(k, '-')) for r in results)))
    return '\n'.join(out)


def find_key(arg):
    if arg:
        return open(arg).read().strip()
    if os.environ.get('CYBERSHIELD_MEKO_KEY'):
        return os.environ['CYBERSHIELD_MEKO_KEY'].strip()
    for p in ('/workspace/secrets/cybershield-meko-token', '/workspace/secrets/meko-token'):
        if os.path.exists(p):
            return open(p).read().strip()
    return ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--live-meko', action='store_true', help='also run against the real Meko datapacks')
    ap.add_argument('--key-file'); ap.add_argument('--seed', type=int, default=3)
    ap.add_argument('--signals-pack', default='CyberShield'); ap.add_argument('--patterns-pack', default='CyberShield-Patterns')
    ap.add_argument('--out', default=os.path.join(os.getcwd(), 'challenge3-out'))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    ev, camps = stream(a.seed)
    with open(os.path.join(a.out, 'events.jsonl'), 'w') as f:
        for e in ev:
            f.write(json.dumps(e) + '\n')
    print('stream: %d events (%d attack, %d benign, %d background), %d planted campaigns' % (
        len(ev), sum(e['label'] == 'attack' for e in ev), sum(e['label'] == 'benign' for e in ev), sum(e['label'] == 'background' for e in ev), len(camps)), flush=True)
    results, pers, wt_src, live = [], {}, None, None
    for name, mem in (('baseline', T.LocalMemory('agent')), ('shared-mock', T.LocalMemory('shared'))):
        m, per, tr = run_mode(name, mem, ev, camps, ''); results.append(m); pers[name] = per
        if name == 'shared-mock':
            wt_src = tr
    if a.live_meko:
        from cybershield import meko
        key = find_key(a.key_file)
        if not key:
            sys.exit('No Meko key found (use --key-file or CYBERSHIELD_MEKO_KEY).')
        tmp = tempfile.mkdtemp(prefix='cs-meko-'); os.chmod(tmp, 0o700)
        try:
            meko.save_key(key, meko.key_path(tmp)); key = None
            run = 'c3-%d' % int(time.time())
            client = meko.Meko(cfg=lambda: {'meko_enabled': True, 'meko_signals_pack': a.signals_pack, 'meko_patterns_pack': a.patterns_pack}, data_dir=tmp, node='challenge3-bench')
            info = client.test()
            print('live Meko: signals -> "%s", patterns -> "%s"%s, run tag %s' % (info['signals'], info['patterns'], ' (fallback to signals pack)' if info['fallback'] else '', run), flush=True)
            m, per, tr = run_mode('live-meko', T.MekoMemory(client, run), ev, camps, run)
            client.flush(); st = client.status()
            m.update({'meko_calls': st['calls'], 'meko_reads': st['reads'], 'meko_writes': st['writes'], 'signals_synced': st['signals_synced'],
                      'patterns_synced': st['patterns_synced'], 'traces_synced': st['traces_synced'], 'signals_recalled': st['signals_recalled'],
                      'patterns_recalled': st['patterns_recalled'], 'tokens_saved': st['tokens_saved'], 'queued': st['queued'], 'last_error': st['last_error'],
                      'signals_pack': info['signals'], 'patterns_pack': info['patterns'], 'run': run})
            results.append(m); pers['live-meko'] = per; wt_src = tr; live = m
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    md = ['# CyberShield Shared Threat Memory: Challenge 3 benchmark', '',
          'Stream: %d events over 48 hours on 4 machines (%s), %d planted multi-step campaigns.' % (len(ev), ', '.join(HOSTS), len(camps)), '', table(results), '',
          '## Per-campaign (first blocked step / steps early)', '', '| Campaign | Kind | Steps | ' + ' | '.join(pers) + ' |', '|---|---|---|' + '---|' * len(pers)]
    for i, c in enumerate(camps):
        cells = []
        for n in pers:
            p = pers[n][i]
            cells.append('blocked step %d (%d early)' % (p['first_block_step'] + 1, p['steps_early']) if p['stopped'] else 'completed')
        md.append('| %s | %s | %d | %s |' % (c['id'], c['kind'], c['steps'], ' | '.join(cells)))
    md += ['', '## Decision Trace walkthroughs (%s)' % ('live Meko' if live else 'shared memory, offline mock'), '']
    for want, t in walkthroughs(wt_src, camps):
        md += ['### %s (%s, event %s)' % (want, t['campaign'] or 'benign', t['id']), '', FENCE, t['text'], FENCE, '']
    rep = '\n'.join(md)
    with open(os.path.join(a.out, 'report.md'), 'w') as f:
        f.write(rep)
    with open(os.path.join(a.out, 'results.json'), 'w') as f:
        json.dump({'results': results, 'campaigns': pers}, f, indent=1)
    print(table(results)); print('\nreport: %s' % os.path.join(a.out, 'report.md'))


if __name__ == '__main__':
    main()
