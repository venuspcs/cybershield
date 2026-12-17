"""Threat Memory engine (CyberShield 1.1.0, community feed since 1.4.0): "Remember the Attacker".

CyberShield's detectors act as separate agents (firewall_agent, ids_agent, malware_agent, web_guard_agent). Each one
turns what it sees into an event with entities (ip:, net:, acct:, dom:, hash:, dev:). Before deciding allow /
step-up-warn / block, the engine recalls prior risk signals and confirmed attacker patterns that share an entity from
LocalMemory (memory on this computer). Only risk signals and confirmed patterns are saved, never benign noise. Every
decision gets a plain-English Decision Trace.

Since 1.4.0 the optional CyberShield Shared Threat Memory (threatfeed.py, off by default) adds the public community
feed: threats that several independent CyberShield machines on different networks reported and the service verified
and signed. A signature-checked community match is added to the decision trace and can raise the decision to block."""
import ipaddress, json, math, os, re, time

ALLOW, WARN, BLOCK = 'allow', 'step-up-warn', 'block'
WARN_AT, BLOCK_AT = 0.50, 0.80
SAVE_AT = 0.15           # events below this local severity are noise: never saved, never searched
HALF_LIFE = 12 * 3600    # a raw signal's weight halves every 12 hours
PATTERN_HALF_LIFE = 30 * 86400
LINK = {'ip': 1.0, 'hash': 1.0, 'dom': 1.0, 'dev': 0.9, 'acct': 0.55, 'net': 0.7}
AGENTS = ('firewall_agent', 'ids_agent', 'malware_agent', 'web_guard_agent')
COMPLETION_TYPES = ('ssh_success', 'session_established', 'exec')
ACCOUNT_TYPES = ('auth_fail', 'password_reset', 'mfa_denied', 'new_device', 'session_established')
ACCT_ONLY_CAP = 0.45
COUNTING_TYPES = ('ssh_fail', 'auth_fail', 'port_scan', 'conn_probe')   # repeats of these are the attack; other repeats count once per host
SIGNAL_SEV_CAP = 0.6
# big shared sites and link shorteners: millions of people use them, so they never link two events together
SHARED_DOMAINS = {'github.com', 'githubusercontent.com', 'raw.githubusercontent.com', 'google.com', 'youtube.com', 'microsoft.com', 'apple.com', 'amazon.com',
                  'debian.org', 'ubuntu.com', 'flathub.org', 'mozilla.org', 'wikipedia.org', 'x.com', 'twitter.com', 'cloudflare.com', 'kiwix.org',
                  'weather.gov', 'arrl.org', 'veteranprepper.org', 'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'drive.google.com', 'dropbox.com'}   # evidence linked only by an account name adds at most this much

WHAT = {
    'ssh_fail': 'failed SSH login', 'ssh_success': 'successful SSH login', 'port_scan': 'port scan', 'conn_probe': 'single blocked connection',
    'auth_fail': 'failed account sign-in', 'password_reset': 'password-reset request', 'mfa_denied': 'denied sign-in approval (MFA push)',
    'new_device': 'sign-in from a new device', 'session_established': 'account session opened from a new device', 'link_click': 'clicked link',
    'download': 'download', 'exec': 'program started from a download', 'malware_found': 'malware found by the virus scanner', 'lookup': 'manual lookup',
    'autorun': 'suspicious startup entry',
}


def _a(w):
    return ('an ' if w[:1].lower() in 'aeiou' else 'a ') + w


LAN_NETS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')]


def is_private(ip):
    """Home-network addresses only (RFC 1918, CGNAT, ULA, loopback, link-local). Documentation ranges such as 198.51.100.0/24
    count as internet addresses, the way a real attacker's would."""
    try:
        a = ipaddress.ip_address(ip)
        return a.is_loopback or a.is_link_local or any(a in n for n in LAN_NETS if n.version == a.version)
    except ValueError:
        return False


def entities(ev):
    out = []
    ip = ev.get('ip')
    if ip:
        out.append('ip:' + ip)
        if not is_private(ip):
            try:
                out.append('net:' + str(ipaddress.ip_network(ip + ('/24' if ':' not in ip else '/64'), strict=False)))
            except ValueError:
                pass
    for k, p in (('account', 'acct'), ('domain', 'dom'), ('hash', 'hash'), ('device', 'dev')):
        if k == 'account' and ev.get('type') not in ACCOUNT_TYPES:
            continue                              # usernames guessed over SSH (root, admin...) are not identities worth linking on
        if ev.get(k):
            v = str(ev[k]).lower()
            if k == 'domain' and (v in SHARED_DOMAINS or any(v.endswith('.' + d) for d in SHARED_DOMAINS)):
                continue
            out.append('%s:%s' % (p, v))
    return out


ENT_RE = re.compile(r'\b(ip|net|acct|dom|hash|dev):([^\s,;|]+)')


def ents_in(text, meta=None):
    s = set(m.group(1) + ':' + m.group(2).rstrip('.') for m in ENT_RE.finditer(text or ''))
    for e in (meta or {}).get('entities') or []:
        s.add(str(e))
    return s


def bucket_keys(ents):
    """Which shared-memory buckets an event belongs to: the /24 (or /64) for internet addresses, else the address itself, plus
    any file hash, domain, account and device."""
    nets = [e for e in ents if e.startswith('net:')]
    keys = list(nets)
    for e in ents:
        if e.startswith('ip:') and not nets:
            keys.append(e)
        elif e.split(':', 1)[0] in ('hash', 'dom', 'acct', 'dev'):
            keys.append(e)
    return keys


def severity(ev):
    """The detecting agent's own read of one event, 0..1, before any memory."""
    t = ev.get('type'); ext = ev.get('ip') and not is_private(ev['ip']); known = ev.get('known_device')
    if t == 'ssh_fail':
        return 0.15 if ext else 0.03
    if t == 'ssh_success':
        return 0.30 if ext and not known else 0.0
    if t == 'port_scan':
        return 0.35 if int(ev.get('ports', 0)) >= 10 else 0.2
    if t == 'conn_probe':
        return 0.08
    if t == 'auth_fail':
        return 0.15 if ext else 0.04
    if t == 'password_reset':
        return 0.30 if ext and not known else 0.04
    if t == 'mfa_denied':
        return 0.40
    if t in ('new_device', 'session_established'):
        return 0.30 if ext and not known else 0.05
    if t == 'link_click':
        return 0.45 if ev.get('lookalike') else 0.12 if ev.get('suspicious') else 0.0
    if t == 'download':
        return 0.95 if ev.get('known_bad') else 0.25 if ev.get('unknown') else 0.0
    if t == 'exec':
        return 0.95 if ev.get('known_bad') else 0.30 if ev.get('unknown') else 0.0
    if t == 'malware_found':
        return 0.95
    if t == 'autorun':
        return 0.35 if ev.get('high') else 0.15
    return 0.0


def signal_text(ev, sev, host, agent, run=''):
    ents = entities(ev)
    tail = ' run=%s' % run if run else ''
    return ('CS-SIGNAL %s on %s saw %s (severity %.2f) at %s: %s%s' % (
        agent, host, _a(WHAT.get(ev['type'], ev['type'])), sev, time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ev['ts'])), ' '.join(ents), tail))


class LocalMemory:
    """In-process memory. scope='agent' = baseline (each detector on each host sees only its own signals);
    scope='shared' = every detector shares one store."""
    name = 'local'

    def __init__(self, scope='shared'):
        self.scope = scope; self.signals = []; self.patterns = []; self.traces = []; self.calls = 0

    def _key(self, host, agent):
        return (host, agent) if self.scope == 'agent' else ('*', '*')

    def add_signal(self, sig):
        self.signals.append(sig)
        if len(self.signals) > 5000:
            del self.signals[:1000]

    def add_pattern(self, pat):
        self.patterns.append(pat)

    def add_trace(self, tr):
        self.traces.append(tr)

    def recall(self, ents, host, agent, now):
        self.calls += 1; k = self._key(host, agent); es = set(ents); out = []
        for s in self.signals:
            if self._key(s['host'], s['agent']) == k and s['ts'] <= now and es & set(s['entities']):
                out.append(dict(s, pack='signals', score=round(len(es & set(s['entities'])) / max(1, len(es)), 3), source='local:signals'))
        for p in self.patterns:
            if self._key(p['host'], p['agent']) == k and p['ts'] <= now and es & set(p['entities']):
                out.append(dict(p, pack='patterns', score=1.0, source='local:patterns'))
        return out


def _ago(sec):
    sec = max(0, int(sec))
    return '%d min ago' % (sec // 60) if sec < 5400 else '%.1f h ago' % (sec / 3600) if sec < 172800 else '%d days ago' % (sec // 86400)


class Engine:
    def __init__(self, memory, run='', on_trace=None, record_traces=True, trace_filter=None):
        self.mem = memory; self.run = run; self.on_trace = on_trace; self.record = record_traces
        self.trace_filter = trace_filter or (lambda tr: tr['action'] != ALLOW)
        self.promoted = set(); self.stats = {'events': 0, 'recalls': 0, 'signals_saved': 0, 'patterns_promoted': 0, 'traces_saved': 0}

    def weight(self, hit, ents, now):
        shared = set(ents) & set(hit['entities'])
        link = max(LINK.get(e.split(':', 1)[0], 0.5) for e in shared) if shared else 0
        if hit['pack'] == 'patterns':
            return min(0.95, 0.9 * link * 0.5 ** ((now - hit['ts']) / PATTERN_HALF_LIFE))
        return hit['sev'] * link * 0.5 ** ((now - hit['ts']) / HALF_LIFE)

    def observe(self, ev, persist=True):
        """Decide on one event. Returns the decision trace dict."""
        self.stats['events'] += 1
        host, agent, now = ev['host'], ev['agent'], ev['ts']
        ents = entities(ev); sev = severity(ev)
        hits = []
        if sev >= SAVE_AT or ev.get('type') == 'lookup' or ev.pop('force_recall', False):
            hits = self.mem.recall(ents, host, agent, now); self.stats['recalls'] += 1
        contrib = sorted(((self.weight(h, ents, now), h) for h in hits), key=lambda x: -x[0])
        best = {}
        for w, h in contrib:
            if w < 0.01:
                continue
            k = id(h) if (h['pack'] == 'patterns' or h['type'] in COUNTING_TYPES) else (h['type'], h['host'])
            if k not in best:
                best[k] = (w, h)
        contrib = sorted(best.values(), key=lambda x: -x[0])[:12]
        keep = 1 - sev; acct_keep = 1.0
        for w, h in contrib:
            if all(e.startswith('acct:') for e in set(ents) & set(h['entities'])):
                acct_keep *= (1 - w)
            else:
                keep *= (1 - w)
        keep *= max(acct_keep, 1 - ACCT_ONLY_CAP)
        steps = {ev['type']} | {h['type'] for _, h in contrib if h['pack'] == 'signals'}
        steps.discard('conn_probe')
        chain = min(0.45, 0.15 * (len(steps) - 2)) if len(steps) >= 3 and contrib else 0.0
        keep *= (1 - chain)
        risk = round(1 - keep, 3)
        action = BLOCK if risk >= BLOCK_AT else WARN if risk >= WARN_AT else ALLOW
        trusted = ev.get('known_device') or (ev.get('ip') and is_private(ev['ip']))
        capped = False
        if action == BLOCK and trusted and not ev.get('known_bad'):
            action, capped = WARN, True               # never lock the owner out from a known device: ask for step-up instead
        tr = self.trace(ev, ents, sev, contrib, risk, action, capped, chain, steps)
        if persist and ev.get('type') != 'lookup':
            if sev >= SAVE_AT or action != ALLOW:
                ssev = round(max(sev, min(SIGNAL_SEV_CAP, risk) if action != ALLOW else sev), 3)
                sig = {'host': host, 'agent': agent, 'type': ev['type'], 'sev': ssev, 'ts': now, 'entities': ents, 'text': signal_text(ev, ssev, host, agent, self.run)}
                self.mem.add_signal(sig); self.stats['signals_saved'] += 1
            self.maybe_promote(ev, ents, contrib, action, tr)
            if self.record and self.trace_filter(tr):
                self.mem.add_trace(tr); self.stats['traces_saved'] += 1
        if self.on_trace:
            self.on_trace(tr)
        return tr

    def maybe_promote(self, ev, ents, contrib, action, tr):
        if action != BLOCK and not ev.get('known_bad'):
            return
        sigs = [h for _, h in contrib if h['pack'] == 'signals']
        hosts = {ev['host']} | {h['host'] for h in sigs}; agents = {ev['agent']} | {h['agent'] for h in sigs}
        if len(sigs) < 2 or (len(hosts) < 2 and len(agents) < 2):
            if not ev.get('known_bad'):
                return
        all_ents = set(e for e in ents if not e.startswith('acct:'))
        for h in sigs:
            all_ents |= set(e for e in h['entities'] if not e.startswith('acct:'))
        key = tuple(sorted(e for e in all_ents if e.split(':')[0] in ('ip', 'hash', 'dom', 'dev')))[:6]
        if not key or key in self.promoted or any(set(key) <= set(k) for k in self.promoted):
            return
        self.promoted.add(key)
        stages = [h['type'] for h in sorted(sigs, key=lambda h: h['ts'])] + [ev['type']]
        text = ('CS-PATTERN confirmed attacker: %s. Steps seen: %s. Hosts: %s. Detectors: %s. Confirmed by %s on %s at %s.%s' % (
            ' '.join(sorted(all_ents)), ' > '.join(stages), ', '.join(sorted(hosts)), ', '.join(sorted(agents)), ev['agent'], ev['host'],
            time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ev['ts'])), (' run=%s' % self.run) if self.run else ''))
        self.mem.add_pattern({'host': ev['host'], 'agent': ev['agent'], 'ts': ev['ts'], 'entities': sorted(all_ents), 'stages': stages,
                              'hosts': sorted(hosts), 'agents': sorted(agents), 'text': text})
        self.stats['patterns_promoted'] += 1
        tr['promoted'] = sorted(all_ents)
        tr['text'] += '\nPromoted to confirmed attacker patterns: %s.' % ', '.join(sorted(all_ents))

    def trace(self, ev, ents, sev, contrib, risk, action, capped, chain=0.0, steps=()):
        who = ev.get('ip') or ev.get('domain') or ev.get('hash') or ev.get('account') or '?'
        what = WHAT.get(ev['type'], ev['type'])
        lines = ['Decision: %s, %s %s on %s at %s.' % (action.upper(), what, ('from ' + ev['ip']) if ev.get('ip') else ('for ' + who), ev['host'],
                                                       time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(ev['ts'])))]
        detail = ', '.join('%s %s' % (k, ev[k]) for k in ('account', 'domain', 'hash', 'ports', 'device') if ev.get(k))
        lines.append('Detector: %s on %s fired on %s%s. Its own severity score: %.2f.' % (ev['agent'], ev['host'], _a(what), (' (' + detail + ')') if detail else '', sev))
        if sev < SAVE_AT and ev.get('type') != 'lookup':
            lines.append('Shared memory: not searched, because this event alone is ordinary traffic (below %.2f).' % SAVE_AT)
        elif not contrib:
            lines.append('Shared memory: searched %s for %s and found nothing related.' % (getattr(self.mem, 'name', 'memory'), ' '.join(ents)))
        else:
            np = sum(1 for _, h in contrib if h['pack'] == 'patterns')
            lines.append('Shared memory: found %d earlier signal(s) and %d confirmed pattern(s) that share %s%s:' % (len(contrib) - np, np, 'an entity' if len(ents) == 1 else 'entities',
                                                                                                      ' (strongest 8 shown)' if len(contrib) > 8 else ''))
            for i, (w, h) in enumerate(contrib[:8], 1):
                shared = sorted(set(ents) & set(h['entities']))
                sc = ('score %.2f, ' % h['score']) if h.get('score') is not None else ''
                if h['pack'] == 'patterns':
                    lines.append('  %d. [pattern; %s%s] confirmed attacker %s (steps %s) - adds %.2f' % (i, sc, h['source'], ' '.join(shared), ' > '.join(h.get('stages') or []) or '?', w))
                else:
                    lines.append('  %d. [signal; %s%s] %s on %s saw %s (severity %.2f, %s), matched on %s - adds %.2f' % (
                        i, sc, h['source'], h['agent'], h['host'], _a(WHAT.get(h['type'], h['type'])), h['sev'], _ago(ev['ts'] - h['ts']), ' '.join(shared), w))
        parts = ['%.2f' % sev] + ['%.2f' % w for w, _ in contrib]
        if chain:
            parts.append('%.2f' % chain)
            lines.append('Multi-step: %d different attack steps are tied to the same attacker (%s), which adds a chain bonus of %.2f.' % (
                len(steps), ', '.join(WHAT.get(x, x) for x in sorted(steps)), chain))
        lines.append('Risk: combined as 1 - (1-%s) = %.2f. Step-up line %.2f, block line %.2f.' % (') x (1-'.join(parts), risk, WARN_AT, BLOCK_AT))
        hosts = sorted({h['host'] for _, h in contrib if h['host'] not in ('?', ev['host'])}); agents = sorted({h['agent'] for _, h in contrib if h['agent'] not in ('?', ev['agent'])})
        why = []
        if any(h['pack'] == 'patterns' for _, h in contrib):
            why.append('it matches a confirmed attacker pattern')
        if chain:
            why.append('it is step %d of a multi-step attack' % len(steps))
        if hosts:
            why.append('the same attacker was already seen on %s' % ', '.join(hosts))
        if agents:
            why.append('other detectors (%s) already reported it' % ', '.join(agents))
        if action == BLOCK:
            reason = 'Blocked because the risk crossed the block line' + (': ' + '; '.join(why) if why else '') + '.'
        elif action == WARN:
            reason = ('Step-up warning instead of a block, because this comes from a trusted device or the home network.' if capped else
                      'Step-up warning because the risk crossed the step-up line' + (': ' + '; '.join(why) if why else '') + '.')
        else:
            reason = 'Allowed because the risk stayed under the step-up line.'
        lines.append('Why: ' + reason)
        plan = {BLOCK: ['Block %s on %s' % (who, ev['host']), 'Save the signal to shared threat memory', 'Alert the owner'],
                WARN: ['Ask for step-up confirmation before allowing %s' % what, 'Save the signal to shared threat memory'],
                ALLOW: ['Allow it']}[action]
        return {'ts': ev['ts'], 'host': ev['host'], 'agent': ev['agent'], 'type': ev['type'], 'entity': who, 'entities': ents, 'sev': sev, 'risk': risk,
                'action': action, 'hits': len(contrib), 'patterns': sum(1 for _, h in contrib if h['pack'] == 'patterns'),
                'cross_hosts': hosts, 'cross_agents': agents, 'text': '\n'.join(lines), 'reasoning': reason[:1500], 'plan': plan,
                'summary': '%s: %s %s on %s (risk %.2f)' % (action.upper(), what, who, ev['host'], risk), 'id': ev.get('id', '')}


# ---------- app wiring: decision traces on disk for the Threat Memory tab ----------
def traces_path():
    from .paths import data_dir
    return os.path.join(data_dir(), 'logs', 'decision-traces.jsonl')


def save_trace(tr):
    try:
        with open(traces_path(), 'a') as f:
            f.write(json.dumps({k: tr[k] for k in ('ts', 'host', 'agent', 'type', 'entity', 'risk', 'action', 'hits', 'patterns', 'text')}) + '\n')
    except OSError:
        pass


def load_traces(limit=300):
    try:
        with open(traces_path()) as f:
            lines = f.readlines()[-limit:]
    except OSError:
        return []
    out = []
    for l in reversed(lines):
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


_APP_ENGINE = None


def _keep_trace(tr):
    return tr['type'] != 'lookup' and (tr['action'] != ALLOW or tr['hits'] or tr['sev'] >= SAVE_AT or tr.get('community_verified'))


def app_engine():
    """The engine the app's detectors use: memory on this computer (the community feed is layered on in app_observe)."""
    global _APP_ENGINE
    if _APP_ENGINE is None:
        from . import threatfeed
        threatfeed.remove_legacy()
        _APP_ENGINE = Engine(LocalMemory('shared'))
    return _APP_ENGINE


COMMUNITY_BLOCK_AT = 0.60     # a signed, verified community threat at or above this confidence raises the decision to block


def community(tr, ev, feed=None):
    """Add the CyberShield Shared Threat Memory verdict (saved, signature-checked feed; no network here) to a decision.
    Off = unchanged. Never raises."""
    try:
        from . import threatfeed
        feed = feed or threatfeed.client()
        if not feed.enabled():
            return tr
        feed.maybe_sync_async()
        hit = None
        for k, kind in (('ip', 'ip'), ('hash', 'sha256'), ('domain', 'domain')):
            if ev.get(k):
                hit = feed.match(kind, ev[k])
                if hit:
                    break
        if not hit:
            return tr
        tr = dict(tr, community_verified=True, community=hit)
        trusted = ev.get('known_device') or (ev.get('ip') and is_private(ev['ip']))
        if tr['action'] != BLOCK and not trusted:
            tr['action'] = BLOCK if hit['confidence'] >= COMMUNITY_BLOCK_AT else (WARN if tr['action'] == ALLOW else tr['action'])
            tr['summary'] = '%s: %s %s on %s (community verified threat)' % (tr['action'].upper(), WHAT.get(ev['type'], ev['type']), tr['entity'], ev['host'])
        tr['text'] += ('\nCommunity (signature verified): %s is a verified CyberShield Shared Threat Memory threat, confidence %d%%, '
                       'reported by %d machines on %d networks.\nCommunity decision trace: %s' % (
                           hit['indicator'], round(hit['confidence'] * 100), hit['source_count'], hit['network_count'], hit['decision_trace']))
        return tr
    except Exception:
        return tr


def contribute(tr, ev, feed=None):
    """When "Contribute anonymized threat signals" is on, send this computer's own strong local evidence (a BLOCK this
    machine reached by itself, or a known-bad file) as one anonymized signal. Runs in its own thread; never raises."""
    try:
        from . import threatfeed
        feed = feed or threatfeed.client()
        if not feed.contributing() or tr.get('local_action') != BLOCK and not ev.get('known_bad'):
            return False
        m = threatfeed.SIGNAL_KIND.get(ev.get('type'))
        if not m:
            return False
        kind, signal = m
        value = ev.get({'ip': 'ip', 'sha256': 'hash', 'domain': 'domain'}[kind])
        if not value or (kind == 'domain' and not ev.get('lookalike')):
            return False
        if kind == 'ip' and is_private(value):
            return False
        import threading
        threading.Thread(target=lambda: feed.report(kind, value, signal, platform='windows' if os.name == 'nt' else 'linux'), daemon=True).start()
        return True
    except Exception:
        return False


def app_observe(**ev):
    """Detectors call this (from a worker thread). Never raises."""
    import socket
    try:
        ev.setdefault('ts', time.time()); ev.setdefault('host', socket.gethostname())
        tr = app_engine().observe(ev)
        tr['local_action'] = tr['action']
        tr = community(tr, ev)
        if _keep_trace(tr):
            save_trace(tr)
        contribute(tr, ev)
        return tr
    except Exception as e:
        return {'action': ALLOW, 'text': 'Threat memory error: %s' % str(e)[:200], 'risk': 0, 'error': True}
