"""Meko Shared Threat Memory client (CyberShield 1.1.0). Optional and OFF by default: with it off, CyberShield
makes no network calls at all. When the user turns it on in Settings and pastes their own Meko API key, risk signals
and confirmed attacker patterns are shared through Meko so every CyberShield on every machine remembers the attacker.

Transport: MCP over HTTPS (JSON-RPC tools/call) at https://mcp.mekodata.ai/mcp, Bearer key + User-Agent, the same
protocol AIME 3.0.2 uses. Two datapacks: raw risk signals (default "CyberShield") and confirmed attacker patterns
(default "CyberShield-Patterns"; if that pack can't be found or created, patterns fall back to the signals pack).
The key lives in DATA_DIR/meko-key, mode 0600. It is never logged, never sent to a peer, never in settings.json.
Offline or Meko down: writes wait in DATA_DIR/meko-outbox.jsonl and are sent later."""
import hashlib, json, os, re, socket, ssl, threading, time, urllib.error, urllib.request

from . import VERSION

MEKO_URL = 'https://mcp.mekodata.ai/mcp'
DEFAULT_SIGNALS = 'CyberShield'
DEFAULT_PATTERNS = 'CyberShield-Patterns'
UA = 'CyberShield/%s (free security suite; +https://github.com/venuspcs/cybershield)' % VERSION
KEY_PFX = 'mk' + 'o' + '_'          # Meko's key prefix, assembled so no key-shaped text ever appears in the code or UI
KEY_RE = re.compile('^' + KEY_PFX + r'[A-Za-z0-9_-]{8,200}$')
SECRET_RE = re.compile(KEY_PFX + r'[A-Za-z0-9_-]+')
MAX_OUTBOX = 2000
MAX_REPLY = 2 * 1024 * 1024        # bytes; a bigger Meko reply is refused instead of filling memory


def redact(s):
    return SECRET_RE.sub('[hidden key]', str(s if s is not None else ''))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Meko is never followed to another address: urllib would otherwise re-send the Authorization header (the API key)
    to wherever a 301/302 points, even a plain-http or foreign host."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'redirect refused (CyberShield never follows Meko redirects)', headers, fp)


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


def win_owner_only(path):
    """Windows: the key file gets an ACL with inheritance removed and only the current user (by SID) allowed in."""
    if os.name != 'nt':
        return False
    from .win import winhost as H
    sid = H.user_sid()
    if not sid:
        return False
    r = H.run(['icacls', path, '/inheritance:r', '/grant:r', '*%s:(R,W,D)' % sid], timeout=30)
    return r.ok


def sha(s, n=64):
    return hashlib.sha256(str(s).encode()).hexdigest()[:n]


# ---------- key store (mode 600, never in settings) ----------
def key_path(d=None):
    if d is None:
        from .paths import data_dir
        d = data_dir()
    return os.path.join(d, 'meko-key')


def read_key(path=None):
    path = path or key_path()
    try:
        st = os.stat(path)
        if os.name != 'nt' and st.st_mode & 0o077:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        with open(path) as f:
            k = f.read().strip()
        return k if KEY_RE.match(k) else ''
    except OSError:
        return ''


def save_key(key, path=None):
    path = path or key_path()
    k = str(key or '').strip()
    if not KEY_RE.match(k):
        raise ValueError('That does not look like a Meko API key. Copy it again from your Meko account page.')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    try:
        os.unlink(tmp)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(k + '\n')
    os.chmod(tmp, 0o600)
    win_owner_only(tmp)
    os.replace(tmp, path)
    win_owner_only(path)
    return True


def clear_key(path=None):
    try:
        os.unlink(path or key_path()); return True
    except OSError:
        return False


def mask(key):
    """What Settings shows for a saved key: dots only, no prefix and no characters of the key."""
    return '\u2022' * 16 if key else ''


# ---------- MCP reply parsing ----------
def parse_rpc(text, rid):
    t = str(text or '')
    if t.lstrip()[:1] in ('{', '['):
        try:
            return json.loads(t)
        except ValueError:
            pass
    hit = None
    for line in t.splitlines():
        if not line.startswith('data:'):
            continue
        try:
            j = json.loads(line[5:].strip())
            if isinstance(j, dict) and (j.get('id') == rid or hit is None):
                hit = j
        except ValueError:
            pass
    return hit


def tool_data(result):
    result = result or {}
    txt = ''.join((c or {}).get('text', '') for c in result.get('content') or [])
    data = result.get('structuredContent')
    if data is None:
        data = txt
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            pass
    return data


def rows(v):
    """Pull a list of result rows out of any Meko reply shape."""
    if isinstance(v, list):
        return v
    if isinstance(v, dict):
        for k in ('results', 'memories', 'memory', 'items', 'hits', 'datapacks'):
            x = v.get(k)
            if isinstance(x, list):
                return x
            if isinstance(x, dict):
                r = rows(x)
                if r:
                    return r
    return []


def tokens_saved(ctx):
    if not isinstance(ctx, dict):
        return 0
    try:
        top = float((ctx.get('token_savings') or {}).get('tokens_saved') or 0)
    except (TypeError, ValueError, AttributeError):
        top = 0
    if top > 0:
        return int(top)
    s = 0
    for holder in (ctx.get('token_savings'), ctx.get('results'), ctx):
        if isinstance(holder, dict):
            for k, v in holder.items():
                if k not in ('token_savings', 'results') and isinstance(v, dict):
                    try:
                        s += max(0, float(v.get('tokens_saved') or 0))
                    except (TypeError, ValueError):
                        pass
    return int(s)


class MekoError(Exception):
    def __init__(self, msg, net=False, auth=False):
        super().__init__(redact(msg)[:300]); self.net = net; self.auth = auth


class Meko:
    """One client per process. cfg is a callable returning the settings dict (meko_enabled, meko_signals_pack, meko_patterns_pack)."""

    def __init__(self, cfg=None, key_file=None, data_dir=None, url=MEKO_URL, transport=None, node=None, log=None):
        if data_dir is None:
            from .paths import data_dir as dd
            data_dir = dd()
        if transport is None and not str(url).lower().startswith('https://'):
            raise ValueError('Meko must be reached over HTTPS.')
        self.cfg = cfg or (lambda: {}); self.key_file = key_file or key_path(data_dir); self.dir = data_dir; self.url = url
        self.transport = transport; self.node = node or socket.gethostname(); self.log = log
        self.state_file = os.path.join(data_dir, 'meko-state.json'); self.outbox = os.path.join(data_dir, 'meko-outbox.jsonl')
        try:
            with open(self.state_file) as f:
                self.state = json.load(f) or {}
        except (OSError, ValueError):
            self.state = {}
        self.state.setdefault('packs', {}); self.state.setdefault('conv', {})
        self.lock = threading.RLock(); self.rid = 0; self.sid = ''; self.inited = False
        self.live = {'ok': None, 'last_error': '', 'last_sync': 0, 'calls': 0, 'reads': 0, 'writes': 0, 'tokens_saved': 0,
                     'signals_synced': 0, 'patterns_synced': 0, 'traces_synced': 0, 'patterns_recalled': 0, 'signals_recalled': 0,
                     'quota': False, 'last_search': None, 'patterns_fallback': False}

    # ---------- settings ----------
    def settings(self):
        try:
            return self.cfg() or {}
        except Exception:
            return {}

    def signals_name(self):
        return (str(self.settings().get('meko_signals_pack') or '').strip() or DEFAULT_SIGNALS)

    def patterns_name(self):
        return (str(self.settings().get('meko_patterns_pack') or '').strip() or DEFAULT_PATTERNS)

    def enabled(self):
        return self.settings().get('meko_enabled') is True and bool(read_key(self.key_file))

    def _save_state(self):
        try:
            tmp = self.state_file + '.tmp'
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(self.state, f)
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    def _note(self, e):
        self.live['ok'] = False; self.live['last_error'] = redact(e)[:200]
        if 'free_tier_limit_reached' in self.live['last_error']:
            self.live['quota'] = True

    # ---------- transport ----------
    def _post(self, body, headers, timeout):
        if self.transport:
            return self.transport(self.url, body, headers, timeout)
        if not self.url.lower().startswith('https://'):
            raise MekoError('Meko must be reached over HTTPS.')
        req = urllib.request.Request(self.url, data=body, headers=headers, method='POST')
        try:
            with opener().open(req, timeout=timeout) as r:
                data = r.read(MAX_REPLY + 1)
                if len(data) > MAX_REPLY:
                    raise MekoError('Meko sent a reply that is too big; it was ignored.', net=True)
                return r.status, {k.lower(): v for k, v in r.headers.items()}, data.decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            try:
                txt = e.read(65536).decode('utf-8', 'replace')
            except Exception:
                txt = ''
            return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, txt
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
            raise MekoError('Meko is not reachable (%s).' % e, net=True)

    def rpc(self, method, params, timeout=15, notify=False):
        key = read_key(self.key_file)
        if not key:
            raise MekoError('No Meko API key saved.')
        with self.lock:
            self.rid += 1; rid = self.rid
        headers = {'content-type': 'application/json', 'accept': 'application/json, text/event-stream', 'authorization': 'Bearer ' + key, 'user-agent': UA}
        if self.sid:
            headers['mcp-session-id'] = self.sid
        msg = {'jsonrpc': '2.0', 'method': method, 'params': params}
        if not notify:
            msg['id'] = rid
        status, hdrs, text = self._post(json.dumps(msg).encode(), headers, timeout)
        if hdrs.get('mcp-session-id'):
            self.sid = hdrs['mcp-session-id']
        if status in (401, 403):
            raise MekoError('Meko did not accept the API key (HTTP %s).' % status, auth=True)
        if status == 404 and self.sid:
            self.sid = ''; self.inited = False
        if not (200 <= status < 300):
            raise MekoError('Meko answered HTTP %s.' % status, net=status >= 500 or status in (404, 429))
        if notify:
            return None
        m = parse_rpc(text, rid)
        if not m:
            raise MekoError('Meko sent an empty reply.', net=True)
        if m.get('error'):
            raise MekoError('Meko: ' + str(m['error'].get('message') or m['error']))
        return m.get('result')

    def _init(self):
        if self.inited:
            return
        self.rpc('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'CyberShield', 'version': VERSION}})
        try:
            self.rpc('notifications/initialized', {}, 5, notify=True)
        except MekoError:
            pass
        self.inited = True

    def tool(self, name, args, timeout=20):
        self._init()
        res = self.rpc('tools/call', {'name': name, 'arguments': args}, timeout)
        data = tool_data(res)
        if (res or {}).get('isError') or (isinstance(data, dict) and data.get('error')):
            det = data.get('error', '') + (' (%s)' % data['detail'] if data.get('detail') else '') if isinstance(data, dict) else data
            raise MekoError('%s: %s' % (name, det))
        self.live['calls'] += 1; self.live['ok'] = True; self.live['last_error'] = ''; self.live['last_sync'] = time.time()
        return data

    # ---------- datapacks + conversations ----------
    def conversation(self, pack_id, session, title, agent='cybershield'):
        k = '%s|%s|%s' % (pack_id or '-', agent, session)
        if k in self.state['conv']:
            return self.state['conv'][k]
        args = {'agent_id': agent, 'session_id': 'cybershield-' + sha('%s:%s:%s' % (self.node, pack_id, session), 32), 'title': str(title)[:120],
                'metadata': json.dumps({'app': 'CyberShield', 'version': VERSION, 'node': self.node})}
        if pack_id:
            args['datapack_id'] = pack_id
        c = self.tool('conversation_create', args)
        cid = (c or {}).get('id') or (c or {}).get('conversation_id') if isinstance(c, dict) else None
        if not cid:
            raise MekoError('Meko did not return a conversation id.')
        self.state['conv'][k] = cid
        if len(self.state['conv']) > 500:
            for x in list(self.state['conv'])[:-500]:
                del self.state['conv'][x]
        self._save_state()
        return cid

    def bucket(self, pack_id, key):
        """One shared Meko conversation per entity bucket (net:/24, hash:, dom:, acct:, dev:). Its session id doesn't depend on the
        machine or the detector, so every CyberShield files signals about the same attacker under the same conversation, and
        memory_search can be narrowed to exactly that bucket (run_id) instead of relying on fuzzy similarity for addresses and hashes."""
        k = 'bucket|%s|%s' % (pack_id, key)
        if k in self.state['conv']:
            return self.state['conv'][k]
        c = self.tool('conversation_create', {'agent_id': 'correlator_agent', 'session_id': 'cybershield-bucket-' + sha('%s:%s' % (pack_id, key), 32),
                                              'title': ('CyberShield threat bucket ' + key)[:120], 'datapack_id': pack_id,
                                              'metadata': json.dumps({'app': 'CyberShield', 'bucket': key})})
        cid = (c or {}).get('id') or (c or {}).get('conversation_id') if isinstance(c, dict) else None
        if not cid:
            raise MekoError('Meko did not return a conversation id.')
        self.state['conv'][k] = cid
        if len(self.state['conv']) > 5000:
            for x in list(self.state['conv'])[:-5000]:
                del self.state['conv'][x]
        self._save_state()
        return cid

    def _find_pack(self, want, create, description):
        cid = self.conversation('', 'setup', 'CyberShield setup')
        lst = self.tool('datapack_list', {'conversation_id': cid, 'query': want})
        hit = next((d for d in rows(lst) if str(d.get('datapack_name') or d.get('name') or '').lower() == want.lower()), None)
        if not hit and create:
            hit = self.tool('datapack_create', {'name': want, 'conversation_id': cid, 'description': description})
        pid = (hit or {}).get('datapack_id') or (hit or {}).get('id') if isinstance(hit, dict) else None
        return pid

    def pack(self, kind):
        """kind = 'signals' or 'patterns'. Returns (datapack_id, datapack_name). Patterns fall back to the signals pack."""
        with self.lock:
            want = self.signals_name() if kind == 'signals' else self.patterns_name()
            p = self.state['packs'].get(kind)
            if p and p.get('name') == want and p.get('id'):
                if kind == 'patterns':
                    self.live['patterns_fallback'] = bool(p.get('fallback'))
                return p['id'], p.get('real', want)
            if kind == 'signals':
                pid = self._find_pack(want, True, 'CyberShield shared threat memory: raw risk signals (failed logins, port scans, risky links and downloads) from every CyberShield detector on every machine.')
                if not pid:
                    raise MekoError('Meko did not return a datapack id for "%s".' % want)
                self.state['packs'][kind] = {'name': want, 'id': pid, 'real': want}
            else:
                sid, sname = self.pack('signals')
                pid = None
                if want.lower() != sname.lower():
                    try:
                        pid = self._find_pack(want, self.settings().get('meko_patterns_create', True) is not False,
                                              'CyberShield confirmed attacker patterns: multi-step attacks and repeat attackers promoted from the raw signals.')
                    except MekoError as e:
                        if e.net or e.auth:
                            raise
                        self._note(e); pid = None
                if pid:
                    self.state['packs'][kind] = {'name': want, 'id': pid, 'real': want, 'fallback': False}
                else:
                    self.state['packs'][kind] = {'name': want, 'id': sid, 'real': sname, 'fallback': want.lower() != sname.lower()}
                self.live['patterns_fallback'] = self.state['packs'][kind]['fallback']
            self._save_state()
            return self.state['packs'][kind]['id'], self.state['packs'][kind]['real']

    # ---------- outbox ----------
    def _queue(self, entry):
        try:
            lines = []
            try:
                with open(self.outbox) as f:
                    lines = [l for l in f.read().split('\n') if l]
            except OSError:
                pass
            entry = dict(entry, at=time.time()); lines.append(json.dumps(entry))
            lines = lines[-MAX_OUTBOX:]
            fd = os.open(self.outbox, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write('\n'.join(lines) + '\n')
        except OSError:
            pass

    def queued(self):
        try:
            with open(self.outbox) as f:
                return sum(1 for l in f if l.strip())
        except OSError:
            return 0

    def _send(self, entry):
        pid, _ = self.pack(entry['kind'])
        cid = self.bucket(pid, entry['bucket']) if entry.get('bucket') else self.conversation(pid, entry['session'], entry['title'], entry.get('agent', 'cybershield'))
        a = dict(entry['args'], datapack_id=pid, conversation_id=cid)
        out = self.tool(entry['tool'], a)
        self.live['writes'] += 1
        if entry['tool'] == 'memory_add':
            evs = [str(r.get('event', '')).upper() for r in rows(out) if isinstance(r, dict)]
            self.live['mem_events'] = self.live.get('mem_events', {})
            for e in evs or ['?']:
                self.live['mem_events'][e] = self.live['mem_events'].get(e, 0) + 1
        return out

    def write(self, entry):
        if not self.enabled():
            return {'skipped': True}
        try:
            r = self._send(entry)
            if self.queued():
                self.flush()
            return {'ok': True, 'result': r}
        except MekoError as e:
            self._note(e)
            if e.net:
                self._queue(entry); return {'queued': True}
            return {'error': self.live['last_error']}

    def flush(self):
        if not self.enabled():
            return 0
        try:
            with open(self.outbox) as f:
                lines = [l for l in f.read().split('\n') if l]
        except OSError:
            return 0
        sent = 0
        while lines:
            try:
                e = json.loads(lines[0])
            except ValueError:
                lines.pop(0); continue
            try:
                self._send(e); sent += 1; lines.pop(0)
            except MekoError as err:
                self._note(err)
                if err.net:
                    break
                lines.pop(0)
        try:
            if lines:
                fd = os.open(self.outbox, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, 'w') as f:
                    f.write('\n'.join(lines) + '\n')
            else:
                os.remove(self.outbox)
        except OSError:
            pass
        return sent

    # ---------- what the threat engine calls ----------
    def add_signal(self, text, agent, meta, keys=None):
        """A risk signal goes into the signals datapack, once per entity bucket it belongs to."""
        res = {'skipped': True}
        for key in (keys or [None])[:4]:
            res = self.write({'kind': 'signals', 'tool': 'memory_add', 'agent': agent, 'bucket': key, 'session': 'signals:%s:%s' % (self.node, agent),
                              'title': 'CyberShield %s signals on %s' % (agent, self.node),
                              'args': {'text': text[:4000], 'agent_id': agent, 'metadata': json.dumps(meta)}})
        if res.get('ok') or res.get('queued'):
            self.live['signals_synced'] += 1
        return res

    def add_pattern(self, text, meta, keys=None):
        res = {'skipped': True}
        for key in (keys or [None])[:8]:
            res = self.write({'kind': 'patterns', 'tool': 'memory_add', 'agent': 'correlator_agent', 'bucket': key, 'session': 'patterns',
                              'title': 'CyberShield confirmed attacker patterns', 'args': {'text': text[:4000], 'agent_id': 'correlator_agent', 'metadata': json.dumps(meta)}})
        if res.get('ok') or res.get('queued'):
            self.live['patterns_synced'] += 1
        return res

    def add_trace(self, summary, trace_text, reasoning, plan, meta):
        r = self.write({'kind': 'signals', 'tool': 'conversation_add_message', 'agent': 'correlator_agent', 'session': 'decision-traces:%s' % self.node,
                        'title': 'CyberShield decision traces on %s' % self.node,
                        'args': {'input': summary[:20000], 'output': trace_text[:40000], 'agent_id': 'correlator_agent', 'reasoning': reasoning[:1500],
                                 'plan': [str(p)[:240] for p in plan[:4]], 'metadata': json.dumps(meta), 'seed': sha(summary + str(meta.get('ts')), 32)}})
        if r.get('ok'):
            self.live['traces_synced'] += 1
        return r

    def recall(self, query, limit=10, keys=None):
        """Search both datapacks. With keys (entity buckets) each search is narrowed to that bucket's conversation, so exact
        addresses, hashes and domains are found reliably. Returns [{'pack', 'text', 'score', 'metadata'}]. Never raises."""
        if not self.enabled():
            return []
        if keys:
            return self._recall_buckets(query, keys, limit)
        t0 = time.time(); out = []; last = {'at': t0, 'query': query[:80], 'signals': 0, 'patterns': 0, 'ms': 0, 'error': ''}
        try:
            spid, _ = self.pack('signals'); ppid, _ = self.pack('patterns')
            scid = self.conversation(spid, 'recall:%s' % self.node, 'CyberShield recall on %s' % self.node, 'correlator_agent')
            mem = self.tool('memory_search', {'query': query[:2000], 'conversation_id': scid, 'agent_id': 'correlator_agent', 'datapack_id': spid, 'limit': limit}, 12)
            for it in rows(mem):
                out.append(_hit('signals', it))
            if ppid == spid:
                pats = [h for h in out if h['text'].startswith('CS-PATTERN')]
                for h in pats:
                    h['pack'] = 'patterns'
            else:
                pcid = self.conversation(ppid, 'recall:%s' % self.node, 'CyberShield recall on %s' % self.node, 'correlator_agent')
                ctx = self.tool('context_search', {'query': query[:2000], 'conversation_id': pcid, 'agent_id': 'correlator_agent', 'datapack_id': ppid,
                                                   'limit': limit, 'force_source': 'memory'}, 12)
                self.live['tokens_saved'] += tokens_saved(ctx)
                root = ctx.get('results') if isinstance(ctx, dict) and isinstance(ctx.get('results'), dict) else ctx
                src = (root.get('memory') or root.get('memories')) if isinstance(root, dict) else None
                for it in rows(src if src is not None else ctx):
                    out.append(_hit('patterns', it))
            self.live['reads'] += 1
            last['signals'] = sum(1 for h in out if h['pack'] == 'signals'); last['patterns'] = sum(1 for h in out if h['pack'] == 'patterns')
        except MekoError as e:
            self._note(e); last['error'] = self.live['last_error']
        last['ms'] = int((time.time() - t0) * 1000); self.live['last_search'] = last
        return out

    def _recall_buckets(self, query, keys, limit):
        t0 = time.time(); out = []; seen = set(); last = {'at': t0, 'query': query[:80], 'signals': 0, 'patterns': 0, 'ms': 0, 'error': ''}
        try:
            spid, _ = self.pack('signals'); ppid, _ = self.pack('patterns')
            rcid = self.conversation(spid, 'recall:%s' % self.node, 'CyberShield recall on %s' % self.node, 'correlator_agent')
            plan = [('signals', spid, 'CS-SIGNAL risk signal ')]
            if ppid != spid:
                plan.append(('patterns', ppid, 'CS-PATTERN confirmed attacker '))
            for kind, pid, lead in plan:
                for key in keys[:4]:
                    b = self.bucket(pid, key)
                    res = self.tool('memory_search', {'query': (lead + key)[:2000], 'conversation_id': rcid, 'agent_id': 'correlator_agent', 'datapack_id': pid,
                                                      'limit': limit, 'run_id': b}, 12)
                    self.live['tokens_saved'] += tokens_saved(res)
                    for it in rows(res):
                        h = _hit(kind, it)
                        if kind == 'signals' and h['text'].startswith('CS-PATTERN'):
                            h['pack'] = 'patterns'
                        if h['text'] and (h['pack'], h['text']) not in seen:
                            seen.add((h['pack'], h['text'])); out.append(h)
            self.live['reads'] += 1
            last['signals'] = sum(1 for h in out if h['pack'] == 'signals'); last['patterns'] = sum(1 for h in out if h['pack'] == 'patterns')
        except MekoError as e:
            self._note(e); last['error'] = self.live['last_error']
        last['ms'] = int((time.time() - t0) * 1000); self.live['last_search'] = last
        return out

    def test(self):
        spid, sname = self.pack('signals'); ppid, pname = self.pack('patterns')
        return {'ok': True, 'signals': sname, 'signals_id': spid, 'patterns': pname, 'patterns_id': ppid, 'fallback': ppid == spid}

    def status(self):
        d = dict(self.live)
        d.update({'enabled': self.settings().get('meko_enabled') is True, 'has_key': bool(read_key(self.key_file)), 'signals_pack': self.signals_name(),
                  'patterns_pack': self.patterns_name(), 'queued': self.queued(), 'url': self.url})
        return d


def _hit(pack, it):
    if isinstance(it, str):
        return {'pack': pack, 'text': it, 'score': None, 'metadata': {}}
    text = str(it.get('memory') or it.get('text') or it.get('content') or it.get('data') or '')
    md = it.get('metadata') or {}
    if isinstance(md, str):
        try:
            md = json.loads(md)
        except ValueError:
            md = {}
    sc = it.get('score', it.get('similarity'))
    if sc is None and it.get('distance') is not None:
        try:
            sc = 1 - float(it['distance'])
        except (TypeError, ValueError):
            sc = None
    try:
        sc = round(float(sc), 3) if sc is not None else None
    except (TypeError, ValueError):
        sc = None
    return {'pack': pack, 'text': text, 'score': sc, 'metadata': md if isinstance(md, dict) else {}}


_CLIENT = None


def client():
    """The app-wide client, reading settings.json each time so the Settings switch applies instantly."""
    global _CLIENT
    if _CLIENT is None:
        from . import settings as S
        _CLIENT = Meko(cfg=S.load)
    return _CLIENT
