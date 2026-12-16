"""Client for the root helper. One pkexec prompt at launch starts roothelper.py on the real computer; every
privileged action afterwards goes over its private pipe. The window itself never runs as root."""
import json, os, subprocess, threading
from . import host

BOOT = "import sys;n=int(sys.stdin.buffer.readline());exec(compile(sys.stdin.buffer.read(n),'cybershield-root-helper','exec'))"


class NotAvailable(RuntimeError):
    pass


class RootClient:
    def __init__(self):
        self.p = None; self.ready = False; self.state = 'off'; self.error = ''
        self.lock = threading.Lock(); self.pending = {}; self.n = 0; self.ready_ev = threading.Event(); self.info = {}

    def start(self, on_state=None):
        """Starts the helper (shows the one password prompt). on_state(state) is called from a background thread."""
        if self.state in ('starting', 'ready'):
            return
        self.state = 'starting'; self.ready_ev.clear()
        py = host.which('python3') or '/usr/bin/python3'
        argv = host.wrap([py, '-u', '-c', BOOT], root=True)
        try:
            self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            src = open(os.path.join(os.path.dirname(__file__), 'roothelper.py'), 'rb').read()
            self.p.stdin.write(b'%d\n' % len(src) + src); self.p.stdin.flush()
        except Exception as e:
            self.state = 'failed'; self.error = str(e); self.ready_ev.set()
            on_state and on_state(self.state); return
        threading.Thread(target=self._reader, args=(on_state,), daemon=True).start()

    def _reader(self, on_state):
        for raw in self.p.stdout:
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if msg.get('ready'):
                self.ready = True; self.state = 'ready'; self.info = msg; self.ready_ev.set()
                on_state and on_state(self.state); continue
            ent = self.pending.get(msg.get('id'))
            if not ent:
                continue
            if 'line' in msg:
                if ent['on_line']:
                    try:
                        ent['on_line'](msg['line'])
                    except Exception:
                        pass
            elif msg.get('done'):
                ent['msg'] = msg; ent['ev'].set(); self.pending.pop(msg.get('id'), None)
        rc = self.p.wait()
        err = self.p.stderr.read().decode('utf-8', 'replace') if self.p.stderr else ''
        was_ready = self.ready
        self.ready = False
        self.state = 'ended' if was_ready else ('cancelled' if rc in (126, 127) else 'failed')
        self.error = err.strip()[-300:]
        self.ready_ev.set()
        for ent in list(self.pending.values()):
            ent['msg'] = {'ok': False, 'error': 'The protection service stopped.'}; ent['ev'].set()
        self.pending.clear()
        on_state and on_state(self.state)

    def call(self, action, args=None, on_line=None, timeout=7200):
        """Blocking call (use from a worker thread). Returns the result dict or raises."""
        if not self.ready:
            raise NotAvailable('Admin features are off for this session. Close and reopen CyberShield to turn them on.')
        with self.lock:
            self.n += 1; rid = self.n
            ent = {'ev': threading.Event(), 'on_line': on_line, 'msg': None}
            self.pending[rid] = ent
            try:
                self.p.stdin.write((json.dumps({'id': rid, 'action': action, 'args': args or {}}) + '\n').encode()); self.p.stdin.flush()
            except Exception as e:
                self.pending.pop(rid, None); raise NotAvailable('The protection service stopped: %s' % e)
        if not ent['ev'].wait(timeout):
            raise RuntimeError('timed out')
        m = ent['msg']
        if not m.get('ok'):
            raise RuntimeError(m.get('error') or 'failed')
        return m.get('result') or {}

    def stop(self):
        if self.p and self.p.poll() is None:
            try:
                self.p.stdin.write(b'{"action":"quit"}\n'); self.p.stdin.flush(); self.p.stdin.close()
            except Exception:
                pass
        self.ready = False


CLIENT = RootClient()


def ready():
    return CLIENT.ready


def call(action, args=None, on_line=None, timeout=7200):
    return CLIENT.call(action, args, on_line, timeout)
