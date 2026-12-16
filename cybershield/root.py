"""Client for the root helper. One pkexec prompt at launch starts the root-owned helper on the real computer; every
privileged action afterwards goes over its private pipe. The window itself never runs as root.

Security model (1.2.0):
- The helper is a FIXED, root-owned file: /usr/libexec/cybershield-root-helper (root:root, mode 0755), started with
  pkexec /usr/libexec/cybershield-root-helper. Nothing is ever piped into a root Python ("pkexec python3 -c" + stdin exec()
  was removed: from a --user Flatpak in ~/.local/share/flatpak, malware running as the user could have edited the code that
  ran as root at the next password prompt).
- Before every start the app checks, on the real computer, that the helper is a regular file (not a symlink), owned by uid 0,
  not group/world-writable, in root-owned folders, and that its SHA-256 matches the helper bundled with this version.
- If it is missing or out of date the window asks first, then installs it with ONE explicit pkexec command that copies it into a
  root-owned temp file, checks the SHA-256 of that root-owned copy and only then moves it into place (no race on the source).
- If the app itself was installed per-user (writable by the user), the window says so in plain English and recommends a
  system-wide install (sudo flatpak install ...), because the bundled copy could have been changed by malware."""
import hashlib, json, os, stat, subprocess, threading
from . import host

HELPER_PATH = '/usr/libexec/cybershield-root-helper'
POLICY_PATH = '/usr/share/polkit-1/actions/io.github.venuspcs.cybershield.policy'
PKEXEC = '/usr/bin/pkexec'
HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLED_HELPER = os.path.join(HERE, 'roothelper.py')
BUNDLED_POLICY = os.path.join(HERE, 'io.github.venuspcs.cybershield.policy')
# Fixed install script (the same text every time; paths and the expected hash are positional arguments, never pasted in).
INSTALL_SH = ('set -eu; umask 022; src="$1"; pol="$2"; dst="$3"; poldst="$4"; want="$5"; '
              'install -d -o root -g root -m 0755 /usr/libexec; tmp=$(mktemp /usr/libexec/.cybershield-helper.XXXXXX); '
              'trap \'rm -f -- "$tmp"\' EXIT; cat -- "$src" > "$tmp"; '
              'got=$(sha256sum -- "$tmp" | cut -d" " -f1); [ "$got" = "$want" ] || { echo "CyberShield: helper checksum mismatch" >&2; exit 3; }; '
              'chown root:root -- "$tmp"; chmod 0755 -- "$tmp"; mv -f -T -- "$tmp" "$dst"; trap - EXIT; '
              'if [ -f "$pol" ]; then install -D -o root -g root -m 0644 -T -- "$pol" "$poldst"; fi')
SYSTEM_DIRS = ('/usr', '/usr/libexec')


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def bundled_sha256():
    return sha256_file(BUNDLED_HELPER)


def parse_stat(line):
    """'<type>|<uid>|<gid>|<octal mode>' (from stat -c '%F|%u|%g|%a') -> dict, or None."""
    try:
        kind, uid, gid, mode = line.strip().split('|')
        return {'kind': kind, 'uid': int(uid), 'gid': int(gid), 'mode': int(mode, 8)}
    except (ValueError, AttributeError):
        return None


def judge_helper(helper_stat, dir_stats, digest, want):
    """Pure check (unit-tested). Returns 'ok', 'missing', 'outdated' or 'unsafe: <why>'.
    helper_stat / dir_stats come from parse_stat (dir_stats maps folder -> stat); digest is the installed file's SHA-256."""
    for d, st in dir_stats.items():
        if not st or st['kind'] != 'directory' or st['uid'] != 0 or st['mode'] & 0o022:
            return 'unsafe: the folder %s is not a root-owned folder that only root can change' % d
    if helper_stat is None:
        return 'missing'
    if helper_stat['kind'] != 'regular file':
        return 'unsafe: %s is not a regular file (%s)' % (HELPER_PATH, helper_stat['kind'])
    if helper_stat['uid'] != 0:
        return 'unsafe: %s is not owned by root' % HELPER_PATH
    if helper_stat['mode'] & 0o022 or helper_stat['mode'] & 0o7000:
        return 'unsafe: %s can be changed by other users (mode %o)' % (HELPER_PATH, helper_stat['mode'])
    if not helper_stat['mode'] & 0o100:
        return 'unsafe: %s is not executable' % HELPER_PATH
    if digest != want:
        return 'outdated'
    return 'ok'


def _host_stat(path):
    r = host.run(['/usr/bin/stat', '-c', '%F|%u|%g|%a', '--', path], timeout=15)
    return parse_stat(r.out) if r.ok else None


def helper_state():
    """('ok'|'missing'|'outdated'|'unsafe: ...', detail dict). Checks the helper on the real computer, not inside the sandbox."""
    want = bundled_sha256()
    st = _host_stat(HELPER_PATH)
    dirs = {d: _host_stat(d) for d in SYSTEM_DIRS}
    digest = ''
    if st and st['kind'] == 'regular file':
        r = host.run(['/usr/bin/sha256sum', '--', HELPER_PATH], timeout=30)
        digest = r.out.split()[0] if r.ok and r.out.split() else ''
    return judge_helper(st, dirs, digest, want), {'want': want, 'have': digest}


def flatpak_app_path():
    """Where this Flatpak's /app lives on the real computer (from /.flatpak-info), or ''."""
    try:
        with open('/.flatpak-info') as f:
            for line in f:
                if line.startswith('app-path='):
                    return line.split('=', 1)[1].strip()
    except OSError:
        pass
    return ''


def host_path(p):
    """The real-computer path of a file in this app (translates /app/... inside the Flatpak sandbox)."""
    if host.in_flatpak() and p.startswith('/app/'):
        ap = flatpak_app_path()
        return os.path.join(ap, p[len('/app/'):]) if ap else ''
    return p


def judge_source(chain):
    """Pure check (unit-tested): chain = [(path, stat), ...] from the bundled helper up to '/'. True when every item is
    root-owned and not group/world-writable, so no ordinary user (or malware running as one) could have changed it."""
    if not chain:
        return False
    return all(st and st['uid'] == 0 and not st['mode'] & 0o022 and st['kind'] in ('regular file', 'directory') for _, st in chain)


def source_trusted():
    """(trusted?, real-computer path of the bundled helper). Trusted means a system-wide install (/var/lib/flatpak, /usr, /app
    from a root-owned repo): every folder up to / is root-owned. A --user Flatpak in ~/.local/share/flatpak is NOT trusted."""
    hp = host_path(BUNDLED_HELPER)
    if not hp:
        return False, ''
    chain = []; p = hp
    while True:
        chain.append((p, _host_stat(p)))
        if p == '/':
            break
        p = os.path.dirname(p)
    return judge_source(chain), hp


USER_INSTALL_NOTE = ('CyberShield is installed only for your account (for example a "flatpak install --user" copy in your home folder). '
                     'Anything running as you, including malware, could change those files, so the copy of the admin helper it carries '
                     'can not be fully trusted. For the safest setup, remove it and install CyberShield system-wide instead:\n\n'
                     '    sudo flatpak install CyberShield-<version>-<arch>.flatpak\n\n'
                     'You can still continue: CyberShield will install its admin helper as a root-owned file at %s and check it '
                     'every time it starts.' % HELPER_PATH)


def install_argv(src_helper, src_policy, want):
    return host.wrap([PKEXEC, '/bin/sh', '-c', INSTALL_SH, 'cybershield-install-helper', src_helper, src_policy or '/nonexistent',
                      HELPER_PATH, POLICY_PATH, want])


def install_helper():
    """Blocking (worker thread). Installs/updates the root-owned helper with one pkexec prompt. Returns the new state."""
    want = bundled_sha256()
    src = host_path(BUNDLED_HELPER)
    pol = host_path(BUNDLED_POLICY) if os.path.exists(BUNDLED_POLICY) else ''
    if not src:
        raise RuntimeError('Could not find this app\'s files on the computer.')
    r = subprocess.run(install_argv(src, pol, want), capture_output=True, text=True, timeout=300)
    if r.returncode in (126, 127):
        raise RuntimeError('The administrator password prompt was cancelled; the admin helper was not installed.')
    if r.returncode != 0:
        raise RuntimeError('The admin helper could not be installed: %s' % (r.stderr.strip()[-300:] or 'code %d' % r.returncode))
    state, _ = helper_state()
    if state != 'ok':
        raise RuntimeError('The admin helper was copied but did not pass its safety check (%s).' % state)
    return state


def helper_argv():
    """The ONLY way the app starts something as root."""
    return host.wrap([PKEXEC, HELPER_PATH])


class NotAvailable(RuntimeError):
    pass


class RootClient:
    def __init__(self):
        self.p = None; self.ready = False; self.state = 'off'; self.error = ''
        self.lock = threading.Lock(); self.pending = {}; self.n = 0; self.ready_ev = threading.Event(); self.info = {}
        self.install = {}   # when state == 'needs_install': {'why': 'missing'|'outdated', 'trusted': bool, 'note': str}

    def start(self, on_state=None):
        """Checks the root-owned helper, then starts it (shows the one password prompt). on_state(state) is called from a
        background thread. State 'needs_install' means the window must ask the user before install_helper()."""
        if self.state in ('starting', 'ready'):
            return
        self.state = 'starting'; self.ready_ev.clear()
        threading.Thread(target=self._start, args=(on_state,), daemon=True).start()

    def _start(self, on_state):
        try:
            st, _ = helper_state()
        except Exception as e:
            st = 'unsafe: could not check the admin helper (%s)' % e
        if st in ('missing', 'outdated'):
            trusted, _ = source_trusted()
            self.install = {'why': st, 'trusted': trusted, 'note': '' if trusted else USER_INSTALL_NOTE}
            self.state = 'needs_install'; self.ready_ev.set()
            on_state and on_state(self.state); return
        if st != 'ok':
            self.state = 'failed'; self.error = 'Admin features stay off: %s.' % st[len('unsafe: '):] if st.startswith('unsafe') else st
            self.ready_ev.set(); on_state and on_state(self.state); return
        try:
            self.p = subprocess.Popen(helper_argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except Exception as e:
            self.state = 'failed'; self.error = str(e); self.ready_ev.set()
            on_state and on_state(self.state); return
        self._reader(on_state)

    def install_and_start(self, on_state=None):
        """Blocking (worker thread): install/update the helper (one prompt), then start it (one prompt)."""
        self.state = 'installing'
        try:
            install_helper()
        except Exception as e:
            self.state = 'failed'; self.error = str(e); self.ready_ev.set()
            on_state and on_state(self.state); return
        self.state = 'off'
        self.start(on_state)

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
