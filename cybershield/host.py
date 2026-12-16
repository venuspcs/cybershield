"""Runs the computer's own security tools. Inside the Flatpak sandbox every command goes through
flatpak-spawn --host; commands that need the administrator go through pkexec, so the system asks
for the password itself and CyberShield never sees it. Windows support comes in a later build;
everything above this module only calls run()/wrap()/which()."""
import os, shutil, subprocess, sys

SEARCH_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
_which = {}


def in_flatpak():
    return os.path.exists('/.flatpak-info')


def platform_ok():
    return sys.platform.startswith('linux')


def is_root():
    return hasattr(os, 'geteuid') and os.geteuid() == 0 and not in_flatpak()


def _outer(args):
    return ['flatpak-spawn', '--host', '--watch-bus'] + list(args) if in_flatpak() else list(args)


def which(tool):
    """Absolute path of a tool on the real computer (not inside the sandbox), or ''."""
    if tool in _which:
        return _which[tool]
    p = ''
    if not platform_ok():
        p = shutil.which(tool) or ''
    elif in_flatpak():
        try:
            r = subprocess.run(_outer(['sh', '-c', 'PATH="$PATH:%s"; command -v "$1"' % SEARCH_PATH, 'sh', tool]),
                               capture_output=True, text=True, timeout=15)
            p = r.stdout.strip() if r.returncode == 0 else ''
        except Exception:
            p = ''
    else:
        p = shutil.which(tool, path=os.environ.get('PATH', '') + ':' + SEARCH_PATH) or ''
    _which[tool] = p
    return p


def forget():
    _which.clear()


PKEXEC = '/usr/bin/pkexec'
ROOT_DIRS = ('/usr/libexec/', '/usr/sbin/', '/usr/bin/', '/sbin/', '/bin/')


def wrap(args, root=False):
    """Full argv to run args on the real computer (first item is a tool name or path).
    root=True only accepts an absolute program in a root-owned system folder: a tool name would be looked up in the user's
    PATH, where malware could drop a fake 'ufw' in ~/.local/bin and have it run as root after the password prompt."""
    args = list(args)
    if root:
        if not args or not args[0].startswith(ROOT_DIRS) or '/../' in args[0]:
            raise ValueError('root commands must be an absolute path in a system folder')
        if not is_root():
            args = [PKEXEC] + args
        return _outer(args)
    if args and not args[0].startswith('/'):
        args[0] = which(args[0]) or args[0]
    return _outer(args)


class Result:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def ok(self):
        return self.rc == 0

    @property
    def cancelled(self):
        return self.rc == 126 or (self.rc == 127 and 'not authorized' in self.err.lower())

    def __repr__(self):
        return 'Result(%r, %r, %r)' % (self.rc, self.out[:200], self.err[:200])


def run(args, root=False, timeout=120, input=None):
    try:
        r = subprocess.run(wrap(args, root), capture_output=True, text=True, timeout=timeout, input=input)
        return Result(r.returncode, r.stdout, r.stderr)
    except FileNotFoundError as e:
        return Result(127, '', str(e))
    except subprocess.TimeoutExpired:
        return Result(124, '', 'timed out')


def spawn_self(args):
    """Starts another CyberShield process (window or background) that outlives this one.
    Inside Flatpak it is a new sandbox instance; a plain child would die when this sandbox closes."""
    from PyQt6.QtCore import QProcess
    if in_flatpak():
        return QProcess.startDetached('flatpak-spawn', ['--host', 'flatpak', 'run', '--command=cybershield', 'io.github.venuspcs.CyberShield'] + list(args))
    return QProcess.startDetached(sys.executable, ['-m', 'cybershield'] + list(args))
