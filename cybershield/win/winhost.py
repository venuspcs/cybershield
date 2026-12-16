"""Runs Windows tools without flashing console windows. PowerShell scripts go in as -EncodedCommand and every value from
the user goes in through environment variables (CS_*), never pasted into the script text, so nothing can be injected."""
import re
import base64, ctypes, json, os, subprocess, sys

NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0
SYSROOT = os.environ.get('SystemRoot', r'C:\Windows')
POWERSHELL = os.path.join(SYSROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')


class Result:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out or '', err or ''

    @property
    def ok(self):
        return self.rc == 0


def run(argv, timeout=120, input=None, env=None):
    e = dict(os.environ); e.update(env or {})
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, input=input.encode() if isinstance(input, str) else input,
                           env=e, creationflags=NO_WINDOW)
    except FileNotFoundError:
        return Result(127, '', '%s was not found' % argv[0])
    except subprocess.TimeoutExpired:
        return Result(124, '', 'timed out')
    dec = lambda b: (b or b'').decode('utf-8', 'replace') if not (b or b'').startswith(b'\xff\xfe') else b.decode('utf-16', 'replace')
    return Result(r.returncode, dec(r.stdout), dec(r.stderr))


PS_PRE = ("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
          "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ")


def ps(script, env=None, timeout=180, as_json=True):
    """Runs a PowerShell script. With as_json the script's output objects come back parsed (always a list)."""
    body = script
    if as_json:
        body = '$__r = @(& { %s }); if ($__r.Count -eq 0) { "[]" } else { ConvertTo-Json -InputObject $__r -Depth 5 -Compress }' % script
    enc = base64.b64encode((PS_PRE + body).encode('utf-16-le')).decode()
    r = run([POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', enc], timeout=timeout,
            env={k: str(v) for k, v in (env or {}).items()})
    if not as_json:
        return r
    if not r.ok:
        raise RuntimeError(_clean_err(r.err) or 'PowerShell failed (%s)' % r.rc)
    txt = r.out.strip()
    if not txt:
        return []
    try:
        v = json.loads(txt[txt.find('['):] if not txt.startswith(('[', '{')) else txt)
    except ValueError:
        raise RuntimeError('Unexpected answer from Windows: ' + txt[:200])
    return v if isinstance(v, list) else [v]


def _clean_err(e):
    e = e or ''
    if '#< CLIXML' in e:
        parts = re.findall(r'<S S="Error">(.*?)</S>', e, re.S)
        e = '\n'.join(re.sub(r'_x000[DA]_', '', x) for x in parts)
        e = e.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&').replace('&quot;', '"').replace('&apos;', "'")
    lines = [l.strip() for l in (e or '').splitlines() if l.strip() and not l.strip().startswith(('At line', '+ ', 'CategoryInfo', 'FullyQualifiedErrorId', '~'))]
    return ' '.join(lines)[:400]


NEEDS_ADMIN = 'needs administrator rights: close CyberShield, open it again and answer "Yes" to the Windows prompt'


def need_admin(what):
    if not is_admin():
        raise PermissionError('%s %s' % (what, NEEDS_ADMIN))


def is_admin():
    if sys.platform != 'win32':
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(args):
    """Shows the one UAC prompt and starts an elevated copy. True if Windows started it."""
    exe = sys.executable
    params = subprocess.list2cmdline(list(args))
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, None, 1)
    except Exception:
        return False
    return int(rc) > 32


def arch():
    a = (os.environ.get('PROCESSOR_ARCHITEW6432') or os.environ.get('PROCESSOR_ARCHITECTURE') or '').upper()
    return {'AMD64': 'x64', 'ARM64': 'ARM64', 'X86': 'x86'}.get(a, a or 'unknown')


def program_files():
    return os.environ.get('ProgramW6432') or os.environ.get('ProgramFiles') or r'C:\Program Files'


def program_data():
    return os.environ.get('ProgramData') or r'C:\ProgramData'


def which(name):
    for d in os.environ.get('PATH', '').split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return ''


def curl():
    p = os.path.join(SYSROOT, 'System32', 'curl.exe')
    return p if os.path.isfile(p) else which('curl.exe')
