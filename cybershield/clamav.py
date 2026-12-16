"""Virus and malware scanning with the computer's ClamAV (clamscan)."""
import re
from . import host, root, defs

FOUND = re.compile(r'^(.*): (.+) FOUND$')
SKIP_DIRS = ['/proc', '/sys', '/dev', '/run', '/snap']


def available():
    return host.which('clamscan')


def version():
    """('ClamAV 1.4.3', '27851', 'Mon Dec 14 08:24:02 2026') or None."""
    if not available():
        return None
    r = host.run(['clamscan', '--version'], timeout=30)
    parts = r.out.strip().split('/')
    if not r.ok or not parts[0]:
        return None
    return (parts[0], parts[1] if len(parts) > 1 else '', parts[2] if len(parts) > 2 else '')


def scan_args(paths, full=False):
    a = ['clamscan', '-r', '--infected', '--stdout']
    if full:
        a += ['--exclude-dir=^%s' % d for d in SKIP_DIRS]
    return host.wrap(a + ['--'] + list(paths))


def update(on_line=None):
    """Blocking (worker thread). Runs freshclam through the helper with CyberShield's own config; returns defs.summarize()."""
    d = root.call('freshclam', on_line=on_line, timeout=1800)
    return defs.summarize(d.get('out', ''), d.get('rc', 1))


def parse_line(line):
    """('path', 'Signature') for a detection line, else None."""
    m = FOUND.match(line.strip())
    return (m.group(1), m.group(2)) if m else None


def parse_summary(text):
    out = {}
    for k in ('Scanned files', 'Infected files', 'Scanned directories', 'Time'):
        m = re.search(r'^%s: (.+)$' % k, text, re.M)
        if m:
            out[k] = m.group(1).strip()
    return out
