"""Intrusion detection: failed and invalid logins from the system journal, open network ports, and
fail2ban's bans. Offending addresses can be blocked in the firewall with one click."""
import re
from collections import Counter, defaultdict
from . import host, root, ports

PATTERNS = [
    re.compile(r'Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)'),
    re.compile(r'Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)'),
    re.compile(r'authentication failure;.*?rhost=(?P<ip>[0-9a-fA-F:.]+)(?:.*?user=(?P<user>\S+))?'),
    re.compile(r'Did not receive identification string from (?P<ip>[0-9a-fA-F:.]+)'),
    re.compile(r'maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)'),
]
ACCEPTED = re.compile(r'Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)')
LOCAL_FAIL = re.compile(r'(sudo|su|login|gdm-password|sddm|lightdm|polkit-1).*authentication failure', re.I)
ATTACK_THRESHOLD = 5


def journal(hours=24, as_root=False):
    if as_root:
        return host.Result(0, root.call('journal', {'hours': hours}).get('out', ''), '')
    return host.run(['journalctl', '--no-pager', '-q', '-o', 'short-iso', '--since', '-%dh' % int(hours),
                     'SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10'], timeout=120)


def parse(text):
    by_ip = defaultdict(lambda: {'count': 0, 'users': Counter(), 'first': '', 'last': ''})
    local = []
    for line in text.splitlines():
        ts = line.split(' ', 1)[0]
        hit = None
        for p in PATTERNS:
            m = p.search(line)
            if m:
                hit = m; break
        if hit:
            ip = hit.group('ip')
            if ip in ('127.0.0.1', '::1'):
                continue
            d = by_ip[ip]; d['count'] += 1
            u = hit.groupdict().get('user')
            if u:
                d['users'][u] += 1
            d['first'] = d['first'] or ts; d['last'] = ts
        elif LOCAL_FAIL.search(line):
            local.append(line)
    rows = []
    for ip, d in sorted(by_ip.items(), key=lambda kv: -kv[1]['count']):
        rows.append({'ip': ip, 'count': d['count'], 'users': ', '.join(u for u, _ in d['users'].most_common(5)), 'first': d['first'], 'last': d['last'],
                     'attack': d['count'] >= ATTACK_THRESHOLD})
    return {'remote': rows, 'local_failures': len(local), 'local_lines': local[-20:]}


def failed_logins(hours=24, as_root=None):
    if as_root is None:
        as_root = root.ready()
    r = journal(hours, as_root)
    if not r.ok and not r.out:
        raise RuntimeError('cancelled' if r.cancelled else (r.err.strip() or 'journalctl failed'))
    d = parse(r.out)
    d['limited'] = not as_root and (not can_read_full_journal() or 'insufficient permissions' in r.err.lower() or 'not seeing messages' in r.err.lower())
    return d


def listening():
    r = host.run(['ss', '-tulnH'], timeout=30)
    out = []
    for line in r.out.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        proto, local = f[0], f[4]
        addr, _, port = local.rpartition(':')
        addr = addr.strip('[]').split('%')[0]
        loopback = addr.startswith('127.') or addr == '::1'
        nm = ports.name(port)
        out.append({'proto': proto, 'addr': addr, 'port': port, 'name': nm,
                    'exposed': not loopback,
                    'plain': 'Port %s/%s%s is %s' % (port, proto, ' (' + nm + ')' if nm else '',
                                                     'only reachable from this computer' if loopback else 'listening for other devices on the network')})
    uniq = {}
    for o in out:
        uniq.setdefault((o['proto'], o['port'], o['exposed']), o)
    return sorted(uniq.values(), key=lambda o: (not o['exposed'], int(o['port']) if o['port'].isdigit() else 0))


def fail2ban_status():
    if not host.which('fail2ban-client'):
        return None
    d = root.call('f2b_status')
    return d['summary'] + ''.join('\n' + t for t in d['jails'].values())


def can_read_full_journal():
    """True if this user may read the whole system log without the helper (adm / systemd-journal / wheel group)."""
    r = host.run(['id', '-nG'], timeout=15)
    return bool(set(r.out.split()) & {'adm', 'systemd-journal', 'wheel', 'root'})
