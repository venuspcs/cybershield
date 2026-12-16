"""Firewall manager: reads the computer's firewall (ufw or firewalld) and explains every rule in plain
language. Changes go through the firewall's own command with the administrator password."""
import ipaddress, re
from . import host, root, ports

PORT_NAMES = ports.NAMES
SERVICE_NAMES = {'ssh': 'remote login (SSH)', 'http': 'websites (HTTP)', 'https': 'secure websites (HTTPS)', 'samba': 'Windows/Samba file sharing',
                 'samba-client': 'Windows/Samba file sharing (client)', 'dhcpv6-client': 'network addresses (DHCPv6)', 'mdns': 'local device discovery (mDNS)',
                 'cockpit': 'Cockpit web admin', 'ipp-client': 'printing', 'kdeconnect': 'KDE Connect'}
VERB = {'ALLOW': 'Allow', 'DENY': 'Block', 'REJECT': 'Refuse', 'LIMIT': 'Allow (rate-limited against password guessing)'}


def backend():
    for name, tool in (('ufw', 'ufw'), ('firewalld', 'firewall-cmd'), ('nftables', 'nft')):
        if host.which(tool):
            return name
    return None


def is_on():
    """True/False/None (unknown) without asking for a password."""
    b = backend()
    if b == 'ufw':
        r = host.run(['cat', '/etc/ufw/ufw.conf'], timeout=15)
        m = re.search(r'^ENABLED=(\w+)', r.out, re.M)
        if m:
            return m.group(1).lower() == 'yes'
        return None
    if b == 'firewalld':
        return host.run(['firewall-cmd', '--state'], timeout=15).out.strip() == 'running'
    if b == 'nftables':
        r = host.run(['systemctl', 'is-active', 'nftables'], timeout=15)
        return r.out.strip() == 'active'
    return None


def describe_port(spec):
    """'22/tcp' -> 'port 22/tcp, remote login (SSH)'."""
    s = spec.strip()
    if s.lower() == 'anywhere':
        return 'anything'
    port = s.split('/')[0]
    name = ports.name(port) or SERVICE_NAMES.get(port.lower())
    if re.fullmatch(r'[\d:,]+(/\w+)?', s):
        return 'port %s%s' % (s, ', ' + name if name else '')
    return '%s%s' % (s, ' (' + name + ')' if name else '')


def describe_from(src):
    s = src.replace('(v6)', '').strip()
    if s in ('Anywhere', ''):
        return 'from anywhere' + (' (IPv6)' if '(v6)' in src else '')
    return 'from ' + s


def plain_ufw(to, action, frm):
    parts = action.split()
    verb = VERB.get(parts[0].upper(), parts[0].title())
    direction = parts[1].upper() if len(parts) > 1 else 'IN'
    v6 = ' (IPv6)' if '(v6)' in to or '(v6)' in frm else ''
    to_c = to.replace('(v6)', '').strip()
    if direction == 'OUT':
        return '%s outgoing connections to %s%s%s' % (verb, describe_port(to_c), (' ' + describe_from(frm)) if frm.strip() not in ('Anywhere', 'Anywhere (v6)') else '', v6)
    return '%s incoming connections to %s %s%s' % (verb, describe_port(to_c), describe_from(frm), v6 if 'IPv6' not in describe_from(frm) else '')


RULE = re.compile(r'^\[\s*(\d+)\]\s+(.+?)\s{2,}((?:ALLOW|DENY|REJECT|LIMIT)(?:\s+(?:IN|OUT|FWD))?)\s+(.+?)(?:\s+#\s*(.*))?$')


def parse_ufw(text):
    status = 'unknown'; defaults = ''
    m = re.search(r'^Status: (\w+)', text, re.M)
    if m:
        status = m.group(1)
    m = re.search(r'^Default: (.+)$', text, re.M)
    if m:
        defaults = m.group(1)
    rules = []
    for line in text.splitlines():
        m = RULE.match(line.strip())
        if m:
            num, to, action, frm, comment = m.groups()
            frm = re.sub(r'\s*\((?:out|fwd)\)\s*$', '', frm).strip()
            rules.append({'num': int(num), 'raw': line.strip(), 'plain': plain_ufw(to, action, frm) + (' - note: ' + comment if comment else ''),
                          'action': action.split()[0]})
    return {'status': status, 'defaults': defaults, 'defaults_plain': plain_defaults(defaults), 'rules': rules}


def plain_defaults(d):
    if not d:
        return ''
    out = []
    for pol, what in re.findall(r'(\w+) \((\w+)\)', d):
        if what == 'routed':
            continue
        p = {'deny': 'blocked', 'reject': 'refused', 'allow': 'allowed', 'disabled': 'off'}.get(pol, pol)
        out.append('%s connections are %s unless a rule below says otherwise' % (what.capitalize(), p))
    return '. '.join(out) + '.' if out else d


def parse_firewalld(text):
    rules = []
    def field(k):
        m = re.search(r'^\s*%s:\s*(.*)$' % k, text, re.M)
        return m.group(1).split() if m else []
    for s in field('services'):
        rules.append({'num': None, 'kind': 'service', 'value': s, 'plain': 'Allow incoming connections for %s' % SERVICE_NAMES.get(s, s), 'raw': 'service ' + s})
    for p in field('ports'):
        rules.append({'num': None, 'kind': 'port', 'value': p, 'plain': 'Allow incoming connections to %s' % describe_port(p), 'raw': 'port ' + p})
    for line in re.findall(r'^\s*(rule .+)$', text, re.M):
        rules.append({'num': None, 'kind': 'rich', 'value': line, 'plain': line.replace('rule family="ipv4" source address=', 'Rule for ').replace(' reject', ': refuse').replace(' drop', ': block'), 'raw': line})
    zone = re.search(r'^(\S+)(?: \(active\))?', text)
    return {'status': 'active', 'defaults': 'zone ' + (zone.group(1) if zone else '?'), 'defaults_plain': 'Anything not listed below is blocked (firewalld zone %s).' % (zone.group(1) if zone else '?'), 'rules': rules}


def read_rules():
    b = backend()
    if b == 'firewalld' and not root.ready():
        r = host.run(['firewall-cmd', '--list-all'], timeout=30)
        return parse_firewalld(r.out)
    d = root.call('fw_read')
    if d['backend'] == 'ufw':
        res = parse_ufw(d['numbered']); v = parse_ufw(d['verbose'])
        res['status'] = v['status']; res['defaults'] = v['defaults']; res['defaults_plain'] = v['defaults_plain']
        return res
    if d['backend'] == 'firewalld':
        return parse_firewalld(d['text'])
    return {'status': 'nftables', 'defaults': '', 'defaults_plain': 'This computer uses raw nftables rules (shown below). Add your own rules on the Advanced (nftables) part of this tab.',
            'rules': [{'num': None, 'plain': l.strip(), 'raw': l.strip()} for l in d['text'].splitlines() if l.strip()]}


def _port(port, proto):
    port = str(port).strip(); proto = (proto or '').lower()
    if not re.fullmatch(r'\d{1,5}(:\d{1,5})?', port) or not all(0 < int(x) < 65536 for x in port.split(':')):
        raise ValueError('Port must be a number from 1 to 65535 (or a range like 6000:6010).')
    if proto not in ('tcp', 'udp', 'any', ''):
        raise ValueError('Protocol must be tcp, udp or any.')
    if ':' in port and proto in ('any', ''):
        raise ValueError('Port ranges need tcp or udp.')
    return port, ('' if proto in ('any', '') else proto)


def _ip(ip):
    return str(ipaddress.ip_network(ip.strip(), strict=False)) if '/' in ip else str(ipaddress.ip_address(ip.strip()))


def change(kind, value='', proto='any', num=None):
    """kind: allow_port, block_port, block_ip, unblock_ip, delete, enable, disable. Validated here and again in the helper."""
    if kind in ('allow_port', 'block_port'):
        _port(value, proto)
    if kind in ('block_ip', 'unblock_ip'):
        value = _ip(value)
    return root.call('fw_change', {'kind': kind, 'value': value, 'proto': proto or 'any', 'num': num}).get('out', '')
