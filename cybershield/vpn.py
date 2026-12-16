"""Proton VPN free through the computer's NetworkManager (WireGuard): several imported servers labelled by country,
split tunneling so chosen apps (Grok Bot preset) and destinations skip the VPN, a check-up, and one-click disconnect.
Signing in: Proton has no public sign-in API for other apps, so CyberShield opens Proton's own WireGuard page in
your browser, notices each file when it lands in Downloads, and imports it.

Profile rules (learned the hard way in 0.2.0, where a wrong setting cut the whole computer off):
- never set ipv4.route-table / ipv6.route-table on a WireGuard profile: NetworkManager builds its 'lookup main
  suppress_prefixlength 0' rule from that table, so a custom table makes it ignore the normal routes (LAN, gateway)
- MTU 1280: a typical home-internet path cannot carry WireGuard's default 1420 and big (TLS) packets vanish
- one fixed fwmark (0xca6c) so split tunneling can tag packets to skip the tunnel"""
import hashlib, ipaddress, json, os, re, shutil, socket, time
from . import host, root, settings as S
from .paths import data_dir

FWMARK = 0xca6c             # 51820; NetworkManager then uses routing table 51820 for the tunnel's default route
MTU = 1280
PRESETS = {'Grok Bot': {'match': ['grok-bot', 'grok bot', 'grokbot'], 'domains': ['grok.com', 'x.ai', 'api.x.ai', 'accounts.x.ai']}}
PROC_SCRIPT = r'for d in /proc/[0-9]*; do [ -O "$d" ] || continue; c=$(cat "$d/comm" 2>/dev/null) || continue; g=$(sed -n "s/^0:://p" "$d/cgroup" 2>/dev/null); echo "$(basename "$d")|$c|$g"; done'
COUNTRIES = {
    'US': 'United States', 'CA': 'Canada', 'MX': 'Mexico', 'BR': 'Brazil', 'AR': 'Argentina', 'CL': 'Chile', 'CO': 'Colombia', 'GB': 'United Kingdom', 'UK': 'United Kingdom',
    'IE': 'Ireland', 'FR': 'France', 'DE': 'Germany', 'NL': 'Netherlands', 'BE': 'Belgium', 'LU': 'Luxembourg', 'CH': 'Switzerland', 'AT': 'Austria', 'IT': 'Italy',
    'ES': 'Spain', 'PT': 'Portugal', 'SE': 'Sweden', 'NO': 'Norway', 'DK': 'Denmark', 'FI': 'Finland', 'IS': 'Iceland', 'PL': 'Poland', 'CZ': 'Czechia', 'SK': 'Slovakia',
    'HU': 'Hungary', 'RO': 'Romania', 'BG': 'Bulgaria', 'GR': 'Greece', 'HR': 'Croatia', 'RS': 'Serbia', 'SI': 'Slovenia', 'UA': 'Ukraine', 'LT': 'Lithuania', 'LV': 'Latvia',
    'EE': 'Estonia', 'MD': 'Moldova', 'TR': 'Turkey', 'IL': 'Israel', 'AE': 'United Arab Emirates', 'IN': 'India', 'JP': 'Japan', 'KR': 'South Korea', 'HK': 'Hong Kong',
    'TW': 'Taiwan', 'SG': 'Singapore', 'MY': 'Malaysia', 'TH': 'Thailand', 'VN': 'Vietnam', 'ID': 'Indonesia', 'PH': 'Philippines', 'AU': 'Australia', 'NZ': 'New Zealand',
    'ZA': 'South Africa', 'NG': 'Nigeria', 'EG': 'Egypt', 'KE': 'Kenya', 'CR': 'Costa Rica', 'PA': 'Panama', 'PE': 'Peru', 'UY': 'Uruguay', 'GE': 'Georgia', 'KZ': 'Kazakhstan'}


# ---------- labels ----------
def guess_country(filename, text=''):
    """Two-letter country code from a Proton file name like wg-US-FREE#12, NL-FREE-3, defaultusf, or ''."""
    stem = os.path.splitext(os.path.basename(filename))[0]
    toks = [t for t in re.split(r'[^A-Za-z0-9]+', stem) if t]
    cand = []
    for t in toks:
        t2 = re.sub(r'\d+', '', t).lower()
        for pre in ('default', 'wg', 'proton', 'protonvpn', 'pv'):
            if t2.startswith(pre) and len(t2) > len(pre):
                t2 = t2[len(pre):]
        t2 = re.sub(r'(free|f)$', '', t2) if len(t2) > 2 else t2
        cand.append(t2)
    for c in cand:
        if len(c) == 2 and c.upper() in COUNTRIES:
            return 'GB' if c.upper() == 'UK' else c.upper()
    m = re.search(r'(?im)^\s*#.*?\b(country|location|server)\b[:= ]+\s*([A-Za-z]{2})\b', text)
    if m and m.group(2).upper() in COUNTRIES:
        return m.group(2).upper()
    return ''


def server_no(filename):
    m = re.findall(r'\d+', os.path.splitext(os.path.basename(filename))[0])
    return m[-1] if m else ''


def endpoint_of(text):
    m = re.search(r'(?im)^\s*Endpoint\s*=\s*(\S+)', text)
    return m.group(1) if m else ''


def make_label(cc, free, num, endpoint=''):
    nm = COUNTRIES.get(cc, '')
    base = ('%s (%s)' % (nm, cc)) if nm else 'Country not set'
    return base + (' - free' if free else '') + (' #%s' % num if num else (' - ' + endpoint.rsplit(':', 1)[0] if endpoint else ''))


def meta():
    return S.load().get('vpn_meta') or {}


def set_meta(name, **kw):
    s = S.load(); m = s.get('vpn_meta') or {}
    d = m.get(name, {}); d.update(kw)
    if 'country' in kw:
        d['label'] = make_label(d.get('country', ''), d.get('free', True), d.get('num', ''), d.get('endpoint', ''))
    m[name] = d; s['vpn_meta'] = m; S.save(s)


def label_for(name):
    d = meta().get(name)
    if d and d.get('label'):
        return d['label']
    cc = guess_country(name)
    return make_label(cc, True, server_no(name)) if cc else name


def country_for(name):
    d = meta().get(name)
    return (d or {}).get('country') or guess_country(name)


# ---------- NetworkManager ----------
def nm_id(name):
    """A NetworkManager profile name, always passed after the 'id' keyword so it can never be read as an nmcli option or
    keyword (a name like '--ask' or 'uuid'). Control characters and empty names are refused."""
    n = str(name or '')
    if not n or len(n) > 255 or any(ord(ch) < 32 or ord(ch) == 127 for ch in n):
        raise ValueError('bad connection name')
    return n


def nmcli_ok():
    return bool(host.which('nmcli'))


def proton_app():
    for t in ('protonvpn-app', 'protonvpn'):
        if host.which(t):
            return t
    return ''


def connections():
    r = host.run(['nmcli', '-t', '-f', 'NAME,TYPE,DEVICE', 'connection', 'show'], timeout=30)
    out = []
    for line in r.out.splitlines():
        parts = re.split(r'(?<!\\):', line)
        if len(parts) >= 3 and parts[1] in ('wireguard', 'vpn'):
            nm = parts[0].replace('\\:', ':')
            out.append({'name': nm, 'type': parts[1], 'active': bool(parts[2]), 'device': parts[2], 'label': label_for(nm), 'country': country_for(nm)})
    return out


def looks_like_wireguard(path):
    try:
        if os.path.getsize(path) > 20000:
            return False
        with open(path, errors='replace') as f:
            t = f.read()
        return '[Interface]' in t and '[Peer]' in t and 'PrivateKey' in t
    except OSError:
        return False


def _get(name, *fields):
    r = host.run(['nmcli', '-g', ','.join(fields), 'connection', 'show', 'id', nm_id(name)], timeout=20)
    return r.out.splitlines() if r.ok else []


def profile_problems(name):
    """List of settings on this profile that would break connectivity (empty = fine)."""
    vals = _get(name, 'wireguard.fwmark', 'ipv4.route-table', 'ipv6.route-table', 'wireguard.mtu')
    if len(vals) < 4:
        return []
    fw, t4, t6, mtu = vals[:4]
    bad = []
    try:
        if int(fw, 0) != FWMARK:
            bad.append('fwmark')
    except ValueError:
        bad.append('fwmark')
    if t4.strip() not in ('0', '') or t6.strip() not in ('0', ''):
        bad.append('route-table')
    if mtu.strip() != str(MTU):
        bad.append('mtu')
    return bad


def repair_profile(name):
    """Puts a profile on the safe settings. Returns the list of things fixed."""
    bad = profile_problems(name)
    if bad:
        r = host.run(['nmcli', 'connection', 'modify', 'id', nm_id(name), 'connection.autoconnect', 'no', 'ipv4.route-table', '0', 'ipv6.route-table', '0',
                      'wireguard.fwmark', hex(FWMARK), 'wireguard.mtu', str(MTU)], timeout=30)
        if not r.ok:
            raise RuntimeError('Could not fix the VPN settings: ' + (r.err.strip() or 'failed'))
    return bad


def repair_all():
    fixed = {}
    for c in connections():
        if c['type'] == 'wireguard':
            try:
                b = repair_profile(c['name'])
                if b:
                    fixed[c['name']] = b
            except RuntimeError:
                pass
    return fixed


def import_conf(path, country=None):
    """Imports one Proton WireGuard file as its own profile. Returns (connection name, label)."""
    with open(path, errors='replace') as f:
        text = f.read()
    if not looks_like_wireguard(path):
        raise ValueError('That file is not a WireGuard configuration.')
    cc = (country or guess_country(path, text)).upper()
    num = server_no(path); ep = endpoint_of(text)
    free = 'free' in os.path.basename(path).lower() or 'f' == os.path.splitext(os.path.basename(path))[0].lower()[-1:]
    tag = num or hashlib.sha1(ep.encode()).hexdigest()[:4]
    base = ('pv-%s-%s' % (cc.lower() or 'xx', tag))[:15]
    existing = {c['name'] for c in connections()}
    name = base; i = 2
    while name in existing:
        name = (base[:13] + '-%d' % i)[:15]; i += 1
    dst = os.path.join(data_dir(), 'vpn', name + '.conf')
    if os.path.lexists(dst):
        os.unlink(dst)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)   # private key: owner-only from the first byte
    with os.fdopen(fd, 'w') as out:
        out.write(text)
    try:
        r = host.run(['nmcli', 'connection', 'import', 'type', 'wireguard', 'file', dst], timeout=60)
        if not r.ok:
            raise RuntimeError(r.err.strip() or 'import failed')
        repair_profile(name)
    finally:
        try:
            os.remove(dst)   # NetworkManager keeps its own protected copy; don't leave the private key lying around
        except OSError:
            pass
    set_meta(name, country=cc, free=free, num=num, endpoint=ep)
    return name, label_for(name)


def _addrs(name):
    v = _get(name, 'ipv4.addresses', 'ipv6.addresses', 'connection.interface-name')
    a4 = [x.split('/')[0] for x in re.split(r'[,\s]+', v[0]) if x] if len(v) > 0 else []
    a6 = [x.split('/')[0] for x in re.split(r'[,\s]+', v[1]) if x] if len(v) > 1 else []
    iface = v[2].strip() if len(v) > 2 and v[2].strip() else name[:15]
    return a4, a6, iface


def _has_split(split):
    return bool(split and (split.get('apps') or split.get('destinations')))


def health(timeout=3):
    """Does traffic actually pass through the tunnel? (small and large packets)"""
    small = host.run(['ping', '-n', '-c1', '-W', str(timeout), '1.1.1.1'], timeout=timeout + 3).ok
    big = host.run(['ping', '-n', '-c1', '-W', str(timeout), '-M', 'do', '-s', '1232', '1.1.1.1'], timeout=timeout + 3).ok if small else False
    return small, big


def up(name, split=None):
    """Connects a profile. Safe order: repair settings, drop other VPNs, set up skip-the-VPN rules, connect, check traffic
    really flows (and disconnect again if it doesn't). Returns notes."""
    notes = []
    fixed = repair_profile(name)
    if fixed:
        notes.append('Fixed VPN settings (%s).' % ', '.join(fixed))
    for c in connections():
        if c['active'] and c['name'] != name:
            host.run(['nmcli', 'connection', 'down', 'id', nm_id(c['name'])], timeout=60)
    if _has_split(split):
        notes.append(apply_split(name, split))   # before connecting, so live app connections never touch the VPN
    r = host.run(['nmcli', 'connection', 'up', 'id', nm_id(name)], timeout=90)
    if not r.ok:
        clear_split(); v6_clear()
        raise RuntimeError(r.err.strip() or 'could not connect')
    if _has_split(split):
        notes = [n for n in notes if not n.startswith('Skipping')] + [apply_split(name, split)]
    n6 = v6_apply(name)
    if n6:
        notes.append(n6)
    small, big = health()
    if not small:
        host.run(['nmcli', 'connection', 'down', 'id', nm_id(name)], timeout=60); clear_split(); v6_clear()
        raise RuntimeError('The VPN connected but no traffic got through, so CyberShield disconnected it again to keep you online. '
                           'Try another server (Country list) and press VPN check-up.')
    if not big:
        notes.append('Large packets are not getting through on this server; some websites may be slow.')
    return [n for n in notes if n]


def down(name):
    r = host.run(['nmcli', 'connection', 'down', 'id', nm_id(name)], timeout=60)
    if not r.ok:
        raise RuntimeError(r.err.strip() or 'could not disconnect')
    clear_split(); v6_clear()


def disconnect_all():
    n = 0
    for c in connections():
        if c['active']:
            host.run(['nmcli', 'connection', 'down', 'id', nm_id(c['name'])], timeout=60); n += 1
    clear_split(); v6_clear()
    return n


def remove(name):
    r = host.run(['nmcli', 'connection', 'delete', 'id', nm_id(name)], timeout=60)
    if not r.ok:
        raise RuntimeError(r.err.strip() or 'could not remove')
    s = S.load(); m = s.get('vpn_meta') or {}
    if m.pop(name, None) is not None:
        s['vpn_meta'] = m; S.save(s)


# ---------- split tunneling ----------
def running_apps():
    """{app name: {'cgroups', 'pids', 'comms'}} for this user's programs, from /proc on the real computer."""
    r = host.run(['sh', '-c', PROC_SCRIPT], timeout=30)
    apps = {}
    for line in r.out.splitlines():
        try:
            pid, comm, cg = line.split('|', 2)
        except ValueError:
            continue
        m = re.search(r'/app-(?:flatpak-)?([^/]+?)(?:-\d+)?\.(?:scope|service)$', cg.strip())
        if not m:
            continue
        nm = re.sub(r'\\x([0-9a-fA-F]{2})', lambda x: chr(int(x.group(1), 16)), m.group(1))
        nm = nm.split('@')[0].rstrip('/').split('/')[-1].replace('.desktop', '')
        nm = re.sub(r'^(gnome|kde|org\.kde)[-.]', '', nm)
        if not nm:
            continue
        a = apps.setdefault(nm, {'cgroups': set(), 'pids': set(), 'comms': set()})
        a['cgroups'].add(cg.strip().strip('/')); a['pids'].add(pid); a['comms'].add(comm)
    return apps


def app_remote_ips(pids):
    r = host.run(['ss', '-tunpH'], timeout=30)
    ips = set()
    for line in r.out.splitlines():
        f = line.split()
        if len(f) < 6 or not any('pid=%s,' % p in line for p in pids):
            continue
        addr = f[5].rpartition(':')[0].strip('[]')
        if addr.startswith('::ffff:'):
            addr = addr[7:]
        try:
            ip = ipaddress.ip_address(addr)
            if not (ip.is_private or ip.is_loopback):
                ips.add(str(ip))
        except ValueError:
            pass
    return ips


def resolve(dest):
    dest = dest.strip()
    try:
        return {str(ipaddress.ip_network(dest, strict=False))}
    except ValueError:
        pass
    out = set()
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(dest, 443, proto=socket.IPPROTO_TCP):
            out.add(sa[0])
    except OSError:
        pass
    return out


def split_targets(split):
    apps = running_apps(); cgroups, ips, found = set(), set(), []
    for want in split.get('apps', []):
        preset = PRESETS.get(want, {'match': [want.lower()], 'domains': []})
        for nm, a in apps.items():
            hay = (nm + ' ' + ' '.join(a['comms'])).lower()
            if any(mk in hay for mk in preset['match']):
                cgroups |= a['cgroups']; ips |= app_remote_ips(a['pids']); found.append(nm)
        for d in preset['domains']:
            ips |= resolve(d)
    for d in split.get('destinations', []):
        if d.strip():
            ips |= resolve(d)
    return sorted(cgroups), sorted(ips), sorted(set(found))


def apply_split(name, split):
    if not root.ready():
        return 'Skip-the-VPN needs the admin service, which is off this session (reopen CyberShield).'
    cg, ips, found = split_targets(split)
    a4, a6, dev = _addrs(name)
    res = root.call('split_apply', {'mark': live_mark(), 'iface': dev, 'cgroups': cg, 'ips': ips, 'src4': a4, 'src6': a6})
    msg = 'Skipping the VPN: %s' % (', '.join(found) or 'none of the chosen apps are running right now')
    msg += ', plus %d address(es)' % (res.get('v4', 0) + res.get('v6', 0))
    if res.get('cgroup_error'):
        msg += ' (matching by app is not supported on this system, so their current addresses are used instead)'
    return msg


def clear_split():
    if root.ready():
        try:
            root.call('split_clear', timeout=60)
        except Exception:
            pass


def live_policy():
    """(fwmark, table) NetworkManager is really using for the active WireGuard tunnel, read from the routing rules.
    NetworkManager 1.5x picks its own fwmark from the connection's UUID when the tunnel comes up (for example 0xcba0),
    even if the profile says otherwise, so the configured value cannot be trusted for split tunneling."""
    rules = host.run(['ip', 'rule'], timeout=15).out
    m = re.search(r'not from all fwmark (0x[0-9a-fA-F]+|\d+) lookup (\d+)', rules)
    if not m:
        return None
    return int(m.group(1), 0), int(m.group(2))


def live_mark():
    lp = live_policy()
    return lp[0] if lp else FWMARK


def profile_ipv6(name):
    """True if this profile has an IPv6 tunnel address and sends all IPv6 through the VPN (AllowedIPs ::/0)."""
    v = _get(name, 'ipv6.addresses', 'ipv6.method')
    has_addr = bool(len(v) > 0 and v[0].strip())
    if len(v) > 1 and v[1].strip() in ('disabled', 'ignore'):
        has_addr = False
    routes = _get(name, 'ipv6.never-default')
    never = bool(routes and routes[0].strip() == 'yes')
    return has_addr and not never


def v6_apply(name):
    """No IPv6 leak while connected. Returns a plain-language note ('' if nothing to say)."""
    lp = live_policy()
    if not lp:
        return ''
    if not root.ready():
        return 'IPv6 leak protection needs the admin service (reopen CyberShield and enter the password at launch).'
    _, _, dev = _addrs(name)
    mode = 'route' if profile_ipv6(name) else 'block'
    try:
        res = root.call('v6_apply', {'mode': mode, 'table': lp[1], 'iface': dev}, timeout=60)
    except Exception as e:
        return 'Could not set up IPv6 leak protection: %s' % e
    if mode == 'route':
        return 'IPv6 goes through the VPN too.'
    return 'This server has no IPv6, so IPv6 is blocked while connected (websites use IPv4 through the VPN instead).' if not res.get('skipped') else ''


def v6_clear():
    if root.ready():
        try:
            root.call('v6_clear', timeout=60)
        except Exception:
            pass


def _v6_route_state():
    """'tunnel', 'blocked', 'leak' or 'none' for IPv6 right now."""
    lp = live_policy()
    r = host.run(['ip', '-6', 'route', 'get', '2606:4700:4700::1111'], timeout=15)
    out = (r.out + ' ' + r.err).strip()
    if not lp:
        return 'none', out
    tbl = host.run(['ip', '-6', 'route', 'show', 'table', str(lp[1])], timeout=15).out
    if 'blackhole default' in tbl or 'unreachable' in out.lower() or not r.ok:
        return 'blocked', out
    act = [c for c in connections() if c['active']]
    if act and act[0]['device'] and ('dev ' + act[0]['device']) in out:
        return 'tunnel', out
    return 'leak', out


def _locate(family):
    """Public address and place as seen from the internet over IPv4 or IPv6. Returns dict or None."""
    flag = '-4' if family == 4 else '-6'
    for url in ('https://ipapi.co/json', 'https://ifconfig.co/json', 'https://ipinfo.io/json'):
        r = host.run(['curl', flag, '-s', '-m', '8', '-A', 'curl', url], timeout=12)
        if not r.ok or not r.out.strip().startswith('{'):
            continue
        try:
            d = json.loads(r.out)
        except ValueError:
            continue
        if not d.get('ip'):
            continue
        try:
            if ipaddress.ip_address(str(d['ip']).strip()).version != family:
                continue   # the service answered over the other family; not what we asked for
        except ValueError:
            continue
        place = ', '.join(x for x in (d.get('city'), d.get('region'), d.get('country_name') or d.get('country')) if x)
        return {'ip': d['ip'], 'place': place or 'unknown place', 'org': d.get('org') or d.get('asn_org') or ''}
    r = host.run(['curl', flag, '-s', '-m', '8', 'https://api64.ipify.org' if family == 6 else 'https://api.ipify.org'], timeout=12)
    if r.ok and r.out.strip():
        return {'ip': r.out.strip(), 'place': '', 'org': ''}
    return None


def leak_test():
    """Plain-language rows: where websites see you over IPv4 and over IPv6."""
    rows = []
    act = [c for c in connections() if c['active']]
    v4 = _locate(4)
    rows.append(('Your IPv4 location', ('%s (address %s%s)' % (v4['place'] or 'place unknown', v4['ip'], ', ' + v4['org'] if v4['org'] else '')) if v4 else 'could not check (no IPv4 internet?)'))
    state, route = _v6_route_state()
    v6 = _locate(6)
    if v6:
        txt = '%s (address %s%s)' % (v6['place'] or 'place unknown', v6['ip'], ', ' + v6['org'] if v6['org'] else '')
        if act and state == 'leak':
            txt = 'LEAK: ' + txt + '. IPv6 is going out past the VPN, so websites can see your real location. Disconnect and connect again with CyberShield 0.2.2 or newer.'
        rows.append(('Your IPv6 location', txt))
    elif act and state == 'blocked':
        rows.append(('Your IPv6 location', 'IPv6 is blocked while the VPN is on (good: it cannot reveal your real location; websites use IPv4 through the VPN).'))
    else:
        rows.append(('Your IPv6 location', 'no IPv6 connection (nothing to leak)' if not act else 'IPv6 did not answer (probably blocked, good)'))
    if act:
        lp = live_policy()
        if lp:
            rows.append(('Skip-the-VPN mark', 'the VPN uses mark 0x%x (chosen by NetworkManager for this connection); skipped apps are tagged with the same mark' % lp[0]))
    rows.append(('Browser location', 'A browser can still tell a site where you are if you allow its location request (it uses nearby Wi-Fi, not your IP address). '
                 'Choose "Block"/"Never allow" when a site asks, or turn it off per site in the browser\'s site settings.'))
    return rows


# ---------- check-up ----------
def checkup(sample_dest='grok.com'):
    """Plain-language list of what could be breaking connections while the VPN is on."""
    notes = []
    act = [c for c in connections() if c['active']]
    notes.append(('VPN', 'connected: ' + ', '.join(c['name'] for c in act) if act else 'not connected'))
    links = host.run(['ip', '-o', 'link', 'show'], timeout=15).out
    ks = [n for n in ('pvpnksintrf0', 'pvpnksintrf1', 'ipv6leakintrf0', 'proton0') if n in links]
    nm_ks = [l for l in host.run(['nmcli', '-t', '-f', 'NAME', 'connection', 'show'], timeout=15).out.splitlines() if l.startswith('pvpn-')]
    if ks or nm_ks:
        notes.append(('Kill switch', 'FOUND a Proton kill switch (%s). It blocks everything outside the VPN, including Grok Bot, and can stay on after the VPN drops. '
                      'Turn it off in the Proton app, or remove the pvpn- connections.' % ', '.join(ks + nm_ks)))
    else:
        notes.append(('Kill switch', 'none found (good: nothing blocks traffic outside the VPN)'))
    for c in connections():
        if c['type'] == 'wireguard':
            bad = profile_problems(c['name'])
            if bad:
                notes.append(('Settings of %s' % c['name'], 'WRONG (%s). These can cut your computer off from the network. Pressing Connect fixes them automatically.' % ', '.join(bad)))
    rules = host.run(['ip', 'rule'], timeout=15).out
    if act and re.search(r'lookup (\d+) suppress_prefixlength 0', rules) and not re.search(r'lookup main suppress_prefixlength 0', rules):
        notes.append(('Routing', 'BROKEN: the rule that keeps your local network reachable points at the wrong table. Disconnect and connect again after pressing Connect (it repairs the profile).'))
    m = re.search(r'not from all fwmark (0x[0-9a-f]+) lookup (\d+)', rules)
    notes.append(('Routing', ('all traffic goes through the VPN except skipped apps/addresses (mark %s)' % m.group(1)) if m else 'no VPN routing rules active'))
    dns = host.run(['sh', '-c', 'resolvectl dns 2>/dev/null || nmcli dev show | grep DNS'], timeout=15).out.strip()
    dns = re.sub(r'IP[46]\.DNS\[\d+\]:\s*', '', dns)
    vpn_dns = [l for l in dns.splitlines() if '10.2.0.1' in l or any(c['device'] and c['device'] in l for c in act)]
    notes.append(('DNS', ('name lookups use the VPN\'s DNS (%s). If sites stop loading only while connected, that server\'s DNS is failing: reconnect or pick another server.'
                          % vpn_dns[0].strip()) if vpn_dns else 'name lookups use your normal DNS'))
    ips = sorted(resolve(sample_dest))
    if ips:
        route = host.run(['ip', 'route', 'get', ips[0]], timeout=15).out.split('\n')[0]
        via_vpn = any(c['device'] and ('dev ' + c['device']) in route for c in act)
        notes.append((sample_dest, 'goes %s (%s)' % ('THROUGH the VPN' if via_vpn else 'outside the VPN', route.strip())))
    else:
        notes.append((sample_dest, 'could not look up the name (DNS problem?)'))
    if act:
        ok = []
        for size in (1180, 1252, 1300):
            ok.append(host.run(['ping', '-n', '-c1', '-W2', '-M', 'do', '-s', str(size), '1.1.1.1'], timeout=8).ok)
        mtu = host.run(['sh', '-c', "ip -o link show %s | grep -o 'mtu [0-9]*'" % act[0]['device']], timeout=10).out.strip() if act[0]['device'] else ''
        notes.append(('Packet size', '%s. Largest packet through the VPN right now: %s bytes. A tunnel setting above that makes websites hang (CyberShield uses 1280).' % (
            mtu or 'unknown MTU', ('about %d' % ([1208, 1280, 1328][max(i for i, o in enumerate(ok) if o)]) if any(ok) else 'less than 1208'))))
    try:
        notes.extend(leak_test())
    except Exception as e:
        notes.append(('Your IPv4 / IPv6 location', 'could not check: %s' % e))
    notes.append(('Why apps drop', 'Connecting a VPN moves every connection to a new address, so apps with a live connection (like Grok Bot\'s chat) get cut off. '
                  'Add them to "Skip the VPN" before connecting to keep them working.'))
    return notes
