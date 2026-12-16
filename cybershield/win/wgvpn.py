"""Proton VPN free on Windows through the official WireGuard for Windows tunnel service. Same functions as vpn.py so the
VPN tab works unchanged. Each server is a .conf kept in an admin-only folder; Connect installs it as a WireGuard tunnel
service, Disconnect removes the service. After connecting CyberShield checks that traffic really flows and disconnects on
its own (well inside 15 seconds) if it does not, so a bad server can never leave the computer offline.

Split tunneling: WireGuard for Windows cannot pick apps, so "skip the VPN" works by address (websites you list and the
Grok Bot preset's addresses are left out of the tunnel). With nothing skipped, WireGuard's own kill switch blocks every
connection outside the tunnel (no IPv4, IPv6 or DNS leaks)."""
import ipaddress, json, os, re, shutil, socket, time
from . import winhost as H
from .. import vpn as L          # shared labels, country list, presets, metadata
from ..paths import data_dir

COUNTRIES, PRESETS = L.COUNTRIES, L.PRESETS
guess_country, server_no, endpoint_of, make_label = L.guess_country, L.server_no, L.endpoint_of, L.make_label
meta, set_meta, label_for, country_for, looks_like_wireguard, resolve = L.meta, L.set_meta, L.label_for, L.country_for, L.looks_like_wireguard, L.resolve
MTU = 1280
NAME_RE = re.compile(r'^[A-Za-z0-9_=+.-]{1,32}$')
LAN_KEEP = ['192.168.0.0/16', '172.16.0.0/12', '169.254.0.0/16', '10.0.0.0/9', '10.128.0.0/9']   # 10.2.x (Proton's DNS) stays in the tunnel


def wg_dir():
    return os.path.join(H.program_files(), 'WireGuard')


def wireguard_exe():
    p = os.path.join(wg_dir(), 'wireguard.exe')
    return p if os.path.isfile(p) else ''


def wg_exe():
    p = os.path.join(wg_dir(), 'wg.exe')
    return p if os.path.isfile(p) else ''


def nmcli_ok():          # the VPN tab asks this; on Windows it means "is WireGuard installed"
    return bool(wireguard_exe())


def proton_app():
    return ''


_CONF_OK = set()


def conf_dir():
    """Admin-only folder for server files (they hold WireGuard private keys). Ordinary users can create folders in ProgramData,
    so before 1.2.0 a folder made in advance by malware kept its open permissions (the lock-down only ran for new folders).
    Now the owner and permissions are reset once per session and junctions/symlinks are refused."""
    d = os.path.join(H.program_data(), 'VeteranPrepper', 'CyberShield', 'vpn')
    if d not in _CONF_OK or not os.path.isdir(d) or H.is_reparse(d):
        if not H.is_admin():
            raise RuntimeError('The VPN server files are kept in an admin-only folder: ' + H.NEEDS_ADMIN)
        H.secure_admin_dir(d); _CONF_OK.add(d)
    return d


def _services():
    """{tunnel name: running?} for every WireGuard tunnel service on this computer."""
    try:
        rows = H.ps("Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ N=$_.Name.Substring(16); S=[string]$_.Status } }", timeout=40)
    except Exception:
        return {}
    return {r['N']: r['S'] == 'Running' for r in rows}


def connections():
    svc = _services()
    names = set()
    try:
        names = {f[:-5] for f in os.listdir(conf_dir()) if f.endswith('.conf') and not f.endswith('.active.conf')}
    except (OSError, RuntimeError):
        pass
    names |= set(svc)
    out = []
    for nm in sorted(names):
        out.append({'name': nm, 'type': 'wireguard', 'active': bool(svc.get(nm)), 'device': nm if svc.get(nm) else '', 'label': label_for(nm), 'country': country_for(nm)})
    return out


def repair_all():
    return {}


def _fix_text(text):
    """MTU 1280 (home internet paths often cannot carry WireGuard's 1420) and nothing else changed."""
    if re.search(r'(?im)^\s*MTU\s*=', text):
        text = re.sub(r'(?im)^(\s*MTU\s*=\s*)\d+', r'\g<1>%d' % MTU, text)
    else:
        text = re.sub(r'(?im)^(\s*\[Interface\]\s*)$', r'\1' + '\nMTU = %d' % MTU, text, count=1)
    return text


def import_conf(path, country=None):
    if not looks_like_wireguard(path):
        raise ValueError('That file is not a WireGuard configuration.')
    text = open(path, errors='replace').read()
    cc = (country or guess_country(path, text)).upper()
    num = server_no(path); ep = endpoint_of(text)
    free = 'free' in os.path.basename(path).lower()
    tag = num or str(abs(hash(ep)) % 10000)
    base = ('pv-%s-%s' % (cc.lower() or 'xx', tag))[:30]
    existing = {c['name'] for c in connections()}
    name = base; i = 2
    while name in existing:
        name = '%s-%d' % (base[:27], i); i += 1
    dst = os.path.join(conf_dir(), name + '.conf')
    if not NAME_RE.match(name):
        raise ValueError('bad server name')
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', newline='\n') as f:
        f.write(_fix_text(text))
    set_meta(name, country=cc, free=free, num=num, endpoint=ep)
    return name, label_for(name)


def _split_allowed(split, keep_lan):
    """AllowedIPs for the tunnel: everything, minus skipped addresses (and the home network if asked)."""
    skip4, skip6 = [], []
    if split:
        tg = split_targets(split)[1]
        for ip in tg:
            n = ipaddress.ip_network(ip, strict=False)
            (skip6 if n.version == 6 else skip4).append(n)
    if keep_lan:
        skip4 += [ipaddress.ip_network(x) for x in LAN_KEEP]
    if not skip4 and not skip6:
        return None
    def minus(full, skips):
        nets = [ipaddress.ip_network(full)]
        for s in skips:
            nxt = []
            for n in nets:
                if s.subnet_of(n) if s.version == n.version else False:
                    nxt.extend(n.address_exclude(s))
                elif n.subnet_of(s) if n.version == s.version else False:
                    continue
                else:
                    nxt.append(n)
            nets = nxt
        return list(ipaddress.collapse_addresses(nets))
    nets = minus('0.0.0.0/0', skip4) + minus('::/0', skip6)
    if len(nets) > 4000:
        raise RuntimeError('Too many skipped addresses for WireGuard. Remove some from the skip list.')
    return ', '.join(str(n) for n in nets)


def _active_conf(name, split, keep_lan):
    src = os.path.join(conf_dir(), name + '.conf')
    text = open(src, errors='replace').read()
    allowed = _split_allowed(split, keep_lan)
    if allowed:
        text = re.sub(r'(?im)^\s*AllowedIPs\s*=.*$', 'AllowedIPs = ' + allowed, text)
    return text


def handshake_age(name):
    if not wg_exe():
        return None
    r = H.run([wg_exe(), 'show', name, 'latest-handshakes'], timeout=10)
    try:
        ts = int(r.out.split()[-1])
        return (time.time() - ts) if ts else None
    except (ValueError, IndexError):
        return None


def health(timeout=2):
    small = H.run(['ping', '-n', '1', '-w', str(timeout * 1000), '1.1.1.1'], timeout=timeout + 4).ok
    big = H.run(['ping', '-n', '1', '-w', str(timeout * 1000), '-f', '-l', '1200', '1.1.1.1'], timeout=timeout + 4).ok if small else False
    return small, big


def up(name, split=None):
    """Connects one server. Disconnects again automatically (within about 12 seconds) if no traffic gets through."""
    if not wireguard_exe():
        raise RuntimeError('WireGuard for Windows is not installed. Press "Install everything missing" on the Status tab.')
    if not NAME_RE.match(name):
        raise ValueError('bad server name')
    if not H.is_admin():
        raise RuntimeError('Connecting needs admin rights. Close CyberShield and open it again, and answer Yes to the Windows prompt.')
    notes = []
    for c in connections():
        if c['active'] and c['name'] != name:
            down(c['name'])
    keep_lan = bool(L.S.load().get('vpn_keep_lan'))
    text = _active_conf(name, split, keep_lan)
    run_path = os.path.join(conf_dir(), name + '.conf')
    # WireGuard names the tunnel after the file, so the effective settings go into a same-named file in a sub-folder
    act_dir = os.path.join(conf_dir(), 'active'); os.makedirs(act_dir, exist_ok=True)
    run_path = os.path.join(act_dir, name + '.conf')
    with open(run_path, 'w', newline='\n') as f:
        f.write(text)
    r = H.run([wireguard_exe(), '/installtunnelservice', run_path], timeout=30)
    if not r.ok:
        raise RuntimeError((r.out + r.err).strip() or 'WireGuard could not start the tunnel')
    t0 = time.time(); ok = False
    while time.time() - t0 < 10:
        time.sleep(1)
        if _services().get(name):
            age = handshake_age(name)
            if age is not None and age < 30:
                ok = True; break
    small = ok and health()[0]
    if not small:
        down(name)
        raise RuntimeError('The VPN started but no traffic got through, so CyberShield disconnected it again to keep you online. '
                           'Try another server and press VPN check-up.')
    if 'AllowedIPs = 0.0.0.0/0' in text.replace(' ', ' ') and '::/0' in text:
        notes.append('Kill switch on: nothing can leave this computer outside the VPN (no IPv4, IPv6 or DNS leaks).')
    else:
        notes.append('Skipped addresses go outside the VPN, so WireGuard\'s kill switch is off for this connection. Run VPN check-up to see your locations.')
    return notes


def down(name):
    if not NAME_RE.match(name):
        raise ValueError('bad server name')
    if not wireguard_exe():
        raise RuntimeError('WireGuard for Windows is not installed.')
    r = H.run([wireguard_exe(), '/uninstalltunnelservice', name], timeout=30)
    if not r.ok and _services().get(name):
        raise RuntimeError((r.out + r.err).strip() or 'could not disconnect')


def disconnect_all():
    n = 0
    for nm, running in _services().items():
        if running:
            try:
                down(nm); n += 1
            except Exception:
                pass
    return n


def remove(name):
    if not NAME_RE.match(name):
        raise ValueError('bad server name')
    if _services().get(name):
        down(name)
    for p in (os.path.join(conf_dir(), name + '.conf'), os.path.join(conf_dir(), 'active', name + '.conf')):
        try:
            os.remove(p)
        except OSError:
            pass
    s = L.S.load(); m = s.get('vpn_meta') or {}
    if m.pop(name, None) is not None:
        s['vpn_meta'] = m; L.S.save(s)


# ---------- split tunneling (by address) ----------
def running_apps():
    return {}          # per-app split tunneling is not possible with WireGuard for Windows


def split_targets(split):
    ips, found = set(), []
    for want in (split or {}).get('apps', []):
        preset = PRESETS.get(want)
        if preset:
            found.append(want)
            for d in preset['domains']:
                ips |= resolve(d)
    for d in (split or {}).get('destinations', []):
        if d.strip():
            ips |= resolve(d)
    return [], sorted(ips), found


def apply_split(name, split):
    return 'On Windows, skipped addresses take effect when you connect. Disconnect and connect again to use the new list.'


def clear_split():
    pass


def v6_clear():
    pass


# ---------- leak checks ----------
def _curl_json(args):
    c = H.curl()
    if not c:
        return None
    r = H.run([c, '-s', '-m', '8', '-A', 'curl'] + args, timeout=12)
    try:
        return json.loads(r.out) if r.ok and r.out.strip().startswith('{') else None
    except ValueError:
        return None


def _locate(family):
    for url in ('https://ipapi.co/json', 'https://ifconfig.co/json', 'https://ipinfo.io/json'):
        d = _curl_json(['-4' if family == 4 else '-6', url])
        if not d or not d.get('ip'):
            continue
        try:
            if ipaddress.ip_address(str(d['ip'])).version != family:
                continue
        except ValueError:
            continue
        place = ', '.join(x for x in (d.get('city'), d.get('region'), d.get('country_name') or d.get('country')) if x)
        return {'ip': d['ip'], 'place': place, 'org': d.get('org') or d.get('asn_org') or '', 'cc': d.get('country_code') or d.get('country_iso') or d.get('country') or ''}
    return None


def _dns_resolver():
    """Public address of the DNS server that answers this computer's lookups (Akamai's whoami trick)."""
    try:
        r = H.ps("$a = @(Resolve-DnsName -Name whoami.akamai.net -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' -and $_.IPAddress }); "
                 "if (-not $a) { $a = @(Resolve-DnsName -Name whoami.ds.akahelp.net -Type TXT -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Strings -and $_.Strings[0] -eq 'ns' } | ForEach-Object { [pscustomobject]@{ IPAddress = $_.Strings[1] } }) }; "
                 "@($a | Select-Object -First 1 | ForEach-Object { [string]$_.IPAddress })", timeout=40)
        ip = str(r[0]) if r and r[0] else ''
        ipaddress.ip_address(ip)
    except Exception:
        return None
    if not ip:
        return None
    d = _curl_json(['https://ipinfo.io/%s/json' % ip]) or {}
    place = ', '.join(x for x in (d.get('city'), d.get('region'), d.get('country')) if x)
    return {'ip': ip, 'place': place, 'org': d.get('org', ''), 'cc': d.get('country', '')}


def leak_test():
    rows = []
    act = [c for c in connections() if c['active']]
    v4 = _locate(4)
    rows.append(('Your IPv4 location', ('%s (address %s%s)' % (v4['place'] or 'place unknown', v4['ip'], ', ' + v4['org'] if v4['org'] else '')) if v4 else 'could not check (no IPv4 internet?)'))
    v6 = _locate(6)
    if v6:
        txt = '%s (address %s%s)' % (v6['place'] or 'place unknown', v6['ip'], ', ' + v6['org'] if v6['org'] else '')
        if act and v4 and v6.get('cc') and v4.get('cc') and v6['cc'] != v4['cc']:
            txt = 'LEAK: ' + txt + '. IPv6 is going around the VPN. Remove skipped addresses or reconnect.'
        rows.append(('Your IPv6 location', txt))
    else:
        rows.append(('Your IPv6 location', 'IPv6 is blocked or not available (good: it cannot reveal your real location).'))
    dns = _dns_resolver()
    if dns:
        txt = 'answered by %s (%s%s)' % (dns['ip'], dns['place'] or 'place unknown', ', ' + dns['org'] if dns['org'] else '')
        if act and v4 and dns.get('cc') and v4.get('cc') and dns['cc'] != v4['cc']:
            txt = 'POSSIBLE LEAK: ' + txt + '. Your name lookups are answered in a different country than your VPN, so your internet provider may still see which sites you visit.'
        rows.append(('Your DNS lookups', txt))
    else:
        rows.append(('Your DNS lookups', 'could not check'))
    rows.append(('Browser location', 'A browser can still tell a site where you are if you allow its location request (it uses nearby Wi-Fi, not your IP address). '
                 'Choose "Block" when a site asks, or turn it off per site in the browser\'s site settings.'))
    return rows


def checkup(sample_dest='grok.com'):
    rows = []
    rows.append(('WireGuard', 'installed' if wireguard_exe() else 'NOT installed (Status tab > Install everything missing)'))
    act = [c for c in connections() if c['active']]
    rows.append(('VPN', ('connected: ' + ', '.join(c['label'] for c in act)) if act else 'not connected'))
    for c in act:
        age = handshake_age(c['name'])
        rows.append(('Tunnel %s' % c['name'], ('last contact with the server %d seconds ago' % age) if age is not None else 'no contact with the server yet'))
        try:
            text = open(os.path.join(conf_dir(), 'active', c['name'] + '.conf'), errors='replace').read()
            full = re.search(r'(?im)^\s*AllowedIPs\s*=\s*0\.0\.0\.0/0\s*,\s*::/0\s*$', text)
            rows.append(('Kill switch', 'ON: WireGuard blocks everything outside the tunnel' if full else 'off (some addresses skip the VPN)'))
        except OSError:
            pass
    if act:
        small, big = health()
        rows.append(('Traffic', 'flows through the VPN' if small else 'NOT flowing; disconnect and try another server'))
        if small and not big:
            rows.append(('Packet size', 'large packets fail; CyberShield uses MTU 1280, try another server if sites hang'))
    try:
        rows.extend(leak_test())
    except Exception as e:
        rows.append(('Your IPv4 / IPv6 location', 'could not check: %s' % e))
    rows.append(('Split tunneling', 'On Windows, WireGuard cannot choose apps. "Skip the VPN" works by website/address (the Grok Bot box skips Grok\'s addresses).'))
    return rows
