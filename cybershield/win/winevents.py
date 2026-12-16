"""Intrusion and brute-force watch from the Windows Security event log: failed sign-ins (event 4625), Remote Desktop
sign-ins (4624 type 10), the account lockout policy and listening ports. Reading the Security log needs admin."""
import re
from . import winhost as H
from .. import ports

LOCAL = ('', '-', '127.0.0.1', '::1')
LOGON_TYPES = {'2': 'at the keyboard', '3': 'over the network (file sharing)', '7': 'unlocking the screen', '8': 'network (plain text)',
               '10': 'Remote Desktop', '11': 'cached sign-in'}


def failed_logins(hours=24):
    """{'events': n, 'by_ip': [...], 'local': n, 'rdp_ok': n} or raises (no admin)."""
    script = r"""
$since = (Get-Date).AddHours(-[int]$env:CS_HOURS)
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$since} -MaxEvents 3000 -ErrorAction SilentlyContinue)
$ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{ T=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); User=[string]$d['TargetUserName']; Ip=[string]$d['IpAddress']; Type=[string]$d['LogonType'] } }
"""
    H.need_admin('Reading failed sign-ins')
    rows = H.ps(script, env={'CS_HOURS': int(hours)}, timeout=180)
    by = {}
    local = 0
    for r in rows:
        ip = (r.get('Ip') or '').strip()
        if ip in LOCAL:
            local += 1; continue
        e = by.setdefault(ip, {'ip': ip, 'tries': 0, 'users': set(), 'first': r['T'], 'last': r['T'], 'types': set()})
        e['tries'] += 1; e['users'].add(r.get('User') or '?'); e['types'].add(LOGON_TYPES.get(r.get('Type'), 'type ' + str(r.get('Type'))))
        e['first'] = min(e['first'], r['T']); e['last'] = max(e['last'], r['T'])
    lst = sorted(by.values(), key=lambda e: -e['tries'])
    for e in lst:
        e['verdict'] = ('ATTACK: someone is guessing passwords. Block it.' if e['tries'] >= 10 else
                        'Suspicious: several wrong passwords from another computer.' if e['tries'] >= 3 else 'Probably a typo.')
        e['users'] = ', '.join(sorted(e['users'])[:6]); e['types'] = ', '.join(sorted(e['types']))
    return {'events': len(rows), 'by_ip': lst, 'local': local}


def rdp_logins(hours=24):
    try:
        H.need_admin('Reading Remote Desktop sign-ins')
        r = H.ps(r"""@(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddHours(-[int]$env:CS_HOURS)} -MaxEvents 3000 -ErrorAction SilentlyContinue |
 Where-Object { $_.Properties[8].Value -eq 10 }).Count""", env={'CS_HOURS': int(hours)}, timeout=120)
        return int(r[0]) if r else 0
    except Exception:
        return None


def lockout_policy():
    r = H.run(['net', 'accounts'], timeout=30)
    d = {}
    for line in r.out.splitlines():
        m = re.match(r'\s*(Lockout threshold|Lockout duration \(minutes\)|Lockout observation window \(minutes\))\s*:\s*(\S+)', line)
        if m:
            d[m.group(1).split()[1]] = m.group(2)
    return d


def plain_lockout(d):
    th = d.get('threshold', '?')
    if th in ('Never', '0'):
        return False, 'OFF: anyone can guess passwords forever. Turn it on below.'
    if th.isdigit():
        return True, 'After %s wrong passwords the account is locked for %s minutes.' % (th, d.get('duration', '?'))
    return None, 'Could not read the lockout policy.'


def set_lockout(threshold=10, minutes=15):
    r = H.run(['net', 'accounts', '/lockoutthreshold:%d' % int(threshold), '/lockoutduration:%d' % int(minutes), '/lockoutwindow:%d' % int(minutes)], timeout=30)
    if r.rc != 0:
        raise RuntimeError((r.out + r.err).strip()[:300] or 'net accounts failed')


def listening():
    rows = H.ps("Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{ A=[string]$_.LocalAddress; P=[int]$_.LocalPort; "
                "N=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } }", timeout=60)
    seen = {}
    for r in rows:
        p = int(r.get('P') or 0)
        if p <= 0:
            continue
        loc = r.get('A') in ('127.0.0.1', '::1')
        e = seen.setdefault(p, {'port': p, 'what': ports.name(p) or (r.get('N') or 'a program'), 'local_only': True, 'prog': r.get('N') or ''})
        e['local_only'] = e['local_only'] and loc
    return [(str(e['port']) + '/tcp', '%s (%s)' % (e['what'], e['prog']) if e['prog'] and e['prog'] not in e['what'] else e['what'],
             'this computer only' if e['local_only'] else 'other computers, if the firewall lets them') for e in sorted(seen.values(), key=lambda x: x['port'])]
