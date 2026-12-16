"""Windows Firewall (Windows Defender Firewall) through PowerShell's NetSecurity module, explained in plain language.
CyberShield's own rules all live in the rule group "CyberShield" so they are easy to find and remove."""
import ipaddress, re
from . import winhost as H
from .. import ports

GROUP = 'CyberShield'
PROFILE_WORDS = {'Domain': 'Work network (domain)', 'Private': 'Home / private networks', 'Public': 'Public Wi-Fi and unknown networks'}


def profiles():
    return H.ps("Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name=[string]$_.Name; Enabled=[string]$_.Enabled; "
                "In=[string]$_.DefaultInboundAction; Out=[string]$_.DefaultOutboundAction } }", timeout=60)


def plain_profiles(rows):
    out = []
    for p in rows:
        on = p.get('Enabled') in ('True', '1', 'true')
        inbound = p.get('In') or 'NotConfigured'
        what = ('blocks connections from other computers unless a rule allows them' if inbound in ('Block', 'NotConfigured') else
                'ALLOWS every incoming connection (unsafe)') if on else 'OFF: nothing is filtered on these networks'
        out.append((PROFILE_WORDS.get(p.get('Name'), p.get('Name')), on, 'ON' if on else 'OFF', what))
    return out


def is_on():
    try:
        return all(p.get('Enabled') in ('True', '1', 'true') for p in profiles())
    except Exception:
        return None


def turn_on():
    H.ps('Set-NetFirewallProfile -All -Enabled True; "ok"', timeout=60)


def rules():
    """Inbound rules that let things in (enabled, not Windows' own built-in groups) plus every CyberShield rule."""
    script = r"""
$pf = @{}; Get-NetFirewallPortFilter -All | ForEach-Object { $pf[$_.InstanceID] = $_ }
$af = @{}; Get-NetFirewallApplicationFilter -All | ForEach-Object { $af[$_.InstanceID] = $_ }
$adr = @{}; Get-NetFirewallAddressFilter -All | ForEach-Object { $adr[$_.InstanceID] = $_ }
Get-NetFirewallRule -Direction Inbound -Enabled True | Where-Object { $_.Group -eq 'CyberShield' -or ($_.Action -eq 'Allow' -and -not ([string]$_.Group).StartsWith('@')) } |
 Select-Object -First 400 | ForEach-Object {
  $p = $pf[$_.InstanceID]; $a = $af[$_.InstanceID]; $d = $adr[$_.InstanceID]
  [pscustomobject]@{ Name=$_.Name; Display=$_.DisplayName; Group=[string]$_.Group; Action=[string]$_.Action; Profile=[string]$_.Profile;
    Protocol=[string]$p.Protocol; Port=(@($p.LocalPort) -join ','); Program=[string]$a.Program; Remote=(@($d.RemoteAddress) -join ',') } }
"""
    H.need_admin('Listing firewall rules')
    return H.ps(script, timeout=180)


def plain_rule(r):
    port = r.get('Port') or 'Any'
    proto = (r.get('Protocol') or 'Any').upper()
    prog = r.get('Program') or ''
    prog = prog.split('\\')[-1] if prog and prog != 'Any' else ''
    remote = r.get('Remote') or 'Any'
    who = 'from anywhere' if remote in ('Any', '') else ('from %s' % remote)
    if r.get('Action') == 'Block':
        return 'BLOCK everything %s' % who if port in ('Any', '') else 'BLOCK port %s/%s %s' % (port, proto, who)
    if port not in ('Any', '') and port.split(',')[0].isdigit():
        return 'Allow %s (port %s/%s) %s%s' % (ports.name(int(port.split(',')[0])) or 'a service', port, proto, who, (' for ' + prog) if prog else '')
    if prog:
        return 'Allow the program %s to accept connections %s' % (prog, who)
    return 'Allow %s traffic %s' % (proto if proto != 'ANY' else 'all', who)


def _port(port, proto):
    port = str(port).strip(); proto = (proto or 'tcp').lower()
    if not re.fullmatch(r'\d{1,5}(-\d{1,5})?', port) or not all(0 < int(x) < 65536 for x in port.split('-')):
        raise ValueError('Port must be a number from 1 to 65535 (or a range like 6000-6010).')
    if proto not in ('tcp', 'udp'):
        raise ValueError('Choose TCP or UDP.')
    return port, proto.upper()


def change(kind, value='', proto='tcp', name=''):
    if kind == 'allow_port':
        port, pr = _port(value, proto)
        H.ps("New-NetFirewallRule -DisplayName ('CyberShield: allow port ' + $env:CS_PORT + '/' + $env:CS_PROTO) -Group 'CyberShield' -Direction Inbound "
             "-Action Allow -Protocol $env:CS_PROTO -LocalPort $env:CS_PORT -Profile Private | Out-Null; 'ok'", env={'CS_PORT': port, 'CS_PROTO': pr})
        return 'Port %s/%s is now open on home/private networks only.' % (port, pr)
    if kind == 'block_port':
        port, pr = _port(value, proto)
        H.ps("New-NetFirewallRule -DisplayName ('CyberShield: block port ' + $env:CS_PORT + '/' + $env:CS_PROTO) -Group 'CyberShield' -Direction Inbound "
             "-Action Block -Protocol $env:CS_PROTO -LocalPort $env:CS_PORT | Out-Null; 'ok'", env={'CS_PORT': port, 'CS_PROTO': pr})
        return 'Port %s/%s is now blocked.' % (port, pr)
    if kind == 'block_ip':
        ip = str(ipaddress.ip_network(str(value).strip(), strict=False))
        H.ps("if (-not (Get-NetFirewallRule -DisplayName ('CyberShield: block ' + $env:CS_IP) -ErrorAction SilentlyContinue)) { "
             "New-NetFirewallRule -DisplayName ('CyberShield: block ' + $env:CS_IP) -Group 'CyberShield' -Direction Inbound -Action Block -RemoteAddress $env:CS_IP | Out-Null }; 'ok'",
             env={'CS_IP': ip})
        return '%s is blocked from connecting to this computer.' % ip
    if kind == 'remove':
        if not re.fullmatch(r'[{}A-Za-z0-9 ._:@()/-]{1,200}', name or ''):
            raise ValueError('bad rule name')
        H.ps("$r = Get-NetFirewallRule -Name $env:CS_NAME; if ($r.Group -eq 'CyberShield') { $r | Remove-NetFirewallRule; 'removed' } else { $r | Disable-NetFirewallRule; 'disabled' }",
             env={'CS_NAME': name})
        return 'Rule removed (CyberShield rules) or turned off (rules made by other programs; they can be turned back on in Windows Security).'
    raise ValueError('unknown change')


def blocked_ips():
    try:
        r = H.ps("Get-NetFirewallRule -Group 'CyberShield' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'CyberShield: block *' } | "
                 "ForEach-Object { $_.DisplayName.Substring(18) }", timeout=60)
        return {str(x) for x in r}
    except Exception:
        return set()
