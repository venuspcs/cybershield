"""Threat Memory for Windows (1.2.0; community feed 1.4.0): feeds Windows' own signals into the same engine Linux uses
(threatmem.py: memory on this computer, plus the signed CyberShield Shared Threat Memory feed when it is turned on in
Settings) and applies cross-machine blocks in the Windows Firewall for addresses the community feed has verified.

Signals: failed sign-ins from the Security event log (winevents), Microsoft Defender detections (defender), suspicious
startup entries (autoruns), threats Defender finds in new downloads, and links checked in the Real-time tab.
Off by default: with CyberShield Shared Threat Memory off nothing here touches the network. Every function takes observe= and block= so the tests can
run it without Windows."""
import hashlib, ipaddress, os
from .. import threatmem, threatfeed

BLOCK_MIN_TRIES = 3          # one stray typo never triggers a cross-machine block


def _observe(observe, **ev):
    return (observe or threatmem.app_observe)(**ev)


def public_ip(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return not (threatmem.is_private(str(a)) or a.is_unspecified or a.is_multicast or a.is_reserved)


def blockable(ip):
    """Only real internet addresses that are not on the protected list (DNS resolvers, CDNs, update servers) may ever be blocked."""
    return public_ip(ip) and not threatfeed.protected('ip', str(ipaddress.ip_address(str(ip).strip())))


def file_sha256(path, limit=64 * 1024 * 1024):
    try:
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read(limit)).hexdigest()
    except OSError:
        return ''


def failed_logins(by_ip, observe=None, block=None, already=(), can_block=False):
    """by_ip: winevents.failed_logins()['by_ip']. One auth_fail signal per failed attempt (capped) per internet address.
    Cross-machine block, only when ALL of these hold: the address is a signed, verified CyberShield Shared Threat Memory
    threat; it tried at least BLOCK_MIN_TRIES times here; can_block (admin rights + automatic blocking on); it is not
    already blocked; and it is a real internet address that is not on the protected list. Returns (traces, blocked ips)."""
    traces, blocked = [], []
    for e in by_ip or []:
        ip = str(e.get('ip') or '').strip()
        if not public_ip(ip):
            continue
        tr = None
        for _ in range(min(int(e.get('tries') or 1), 20)):
            tr = _observe(observe, agent='ids_agent', type='auth_fail', ip=ip)
        if not tr:
            continue
        traces.append(tr)
        tries_here = max(int(e.get('tries') or 0), int(e.get('total_tries') or 0))
        if (can_block and block and tr.get('community_verified') is True and tr.get('action') == threatmem.BLOCK
                and tries_here >= BLOCK_MIN_TRIES and ip not in already and blockable(ip)):
            try:
                block(ip); blocked.append(ip)
            except Exception:
                pass
    return traces, blocked


def defender_detections(rows, observe=None, seen=None):
    """rows: defender.recent_threats(). One malware_found signal per new detection (file hash when the file is still there)."""
    traces = []
    for r in rows or []:
        name = str(r.get('Name') or '')
        if not r.get('When') or not name or name.startswith('Could not read'):
            continue
        key = '%s|%s|%s' % (r.get('When'), name, r.get('Files'))
        if seen is not None:
            if key in seen:
                continue
            seen.add(key)
        first = str(r.get('Files') or '').split(';')[0].strip()
        digest = file_sha256(first) if first and os.path.isfile(first) else ''
        traces.append(_observe(observe, agent='malware_agent', type='malware_found', hash=digest or None, known_bad=True, signature=name))
    return traces


def autoruns(rows, observe=None):
    """rows: autoruns.check(). High-risk startup entries become 'autorun' signals (with the file's hash when it exists)."""
    traces = []
    for r in rows or []:
        lvl = str(r.get('level') or '')
        if not lvl.startswith(('High', 'Medium')):
            continue
        p = str(r.get('path') or '')
        digest = file_sha256(p) if p and os.path.isfile(p) else ''
        if not digest and not lvl.startswith('High'):
            continue
        traces.append(_observe(observe, agent='malware_agent', type='autorun', hash=digest or None, high=lvl.startswith('High'),
                               signature=str(r.get('name') or '')[:120]))
    return traces


def download(path, digest, threats, observe=None):
    """A new file in Downloads that Defender checked. threats: [(file, threat name)] (empty = clean)."""
    if threats:
        return _observe(observe, agent='malware_agent', type='download', hash=digest or None, known_bad=True, signature=threats[0][1])
    return _observe(observe, agent='malware_agent', type='download', hash=digest or None, unknown=False)


def link(result, observe=None):
    """A link checked in the Real-time tab (linkcheck.check result)."""
    if not result.get('host'):
        return None
    return _observe(observe, agent='web_guard_agent', type='link_click', domain=result['host'], suspicious=result['level'] != 'ok',
                    lookalike=result['level'] == 'bad', force_recall=True)
