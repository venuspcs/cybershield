"""Turns freshclam's technical output into plain language."""
import re

DB = re.compile(r'(\w+)\.c[lv]d (?:database is up[- ]to[- ]date|updated) \(version: (\d+), sigs: (\d+)', re.I)
UPDATED = re.compile(r'(\w+)\.c[lv]d updated', re.I)


def _ver(v):
    return tuple(int(x) for x in re.findall(r'\d+', v)[:3])


def summarize(out, rc=0):
    """{'ok': bool, 'headline': str, 'details': [str], 'daily': str, 'sigs': int, 'engine_note': str}"""
    lines = [l for l in out.splitlines() if 'NotifyClamd' not in l and 'clamd.conf' not in l]
    text = '\n'.join(lines)
    dbs = {}
    for m in DB.finditer(text):
        dbs[m.group(1).lower()] = (m.group(2), int(m.group(3)))
    updated = sorted({m.group(1).lower() for m in UPDATED.finditer(text)})
    sigs = sum(v[1] for v in dbs.values())
    daily = dbs.get('daily', ('', 0))[0]
    note = ''
    m = re.search(r'Local version:\s*([\d.]+)\s*Recommended version:\s*([\d.]+)', text, re.S)
    if m and _ver(m.group(1)) < _ver(m.group(2)):
        note = ('Your ClamAV engine is %s and the newest is %s. That is normal: your system updates will bring the new engine. '
                'Your virus definitions are still current, so you are protected.' % (m.group(1), m.group(2)))
    err = ''
    low = text.lower()
    if 'cool-down' in low or 'cool down' in low or '429' in text:
        err = 'ClamAV\'s download servers asked everyone to wait a little. Your current definitions still work; CyberShield will try again next time it opens.'
    elif 'failed to lock' in low or 'locked by another' in low:
        err = 'The automatic updater on this computer is updating the definitions right now. Nothing to do.'
    elif "can't connect" in low or 'can\'t download' in low or 'no servers could be reached' in low or 'connection timed out' in low or "can't query" in low:
        err = 'Could not reach the ClamAV update servers (no internet?). Your current definitions still work.'
    elif 'not installed' in low:
        err = 'ClamAV is not installed.'
    if dbs and not err:
        head = ('Definitions updated just now' if updated else 'Definitions up to date') + (' (daily %s, %s signatures)' % (daily, '{:,}'.format(sigs)) if daily else '')
        return {'ok': True, 'headline': head, 'details': ['%s: version %s, %s signatures%s' % (k, v[0], '{:,}'.format(v[1]), ' (new)' if k in updated else '') for k, v in sorted(dbs.items())],
                'daily': daily, 'sigs': sigs, 'engine_note': note}
    if not err:
        err = 'The definition update did not finish (code %s).' % rc
    return {'ok': False, 'headline': err, 'details': [], 'daily': daily, 'sigs': sigs, 'engine_note': note}
