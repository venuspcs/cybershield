"""Scan reports (scheduled, USB, manual) saved as JSON + plain text in the app folder."""
import json, os, time
from .paths import data_dir


def rdir():
    d = os.path.join(data_dir(), 'reports'); os.makedirs(d, exist_ok=True); return d


def save(kind, target, code, found, summary, quarantined=0, started=None):
    started = started or time.time()
    rep = {'kind': kind, 'target': target, 'started': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started)),
           'finished': time.strftime('%Y-%m-%d %H:%M:%S'), 'code': code, 'found': found, 'summary': summary, 'quarantined': quarantined,
           'verdict': 'clean' if code == 0 else ('threats found' if found else 'incomplete')}
    base = os.path.join(rdir(), time.strftime('%Y%m%d-%H%M%S') + '-' + kind)
    with open(base + '.json', 'w') as f:
        json.dump(rep, f, indent=1)
    with open(base + '.txt', 'w') as f:
        f.write(text(rep))
    return rep


def text(r):
    lines = ['CyberShield scan report', '', 'Type: %s' % r['kind'], 'What: %s' % r['target'], 'Started: %s' % r['started'], 'Finished: %s' % r['finished'],
             'Result: %s' % r['verdict'], 'Files checked: %s' % r['summary'].get('Scanned files', '?'), 'Threats: %d (quarantined %d)' % (len(r['found']), r['quarantined'])]
    lines += ['  %s  (%s)' % (p, s) for p, s in r['found']]
    return '\n'.join(lines) + '\n'


def all_reports(limit=200):
    out = []
    for n in sorted(os.listdir(rdir()), reverse=True):
        if n.endswith('.json'):
            try:
                with open(os.path.join(rdir(), n)) as f:
                    r = json.load(f); r['file'] = os.path.join(rdir(), n[:-5] + '.txt'); out.append(r)
            except Exception:
                pass
        if len(out) >= limit:
            break
    return out
