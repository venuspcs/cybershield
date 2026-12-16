import json, os
from .paths import data_dir

DEFAULTS = {'theme': 'normal', 'watch_downloads': True, 'auto_quarantine': True, 'close_to_tray': True,
            # Meko Shared Threat Memory: off by default; with it off CyberShield makes no network calls
            'meko_enabled': False, 'meko_signals_pack': 'CyberShield', 'meko_patterns_pack': 'CyberShield-Patterns', 'meko_patterns_create': True}


def _file():
    return os.path.join(data_dir(), 'settings.json')


def load():
    s = dict(DEFAULTS)
    try:
        with open(_file()) as f:
            s.update(json.load(f))
    except Exception:
        pass
    return s


def save(s):
    tmp = _file() + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, _file())
