import json, os
from .paths import data_dir

DEFAULTS = {'theme': 'normal', 'watch_downloads': True, 'auto_quarantine': True, 'close_to_tray': True,
            # CyberShield Shared Threat Memory (1.4.0): off by default; with it off CyberShield makes no network calls.
            # Contributing anonymized signals is a second, separate opt-in.
            'tm_enabled': False, 'tm_contribute': False}
LEGACY_PREFIX = 'me' + 'ko_'    # settings of the third-party memory service CyberShield used before 1.4.0


def _file():
    return os.path.join(data_dir(), 'settings.json')


def load():
    s = dict(DEFAULTS)
    try:
        with open(_file()) as f:
            saved = json.load(f)
        if isinstance(saved, dict):
            s.update({k: v for k, v in saved.items() if isinstance(k, str) and not k.startswith(LEGACY_PREFIX)})
    except Exception:
        pass
    return s


def save(s):
    tmp = _file() + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, _file())
