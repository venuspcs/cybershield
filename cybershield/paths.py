import os, sys


def data_dir():
    """Per-user app folder. Flatpak gives each app its own XDG_DATA_HOME; Windows uses %LOCALAPPDATA%."""
    if os.environ.get('CYBERSHIELD_DATA'):
        d = os.environ['CYBERSHIELD_DATA']
    elif sys.platform == 'win32':
        d = os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), 'VeteranPrepper', 'CyberShield')
    else:
        d = os.path.join(os.environ.get('XDG_DATA_HOME') or os.path.expanduser('~/.local/share'), 'cybershield')
    for sub in ('', 'quarantine', 'logs', 'vpn'):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    return d


def app_root():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def asset(*parts):
    for root in (os.path.join(app_root(), 'assets'), '/app/share/cybershield/assets'):
        p = os.path.join(root, *parts)
        if os.path.exists(p):
            return p
    return ''


def downloads_dir():
    try:
        from PyQt6.QtCore import QStandardPaths
        d = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
        if d:
            return d
    except Exception:
        pass
    return os.path.join(os.path.expanduser('~'), 'Downloads')
