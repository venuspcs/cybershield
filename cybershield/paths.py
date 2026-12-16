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
    if sys.platform == 'win32' and not os.environ.get('CYBERSHIELD_DATA'):
        check_no_links(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), d)
    return d


def _is_link(p):
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return os.path.islink(p) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)   # 0x400 = reparse point (junctions)


def check_no_links(base, d):
    """CyberShield for Windows runs with admin rights but keeps its settings in the user's own folder. If malware swapped a
    folder for a junction, admin writes (settings, logs, traces) would land somewhere else, such as C:\\Windows. Refuse that."""
    cur = os.path.abspath(base)
    for part in os.path.relpath(os.path.abspath(d), cur).split(os.sep):
        cur = os.path.join(cur, part)
        for p in (cur,) + tuple(os.path.join(cur, s) for s in ('quarantine', 'logs', 'vpn') if cur == os.path.abspath(d)):
            if _is_link(p):
                raise RuntimeError('%s is a link to another folder; CyberShield will not write there with admin rights. '
                                   'Delete that link and open CyberShield again.' % p)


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
