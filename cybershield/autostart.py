"""Start the background protection at login (Linux: an XDG autostart entry)."""
import os, sys
from . import APP_ID


def _path():
    return os.path.join(os.path.expanduser('~/.config/autostart'), APP_ID + '.Watcher.desktop')


def _quote(arg):
    """Desktop Entry spec quoting for one Exec= argument."""
    if arg and not any(c in arg for c in ' \t\n"\'\\><~|&;$*?#()`%'):
        return arg
    return '"' + arg.replace('\\', '\\\\').replace('"', '\\"').replace('`', '\\`').replace('$', '\\$').replace('%', '%%') + '"'


def _cmd():
    if os.path.exists('/.flatpak-info'):
        return 'flatpak run --command=cybershield %s --watch' % APP_ID
    return '%s -m cybershield --watch' % _quote(sys.executable)


def enabled():
    return os.path.exists(_path())


def set_enabled(on):
    p = _path()
    if on:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as f:
            f.write('[Desktop Entry]\nType=Application\nName=CyberShield background protection\nComment=Intrusion alerts, Downloads and USB scanning, scheduled scans\n'
                    'Exec=%s\nIcon=%s\nX-GNOME-Autostart-enabled=true\nNoDisplay=true\n' % (_cmd(), APP_ID))
    elif os.path.exists(p):
        os.remove(p)
    return enabled()
