"""Link Guard: CyberShield becomes the handler for web links opened from other apps (email, chat, documents,
terminals). Each link is checked first; safe links open in your real browser right away, risky ones show a warning.
Links clicked inside the browser itself are not routed through here (that needs a browser extension)."""
import re
from . import APP_ID, host, settings as S

HANDLER = APP_ID + '.LinkGuard.desktop'
SCHEMES = ['x-scheme-handler/http', 'x-scheme-handler/https']
APP_DIRS = ['$HOME/.local/share/applications', '$HOME/.local/share/flatpak/exports/share/applications', '/var/lib/flatpak/exports/share/applications',
            '/usr/local/share/applications', '/usr/share/applications', '/var/lib/snapd/desktop/applications']
FIND = 'for d in %s; do [ -f "$d/$1" ] && { echo "$d/$1"; exit 0; }; done; exit 1' % ' '.join('"%s"' % d for d in APP_DIRS)


def current_default():
    return host.run(['xdg-mime', 'query', 'default', 'x-scheme-handler/https'], timeout=15).out.strip()


def is_on():
    return current_default() == HANDLER


def enable():
    prev = current_default()
    s = S.load()
    if prev and prev != HANDLER:
        s['real_browser'] = prev; S.save(s)
    if not s.get('real_browser'):
        raise RuntimeError('Could not find your normal web browser. Set a default browser first, then turn Link Guard on.')
    r = host.run(['xdg-mime', 'default', HANDLER] + SCHEMES, timeout=30)
    if not r.ok:
        raise RuntimeError(r.err.strip() or 'could not set the link handler')
    return s['real_browser']


def disable():
    s = S.load(); b = s.get('real_browser')
    if b:
        host.run(['xdg-mime', 'default', b] + SCHEMES, timeout=30)
    return b


def desktop_path(desktop_id):
    if not re.fullmatch(r'[\w.+-]+\.desktop', desktop_id or ''):
        return ''
    return host.run(['sh', '-c', FIND, 'sh', desktop_id], timeout=15).out.strip()


def safe_url(url):
    """Only plain web links ever reach the browser: http/https with a host, no spaces or control characters, and never
    something that starts with '-' (which a browser or gio would read as a command-line option)."""
    from urllib.parse import urlsplit
    u = str(url or '').strip()
    if not u or len(u) > 8192 or u.startswith('-') or re.search(r'[\x00-\x20\x7f]', u):
        return False
    try:
        p = urlsplit(u)
    except ValueError:
        return False
    return p.scheme.lower() in ('http', 'https') and bool(p.hostname)


def open_in_browser(url):
    if not safe_url(url):
        raise RuntimeError('CyberShield only opens http and https web links.')
    b = S.load().get('real_browser') or ''
    if not b or b == HANDLER:
        raise RuntimeError('No real browser saved. Turn Link Guard off and on again in CyberShield.')
    p = desktop_path(b)
    if p and host.which('gio'):
        r = host.run(['gio', 'launch', '--', p, url], timeout=30)
        if r.ok:
            return
    if host.which('gtk-launch'):
        r = host.run(['gtk-launch', b, url], timeout=30)
        if r.ok:
            return
    exe = {'google-chrome.desktop': 'google-chrome', 'firefox.desktop': 'firefox', 'firefox-esr.desktop': 'firefox-esr', 'chromium.desktop': 'chromium',
           'brave-browser.desktop': 'brave-browser'}.get(b)
    if exe and host.which(exe):
        host.run(['sh', '-c', '"$0" "$1" >/dev/null 2>&1 &', host.which(exe), url], timeout=15)
        return
    raise RuntimeError('Could not start your browser (%s).' % b)
