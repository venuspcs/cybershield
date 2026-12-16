"""What CyberShield needs on the computer, and whether it is there. Installs go through the root helper."""
from . import host

COMPONENTS = [   # key, name, tools that prove it is installed, why
    ('clamav', 'ClamAV virus scanner', ['clamscan', 'freshclam'], 'Malware Detection, the Downloads watch, USB and scheduled scans'),
    ('ufw', 'Firewall (ufw)', ['ufw'], 'blocks unwanted incoming connections'),
    ('fail2ban', 'fail2ban', ['fail2ban-client'], 'automatically blocks repeat attackers'),
    ('rkhunter', 'rkhunter', ['rkhunter'], 'rootkit checks'),
    ('wireguard', 'WireGuard tools', ['wg'], 'Proton VPN free'),
]
OPTIONAL = {'chkrootkit'}


PERSISTENT = ('iptables-persistent', 'netfilter-persistent')


def persistent_fw():
    """Name of an installed iptables-persistent/netfilter-persistent package, or ''. On Debian/Ubuntu ufw conflicts with them,
    so installing ufw would REMOVE them (and the firewall rules they load at boot)."""
    for pkg in PERSISTENT:
        r = host.run(['dpkg-query', '-W', '-f=${db:Status-Abbrev}', pkg], timeout=20)
        if r.ok and r.out.strip().startswith('ii'):
            return pkg
    if host.which('netfilter-persistent'):
        return 'netfilter-persistent'
    return ''


def check():
    host.forget()
    rows = []
    fw_other = host.which('firewall-cmd')
    for key, name, tools, why in COMPONENTS:
        ok = all(host.which(t) for t in tools)
        if key == 'ufw' and not ok and fw_other:
            ok = True; name = 'Firewall (firewalld)'
        if key == 'ufw' and not ok:
            keep = persistent_fw()
            if keep:
                rows.append({'key': key, 'name': name, 'installed': False, 'no_install': True, 'why': why,
                             'skip': 'skipped: %s is installed and keeps your own firewall rules; installing ufw would remove it' % keep})
                continue
        rows.append({'key': key, 'name': name, 'installed': ok, 'why': why})
    rows.append({'key': 'networkmanager', 'name': 'NetworkManager', 'installed': bool(host.which('nmcli')), 'why': 'connects the VPN', 'no_install': True})
    return rows


def missing(rows=None):
    return [r['key'] for r in (rows or check()) if not r['installed'] and not r.get('no_install')]
