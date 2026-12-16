"""Risk levels for rootkit-check findings. CyberShield's own rule table, plus a check of each flagged file
against the package database (dpkg --verify) where possible."""
import re

SAFE, LOW, MEDIUM, HIGH = 'Safe (known false positive)', 'Low', 'Medium', 'High / Critical'
ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2, SAFE: 3}

KNOWN_SAFE = {
    '/usr/bin/lwp-request': 'A normal Perl script from the libwww-perl package. rkhunter flags any script in place of a program.',
    '/usr/bin/egrep': 'A normal shell script in Debian (calls grep -E).', '/usr/bin/fgrep': 'A normal shell script in Debian (calls grep -F).',
    '/usr/bin/which': 'A normal shell script in Debian.', '/usr/bin/ldd': 'A normal shell script from the C library.',
    '/usr/sbin/adduser': 'A normal Perl script in Debian.',
    '/etc/.java': 'Java\'s system preferences folder (holds empty lock files).',
    '/etc/.updated': 'A timestamp systemd writes after updates (systemd-update-done).',
    '/etc/.pwd.lock': 'A lock file used when passwords or users are changed.',
    '/etc/.etckeeper': 'etckeeper\'s record of /etc permissions.', '/etc/.gitignore': 'etckeeper\'s git settings.',
    '/dev/.udev': 'The device manager\'s working folder.', '/dev/.static': 'A normal device folder.',
}
SAFE_SNIFFERS = ('NetworkManager', 'dhclient', 'wpa_supplicant', 'systemd-networkd', 'dhcpcd', 'avahi', 'tcpdump', 'wireshark', 'dumpcap')

# (pattern, level, plain explanation, suggested action)
RULES = [
    (r'rootkit.*(found|installed)|possible rootkit|INFECTED', HIGH, 'Matches a known rootkit signature.', 'Disconnect from the internet, back up your files, and plan a clean reinstall. Ask for help before you log in to banks.'),
    (r'hidden process', HIGH, 'A running program is hiding itself from the process list.', 'Restart and run the check again; if it repeats, treat the computer as compromised.'),
    (r'hidden port', HIGH, 'A network port is open but hidden from normal tools.', 'Run the check again after a restart; if it repeats, treat the computer as compromised.'),
    (r'root equivalent|uid 0', HIGH, 'An account other than root has full administrator power.', 'Check the account listed; remove it if you did not create it.'),
    (r'has been replaced by a script', MEDIUM, 'A system program is a script instead of a compiled program.', 'If it comes from a package (checked below) it is normal; otherwise investigate.'),
    (r'file properties have changed|properties of .* changed', MEDIUM, 'A system file changed since rkhunter last recorded it.', 'Usually a normal update. If the package check says it matches, press "Accept system changes".'),
    (r'hidden (directory|file)', LOW, 'A hidden file or folder in a system area.', 'Usually harmless; look at what it is.'),
    (r'packet sniffer|promisc', MEDIUM, 'A program is reading raw network traffic.', 'Normal for network managers; investigate anything else.'),
    (r'suspicious file types', LOW, 'Unusual file types in the device folder.', 'Usually harmless; investigate if they reappear.'),
    (r'configuration option|configuration file|WEB_CMD|should be the same', LOW, 'A setting in rkhunter\'s own configuration.', 'No risk to the computer; can be ignored.'),
    (r'ssh.*root|PermitRootLogin|protocol version 1', LOW, 'Remote login settings are weaker than recommended.', 'Turn off direct root login over SSH (PermitRootLogin no).'),
    (r'suspicious files and dirs|suspicious file', LOW, 'chkrootkit found hidden or unusual files.', 'Usually harmless build or package files; look at the names.'),
]


def group_rkhunter(text):
    """rkhunter --rwo output -> list of findings (warning line + its indented detail lines)."""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.lower().startswith('warning'):
            out.append(line.strip())
        elif out:
            out[-1] += '\n' + line.strip()
    return out


def group_chkrootkit(text):
    out = []
    for l in (x.strip() for x in text.splitlines()):
        if not l:
            continue
        if l.startswith('/') and out and 'suspicious' in out[-1].lower():
            out[-1] += '\n' + l
        else:
            out.append(l)
    return out


def paths_in(finding):
    ps = re.findall(r'(/(?:[\w.+@-]+/?)+)', finding)
    return [p.rstrip(':/') for p in ps if not p.startswith('/dev/null')]


def classify(finding, verify=None):
    """-> dict(level, finding, explain, action). verify: {path: {'package','ok'}} from the helper's dpkg check."""
    verify = verify or {}
    low = finding.lower()
    paths = paths_in(finding)
    for p in paths:
        for k, why in KNOWN_SAFE.items():
            if p == k or p.startswith(k + '/'):
                return dict(level=SAFE, finding=finding, explain=why, action='Nothing to do. CyberShield adds this to rkhunter\'s safe list when it sets rkhunter up.')
    if 'packet sniffer' in low and any(s.lower() in low for s in SAFE_SNIFFERS):
        return dict(level=SAFE, finding=finding, explain='Your network manager reads raw packets to get an address. Normal.', action='Nothing to do.')
    level, explain, action = MEDIUM, 'An unusual result the rule table does not recognize.', 'Read the details; run the check again after updates.'
    for pat, lv, ex, ac in RULES:
        if re.search(pat, finding, re.I):
            level, explain, action = lv, ex, ac; break
    if level in (MEDIUM, LOW) and paths:
        checked = [verify.get(p) for p in paths if verify.get(p)]
        pkg_ok = [c for c in checked if c.get('ok') is True]
        pkg_bad = [c for c in checked if c.get('ok') is False]
        if pkg_bad:
            level = HIGH; explain = 'A system file no longer matches what its package (%s) installed: possible tampering.' % pkg_bad[0]['package']
            action = 'Reinstall that package (sudo apt install --reinstall %s) and run the check again.' % pkg_bad[0]['package']
        elif pkg_ok and len(pkg_ok) == len([p for p in paths if p in verify]):
            level = SAFE; explain = 'Checked against the package database: the file is exactly what %s installed (a normal update).' % pkg_ok[0]['package']
            action = 'Press "Accept system changes" so rkhunter stops warning about it.'
    return dict(level=level, finding=finding, explain=explain, action=action)


def classify_all(findings, verify=None):
    rows = [classify(f, verify) for f in findings]
    return sorted(rows, key=lambda r: ORDER[r['level']])
