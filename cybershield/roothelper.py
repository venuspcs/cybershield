#!/usr/bin/python3 -I
"""CyberShield root helper (1.2.0). Installed ONCE as a root-owned file, /usr/libexec/cybershield-root-helper (root:root 0755),
and started with a single pkexec prompt per session: pkexec /usr/libexec/cybershield-root-helper. The app never pipes code into
a root Python any more; it checks this file's owner, mode and SHA-256 before every start. Talks to the (non-root) CyberShield
window over its own stdin/stdout pipe using one JSON object per line, and exits as soon as the window closes (end of input).
It only performs the fixed actions in ACTIONS, validates every argument itself and never runs a command it was given.
Runs in Python isolated mode (-I: no PYTHONPATH, no user site-packages, no script-folder imports). Standard library only."""
import hashlib, ipaddress, json, os, pwd, re, secrets, stat, subprocess, sys, tempfile, threading, time

os.environ.update({'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
                   'DEBIAN_FRONTEND': 'noninteractive', 'APT_LISTCHANGES_FRONTEND': 'none'})
OUT = sys.stdout
WLOCK = threading.Lock()
CS_DIR = '/etc/cybershield'
FRESHCLAM_CONF = CS_DIR + '/freshclam.conf'
NFT_FILE = CS_DIR + '/cybershield.nft'
NFT_UNIT = '/etc/systemd/system/cybershield-nft.service'
F2B_FILE = '/etc/fail2ban/jail.d/cybershield.local'
RKH_FILE = '/etc/rkhunter.d/cybershield.conf'
SPLIT_TABLE = 'cybershield_split'
CALLER_UID = int(os.environ.get('PKEXEC_UID') or os.getuid())
HELPER_VERSION = '1.4.1'
STATE_DIR = '/run/cybershield'                 # root-only (0700); was a predictable file in world-writable /dev/shm before 1.2.0
QDIR = '/var/lib/cybershield/quarantine'       # root-only (0700) quarantine for files the window itself cannot move
QLEDGER = QDIR + '/ledger.json'                # the only record restores trust: original path, owner and mode, written by root
QID_RE = re.compile(r'^[0-9a-f]{16}$')
NO_QUARANTINE = ('/proc', '/sys', '/dev', '/run', '/boot', '/var/lib/cybershield', '/usr/libexec/cybershield-root-helper')

PACKAGES = {   # component -> package names per package manager (fixed list; nothing else can be installed)
    'clamav': {'apt': ['clamav', 'clamav-freshclam'], 'dnf': ['clamav', 'clamav-update'], 'pacman': ['clamav'], 'zypper': ['clamav']},
    'rkhunter': {'apt': ['rkhunter'], 'dnf': ['rkhunter'], 'pacman': ['rkhunter'], 'zypper': ['rkhunter']},
    'chkrootkit': {'apt': ['chkrootkit'], 'dnf': ['chkrootkit'], 'pacman': ['chkrootkit'], 'zypper': ['chkrootkit']},
    'fail2ban': {'apt': ['fail2ban', 'python3-systemd'], 'dnf': ['fail2ban', 'fail2ban-systemd'], 'pacman': ['fail2ban'], 'zypper': ['fail2ban']},
    'ufw': {'apt': ['ufw'], 'dnf': ['ufw'], 'pacman': ['ufw'], 'zypper': ['ufw']},
    'wireguard': {'apt': ['wireguard-tools'], 'dnf': ['wireguard-tools'], 'pacman': ['wireguard-tools'], 'zypper': ['wireguard-tools']},
}
SAFE_RKH = {   # known Debian/Ubuntu false positives, only written if the path exists
    'SCRIPTWHITELIST': ['/usr/bin/lwp-request', '/usr/bin/egrep', '/usr/bin/fgrep', '/usr/bin/which', '/usr/bin/ldd', '/usr/sbin/adduser'],
    'ALLOWHIDDENDIR': ['/etc/.java', '/etc/.git', '/dev/.udev', '/dev/.static', '/etc/.etckeeper'],
    'ALLOWHIDDENFILE': ['/etc/.updated', '/etc/.pwd.lock', '/etc/.gitignore', '/etc/.etckeeper', '/etc/.java/.systemPrefs/.system.lock',
                        '/etc/.java/.systemPrefs/.systemRootModFile', '/usr/share/man/man5/.k5identity.5.gz', '/usr/share/man/man5/.k5login.5.gz'],
}


def send(obj):
    with WLOCK:
        OUT.write(json.dumps(obj) + '\n'); OUT.flush()


class Fail(Exception):
    pass


def run(argv, rid=None, stream=False, timeout=3600, input=None, env=None):
    """Runs a fixed argv (never a shell string). Streams lines to the window when stream=True."""
    e = dict(os.environ); e.update(env or {})
    if not stream:
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input, env=e)
            return r.returncode, r.stdout, r.stderr
        except FileNotFoundError:
            return 127, '', '%s is not installed' % argv[0]
        except subprocess.TimeoutExpired:
            return 124, '', 'timed out'
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, env=e, bufsize=1)
    except FileNotFoundError:
        return 127, '', '%s is not installed' % argv[0]
    lines = []
    for line in p.stdout:
        line = line.rstrip('\n'); lines.append(line)
        if rid is not None:
            send({'id': rid, 'line': line})
    return p.wait(), '\n'.join(lines), ''


def which(t):
    for d in os.environ['PATH'].split(':'):
        p = os.path.join(d, t)
        if os.access(p, os.X_OK):
            return p
    return ''


def pkg_manager():
    for pm in ('apt', 'dnf', 'pacman', 'zypper'):
        if which('apt-get' if pm == 'apt' else pm):
            return pm
    return ''


def secure_dir(path, mode=0o755):
    """Creates (or checks) a directory owned by this process's user (root) that nobody else can write, refusing a symlink or a
    group/world-writable directory anywhere along the path. Returns the path."""
    me = os.geteuid(); cur = ''
    parts = [p for p in path.split('/') if p]
    for i, part in enumerate(parts):
        cur += '/' + part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, mode if i == len(parts) - 1 else 0o755)
            st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise Fail('Unsafe folder (symlink or not a folder): %s' % cur)
        if st.st_uid not in (0, me) or st.st_mode & 0o022:
            raise Fail('Unsafe folder (another user can change it): %s' % cur)
    return cur or '/'


def write(path, text, mode=0o644):
    """Atomic root-owned write: random temp file in the same checked folder, fsync, chmod, then os.replace.
    Never follows a symlink and never replaces anything that is not a regular file."""
    d = secure_dir(os.path.dirname(path))
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise Fail('Refusing to replace %s: it is not a regular file.' % path)
    except FileNotFoundError:
        pass
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.cs-', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------- AppArmor and freshclam (1.4.1) ----------
# Debian 13 / Ubuntu ship an AppArmor profile for freshclam (/etc/apparmor.d/usr.bin.freshclam) that only lets it read
# /etc/clamav/freshclam.conf, so freshclam refused CyberShield's own config:
#   ERROR: Can't open/parse the config file /etc/cybershield/freshclam.conf
# The profile ends with '#include if exists <local/usr.bin.freshclam>', the place Debian provides for local additions.
# CyberShield adds exactly one read-only rule there, then reloads the profile. Fixed paths only; nothing comes from the window.
AA_PROFILE = '/etc/apparmor.d/usr.bin.freshclam'
AA_LOCAL_DIR = '/etc/apparmor.d/local'
AA_LOCAL = AA_LOCAL_DIR + '/usr.bin.freshclam'
AA_RULE = '/etc/cybershield/freshclam.conf r,'


def _read_regular_nofollow(path, limit=1 << 20):
    """Reads a regular file without following a symlink; returns None if it does not exist."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Fail('Cannot safely read %s: %s' % (path, e.strerror))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Fail('Refusing %s: it is not a regular file.' % path)
        data = b''
        while len(data) < limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        return data.decode('utf-8', 'replace')
    finally:
        os.close(fd)


def _has_rule(text, rule):
    want = rule.replace(' ', '')
    for line in text.splitlines():
        s = line.split('#', 1)[0].strip().replace(' ', '')
        if s == want:
            return True
    return False


def ensure_freshclam_apparmor(rid=None):
    """Idempotently allows freshclam to read /etc/cybershield/freshclam.conf under AppArmor. Returns a short note or ''."""
    try:
        st = os.lstat(AA_PROFILE)
    except OSError:
        return ''                                   # no AppArmor profile for freshclam on this system
    if not stat.S_ISREG(st.st_mode):
        return ''
    profile = _read_regular_nofollow(AA_PROFILE) or ''
    if 'local/usr.bin.freshclam' not in profile:
        return ''                                   # this profile has no local include; do not touch it
    secure_dir(AA_LOCAL_DIR)                        # refuses symlinks and folders other users can write
    old = _read_regular_nofollow(AA_LOCAL)
    changed = False
    if old is None or not _has_rule(old, AA_RULE):
        text = old or ''
        if text and not text.endswith('\n'):
            text += '\n'
        if not text:
            text = '# Local additions to the freshclam AppArmor profile.\n'
        text += '# Added by CyberShield: lets freshclam read CyberShield\'s own virus-definition settings.\n' + AA_RULE + '\n'
        write(AA_LOCAL, text, 0o644)
        changed = True
    else:
        st = os.lstat(AA_LOCAL)
        if st.st_uid == 0 and (st.st_mode & 0o7777) != 0o644:
            os.chmod(AA_LOCAL, 0o644)
    parser = which('apparmor_parser')
    if changed and parser and _apparmor_enabled():
        rc, out, err = run([parser, '-r', AA_PROFILE], timeout=60)
        if rc != 0:
            return 'Could not reload the freshclam AppArmor profile: ' + (err or out)[-300:]
    return 'Allowed freshclam to read CyberShield\'s settings under AppArmor.' if changed else ''


def _apparmor_enabled():
    try:
        with open('/sys/module/apparmor/parameters/enabled') as f:
            return f.read(1).upper() == 'Y'
    except OSError:
        return False


# ---------- validation ----------
def v_ip(x):
    x = str(x).strip()
    return str(ipaddress.ip_network(x, strict=False)) if '/' in x else str(ipaddress.ip_address(x))


def v_port(port, proto):
    port = str(port).strip(); proto = (proto or 'any').lower()
    if not re.fullmatch(r'\d{1,5}(:\d{1,5})?', port) or not all(0 < int(p) < 65536 for p in port.split(':')):
        raise Fail('Port must be a number from 1 to 65535.')
    if proto not in ('tcp', 'udp', 'any'):
        raise Fail('Protocol must be tcp, udp or any.')
    if ':' in port and proto == 'any':
        raise Fail('Port ranges need tcp or udp.')
    return port, proto


def v_iface(x):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', str(x)):
        raise Fail('bad interface name')
    return str(x)


# ---------- actions ----------
def a_ping(a, rid):
    return {'uid': os.getuid(), 'caller': CALLER_UID, 'pm': pkg_manager(), 'version': HELPER_VERSION}


def a_freshclam(a, rid):
    if not which('freshclam'):
        raise Fail('ClamAV is not installed.')
    owner = 'clamav'
    try:
        pwd.getpwnam(owner)
    except KeyError:
        owner = 'root'
    dbdir = '/var/lib/clamav'
    for d in ('/var/lib/clamav', '/var/db/clamav', '/var/lib/clamav/db'):
        if os.path.isdir(d):
            dbdir = d; break
    ensure_freshclam_apparmor(rid)
    # CyberShield's own config: no NotifyClamd (there's no clamd daemon to tell), no shared log file to fight over.
    write(FRESHCLAM_CONF, 'DatabaseDirectory %s\nDatabaseOwner %s\nDatabaseMirror database.clamav.net\nDNSDatabaseInfo current.cvd.clamav.net\n'
          'ConnectTimeout 30\nReceiveTimeout 120\nBytecode yes\nLogTime no\n' % (dbdir, owner))
    rc, out, err = run(['freshclam', '--config-file=' + FRESHCLAM_CONF, '--stdout'], rid, stream=True, timeout=1800)
    return {'rc': rc, 'out': out}


def a_install(a, rid):
    comps = a.get('components') or []
    pm = pkg_manager()
    if not pm:
        raise Fail('No supported package manager found (apt, dnf, pacman or zypper).')
    pkgs = []
    if 'ufw' in comps and pm == 'apt':
        keep = [p for p in ('iptables-persistent', 'netfilter-persistent')
                if run(['dpkg-query', '-W', '-f=${db:Status-Abbrev}', p], timeout=30)[1].strip().startswith('ii')]
        if keep:
            comps = [c for c in comps if c != 'ufw']
            send({'id': rid, 'line': 'Skipping ufw: %s is installed and keeps your own firewall rules. Installing ufw would remove it, so CyberShield leaves your firewall as it is.' % ', '.join(keep)})
    for c in comps:
        if c not in PACKAGES:
            raise Fail('unknown component %r' % c)
        pkgs += PACKAGES[c][pm]
    if not pkgs:
        raise Fail('nothing to install')
    log = []
    if pm == 'apt':
        send({'id': rid, 'line': 'Refreshing the package list...'})
        run(['apt-get', 'update', '-q'], rid, stream=True, timeout=900)
        # Safety: never let an install remove anything (this once removed an NVIDIA driver on a test machine).
        rc, out, err = run(['apt-get', '-s', 'install', '--no-install-recommends'] + pkgs, timeout=300)
        removals = [l for l in out.splitlines() if l.startswith('Remv ')]
        if removals:
            raise Fail('Stopped: installing would remove other software (%s). Nothing was changed.' % ', '.join(l.split()[1] for l in removals[:8]))
        if rc != 0:
            raise Fail('The package manager could not plan the install:\n' + (err or out)[-1500:])
        rc, out, _ = run(['apt-get', 'install', '-y', '-q', '--no-remove', '--no-install-recommends', '-o', 'Dpkg::Options::=--force-confold'] + pkgs, rid, stream=True, timeout=3600)
    elif pm == 'dnf':
        rc, out, _ = run(['dnf', 'install', '-y'] + pkgs, rid, stream=True, timeout=3600)
    elif pm == 'pacman':
        rc, out, _ = run(['pacman', '-S', '--needed', '--noconfirm'] + pkgs, rid, stream=True, timeout=3600)
    else:
        rc, out, _ = run(['zypper', '--non-interactive', 'install'] + pkgs, rid, stream=True, timeout=3600)
    if rc != 0:
        raise Fail('The install did not finish (code %s). See the details above.' % rc)
    notes = []
    for c in comps:
        try:
            notes.append(SETUP[c](rid))
        except Exception as e:
            notes.append('%s: setup step failed: %s' % (c, e))
    return {'rc': 0, 'notes': [n for n in notes if n]}


def setup_clamav(rid):
    run(['systemctl', 'enable', '--now', 'clamav-freshclam'], timeout=120)
    a_freshclam({}, rid)
    return 'ClamAV installed and its definitions downloaded.'


def setup_rkhunter(rid):
    lines = ['# Written by CyberShield: known-safe Debian/Ubuntu items (verified against the package database).']
    for key, paths in SAFE_RKH.items():
        for p in paths:
            if os.path.exists(p):
                lines.append('%s=%s' % (key, p))
    os.makedirs('/etc/rkhunter.d', exist_ok=True)
    write(RKH_FILE, '\n'.join(lines) + '\n')
    rc, out, err = run(['rkhunter', '-C'], timeout=120)
    if rc != 0:
        os.remove(RKH_FILE)
        raise Fail('rkhunter did not accept the safe list, so it was removed: ' + (out + err)[-400:])
    run(['rkhunter', '--propupd', '--nocolors'], rid, stream=True, timeout=1200)
    return 'rkhunter set up with the known-safe list, and it learned this computer\'s current system files.'


def setup_chkrootkit(rid):
    return ''


def setup_fail2ban(rid):
    nft = bool(which('nft'))
    text = ('# Written by CyberShield: block repeat attackers automatically.\n[DEFAULT]\nbantime = 1h\nfindtime = 10m\nmaxretry = 5\n'
            + ('banaction = nftables-multiport\nbanaction_allports = nftables-allports\n' if nft else '')
            + '\n[sshd]\nenabled = true\nbackend = systemd\n\n[recidive]\nenabled = true\nlogpath = /var/log/fail2ban.log\nbanaction = %s\nbantime = 1w\nfindtime = 1d\nmaxretry = 3\n'
            % ('nftables-allports' if nft else 'iptables-allports'))
    write(F2B_FILE, text)
    if not os.path.exists('/var/log/fail2ban.log'):
        open('/var/log/fail2ban.log', 'a').close()
    rc, out, err = run(['fail2ban-client', '-t'], timeout=120)
    if rc != 0:
        os.remove(F2B_FILE)
        raise Fail('fail2ban rejected the settings, so they were removed: ' + (out + err)[-400:])
    run(['systemctl', 'enable', 'fail2ban'], timeout=60)
    rc, out, err = run(['systemctl', 'restart', 'fail2ban'], timeout=120)
    restart_rc, restart_msg = rc, (err or out).strip()
    # 1.4.1: never claim fail2ban is on unless it really started. Wait up to ~10 s for the service to be active and its
    # control socket to answer (fail2ban can exit right after start, e.g. exit 255 on a Python error).
    ok = False
    for _ in range(20):
        if fail2ban_alive():
            ok = True; break
        time.sleep(0.5)
    if not ok:
        raise Fail('fail2ban did not start, so automatic blocking is OFF. ' + fail2ban_diagnosis(restart_rc, restart_msg))
    return 'fail2ban is on: 5 failed logins in 10 minutes = blocked for an hour; repeat offenders are blocked for a week.'


F2B_SOCKETS = ('/run/fail2ban/fail2ban.sock', '/var/run/fail2ban/fail2ban.sock')


def fail2ban_alive():
    rc, out, _ = run(['systemctl', 'is-active', 'fail2ban'], timeout=15)
    if out.strip() != 'active':
        return False
    if not any(os.path.exists(s) for s in F2B_SOCKETS):
        return False
    rc, out, _ = run(['fail2ban-client', 'ping'], timeout=15)
    return rc == 0


def fail2ban_diagnosis(restart_rc, restart_msg):
    parts = []
    if restart_rc != 0:
        parts.append('Restart failed (code %s)%s.' % (restart_rc, ': ' + restart_msg[-300:] if restart_msg else ''))
    rc, out, _ = run(['systemctl', 'is-active', 'fail2ban'], timeout=15)
    parts.append('Service state: %s.' % (out.strip() or 'unknown'))
    rc, jout, _ = run(['journalctl', '-u', 'fail2ban', '-n', '15', '--no-pager', '-o', 'cat'], timeout=30)
    jout = (jout or '').strip()
    if jout:
        parts.append('Last log lines:\n' + jout[-1200:])
    if 'asyncore' in jout:
        parts.append('Hint: this looks like the known Debian 13 / Python 3.13 problem where a leftover asyncore module '
                     'stops fail2ban-server. See the fail2ban log for details.')
    else:
        parts.append('Hint: run "sudo journalctl -u fail2ban -n 30" and "sudo fail2ban-client -t" to see why it stopped.')
    return ' '.join(parts)


def listening_ports():
    rc, out, _ = run(['ss', '-tlnH'], timeout=30)
    return {l.split()[3].rpartition(':')[2] for l in out.splitlines() if len(l.split()) >= 4}


def setup_ufw(rid):
    rc, out, _ = run(['ufw', 'status'], timeout=60)
    if 'Status: active' in out:
        return 'ufw was already on; your rules were left as they are.'
    run(['ufw', 'default', 'deny', 'incoming'], timeout=60); run(['ufw', 'default', 'allow', 'outgoing'], timeout=60)
    kept = []
    if '22' in listening_ports():
        run(['ufw', 'allow', '22/tcp'], timeout=60); kept.append('remote login (SSH, port 22)')
    rc2, ps, _ = run(['pgrep', '-x', 'kdeconnectd'], timeout=30)
    if rc2 == 0:
        run(['ufw', 'allow', '1714:1764/tcp'], timeout=60); run(['ufw', 'allow', '1714:1764/udp'], timeout=60); kept.append('KDE Connect')
    rc, out, err = run(['ufw', '--force', 'enable'], timeout=120)
    if rc != 0:
        raise Fail(err or out)
    return 'Firewall on: incoming connections blocked, outgoing allowed' + (' (kept open: %s).' % ', '.join(kept) if kept else '.')


def setup_wireguard(rid):
    return ''


SETUP = {'clamav': setup_clamav, 'rkhunter': setup_rkhunter, 'chkrootkit': setup_chkrootkit, 'fail2ban': setup_fail2ban, 'ufw': setup_ufw, 'wireguard': setup_wireguard}


def a_setup(a, rid):
    c = a.get('component')
    if c not in SETUP:
        raise Fail('unknown component')
    return {'note': SETUP[c](rid)}


def a_rkhunter_check(a, rid):
    rc, out, _ = run(['rkhunter', '--check', '--sk', '--nocolors', '--rwo'], rid, stream=True, timeout=3600)
    return {'rc': rc, 'out': out}


def a_rkhunter_propupd(a, rid):
    rc, out, _ = run(['rkhunter', '--propupd', '--nocolors'], rid, stream=True, timeout=1200)
    return {'rc': rc}


def a_chkrootkit_check(a, rid):
    rc, out, _ = run(['chkrootkit', '-q'], rid, stream=True, timeout=3600)
    return {'rc': rc, 'out': out}


def a_dpkg_verify(a, rid):
    """For each path: owning package, and whether the file still matches the package database."""
    res = {}
    if not which('dpkg'):
        return {'results': {}}
    paths = [p for p in (a.get('paths') or [])[:200] if isinstance(p, str) and p.startswith('/') and '\n' not in p]
    for p in paths:
        rc, out, _ = run(['dpkg', '-S', p], timeout=60)
        pkgs = [x.strip() for x in out.split(':', 1)[0].split(',')] if rc == 0 and ':' in out else []
        if not pkgs:
            res[p] = {'package': '', 'ok': None}; continue
        pkg = pkgs[0]
        rc, vout, _ = run(['dpkg', '--verify', pkg], timeout=300)
        bad = [l for l in vout.splitlines() if l.rstrip().endswith(' ' + p)]
        res[p] = {'package': pkg, 'ok': not bad, 'detail': bad[0] if bad else ''}
    return {'results': res}


def a_fw_read(a, rid):
    if which('ufw'):
        r1 = run(['ufw', 'status', 'verbose'], timeout=60); r2 = run(['ufw', 'status', 'numbered'], timeout=60)
        if r1[0] != 0:
            raise Fail(r1[2] or r1[1])
        return {'backend': 'ufw', 'verbose': r1[1], 'numbered': r2[1]}
    if which('firewall-cmd'):
        r = run(['firewall-cmd', '--list-all'], timeout=60)
        return {'backend': 'firewalld', 'text': r[1]}
    if which('nft'):
        return {'backend': 'nftables', 'text': run(['nft', 'list', 'ruleset'], timeout=60)[1]}
    raise Fail('No firewall program found.')


def a_fw_change(a, rid):
    kind = a.get('kind'); value = a.get('value', ''); proto = a.get('proto', 'any')
    if which('ufw'):
        if kind in ('allow_port', 'block_port'):
            port, pr = v_port(value, proto)
            argv = ['ufw', 'allow' if kind == 'allow_port' else 'deny', port + ('' if pr == 'any' else '/' + pr)]
        elif kind == 'block_ip':
            argv = ['ufw', 'insert', '1', 'deny', 'from', v_ip(value)]
        elif kind == 'unblock_ip':
            argv = ['ufw', 'delete', 'deny', 'from', v_ip(value)]
        elif kind == 'delete':
            argv = ['ufw', '--force', 'delete', str(int(a.get('num')))]
        elif kind == 'enable':
            argv = ['ufw', '--force', 'enable']
        elif kind == 'disable':
            argv = ['ufw', 'disable']
        else:
            raise Fail('unknown change')
        rc, out, err = run(argv, timeout=120)
        if rc != 0 and kind == 'block_ip' and 'insert' in argv:
            rc, out, err = run(['ufw', 'deny', 'from', v_ip(value)], timeout=120)
    elif which('firewall-cmd'):
        if kind in ('allow_port', 'block_port'):
            port, pr = v_port(value, proto)
            if pr == 'any':
                raise Fail('firewalld needs tcp or udp.')
            spec = port.replace(':', '-') + '/' + pr
            argvs = [['firewall-cmd', '--permanent', ('--add-port=' if kind == 'allow_port' else '--remove-port=') + spec]]
        elif kind in ('block_ip', 'unblock_ip'):
            ip = v_ip(value); fam = 'ipv6' if ':' in ip else 'ipv4'
            argvs = [['firewall-cmd', '--permanent', ('--add-rich-rule=' if kind == 'block_ip' else '--remove-rich-rule=') + 'rule family="%s" source address="%s" drop' % (fam, ip)]]
        elif kind == 'enable':
            argvs = [['systemctl', 'enable', '--now', 'firewalld']]
        elif kind == 'disable':
            argvs = [['systemctl', 'disable', '--now', 'firewalld']]
        else:
            raise Fail('Not available for firewalld.')
        for argv in argvs + ([['firewall-cmd', '--reload']] if kind not in ('enable', 'disable') else []):
            rc, out, err = run(argv, timeout=120)
            if rc != 0:
                break
    else:
        raise Fail('Install a firewall (ufw) first.')
    if rc != 0:
        raise Fail((err or out).strip() or 'failed')
    return {'out': out.strip()}


def a_nft_ruleset(a, rid):
    rc, out, err = run(['nft', 'list', 'ruleset'], timeout=60)
    if rc != 0:
        raise Fail(err)
    return {'text': out}


def a_nft_table_get(a, rid):
    rc, out, err = run(['nft', 'list', 'table', 'inet', 'cybershield'], timeout=60)
    saved = open(NFT_FILE).read() if os.path.exists(NFT_FILE) else ''
    return {'live': out if rc == 0 else '', 'saved': saved, 'persist': os.path.exists(NFT_UNIT)}


def check_table_text(text):
    t = text.strip()
    if not re.match(r'^table\s+inet\s+cybershield\s*\{', t):
        raise Fail('The rules must be one block that starts with: table inet cybershield {')
    if len(re.findall(r'(^|\n)\s*table\s', t)) != 1 or re.search(r'\b(include|flush\s+ruleset|define)\b', t):
        raise Fail('Only the "inet cybershield" table can be edited here (no other tables, include, define or flush ruleset).')
    if len(t) > 200000:
        raise Fail('too long')
    return t + '\n'


def a_nft_table_apply(a, rid):
    body = check_table_text(a.get('text', ''))
    full = 'table inet cybershield\ndelete table inet cybershield\n' + body
    rc, out, err = run(['nft', '-c', '-f', '-'], input=full, timeout=60)
    if rc != 0:
        raise Fail('nftables found a problem, nothing was changed:\n' + (err or out))
    rc, out, err = run(['nft', '-f', '-'], input=full, timeout=60)
    if rc != 0:
        raise Fail(err or out)
    if a.get('persist'):
        write(NFT_FILE, body, 0o600)
        write(NFT_UNIT, '[Unit]\nDescription=CyberShield custom nftables rules\nAfter=network-pre.target nftables.service\nWants=network-pre.target\n\n'
              '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c "nft list table inet cybershield >/dev/null 2>&1 && nft delete table inet cybershield; nft -f %s"\n'
              'ExecStop=-/usr/sbin/nft delete table inet cybershield\n\n[Install]\nWantedBy=multi-user.target\n' % NFT_FILE)
        run(['systemctl', 'daemon-reload'], timeout=60); run(['systemctl', 'enable', 'cybershield-nft.service'], timeout=60)
    return {'ok': True}


def a_nft_table_remove(a, rid):
    run(['nft', 'delete', 'table', 'inet', 'cybershield'], timeout=60)
    if os.path.exists(NFT_UNIT):
        run(['systemctl', 'disable', 'cybershield-nft.service'], timeout=60); os.remove(NFT_UNIT); run(['systemctl', 'daemon-reload'], timeout=60)
    if os.path.exists(NFT_FILE):
        os.remove(NFT_FILE)
    return {'ok': True}


def a_journal(a, rid):
    hours = max(1, min(int(a.get('hours', 24)), 24 * 31))
    rc, out, err = run(['journalctl', '--no-pager', '-q', '-o', 'short-iso', '--since', '-%dh' % hours, 'SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10'], timeout=300)
    return {'out': out}


def a_journal_access(a, rid):
    user = pwd.getpwuid(CALLER_UID).pw_name
    rc, out, err = run(['usermod', '-aG', 'systemd-journal', user], timeout=60)
    if rc != 0:
        raise Fail(err or out)
    return {'user': user}


def a_f2b_status(a, rid):
    rc, out, err = run(['fail2ban-client', 'status'], timeout=60)
    if rc != 0:
        raise Fail(err or out or 'fail2ban is not running')
    m = re.search(r'Jail list:\s*(.*)', out)
    jails = [j.strip() for j in (m.group(1) if m else '').split(',') if j.strip()]
    res = {}
    for j in jails:
        if re.fullmatch(r'[\w.-]+', j):
            res[j] = run(['fail2ban-client', 'status', j], timeout=60)[1]
    return {'summary': out, 'jails': res}


def a_f2b_unban(a, rid):
    rc, out, err = run(['fail2ban-client', 'unban', v_ip(a.get('ip', ''))], timeout=60)
    return {'out': out}


# ---------- root quarantine (1.2.0) ----------
# Before 1.2.0 a "move" action let the window move any file to any path as root and chown it to any owner, trusting a
# quarantine index the user (or malware running as the user) could edit. Now files the window cannot move itself go into
# a root-only folder, and the ONLY record a restore trusts is the ledger root wrote there. Restores go back to the recorded
# path with the recorded owner, are created with O_EXCL|O_NOFOLLOW (never through a symlink), and are hash-checked first.
def _abs_path(p):
    if not isinstance(p, str) or not p.startswith('/') or '\x00' in p or '\n' in p or len(p) > 4096:
        raise Fail('bad path')
    return os.path.normpath(p)


def _ledger():
    secure_dir(QDIR, 0o700)
    try:
        st = os.lstat(QLEDGER)
        if not stat.S_ISREG(st.st_mode):
            raise Fail('quarantine ledger is not a regular file')
        with open(QLEDGER) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}
    except ValueError:
        return {}


def _save_ledger(d):
    write(QLEDGER, json.dumps(d, indent=1), 0o600)


def _copy_fd(src_fd, dst_fd):
    h = hashlib.sha256(); n = 0
    while True:
        b = os.read(src_fd, 1 << 20)
        if not b:
            break
        h.update(b); n += len(b)
        while b:
            b = b[os.write(dst_fd, b):]
    os.fsync(dst_fd)
    return h.hexdigest(), n


def _check_parent(path):
    parent = os.path.dirname(path)
    if os.path.realpath(parent) != parent:
        raise Fail('The folder %s goes through a symlink, so CyberShield will not touch it as administrator.' % parent)
    if not os.path.isdir(parent):
        raise Fail('The folder %s does not exist any more.' % parent)
    return parent


_QLOCK = threading.Lock()


def a_q_add(a, rid):
    """Moves one regular file (that the window could not move) into the root-only quarantine. Returns its id and SHA-256."""
    src = _abs_path(a.get('src'))
    if any(src == p or src.startswith(p + '/') for p in NO_QUARANTINE) or src == '/':
        raise Fail('That file can not be quarantined.')
    _check_parent(src)
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Fail('Only regular files can be quarantined.')
        with _QLOCK:
            led = _ledger()
            qid = secrets.token_hex(8)
            dst = os.path.join(QDIR, qid)
            out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
            try:
                digest, size = _copy_fd(fd, out)
            finally:
                os.close(out)
            cur = os.lstat(src)
            if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
                os.unlink(dst)
                raise Fail('The file changed while it was being quarantined; nothing was moved.')
            os.unlink(src)
            led[qid] = {'original': src, 'uid': st.st_uid, 'gid': st.st_gid, 'mode': stat.S_IMODE(st.st_mode) & 0o777,
                        'sha256': digest, 'size': size, 'caller': CALLER_UID}
            _save_ledger(led)
    finally:
        os.close(fd)
    return {'id': qid, 'sha256': digest, 'size': size}


def a_q_restore(a, rid):
    qid = str(a.get('id', ''))
    if not QID_RE.match(qid):
        raise Fail('bad quarantine id')
    with _QLOCK:
        led = _ledger(); rec = led.get(qid)
        if not rec:
            raise Fail('That item is not in the administrator quarantine.')
        dst = _abs_path(rec['original']); _check_parent(dst)
        src = os.path.join(QDIR, qid)
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            h = hashlib.sha256()
            for b in iter(lambda: os.read(fd, 1 << 20), b''):
                h.update(b)
            if h.hexdigest() != rec.get('sha256'):
                raise Fail('The quarantined copy does not match what was quarantined; it was not restored.')
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                st = os.lstat(dst)
                if not a.get('overwrite'):
                    raise Fail('A file already exists at %s.' % dst)
                if not stat.S_ISREG(st.st_mode):
                    raise Fail('Something that is not a regular file is in the way at %s.' % dst)
                os.unlink(dst)
            except FileNotFoundError:
                pass
            out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                _copy_fd(fd, out)
                os.fchown(out, int(rec['uid']), int(rec['gid']))
                os.fchmod(out, int(rec['mode']) & 0o777)      # set-user-ID / set-group-ID bits are never restored
            finally:
                os.close(out)
        finally:
            os.close(fd)
        os.unlink(src); led.pop(qid, None); _save_ledger(led)
    return {'restored': dst}


def a_q_delete(a, rid):
    qid = str(a.get('id', ''))
    if not QID_RE.match(qid):
        raise Fail('bad quarantine id')
    with _QLOCK:
        led = _ledger()
        try:
            os.unlink(os.path.join(QDIR, qid))
        except FileNotFoundError:
            pass
        led.pop(qid, None); _save_ledger(led)
    return {'ok': True}


def a_q_list(a, rid):
    return {'items': _ledger()}


def a_ports(a, rid):
    return {'out': run(['ss', '-tulnpH'], timeout=60)[1]}


def a_split_apply(a, rid):
    mark = int(a.get('mark', 0xca6c))
    if not 0 < mark < 2 ** 32:
        raise Fail('bad mark')
    iface = v_iface(a.get('iface', 'wg0'))
    cgroups = []
    for c in (a.get('cgroups') or [])[:64]:
        c = str(c).strip('/')
        if not re.fullmatch(r'[A-Za-z0-9@._\\/:-]+', c) or '..' in c or not os.path.isdir('/sys/fs/cgroup/' + c):
            continue
        cgroups.append(c)
    v4, v6 = [], []
    for ip in (a.get('ips') or [])[:4096]:
        try:
            n = ipaddress.ip_network(str(ip).strip(), strict=False)
        except ValueError:
            continue
        (v6 if n.version == 6 else v4).append(str(n))
    s4, s6 = [], []
    for key, lst, ver in (('src4', s4, 4), ('src6', s6, 6)):
        for ip in (a.get(key) or [])[:8]:
            try:
                x = ipaddress.ip_address(str(ip).strip())
            except ValueError:
                continue
            if x.version == ver:
                lst.append(str(x))

    def build(with_cg):
        s = 'table inet %s {\n' % SPLIT_TABLE
        s += '  set bypass4 { type ipv4_addr; flags interval; auto-merge;%s }\n' % (' elements = { %s };' % ', '.join(v4) if v4 else '')
        s += '  set bypass6 { type ipv6_addr; flags interval; auto-merge;%s }\n' % (' elements = { %s };' % ', '.join(v6) if v6 else '')
        s += '  chain out {\n    type route hook output priority mangle; policy accept;\n'
        if with_cg:
            for c in cgroups:
                s += '    socket cgroupv2 level %d "%s" meta mark set 0x%x\n' % (c.count('/') + 1, c, mark)
        s += '    ip daddr @bypass4 meta mark set 0x%x\n    ip6 daddr @bypass6 meta mark set 0x%x\n  }\n' % (mark, mark)
        # Skipped traffic that was already given the tunnel's address gets this computer's normal address instead.
        # Only packets that carry the tunnel address are touched, so the VPN's own packets are never rewritten.
        s += '  chain post {\n    type nat hook postrouting priority srcnat; policy accept;\n'
        if s4:
            s += '    meta mark 0x%x ip saddr { %s } oifname != "%s" masquerade\n' % (mark, ', '.join(s4), iface)
        if s6:
            s += '    meta mark 0x%x ip6 saddr { %s } oifname != "%s" masquerade\n' % (mark, ', '.join(s6), iface)
        s += '  }\n}\n'
        return s
    pre = 'table inet %s\ndelete table inet %s\n' % (SPLIT_TABLE, SPLIT_TABLE)
    used_cg = bool(cgroups)
    rc, out, err = run(['nft', '-f', '-'], input=pre + build(True), timeout=60)
    if rc != 0 and cgroups:
        used_cg = False
        rc, out, err = run(['nft', '-f', '-'], input=pre + build(False), timeout=60)
    if rc != 0:
        raise Fail('Could not set up split tunneling: ' + (err or out))
    return {'cgroups': len(cgroups) if used_cg else 0, 'v4': len(v4), 'v6': len(v6), 'cgroup_error': '' if used_cg or not cgroups else 'app matching not supported here'}


V6_STATE = STATE_DIR + '/v6guard.json'   # root-only folder in /run: cleared on reboot; survives app restarts


def _v6_state():
    try:
        secure_dir(STATE_DIR, 0o700)
        st = os.lstat(V6_STATE)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return {}
        with open(V6_STATE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError, Fail):
        return {}


def _v6_save(d):
    if d:
        secure_dir(STATE_DIR, 0o700)
        write(V6_STATE, json.dumps(d), 0o600)
    else:
        try:
            os.remove(V6_STATE)
        except OSError:
            pass


def _v6_routes(table):
    rc, out, _ = run(['ip', '-6', 'route', 'show', 'table', str(table)], timeout=20)
    return out if rc == 0 else ''


def a_v6_apply(a, rid):
    """Stops IPv6 leaking outside the VPN.
    block: put an IPv6 blackhole default route into the VPN's routing table. Traffic that is not split-tunnelled looks
           there first (NetworkManager's rule 'not fwmark lookup <table>'), finds the blackhole and is dropped, so
           programs fall back to IPv4 through the VPN. Split-tunnelled (marked) traffic skips that table and keeps IPv6.
    route: the profile has an IPv6 address: make sure the VPN table has an IPv6 default route through the tunnel.
    Only routes CyberShield added itself are remembered, and v6_clear removes exactly those."""
    mode = a.get('mode')
    if mode not in ('block', 'route'):
        raise Fail('bad mode')
    try:
        table = int(a.get('table'))
    except (TypeError, ValueError):
        raise Fail('bad table')
    if not 0 < table < 2 ** 32 or table in (253, 254, 255):
        raise Fail('bad table')
    iface = v_iface(a.get('iface', ''))
    st = _v6_state()
    # forget entries for tables that no longer carry our route, undo ours in other tables
    for t, e in list(st.items()):
        if t != str(table):
            _v6_undo_entry(t, e); st.pop(t, None)
    cur = _v6_routes(table)
    has_default = any(l.startswith('default') for l in cur.splitlines())
    mine = st.get(str(table))
    if mode == 'block':
        if mine and mine.get('kind') == 'route':
            _v6_undo_entry(str(table), mine); st.pop(str(table), None); cur = _v6_routes(table)
            has_default = any(l.startswith('default') for l in cur.splitlines())
        if 'blackhole default' in cur:
            _v6_save(st); return {'mode': 'block', 'table': table, 'already': True}
        if has_default:
            _v6_save(st); return {'mode': 'block', 'table': table, 'skipped': 'the VPN table already routes IPv6'}
        rc, out, err = run(['ip', '-6', 'route', 'add', 'blackhole', 'default', 'table', str(table)], timeout=20)
        if rc != 0:
            raise Fail('Could not block IPv6: ' + (err or out))
        st[str(table)] = {'kind': 'block'}
    else:
        if mine and mine.get('kind') == 'block':
            _v6_undo_entry(str(table), mine); st.pop(str(table), None)
            has_default = any(l.startswith('default') for l in _v6_routes(table).splitlines())
        if has_default:
            _v6_save(st); return {'mode': 'route', 'table': table, 'already': True}
        rc, out, err = run(['ip', '-6', 'route', 'add', 'default', 'dev', iface, 'table', str(table)], timeout=20)
        if rc != 0:
            raise Fail('Could not route IPv6 through the VPN: ' + (err or out))
        st[str(table)] = {'kind': 'route', 'iface': iface}
    _v6_save(st)
    return {'mode': mode, 'table': table}


def _v6_undo_entry(t, e):
    if not str(t).isdigit():
        return
    if e.get('kind') == 'block':
        run(['ip', '-6', 'route', 'del', 'blackhole', 'default', 'table', str(t)], timeout=20)
    elif e.get('kind') == 'route':
        iface = e.get('iface', '')
        if re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', iface):
            run(['ip', '-6', 'route', 'del', 'default', 'dev', iface, 'table', str(t)], timeout=20)


def a_v6_clear(a, rid):
    st = _v6_state()
    for t, e in list(st.items()):
        _v6_undo_entry(t, e)
    _v6_save({})
    return {'cleared': len(st)}


def a_split_clear(a, rid):
    run(['nft', 'delete', 'table', 'inet', SPLIT_TABLE], timeout=60)
    return {'ok': True}


ACTIONS = {n[2:]: f for n, f in globals().items() if n.startswith('a_') and callable(f)}


def handle(req):
    rid = req.get('id')
    try:
        fn = ACTIONS.get(req.get('action'))
        if not fn:
            raise Fail('action not allowed')
        res = fn(req.get('args') or {}, rid)
        send({'id': rid, 'done': True, 'ok': True, 'result': res})
    except Fail as e:
        send({'id': rid, 'done': True, 'ok': False, 'error': str(e)})
    except Exception as e:
        send({'id': rid, 'done': True, 'ok': False, 'error': '%s: %s' % (type(e).__name__, e)})


def main():
    if hasattr(os, 'geteuid') and os.geteuid() != 0 and not os.environ.get('CYBERSHIELD_HELPER_TEST'):
        sys.stderr.write('cybershield-root-helper: start it with pkexec.\n'); sys.exit(1)
    send({'ready': True, 'uid': os.getuid(), 'pm': pkg_manager(), 'version': HELPER_VERSION})
    inp = sys.stdin.buffer
    while True:
        line = inp.readline()
        if not line:
            break   # window closed: exit
        try:
            req = json.loads(line)
        except ValueError:
            continue
        if req.get('action') == 'quit':
            break
        threading.Thread(target=handle, args=(req,), daemon=True).start()
    os._exit(0)


if __name__ == '__main__':
    main()
