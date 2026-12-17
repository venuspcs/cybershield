"""Background protection (cybershield --watch). Starts at login, sits in the tray and uses almost no CPU:
everything is event-driven (journalctl -f output, inotify folder watches, single-shot timers).
- intrusion alerts: failed logins, invalid users and successful SSH logins as they happen (fail2ban does the banning)
- open-port check every 5 minutes (alerts when a new port opens to the network)
- Downloads watch: scans each new file when it finishes downloading; threats go to quarantine
- USB watch: scans drives when they are plugged in
- scheduled scans with saved reports"""
import json, os, sys, time
try:
    import fcntl
except ImportError:      # Windows: no background watcher there
    fcntl = None
from collections import defaultdict, deque
from PyQt6.QtCore import QObject, QProcess, QTimer, QFileSystemWatcher, pyqtSignal
from PyQt6.QtGui import QIcon, QAction
from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon
import hashlib, threading
from . import APP_NAME, host, clamav, quarantine, intrusion, reports, vpn, threatmem, settings as S
from .paths import data_dir, downloads_dir, asset

TEMP_EXT = ('.part', '.crdownload', '.tmp', '.download', '.partial', '.!qb')
ATTACK_WINDOW = 600


def lock_path():
    return os.path.join(data_dir(), 'watcher.lock')


def running():
    """True if a background watcher already holds the lock."""
    try:
        fd = os.open(lock_path(), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN); return False
    finally:
        try:
            os.close(fd)
        except Exception:
            pass


def rt_log(text):
    with open(os.path.join(data_dir(), 'logs', 'realtime.log'), 'a') as f:
        f.write('%s  %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), text))


def next_due(sched, now=None):
    """Next run time (epoch) for {'freq': 'daily'|'weekly'|'off', 'time': 'HH:MM', 'day': 0-6 (Mon=0)}."""
    if not sched or sched.get('freq', 'off') == 'off':
        return None
    now = now or time.time()
    hh, mm = (int(x) for x in sched.get('time', '12:00').split(':'))
    lt = time.localtime(now)
    base = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1))
    for add in range(0, 8):
        t = base + add * 86400
        t = time.mktime(time.localtime(t)[:3] + (hh, mm, 0, 0, 0, -1))
        if t <= now:
            continue
        if sched['freq'] == 'daily' or time.localtime(t).tm_wday == int(sched.get('day', 6)):
            return t
    return None


class Watcher(QObject):
    tm_note = pyqtSignal(str, str, int)   # shared-threat-memory alerts from worker threads, shown on the GUI thread

    def __init__(self, app):
        super().__init__()
        self.tm_note.connect(lambda text, key, every: self.notify(text, key=key or None, every=every))
        self.app = app; self.s = S.load(); self.paused_until = 0
        self.fails = defaultdict(deque); self.told = {}; self.scan_q = deque(); self.scanning = None
        self.pending = {}; self.seen = set(); self.usb_seen = set(); self.ports_base = None
        self.tray = QSystemTrayIcon(QIcon(asset('icon.png')) if asset('icon.png') else QIcon(), self)
        m = QMenu()
        for text, fn in (('Open CyberShield', self.open_app), ('Disconnect VPN', self.vpn_off), ('Scan Downloads now', lambda: self.queue_scan('manual', downloads_dir())),
                         ('Pause alerts for 1 hour', self.pause), ('Quit background protection', self.quit)):
            a = QAction(text, m); a.triggered.connect(fn); m.addAction(a)
        self.menu = m; self.tray.setContextMenu(m); self.tray.setToolTip('%s: background protection on' % APP_NAME)
        self.tray.activated.connect(lambda r: self.open_app() if r == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.show()
        # settings changes (event-driven)
        self.sw = QFileSystemWatcher(self); self.sw.fileChanged.connect(self.reload); self.sw.directoryChanged.connect(self.reload)
        self.sw.addPath(data_dir())
        # journal follower
        self.j = None; self.j_restarts = 0; self.start_journal()
        # ports
        self.pt = QTimer(self); self.pt.timeout.connect(self.check_ports); self.pt.start(5 * 60 * 1000); QTimer.singleShot(20000, self.check_ports)
        # downloads + usb
        self.fw = QFileSystemWatcher(self); self.fw.directoryChanged.connect(self.dir_changed)
        self.settle = QTimer(self); self.settle.timeout.connect(self.settle_check)
        self.setup_watches()
        # schedule
        self.st = QTimer(self); self.st.setSingleShot(True); self.st.timeout.connect(self.scheduled); self.arm_schedule()
        rt_log('background protection started')

    # ---------- shared threat memory (1.1.0) ----------
    def threat(self, **ev):
        """Hand one risk event to the Threat Memory engine in a worker thread (it must never stall the tray)."""
        def work():
            tr = threatmem.app_observe(**ev)
            if tr.get('error'):
                rt_log(tr['text']); return
            if tr['action'] != threatmem.ALLOW:
                rt_log('Shared threat memory: %s' % tr['summary'])
            if tr['action'] == threatmem.BLOCK and (tr.get('cross_hosts') or tr.get('patterns') or tr.get('community_verified')):
                where = (', '.join(tr['cross_hosts']) if tr.get('cross_hosts') else
                         'other CyberShield machines (verified, signed community threat)' if tr.get('community_verified') else 'a confirmed attacker pattern')
                self.notify_later('Known attacker: %s was already seen on %s. Block it in CyberShield > Intrusion; the full decision trace is in '
                                  'CyberShield > Threat Memory.' % (tr['entity'], where), key='tm' + str(tr['entity']), every=1800)
        threading.Thread(target=work, daemon=True).start()

    def notify_later(self, text, key=None, every=600):
        self.tm_note.emit(text, key or '', int(every))

    # ---------- helpers ----------
    def notify(self, text, warn=True, key=None, every=600):
        if time.time() < self.paused_until:
            return
        if key:
            if time.time() - self.told.get(key, 0) < every:
                return
            self.told[key] = time.time()
        self.tray.showMessage(APP_NAME, text, QSystemTrayIcon.MessageIcon.Warning if warn else QSystemTrayIcon.MessageIcon.Information, 15000)

    def reload(self, *_):
        old = self.s; self.s = S.load()
        if os.path.exists(os.path.join(data_dir(), 'settings.json')) and os.path.join(data_dir(), 'settings.json') not in self.sw.files():
            self.sw.addPath(os.path.join(data_dir(), 'settings.json'))
        if old != self.s:
            self.setup_watches(); self.arm_schedule()

    def open_app(self):
        host.spawn_self([])

    def vpn_off(self):
        n = vpn.disconnect_all()
        self.notify('VPN disconnected.' if n else 'No VPN was connected.', warn=False)

    def pause(self):
        self.paused_until = time.time() + 3600; rt_log('alerts paused for 1 hour')

    def quit(self):
        rt_log('background protection stopped')
        if self.j:
            self.j.kill()
        self.tray.hide(); self.app.quit()

    # ---------- intrusion ----------
    def start_journal(self):
        argv = host.wrap(['journalctl', '-f', '-n', '0', '-q', '-o', 'short-iso', 'SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10'])
        self.j = QProcess(self); self.j.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        self.jbuf = ''
        self.j.readyReadStandardOutput.connect(self.journal_read)
        self.j.finished.connect(self.journal_ended)
        self.j.start(argv[0], argv[1:])
        if not intrusion.can_read_full_journal():
            rt_log('intrusion watch: this account can only see part of the system log; turn on full log access in CyberShield > Status')

    def journal_ended(self, *a):
        self.j_restarts += 1
        if self.j_restarts <= 5:
            QTimer.singleShot(30000 * self.j_restarts, self.start_journal)

    def journal_read(self):
        self.jbuf += bytes(self.j.readAllStandardOutput()).decode('utf-8', 'replace')
        *lines, self.jbuf = self.jbuf.split('\n')
        for l in lines:
            self.journal_line(l)

    def journal_line(self, line):
        m = intrusion.ACCEPTED.search(line)
        if m:
            ip = m.group('ip')
            rt_log('SSH login: %s from %s' % (m.group('user'), ip))
            if ip not in ('127.0.0.1', '::1'):
                self.threat(agent='ids_agent', type='ssh_success', ip=ip, account=m.group('user'))
            if ip not in ('127.0.0.1', '::1'):
                self.notify('Someone logged in over SSH as "%s" from %s. If that was not you, change your password now.' % (m.group('user'), ip), key='acc' + ip, every=60)
            return
        for p in intrusion.PATTERNS:
            m = p.search(line)
            if m:
                ip = m.group('ip')
                if ip in ('127.0.0.1', '::1'):
                    return
                q = self.fails[ip]; now = time.time(); q.append(now)
                while q and now - q[0] > ATTACK_WINDOW:
                    q.popleft()
                user = (m.groupdict().get('user') or '?')
                rt_log('failed login from %s (user %s)' % (ip, user))
                self.threat(agent='ids_agent', type='ssh_fail', ip=ip, account=user)
                if len(q) >= intrusion.ATTACK_THRESHOLD:
                    f2b = host.run(['systemctl', 'is-active', 'fail2ban'], timeout=10).out.strip() == 'active'
                    self.notify('Attack: %d failed logins from %s in 10 minutes. %s' % (len(q), ip, 'fail2ban is blocking it.' if f2b else
                                'Turn on fail2ban in CyberShield to block attackers automatically.'), key='atk' + ip, every=1800)
                else:
                    self.notify('Failed login from %s (user "%s").' % (ip, user), warn=False, key='fail' + ip, every=900)
                return
        if intrusion.LOCAL_FAIL.search(line):
            rt_log('wrong password typed on this computer: ' + line[:160])

    def check_ports(self):
        try:
            cur = {(p['proto'], p['port']) for p in intrusion.listening() if p['exposed']}
        except Exception:
            return
        if self.ports_base is None:
            self.ports_base = cur; return
        new = cur - self.ports_base
        for proto, port in sorted(new):
            nm = intrusion.ports.name(port)
            rt_log('new open port %s/%s %s' % (port, proto, nm))
            self.notify('A program opened port %s/%s%s to the network.' % (port, proto, ' (' + nm + ')' if nm else ''), warn=False, key='port' + port, every=3600)
        self.ports_base = cur

    # ---------- Downloads / USB ----------
    def usb_roots(self):
        user = os.environ.get('USER') or os.path.basename(os.path.expanduser('~'))
        return [p for p in ('/media/' + user, '/run/media/' + user, '/media') if os.path.isdir(p)]

    def setup_watches(self):
        if self.fw.directories():
            self.fw.removePaths(self.fw.directories())
        d = downloads_dir()
        if self.s.get('watch_downloads', True) and os.path.isdir(d):
            self.fw.addPath(d); self.seen = {os.path.join(d, n) for n in os.listdir(d)}
        if self.s.get('usb_scan', 'auto') != 'off':
            for r in self.usb_roots():
                self.fw.addPath(r)
                self.usb_seen |= {os.path.join(r, n) for n in os.listdir(r)}

    def dir_changed(self, d):
        if d in self.usb_roots():
            try:
                now = {os.path.join(d, n) for n in os.listdir(d)}
            except OSError:
                return
            for mnt in sorted(now - self.usb_seen):
                QTimer.singleShot(4000, lambda mnt=mnt: self.usb_arrived(mnt))
            self.usb_seen = (self.usb_seen - {p for p in self.usb_seen if p.startswith(d + '/')}) | now
            return
        try:
            names = os.listdir(d)
        except OSError:
            return
        for n in names:
            p = os.path.join(d, n)
            if p in self.seen or n.endswith(TEMP_EXT) or n.startswith('.') or not os.path.isfile(p):
                continue
            self.pending.setdefault(p, (-1, time.time()))
        if self.pending and not self.settle.isActive():
            self.settle.start(2000)   # only ticks while a download is still being written

    def settle_check(self):
        for p, (size, since) in list(self.pending.items()):
            try:
                s = os.path.getsize(p)
            except OSError:
                self.pending.pop(p, None); continue
            if s != size:
                self.pending[p] = (s, time.time()); continue
            if time.time() - since >= 2:
                self.pending.pop(p, None); self.seen.add(p)
                if vpn.looks_like_wireguard(p):
                    rt_log('Proton/WireGuard VPN file downloaded: %s' % os.path.basename(p))
                    self.notify('VPN file downloaded (%s). Open CyberShield > VPN to import it.' % os.path.basename(p), warn=False)
                    continue
                self.queue_scan('download', p)
        if not self.pending:
            self.settle.stop()

    def usb_arrived(self, mnt):
        if not os.path.isdir(mnt) or self.s.get('usb_scan', 'auto') == 'off':
            return
        rt_log('USB drive plugged in: %s' % mnt)
        self.notify('USB drive %s plugged in: scanning it for malware.' % os.path.basename(mnt), warn=False)
        self.queue_scan('usb', mnt)

    # ---------- scanning ----------
    def queue_scan(self, kind, target):
        if not clamav.available():
            rt_log('%s %s not scanned: ClamAV is not installed' % (kind, target)); return
        self.scan_q.append((kind, target)); self.next_scan()

    def next_scan(self):
        if self.scanning or not self.scan_q:
            return
        kind, target = self.scan_q.popleft()
        if kind == 'download':
            rt_log('scanning new download %s' % os.path.basename(target))
        p = QProcess(self); p.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        p.setProperty('cs', [kind, target, time.time()])
        p.finished.connect(lambda code, st, p=p: self.scan_done(p, code))
        full = kind == 'scheduled' and target == '/'
        argv = clamav.scan_args([target], full)
        if kind in ('scheduled', 'usb'):
            argv = ['nice', '-n', '15'] + argv if not host.in_flatpak() else argv[:3] + ['nice', '-n', '15'] + argv[3:]
        self.scanning = p; p.start(argv[0], argv[1:])

    def scan_done(self, p, code):
        kind, target, started = p.property('cs')
        out = bytes(p.readAll()).decode('utf-8', 'replace')
        hits = [h for h in (clamav.parse_line(l, [target]) for l in out.splitlines()) if h]
        q = 0
        for path, sig in hits[:5]:
            try:
                with open(path, 'rb') as fh:
                    digest = hashlib.sha256(fh.read(64 * 1024 * 1024)).hexdigest()
            except OSError:
                digest = ''
            self.threat(agent='malware_agent', type='malware_found', hash=digest or None, known_bad=True, signature=sig)
        if hits and self.s.get('auto_quarantine', True):
            for path, sig in hits:
                try:
                    quarantine.add(path, sig); q += 1
                except Exception as e:
                    rt_log('could not quarantine %s: %s' % (path, e))
        summ = clamav.parse_summary(out)
        if kind != 'download':
            reports.save(kind, target, code, hits, summ, q, started)
        name = os.path.basename(target.rstrip('/')) or target
        if code == 0:
            rt_log('clean: %s (%s)' % (name, kind))
            if kind in ('usb', 'scheduled'):
                self.notify('%s scan finished: no threats (%s files).' % ('USB' if kind == 'usb' else 'Scheduled', summ.get('Scanned files', '?')), warn=False)
        elif hits:
            rt_log('THREAT %s in %s, %s' % (hits[0][1], hits[0][0], 'quarantined' if q else 'left in place'))
            self.notify('Threat found: %s (%s)%s' % (os.path.basename(hits[0][0]), hits[0][1], ', moved to quarantine.' if q else '. Open CyberShield to deal with it.'))
        else:
            rt_log('could not finish scanning %s (code %s)' % (name, code))
        self.scanning = None; p.deleteLater(); self.next_scan()

    def arm_schedule(self):
        self.st.stop()
        t = next_due(self.s.get('schedule'))
        if t:
            self.st.start(int(max(1, min(t - time.time(), 2 ** 31 / 1000 - 1)) * 1000))

    def scheduled(self):
        sch = self.s.get('schedule') or {}
        if sch.get('freq', 'off') != 'off':
            target = '/' if sch.get('target') == 'full' else os.path.expanduser('~')
            rt_log('scheduled scan starting: %s' % target)
            self.queue_scan('scheduled', target)
        QTimer.singleShot(90000, self.arm_schedule)


def run():
    fd = os.open(lock_path(), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print('background protection is already running'); return 0
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME + ' background'); app.setQuitOnLastWindowClosed(False)
    w = Watcher(app)
    return app.exec()
