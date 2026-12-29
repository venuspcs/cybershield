"""CyberShield for Windows. Same window, About page, Donate button, resizable boxes and VPN tab as the Linux build; the
tools underneath are Windows' own: Microsoft Defender, Windows Firewall, the Security event log, a startup/rootkit check
and WireGuard for Windows. One UAC prompt at launch (the Windows version of the single sign-in): CyberShield restarts
itself with admin rights once; if the prompt is declined it keeps running with admin features switched off."""
import html, os, sys, time
from PyQt6.QtCore import Qt, QTimer, QFileSystemWatcher
from PyQt6.QtWidgets import (QApplication, QCheckBox, QComboBox, QFormLayout, QGroupBox, QHBoxLayout, QLineEdit, QMessageBox, QPlainTextEdit,
                             QProgressBar, QVBoxLayout, QWidget)
from . import gui as G
from . import APP_NAME, APP_ID, settings as S, reports, risk, linkcheck, threatmem
from .paths import data_dir, downloads_dir
from .win import winhost as H, defender, winfw, winevents, autoruns, wgvpn, wintm
from .gui import label, box, table, fill, sec, hrow, button, open_url, qss, COLORS, RISK_COLORS

G.vpn = wgvpn          # the shared VPN tab drives WireGuard for Windows here
ADMIN_OFF_WIN = ('Admin features are off because the Windows prompt at launch was declined. Close CyberShield and open it again, '
                 'then answer Yes to "Do you want to allow this app to make changes".')
UNSAFE_FOLDER = ''     # set by run() when the program's folder is writable by ordinary users (admin rights are then never requested)


def rt_log(text):
    try:
        with open(os.path.join(data_dir(), 'logs', 'realtime.log'), 'a', encoding='utf-8') as fh:
            fh.write('%s  %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), text))
    except OSError:
        pass


class WinWindow(G.Window):
    ABOUT_INTRO = ('One free app to protect this Windows computer, in plain language: Malware Detection with Microsoft Defender, the Windows Firewall '
                   'explained rule by rule, alerts and automatic blocking when someone guesses passwords, a startup and rootkit check with risk levels, '
                   'and Proton VPN free through WireGuard with a country picker and leak checks. No accounts, no subscriptions, no tracking. '
                   'CyberShield uses the protection already built into Windows and installs WireGuard with one click if you want the VPN.')

    def builders(self):
        return [self.build_about, self.w_status, self.w_scan, self.w_quarantine, self.w_reports, self.w_firewall, self.w_intrusion,
                self.w_rootkit, self.w_vpn, self.w_realtime, self.build_threatmem, self.w_settings]

    # ---------- admin (one UAC prompt at launch) ----------
    def need_admin(self):
        if H.is_admin():
            return True
        self.err('Admin features', H.UNSAFE_FOLDER_NOTE % UNSAFE_FOLDER if UNSAFE_FOLDER else ADMIN_OFF_WIN)
        return False

    def start_admin(self):
        self.after_admin()

    def after_admin(self):
        adm = H.is_admin()
        self.adm_label.setText(('\u26a0 Running with admin rights, but ' + UNSAFE_FOLDER + ' Install CyberShield with the setup program (it goes into '
                                'C:\\Program Files\\CyberShield) and open it from the Start menu.') if UNSAFE_FOLDER and adm else
                               ('\u26a0 ' + H.UNSAFE_FOLDER_NOTE % UNSAFE_FOLDER) if UNSAFE_FOLDER else
                               '\u2714 Running with admin rights for this session (no more prompts needed).' if adm else
                               ('Admin rights: off (preview mode).' if self.shot else '\u26a0 ' + ADMIN_OFF_WIN))
        if UNSAFE_FOLDER and not adm and not self.shot:
            QTimer.singleShot(800, lambda: QMessageBox.warning(self, 'CyberShield: admin features off', H.UNSAFE_FOLDER_NOTE % UNSAFE_FOLDER))
        self.refresh_status()
        if not self.shot:
            self.ids_timer = QTimer(self); self.ids_timer.timeout.connect(self.auto_block); self.ids_timer.start(5 * 60 * 1000)
            QTimer.singleShot(20000, self.auto_block)
            self.setup_dl_watch()

    def ensure_background(self):
        pass

    def refresh_quarantine(self):
        self.q_load()

    def closeEvent(self, ev):
        self.quitting = True
        if self.scan_job:
            self.scan_job.stop()
        ev.accept()

    # ---------- Status ----------
    def w_status(self):
        w = QWidget(); v = QVBoxLayout(w)
        self.st_head = label('<div style="font-size:16pt"><b>Checking your protection...</b></div>', rich=True); v.addWidget(self.st_head)
        self.adm_label = label('Admin rights: checking'); v.addWidget(self.adm_label)
        self.defs_label = label('', rich=True); v.addWidget(self.defs_label)
        g = QGroupBox('Setup check (runs every time CyberShield opens)'); gv = QVBoxLayout(g)
        self.comp_table = table(['Component', 'State', 'What it is for']); gv.addWidget(sec('status.components', self.comp_table, 170, 'Components'))
        self.inst_all = button('Install everything missing', self.w_install)
        gv.addLayout(hrow(self.inst_all, button('Check again', self.refresh_status)))
        self.inst_log = QPlainTextEdit(); self.inst_log.setReadOnly(True); self.inst_log.setPlaceholderText('Install progress shows here.')
        gv.addWidget(sec('status.installlog', self.inst_log, 90, 'Install log')); v.addWidget(g)
        self.st_table = table(['Protection', 'State', 'What it means']); v.addWidget(sec('status.protection', self.st_table, 330, 'Protection list'))
        v.addLayout(hrow(button('Quick scan', lambda: (self.tabs.setCurrentWidget(self.scan_tab), self.w_scan_start('quick'))),
                         button('Update virus definitions', self.w_update_defs), button('Turn the firewall on', self.fw_on), button('Disconnect VPN', self.vpn_off_all)))
        self.add_tab(w, 'Status')

    def gather_status(self):
        d = {'admin': H.is_admin(), 'arch': H.arch()}
        d['defender'] = defender.status() if defender.available() else {'error': 'Microsoft Defender was not found'}
        try:
            d['fw'] = winfw.plain_profiles(winfw.profiles())
        except Exception as e:
            d['fw'] = [('Windows Firewall', False, 'unknown', str(e)[:150])]
        d['lock'] = winevents.lockout_policy()
        d['wg'] = bool(wgvpn.wireguard_exe())
        d['vpn'] = [c for c in wgvpn.connections() if c['active']] if d['wg'] else []
        d['ids'] = None
        if d['admin']:
            try:
                d['ids'] = winevents.failed_logins(24)
            except Exception as e:
                d['ids'] = {'error': str(e)}
        d['curl'] = bool(H.curl())
        return d

    def refresh_status(self):
        self.bg(self.gather_status, self.show_status)

    def show_status(self, d):
        if isinstance(d, Exception):
            self.st_head.setText('Could not check: %s' % d); return
        self.status = d
        comps = [('Microsoft Defender', 'built into Windows' if defender.available() else 'NOT FOUND', 'antivirus scans, real-time protection, quarantine'),
                 ('Windows Firewall', 'built into Windows', 'blocks connections from other computers'),
                 ('Security event log', 'readable' if d['admin'] else 'needs admin rights', 'shows failed sign-ins (password guessing)'),
                 ('WireGuard for Windows', 'installed' if d['wg'] else 'not installed (optional, for the VPN)', 'the official VPN tunnel Proton VPN free uses'),
                 ('curl', 'built into Windows' if d['curl'] else 'missing', 'VPN location and leak checks')]
        fill(self.comp_table, comps, [self.c['accent'] if not ('NOT' in s or 'not installed' in s or 'missing' in s or 'needs' in s) else self.c['warn'] for _, s, _ in comps])
        self.inst_all.setEnabled(not d['wg'])
        rows = [(n, ok, st, m) for n, ok, st, m in defender.plain_status(d['defender'])]
        rows += d['fw']
        lk_ok, lk_txt = winevents.plain_lockout(d['lock'])
        rows.append(('Password-guessing lock', bool(lk_ok), 'on' if lk_ok else 'OFF' if lk_ok is False else '?', lk_txt))
        ab = self.s.get('auto_block', True)
        rows.append(('Automatic blocking', ab and d['admin'], 'on' if ab and d['admin'] else 'off',
                     'Addresses that get 10 passwords wrong within an hour are blocked in the firewall (checked every 5 minutes while CyberShield is open).' if ab else
                     'Turned off in Intrusion.'))
        ids = d['ids']
        if ids is None:
            rows.append(('Failed sign-ins (24 h)', None, 'needs admin', 'Windows only lets administrators read the Security log.'))
        elif ids.get('error'):
            rows.append(('Failed sign-ins (24 h)', None, 'unknown', ids['error'][:150]))
        else:
            att = [e for e in ids['by_ip'] if e['tries'] >= 10]
            rows.append(('Failed sign-ins (24 h)', not att, '%d' % ids['events'], ('%d address(es) are guessing passwords: see Intrusion.' % len(att)) if att else
                         '%d from other computers, %d typed on this one.' % (ids['events'] - ids['local'], ids['local'])))
        rows.append(('VPN', True if d['vpn'] else None, ('connected: ' + ', '.join(c['label'] for c in d['vpn'])) if d['vpn'] else 'off (optional)',
                     'Your traffic is hidden from your internet provider.' if d['vpn'] else 'Optional. Being off does not mean you are unprotected. Connect in the VPN tab.'))
        rows.append(('Admin rights', d['admin'] or None, 'yes' if d['admin'] else 'no (preview mode)', 'Needed for firewall changes, the Security log, quarantine and the VPN.'))
        counted = [r for r in rows if r[1] is not None]
        good = sum(1 for r in counted if r[1] is True); total = len(counted)
        col = self.c['accent'] if good == total else self.c['warn']
        self.st_head.setText('<div style="font-size:16pt; color:%s"><b>%s</b></div>' % (col, 'You are protected' if good == total else '%d of %d protections are on' % (good, total)))
        fill(self.st_table, [(n, st, m) for n, ok, st, m in rows],
             [self.c['accent'] if ok is True else (self.c['bad'] if ok is False else None) for n, ok, st, m in rows])
        dfn = d['defender']
        self.defs_label.setText('Virus definitions: %s (updated %s)' % (dfn.get('AntivirusSignatureVersion', '?'), dfn.get('SigUpdated', '?')) if not dfn.get('error') else '')

    def w_install(self):
        if not self.need_admin():
            return
        if QMessageBox.question(self, 'Install', 'Install WireGuard for Windows (the official VPN app, free) with winget?') != QMessageBox.StandardButton.Yes:
            return
        winget = H.which('winget.exe') or os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Microsoft', 'WindowsApps', 'winget.exe')
        if not os.path.isfile(winget):
            open_url('https://www.wireguard.com/install/')
            self.inst_log.appendPlainText('winget is not available here, so the WireGuard download page was opened. Install it, then press "Check again".'); return
        self.inst_log.clear(); self.inst_log.appendPlainText('Installing WireGuard...')
        self.scan_job_inst = G.Job(self, [winget, 'install', '--id', 'WireGuard.WireGuard', '-e', '--silent', '--accept-package-agreements',
                                          '--accept-source-agreements', '--disable-interactivity'], lambda l: self.inst_log.appendPlainText(l) if l.strip() and len(l.strip()) > 3 else None,
                                   lambda code, out: (self.inst_log.appendPlainText('\u2714 WireGuard installed.' if code == 0 else 'Stopped (code %s).' % code), self.refresh_status(), self.refresh_vpn()))

    def w_update_defs(self):
        self.defs_label.setText('Virus definitions: updating...')
        self.defs_job = G.Job(self, defender.update_args(), lambda l: None,
                              lambda code, out: (self.defs_label.setText('Virus definitions: %s' % ('up to date \u2714' if code == 0 else 'could not update (%s)' % (out.strip().splitlines() or ['?'])[-1][:120])),
                                                 self.refresh_status()))

    # ---------- Malware Detection (Defender) ----------
    def w_scan(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box('<b>Malware Detection</b> uses <b>Microsoft Defender</b>, the antivirus built into Windows. A <b>quick scan</b> checks the places malware '
                        'usually hides (a few minutes). A <b>full scan</b> checks every file (can take an hour or more). Anything found is removed or moved to '
                        'quarantine by Defender straight away; see the Quarantine tab.'))
        self.scan_state = label('Ready.', rich=True); v.addWidget(self.scan_state)
        v.addLayout(hrow(button('Quick scan', lambda: self.w_scan_start('quick')), button('Full scan', lambda: self.w_scan_start('full')),
                         button('Scan Downloads', lambda: self.w_scan_start('path', downloads_dir())),
                         button('Scan a folder...', lambda: (lambda p: p and self.w_scan_start('path', p))(self.pick_dir())),
                         button('Scan a file...', lambda: (lambda p: p and self.w_scan_start('path', p))(self.pick_file('Choose a file'))),
                         button('Stop', self.w_scan_stop), button('Update definitions', self.w_update_defs)))
        self.scan_bar = QProgressBar(); self.scan_bar.setRange(0, 1); self.scan_bar.setValue(0); v.addWidget(self.scan_bar)
        self.scan_found = table(['File', 'Threat', 'What Defender did']); v.addWidget(sec('scan.found', self.scan_found, 180, 'Threats found'))
        self.scan_log = QPlainTextEdit(); self.scan_log.setReadOnly(True); self.scan_log.setMaximumBlockCount(4000); v.addWidget(sec('scan.log', self.scan_log, 200, 'Scan log'))
        self.scan_tab = self.add_tab(w, 'Malware Detection')

    def w_scan_start(self, kind, path='', report_kind='manual'):
        if not defender.available():
            self.err('Malware Detection', 'Microsoft Defender was not found on this computer.'); return
        if self.scan_job and self.scan_job.running():
            self.say('A scan is already running.'); return
        what = {'quick': 'quick scan', 'full': 'full scan'}.get(kind, path)
        self.scan_log.clear(); self.scan_found.setRowCount(0); self.scan_bar.setRange(0, 0)
        self.scan_state.setText('Scanning %s...' % what); self.scan_t0 = time.time()
        self.scan_job = G.Job(self, defender.scan_args(kind, path), lambda l: self.scan_log.appendPlainText(l) if l.strip() else None,
                              lambda code, out: self.w_scan_done(code, out, what, report_kind))

    def w_scan_stop(self):
        if self.scan_job and self.scan_job.running():
            self.scan_job.stop(); self.scan_state.setText('Stopped.')

    def w_scan_done(self, code, out, what, report_kind):
        self.scan_bar.setRange(0, 1); self.scan_bar.setValue(1)
        n, hits = defender.parse_scan(out)
        handled = defender.already_handled(out, n)
        def fin(threats):
            recent = [] if isinstance(threats, Exception) else [t for t in threats if t.get('When')]
            rows = [(f, t, next((r['Action'] for r in recent if r.get('Name') == t), 'removed or quarantined')) for f, t in hits]
            if n and not rows:
                rows = [(r.get('Files') or '(see Defender)', r.get('Name') or '?', r.get('Action') or 'handled') for r in recent][:max(n, 1)]
            hits[:] = [(f, t) for f, t, _ in rows]
            fill(self.scan_found, rows, [self.c['bad']] * len(rows))
            if code == 0 and not n and not rows:
                self.scan_state.setText('<b style="color:%s">\u2714 No threats found</b> (%s).' % (self.c['accent'], what))
            elif rows or n:
                self.scan_state.setText('<b style="color:%s">\u26a0 %d threat(s) found and %shandled by Defender</b> (%s). See the list below and the Quarantine tab.' % (self.c['bad'], max(n, len(rows)), 'already ' if handled else '', what))
            else:
                self.scan_state.setText('<b style="color:%s">The scan did not finish (code %s).</b> %s' % (self.c['warn'], code, (out.strip().splitlines() or [''])[-1][:200]))
            reports.save(report_kind, what, 0 if (code == 0 and not hits) else (1 if hits else code), hits, {'Scanned files': 'Defender ' + what}, len(hits), self.scan_t0)
            self.refresh_reports(); self.q_load()
        self.bg(lambda: defender.recent_threats(1) if (hits or n) else [], fin)

    # ---------- Quarantine (Defender's) ----------
    def w_quarantine(self):
        w = QWidget(); v = QVBoxLayout(w)
        self.q_info = box('Defender keeps dangerous files locked away here. They cannot run. Restore only a file you are sure is safe. '
                          'Defender deletes quarantined files by itself after %s days.' % '90')
        v.addWidget(self.q_info)
        self.q_state = label(''); v.addWidget(self.q_state)
        self.q_table = table(['Threat', 'Was at', 'When']); v.addWidget(sec('quarantine.list', self.q_table, 240, 'Quarantine list'))
        v.addLayout(hrow(button('Refresh', self.q_load), button('Restore selected...', self.q_restore), button('Remove active threats now', self.q_remove_active)))
        v.addWidget(label('<b>Recent detections (30 days)</b>', rich=True))
        self.det_table = table(['When', 'Threat', 'File(s)', 'What happened']); v.addWidget(sec('quarantine.detections', self.det_table, 200, 'Recent detections'))
        self.add_tab(w, 'Quarantine')

    def q_load(self):
        if not H.is_admin():
            self.q_state.setText('Defender only shows its quarantine to administrators. ' + ('' if self.shot else 'Reopen CyberShield and answer Yes to the Windows prompt.'))
        def work():
            q = defender.quarantine_list() if H.is_admin() else []
            return q, defender.recent_threats(30), defender.purge_days()
        def done(res):
            if isinstance(res, Exception):
                self.q_state.setText('Could not read the quarantine: %s' % res); return
            q, det, days = res
            self.q_items = q
            fill(self.q_table, q)
            if H.is_admin():
                self.q_state.setText('%d item(s) in quarantine.' % len(q))
            self.q_info.setText('Defender keeps dangerous files locked away here. They cannot run. Restore only a file you are sure is safe. '
                                'Defender deletes quarantined files by itself after %s days.' % days)
            fill(self.det_table, [(d.get('When', ''), d.get('Name', ''), d.get('Files', ''), d.get('Action', '')) for d in det])
        self.bg(work, done)

    def q_restore(self):
        rows = sorted({i.row() for i in self.q_table.selectedItems()})
        if not rows or not self.need_admin():
            return
        name, path, _ = self.q_items[rows[0]]
        if QMessageBox.warning(self, 'Restore', 'Put back %s?\n\nDefender flagged it as %s. Only do this if you are sure it is safe.' % (path, name),
                               QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self.bg(lambda: defender.restore(name, path), lambda r: (self.err('Restore', r) if isinstance(r, Exception) else self.say('Restored %s' % path), self.q_load()))

    def q_remove_active(self):
        if self.need_admin():
            self.bg(defender.remove_active, lambda r: (self.err('Defender', r) if isinstance(r, Exception) else self.say('Active threats removed.'), self.q_load()))

    # ---------- Reports ----------
    def w_reports(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box('Every scan CyberShield runs is saved here. Scheduled scans on Windows are done by Defender itself (it runs a quick scan '
                        'during maintenance hours), so there is no separate schedule to set.'))
        self.rep_table = table(['Finished', 'Type', 'What', 'Result', 'Files', 'Threats']); self.rep_table.itemSelectionChanged.connect(self.show_report)
        self.rep_text = QPlainTextEdit(); self.rep_text.setReadOnly(True)
        v.addWidget(sec('reports.list', self.rep_table, 240, 'Report list')); v.addWidget(sec('reports.detail', self.rep_text, 200, 'Report details'))
        v.addLayout(hrow(button('Refresh', self.refresh_reports), button('Open reports folder', lambda: os.startfile(reports.rdir()))))
        self.add_tab(w, 'Reports')

    # ---------- Firewall ----------
    def w_firewall(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box('The <b>Windows Firewall</b> decides which other computers may connect to this one. Below: is it on for each kind of network, '
                        'and every rule that lets something in, in plain words. CyberShield\'s own rules are in the group "CyberShield".'))
        self.fw_prof = table(['Network type', 'Firewall', 'What it does']); v.addWidget(sec('firewall.profiles', self.fw_prof, 130, 'Network types'))
        self.fw_note = label(''); v.addWidget(self.fw_note)
        self.fw_table = table(['In plain language', 'Rule name', 'Group', 'Networks']); v.addWidget(sec('firewall.rules', self.fw_table, 260, 'Firewall rules'))
        self.fw_val = QLineEdit(); self.fw_val.setPlaceholderText('port (e.g. 8080) or address (e.g. 203.0.113.5)')
        self.fw_proto = QComboBox(); self.fw_proto.addItems(['tcp', 'udp'])
        v.addLayout(hrow(self.fw_val, self.fw_proto, button('Allow port (home networks)', lambda: self.fw_change('allow_port', self.fw_val.text(), self.fw_proto.currentText())),
                         button('Block port', lambda: self.fw_change('block_port', self.fw_val.text(), self.fw_proto.currentText())),
                         button('Block address', lambda: self.fw_change('block_ip', self.fw_val.text()))))
        v.addLayout(hrow(button('Turn the firewall on (all networks)', self.fw_on), button('Remove / turn off selected rule', self.fw_delete),
                         button('Refresh', self.fw_load), button('Open Windows Firewall settings', lambda: H.run(['control', 'firewall.cpl'], timeout=10))))
        self.add_tab(w, 'Firewall')
        QTimer.singleShot(1500, self.fw_load)

    def fw_load(self):
        def done(res):
            if isinstance(res, Exception):
                self.say('Firewall: %s' % res); return
            prof, rules = res
            fill(self.fw_prof, [(n, st, m) for n, ok, st, m in prof], [self.c['accent'] if ok else self.c['bad'] for n, ok, st, m in prof])
            self.fw_rules = rules
            self.fw_note.setText('' if H.is_admin() else 'The list of firewall rules is only shown with admin rights: close CyberShield, open it again and answer "Yes" to the Windows prompt.')
            fill(self.fw_table, [(winfw.plain_rule(r), r.get('Display', ''), r.get('Group', ''), r.get('Profile', '')) for r in rules],
                 [self.c['warn'] if r.get('Action') == 'Block' else None for r in rules])
        self.bg(lambda: (winfw.plain_profiles(winfw.profiles()), winfw.rules() if H.is_admin() else []), done)

    def fw_on(self):
        if self.need_admin():
            self.bg(winfw.turn_on, lambda r: (self.err('Firewall', r) if isinstance(r, Exception) else self.say('Firewall is on for every network.'), self.fw_load(), self.refresh_status()))

    def fw_change(self, kind, value='', proto='tcp', num=None):
        if not self.need_admin():
            return
        self.bg(lambda: winfw.change(kind, value, proto), lambda r: (self.err('Firewall', r) if isinstance(r, Exception) else self.say(r), self.fw_load()))

    def fw_delete(self):
        rows = sorted({i.row() for i in self.fw_table.selectedItems()})
        if not rows or not self.need_admin():
            return
        r = self.fw_rules[rows[0]]
        if QMessageBox.question(self, 'Firewall', 'Remove or turn off this rule?\n\n%s' % winfw.plain_rule(r)) != QMessageBox.StandardButton.Yes:
            return
        self.bg(lambda: winfw.change('remove', name=r['Name']), lambda x: (self.err('Firewall', x) if isinstance(x, Exception) else self.say(x), self.fw_load()))

    # ---------- Intrusion ----------
    def w_intrusion(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box('Someone trying to break in usually guesses passwords over and over (Remote Desktop, file sharing). Windows records every failed '
                        'sign-in in its Security log. CyberShield reads it, explains it, and can block attackers in the firewall.'))
        self.ids_state = label('', rich=True); v.addWidget(self.ids_state)
        self.ids_table = table(['Address', 'Wrong passwords', 'Accounts tried', 'How', 'First', 'Last', 'Verdict'])
        v.addWidget(sec('intrusion.logins', self.ids_table, 200, 'Failed sign-ins'))
        v.addLayout(hrow(button('Check now', self.ids_load), button('Block selected address', self.ids_block)))
        self.ab_chk = QCheckBox('Block automatically: an address with 10 wrong passwords within an hour is blocked in the firewall (while CyberShield is open)')
        self.ab_chk.setChecked(bool(self.s.get('auto_block', True))); self.ab_chk.toggled.connect(lambda on: self.set_opt('auto_block', on)); v.addWidget(self.ab_chk)
        self.lock_lbl = label(''); v.addWidget(self.lock_lbl)
        v.addLayout(hrow(button('Turn on the password-guessing lock (10 tries, 15 minutes)', self.lock_on)))
        v.addWidget(label('<b>Open doors (programs waiting for connections)</b>', rich=True))
        self.ports_table = table(['Port', 'What it is', 'Reachable from']); v.addWidget(sec('intrusion.ports', self.ports_table, 220, 'Open ports'))
        self.add_tab(w, 'Intrusion')
        QTimer.singleShot(2500, self.ids_load)

    def ids_load(self):
        def work():
            d = {'ports': winevents.listening(), 'lock': winevents.lockout_policy(), 'rdp': None, 'logins': None}
            if H.is_admin():
                d['logins'] = winevents.failed_logins(24); d['rdp'] = winevents.rdp_logins(24)
            return d
        def done(d):
            if isinstance(d, Exception):
                self.ids_state.setText('Could not check: %s' % d); return
            fill(self.ports_table, d['ports'], [self.c['warn'] if 'other' in r[2] else None for r in d['ports']])
            ok, txt = winevents.plain_lockout(d['lock']); self.lock_lbl.setText('Password-guessing lock: ' + txt)
            lg = d['logins']
            if lg is None:
                self.ids_state.setText('Windows only lets administrators read failed sign-ins. ' + ('' if self.shot else 'Reopen CyberShield and answer Yes to the Windows prompt.'))
                self.ids_rows = []; return
            self.ids_rows = lg['by_ip']
            fill(self.ids_table, [(e['ip'], e['tries'], e['users'], e['types'], e['first'], e['last'], e['verdict']) for e in lg['by_ip']],
                 [self.c['bad'] if e['tries'] >= 10 else (self.c['warn'] if e['tries'] >= 3 else None) for e in lg['by_ip']])
            att = [e for e in lg['by_ip'] if e['tries'] >= 10]
            self.ids_state.setText(('<b style="color:%s">\u26a0 %d address(es) are guessing passwords.</b> ' % (self.c['bad'], len(att)) if att else
                                    '<b style="color:%s">\u2714 No password-guessing attacks in the last 24 hours.</b> ' % self.c['accent']) +
                                   '%d wrong password(s) typed on this computer. %s' % (lg['local'], ('%d Remote Desktop sign-in(s) today.' % d['rdp']) if d['rdp'] else ''))
        self.bg(work, done)

    def ids_block(self):
        rows = sorted({i.row() for i in self.ids_table.selectedItems()})
        if rows:
            self.fw_change('block_ip', self.ids_rows[rows[0]]['ip'])

    def auto_block(self):
        """Every 5 minutes while open (admin): local rule (10+ wrong passwords in an hour = blocked), plus Threat Memory:
        failed sign-ins and Defender detections go into threatmem; an address that is a signed, verified CyberShield Shared
        Threat Memory threat and tried 3+ times here is blocked (cross-machine block) when automatic blocking is on."""
        if not H.is_admin():
            return
        auto = bool(self.s.get('auto_block', True))
        if not hasattr(self, 'tm_seen'):
            self.tm_seen = set(); self.tm_login_seen = {}
        def work():
            lg = winevents.failed_logins(1); done = winfw.blocked_ips(); new = []; cross = []
            if auto:
                for e in lg['by_ip']:
                    if e['tries'] >= 10 and e['ip'] not in done:
                        winfw.change('block_ip', e['ip']); new.append(e['ip'])
            # only attempts not fed to the memory yet (the 1-hour window is read again every 5 minutes)
            fresh = []
            for e in lg['by_ip']:
                n = int(e['tries']) - self.tm_login_seen.get(e['ip'], 0)
                self.tm_login_seen[e['ip']] = max(int(e['tries']), self.tm_login_seen.get(e['ip'], 0))
                if n > 0:
                    fresh.append(dict(e, tries=n, total_tries=int(e['tries'])))
            _tr, cross = wintm.failed_logins(fresh, block=lambda ip: winfw.change('block_ip', ip), already=set(done) | set(new), can_block=auto)
            try:
                wintm.defender_detections(defender.recent_threats(1), seen=self.tm_seen)
            except Exception:
                pass
            return new, cross
        def fin(res):
            if not isinstance(res, tuple):
                return
            new, cross = res
            for ip in new:
                rt_log('Blocked %s (10+ wrong passwords in an hour)' % ip)
            for ip in cross:
                rt_log('Blocked %s: Shared Threat Memory says your other machines already saw it attacking (see Threat Memory)' % ip)
            if new or cross:
                self.say('Blocked %d attacker address(es).' % (len(new) + len(cross))); self.ids_load()
        self.bg(work, fin)

    def lock_on(self):
        if self.need_admin():
            self.bg(lambda: winevents.set_lockout(10, 15), lambda r: (self.err('Lock', r) if isinstance(r, Exception) else self.say('Password-guessing lock is on.'), self.ids_load()))

    # ---------- Rootkit / startup check ----------
    def w_rootkit(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box('Rootkits and other hidden malware make sure they start every time Windows does. This check lists <b>everything that starts by itself</b> '
                        '(startup programs, scheduled tasks, services, sign-in hooks), checks each file\'s digital signature and gives it a risk level. '
                        'For anything High, run a <b>Defender Offline scan</b>: the computer restarts and Defender scans before Windows (and any rootkit) loads.'))
        self.rk_state = label('Not checked yet this session.', rich=True); v.addWidget(self.rk_state)
        v.addLayout(hrow(button('Run the startup and rootkit check', self.rk_start), button('Defender Offline scan (restarts the computer)...', self.rk_offline)))
        self.rk_table = table(['Risk level', 'Where', 'Name', 'What it means', 'What to do', 'File / command'])
        v.addWidget(sec('rootkit.findings', self.rk_table, 360, 'Findings'))
        self.add_tab(w, 'Rootkit')

    def rk_start(self):
        self.rk_state.setText('Checking everything that starts by itself (about a minute)...')
        def done(rows):
            if isinstance(rows, Exception):
                self.rk_state.setText('Could not finish: %s' % rows); return
            self.rk_show('startup check', rows)
            self.bg(lambda: wintm.autoruns(rows), lambda _r: None)     # Threat Memory (local only unless CyberShield Shared Threat Memory is on)
        self.bg(autoruns.check, done)

    def rk_show(self, tool, rows):
        fill(self.rk_table, [(r['level'], r['where'], r['name'], r['what'], r['todo'], r['path'] or r['cmd']) for r in rows],
             [G.risk_colors(self.c).get(r['level']) for r in rows])
        cnt = {lvl: sum(1 for r in rows if r['level'] == lvl) for lvl in (risk.HIGH, risk.MEDIUM, risk.LOW, risk.SAFE)}
        col = self.c['bad'] if cnt[risk.HIGH] else (self.c['warn'] if cnt[risk.MEDIUM] else self.c['accent'])
        self.rk_state.setText('<b style="color:%s">%s %d high, %d medium, %d low, %d safe</b> (%s, %d items). %s' % (
            col, '\u26a0' if cnt[risk.HIGH] or cnt[risk.MEDIUM] else '\u2714', cnt[risk.HIGH], cnt[risk.MEDIUM], cnt[risk.LOW], cnt[risk.SAFE], tool, len(rows),
            '' if H.is_admin() else 'Some entries (Defender exclusions, other users\' tasks) are only visible with admin rights.'))

    def rk_offline(self):
        if not self.need_admin():
            return
        if QMessageBox.warning(self, 'Defender Offline scan', 'Save your work first.\n\nWindows will RESTART in about a minute and Defender scans for about 15 minutes '
                               'before Windows starts. Continue?', QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self.bg(defender.offline_scan, lambda r: self.err('Defender Offline scan', r) if isinstance(r, Exception) else self.say('Restarting for the Defender Offline scan...'))

    # ---------- VPN (shared tab, WireGuard underneath) ----------
    def w_vpn(self):
        self.build_vpn()
        self.sp_apps.parentWidget().hide() if isinstance(self.sp_apps.parentWidget(), G.VerticalSection) else self.sp_apps.hide()
        self.sp_apps_lbl.setText('On Windows, WireGuard cannot choose apps, so "skip the VPN" works by website or address. '
                                 'The Grok Bot box skips Grok\'s own addresses. Skipping anything turns WireGuard\'s kill switch off for that connection.')
        self.sp_ref_btn.hide(); self.vpn_off_btn.setText('Disconnect VPN')
        self.sp_grok.setText('Grok Bot\'s addresses (grok.com, x.ai) skip the VPN')
        self.keep_lan = QCheckBox('Keep my home network reachable (printers, other computers). Turns the kill switch off.')
        self.keep_lan.setChecked(bool(self.s.get('vpn_keep_lan'))); self.keep_lan.toggled.connect(lambda on: self.set_opt('vpn_keep_lan', on))
        self.sp_apps_lbl.parentWidget().layout().insertWidget(self.sp_apps_lbl.parentWidget().layout().indexOf(self.sp_apps_lbl) + 1, self.keep_lan)

    # ---------- Real-time ----------
    def w_realtime(self):
        w = QWidget(); v = QVBoxLayout(w)
        g = QGroupBox('Real-time protection'); gv = QVBoxLayout(g)
        gv.addWidget(label('Microsoft Defender checks every file the moment it is opened or downloaded, even when CyberShield is closed. '
                           'Its state is on the Status tab. While CyberShield is open it also re-checks each new file in your Downloads and logs it here.'))
        self.rt_on = QCheckBox('Re-check new files in my Downloads folder (while CyberShield is open)'); self.rt_on.setChecked(bool(self.s.get('watch_downloads', True)))
        self.rt_on.toggled.connect(lambda on: (self.set_opt('watch_downloads', on), self.setup_dl_watch())); gv.addWidget(self.rt_on)
        self.rt_log = QPlainTextEdit(); self.rt_log.setReadOnly(True); self.rt_log.setMaximumBlockCount(400); gv.addWidget(sec('realtime.log', self.rt_log, 220, 'Real-time log'))
        v.addWidget(g)
        g = QGroupBox('Check a link'); gv = QVBoxLayout(g)
        gv.addWidget(label('Paste a link to check it before you open it. (Link Guard, which checks links from other apps automatically, is Linux-only: '
                           'Windows does not let programs put themselves in front of your browser.)'))
        row = QHBoxLayout(); self.lc_in = QLineEdit(); self.lc_in.setPlaceholderText('https://...'); row.addWidget(self.lc_in)
        row.addWidget(button('Check link', self.lc_check)); self.lc_in.returnPressed.connect(self.lc_check); gv.addLayout(row)
        self.lc_out = label('', rich=True); gv.addWidget(self.lc_out)
        v.addWidget(g)
        self.add_tab(w, 'Real-time')

    def setup_dl_watch(self):
        if not hasattr(self, 'dl_rt'):
            self.dl_rt = QFileSystemWatcher(self); self.dl_rt.directoryChanged.connect(self.dl_changed); self.dl_seen = set()
        d = downloads_dir()
        if self.s.get('watch_downloads', True) and os.path.isdir(d):
            self.dl_seen = set(os.listdir(d))
            if d not in self.dl_rt.directories():
                self.dl_rt.addPath(d)
        elif d in self.dl_rt.directories():
            self.dl_rt.removePath(d)

    def dl_changed(self, d):
        QTimer.singleShot(4000, lambda: self.dl_scan_new(d))

    def dl_scan_new(self, d):
        try:
            names = set(os.listdir(d))
        except OSError:
            return
        new = [n for n in names - self.dl_seen if not n.lower().endswith(('.crdownload', '.part', '.tmp', '.partial'))]
        self.dl_seen = names
        for n in new:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                def work(p=p):
                    digest = wintm.file_sha256(p)
                    r = H.run(defender.scan_args('path', p), timeout=600)
                    cnt_hits = defender.parse_scan(r.out)
                    if cnt_hits[0]:
                        wintm.download(p, digest, cnt_hits[1] or [(p, 'malware')])
                    return cnt_hits, r.rc
                def fin(res, n=n):
                    if isinstance(res, Exception):
                        rt_log('could not check %s: %s' % (n, res)); return
                    (cnt, hits), rc = res
                    rt_log(('THREAT in %s: %s (Defender removed or quarantined it)' % (n, ', '.join(t for _, t in hits) or 'see Defender')) if cnt else 'clean: %s' % n)
                    if cnt:
                        self.say('Threat found in a download: %s' % n)
                rt_log('checking new download %s' % n); self.bg(work, fin)

    # ---------- Settings ----------
    def w_settings(self):
        w = QWidget(); f = QFormLayout(w)
        th = QComboBox(); self._theme_combo = th; th.addItems(['auto', 'light', 'dark', 'high'])
        cur_th = self.s.get('theme', 'auto')
        th.setCurrentText('auto' if cur_th not in ('light', 'dark', 'high') else cur_th)
        th.currentTextChanged.connect(lambda t: (self.set_opt('theme', t), self._apply_theme()))
        f.addRow('Theme (auto = follow Windows)', th)
        f.addRow('App folder', label(data_dir()))
        f.addRow('This computer', label('Windows %s, %s' % (sys.getwindowsversion().build if hasattr(sys, 'getwindowsversion') else '?', H.arch())))
        f.addRow('Admin rights', label('yes (one prompt at launch)' if H.is_admin() else 'no: admin features are off this session'))
        f.addRow(label('Background protection: on Windows, Microsoft Defender protects in real time even when CyberShield is closed, so CyberShield does not '
                       'run in the background. Its extra checks (automatic blocking, Downloads re-check) run while the window is open.'))
        f.addRow(self.tm_settings_box())
        self.add_tab(w, 'Settings')

    # ---------- Check a link (+ Shared Threat Memory) ----------
    def lc_check(self):
        u = self.lc_in.text().strip()
        if not u:
            return
        r = linkcheck.check(u)
        self.show_link(r)
        def work():
            tr = wintm.link(r)
            if tr and tr.get('community_verified'):
                return dict(r, level='bad', reasons=list(r['reasons']) + ['CyberShield Shared Threat Memory: this site is a verified community threat (signed).'])
            if tr and tr.get('action') == threatmem.BLOCK and tr.get('hits'):
                return dict(r, level='bad', reasons=list(r['reasons']) + ['Threat memory: this site was already reported as an attacker on this computer.'])
            if tr and tr.get('action') == threatmem.WARN and tr.get('hits') and r['level'] == 'ok':
                return dict(r, level='caution', reasons=list(r['reasons']) + ['Shared threat memory: this site showed up in earlier risk signals (risk %.2f).' % tr['risk']])
            return None
        self.bg(work, lambda r2: self.show_link(r2) if isinstance(r2, dict) else None)

    def show_link(self, r):
        lvl = r['level'] if r['level'] in ('ok', 'caution', 'bad') else 'caution'
        col = {'ok': self.c['accent'], 'caution': self.c['warn'], 'bad': self.c['bad']}[lvl]
        head = {'ok': '\u2714 No warning signs', 'caution': '\u26a0 Be careful', 'bad': '\u26a0 Looks dangerous: don\'t open it'}[lvl]
        self.lc_out.setText('<b style="color:%s">%s</b> (%s)<ul>%s</ul>' % (col, head, html.escape(r['host'] or '?'),
                                                                         ''.join('<li>%s</li>' % html.escape(x) for x in r['reasons'])))


def run():
    global UNSAFE_FOLDER
    safe, why = H.app_dir_safe()
    if not safe:
        UNSAFE_FOLDER = why     # never ask for admin rights for files ordinary programs can change (warned in the window)
    elif not H.is_admin() and not os.environ.get('CYBERSHIELD_NO_ELEVATE'):
        if H.relaunch_elevated([]):
            return 0            # the elevated copy takes over; one UAC prompt per session
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME); app.setDesktopFileName(APP_ID)
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception:
        pass
    s = S.load(); app.setStyleSheet(qss(G.resolve_colors(s.get('theme'))))
    w = WinWindow()
    return app.exec()


def screenshots(outdir, scan_path=None, timeout=300):
    os.makedirs(outdir, exist_ok=True)
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(qss(COLORS['normal']))
    w = WinWindow(screenshot_mode=True); w.resize(1120, 760); w.show()
    t0 = time.time()
    def pump(sec_):
        end = time.time() + sec_
        while time.time() < end:
            app.processEvents(); time.sleep(0.05)
    def shot(i, name):
        w.tabs.setCurrentIndex(i); pump(0.8); w.grab().save(os.path.join(outdir, name))
    pump(8)
    names = [w.tabs.tabText(i) for i in range(w.tabs.count())]
    if scan_path:
        w.tabs.setCurrentWidget(w.scan_tab); w.w_scan_start('path', scan_path); pump(1)
        while w.scan_job and w.scan_job.running() and time.time() - t0 < timeout:
            pump(0.5)
        pump(4)
    w.rk_start(); pump(1)
    end = time.time() + 150
    while time.time() < end and 'Checking' in w.rk_state.text():
        pump(1)
    w.vpn_checkup(); pump(15)
    for i, n in enumerate(names):
        shot(i, 'cybershield-win-%s.png' % n.lower().replace(' ', '-'))
    res = {'tabs': names, 'status': w.st_head.text(), 'scan': w.scan_state.text(), 'found': w.scan_found.rowCount(), 'rk': w.rk_state.text(),
           'ids': w.ids_state.text(), 'fw_rules': w.fw_table.rowCount(), 'ports': w.ports_table.rowCount(),
           'vpn_check': [(w.vpn_check.item(r, 0).text(), w.vpn_check.item(r, 1).text()) for r in range(w.vpn_check.rowCount())]}
    w.quitting = True; w.close()
    return res
