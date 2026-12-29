"""CyberShield 1.4.1 tests: AppArmor freshclam.conf rule, fail2ban start verification, Light/Dark theme and first-run-only About."""
import os, shutil, stat, sys, tempfile, unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)
from cybershield import roothelper as H   # noqa: E402


class AppArmorRule(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='.tmp-test-', dir=ROOT)
        self.prof_dir = os.path.join(self.d, 'etc/apparmor.d'); os.makedirs(self.prof_dir)
        self.profile = os.path.join(self.prof_dir, 'usr.bin.freshclam')
        with open(self.profile, 'w') as f:
            f.write('profile freshclam /usr/bin/freshclam {\n  /etc/clamav/freshclam.conf r,\n  #include if exists <local/usr.bin.freshclam>\n}\n')
        self.local_dir = os.path.join(self.prof_dir, 'local')
        self.local = os.path.join(self.local_dir, 'usr.bin.freshclam')
        self.p = [mock.patch.object(H, 'AA_PROFILE', self.profile), mock.patch.object(H, 'AA_LOCAL_DIR', self.local_dir),
                  mock.patch.object(H, 'AA_LOCAL', self.local), mock.patch.object(H, 'which', lambda n: '/sbin/apparmor_parser' if n == 'apparmor_parser' else ''),
                  mock.patch.object(H, '_apparmor_enabled', lambda: True)]
        self.calls = []
        self.p.append(mock.patch.object(H, 'run', lambda argv, *a, **k: (self.calls.append(argv), (0, '', ''))[1]))
        for x in self.p: x.start()

    def tearDown(self):
        for x in self.p: x.stop()
        shutil.rmtree(self.d, ignore_errors=True)

    def test_adds_rule_creates_dir_and_reloads(self):
        note = H.ensure_freshclam_apparmor()
        self.assertIn(H.AA_RULE, open(self.local).read())
        self.assertEqual(stat.S_IMODE(os.stat(self.local).st_mode), 0o644)
        self.assertEqual(self.calls, [['/sbin/apparmor_parser', '-r', self.profile]])
        self.assertIn('AppArmor', note)

    def test_idempotent_no_duplicate_lines_no_reload_when_unchanged(self):
        H.ensure_freshclam_apparmor(); self.calls.clear()
        H.ensure_freshclam_apparmor(); H.ensure_freshclam_apparmor()
        self.assertEqual(open(self.local).read().count(H.AA_RULE), 1)
        self.assertEqual(self.calls, [])

    def test_keeps_existing_local_content(self):
        os.makedirs(self.local_dir)
        open(self.local, 'w').write('# admin rule\n/srv/x r,')
        H.ensure_freshclam_apparmor()
        txt = open(self.local).read()
        self.assertIn('# admin rule\n/srv/x r,\n', txt); self.assertEqual(txt.count(H.AA_RULE), 1)

    def test_existing_rule_with_other_spacing_is_not_duplicated(self):
        os.makedirs(self.local_dir)
        open(self.local, 'w').write('/etc/cybershield/freshclam.conf   r,\n')
        H.ensure_freshclam_apparmor()
        self.assertEqual(open(self.local).read(), '/etc/cybershield/freshclam.conf   r,\n')

    def test_symlinked_local_file_is_refused(self):
        os.makedirs(self.local_dir)
        target = os.path.join(self.d, 'victim'); open(target, 'w').write('keep\n')
        os.symlink(target, self.local)
        with self.assertRaises(H.Fail):
            H.ensure_freshclam_apparmor()
        self.assertEqual(open(target).read(), 'keep\n')

    def test_symlinked_local_dir_is_refused(self):
        other = os.path.join(self.d, 'other'); os.makedirs(other)
        os.symlink(other, self.local_dir)
        with self.assertRaises(H.Fail):
            H.ensure_freshclam_apparmor()
        self.assertEqual(os.listdir(other), [])

    def test_no_profile_means_nothing_done(self):
        os.remove(self.profile)
        self.assertEqual(H.ensure_freshclam_apparmor(), '')
        self.assertFalse(os.path.exists(self.local_dir))

    def test_profile_without_local_include_is_left_alone(self):
        open(self.profile, 'w').write('profile freshclam /usr/bin/freshclam {\n}\n')
        H.ensure_freshclam_apparmor()
        self.assertFalse(os.path.exists(self.local))

    def test_freshclam_action_applies_rule_first(self):
        src = open(os.path.join(ROOT, 'cybershield', 'roothelper.py')).read()
        body = src[src.index('def a_freshclam'):src.index('def a_install')]
        self.assertLess(body.index('ensure_freshclam_apparmor('), body.index("run(['freshclam'"))


class Fail2banStart(unittest.TestCase):
    def run_setup(self, alive_seq, restart_rc=0, journal=''):
        d = tempfile.mkdtemp(); f2b = os.path.join(d, 'cybershield.local')
        seq = list(alive_seq)
        def fake_run(argv, *a, **k):
            if argv[:2] == ['systemctl', 'restart']:
                return restart_rc, '', 'Job failed' if restart_rc else ''
            if argv[:1] == ['journalctl']:
                return 0, journal, ''
            if argv[:2] == ['systemctl', 'is-active']:
                return 0, 'failed\n', ''
            return 0, '', ''
        with mock.patch.object(H, 'F2B_FILE', f2b), mock.patch.object(H, 'run', fake_run), \
             mock.patch.object(H, 'fail2ban_alive', lambda: seq.pop(0) if len(seq) > 1 else seq[0]), \
             mock.patch.object(H, 'write', lambda p, t, m=0o644: open(p, 'w').write(t)), \
             mock.patch.object(H.time, 'sleep', lambda s: None), \
             mock.patch.object(H.os.path, 'exists', lambda p: True):
            return H.setup_fail2ban(None)

    def test_reports_on_only_when_running(self):
        self.assertIn('fail2ban is on', self.run_setup([False, True]))

    def test_failure_is_reported_not_claimed_on(self):
        with self.assertRaises(H.Fail) as c:
            self.run_setup([False], restart_rc=1, journal='ModuleNotFoundError: No module named asyncore')
        msg = str(c.exception)
        self.assertIn('did not start', msg); self.assertNotIn('fail2ban is on', msg); self.assertIn('asyncore', msg)

    def test_alive_needs_active_socket_and_ping(self):
        def mk(active, sock, ping):
            def r(argv, *a, **k):
                if argv[:2] == ['systemctl', 'is-active']: return 0, active + '\n', ''
                if argv[:2] == ['fail2ban-client', 'ping']: return ping, '', ''
                return 0, '', ''
            return r
        for active, sock, ping, want in [('active', True, 0, True), ('failed', True, 0, False), ('active', False, 0, False), ('active', True, 255, False)]:
            with mock.patch.object(H, 'run', mk(active, sock, ping)), mock.patch.object(H.os.path, 'exists', lambda p, s=sock: s):
                self.assertEqual(H.fail2ban_alive(), want, (active, sock, ping))

    def test_status_tab_uses_real_service_state(self):
        src = open(os.path.join(ROOT, 'cybershield', 'gui.py')).read()
        self.assertIn("'systemctl', 'is-active', 'fail2ban'", src)


@unittest.skipUnless(os.environ.get('QT_QPA_PLATFORM') == 'offscreen' or True, '')
class ThemeAndFirstRun(unittest.TestCase):
    def test_theme_resolution(self):
        os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
        try:
            from PyQt6.QtWidgets import QApplication
            from cybershield import gui as G
        except Exception as e:
            self.skipTest('PyQt6 not available: %s' % e)
        app = QApplication.instance() or QApplication([])
        self.assertIs(G.resolve_colors('light'), G.COLORS['light'])
        self.assertIs(G.resolve_colors('dark'), G.COLORS['dark'])
        self.assertIs(G.resolve_colors('normal'), G.COLORS[G.detect_system_theme()])
        self.assertIn(G.detect_system_theme(), ('light', 'dark'))

    def test_first_run_about_once(self):
        try:
            from cybershield import gui as G
        except Exception as e:
            self.skipTest('PyQt6 not available: %s' % e)
        d = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {'CYBERSHIELD_DATA': d}):
            self.assertTrue(G._first_run_about())
            self.assertFalse(G._first_run_about())
            self.assertFalse(G._first_run_about())

    def test_version(self):
        from cybershield import VERSION
        self.assertEqual(VERSION, '1.4.1')


if __name__ == '__main__':
    unittest.main()
