"""CyberShield security regression tests (no network, no root, no Windows needed):
    python3 -m unittest tests/test_security.py
Covers the 1.2.0 audit fixes (Windows elevation/installer/import-path hardening, the fixed root-owned Linux helper,
command/argument injection, path traversal, symlink and temp-file races, secret hygiene) and the 1.4.0 audit of
CyberShield Shared Threat Memory (signed community feed, Linux and Windows)."""
import ast, base64, contextlib, hashlib, io, json, os, re, shutil, socket, stat, subprocess, sys, tempfile, time, types, unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'packaging', 'windows'))
os.environ.setdefault('CYBERSHIELD_DATA', tempfile.mkdtemp(prefix='cs-sec-data-'))

from cybershield import host, root, roothelper as RH, quarantine, clamav, linkguard, threatfeed, threatmem, paths, autostart, vpn, settings  # noqa: E402
from cybershield.win import winhost as H, winfw, defender, wgvpn, wintm  # noqa: E402
import build_win as B  # noqa: E402


def src(rel):
    with open(os.path.join(ROOT, rel), encoding='utf-8') as f:
        return f.read()


def have_unshare():
    try:
        return subprocess.run(['unshare', '-r', 'true'], capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


# =====================================================================================================================
# 1. Windows: installer, elevation refusal, isolated imports
# =====================================================================================================================
class WindowsInstallerTests(unittest.TestCase):
    def test_nsis_is_admin_and_program_files(self):
        n = B.NSI
        self.assertIn('RequestExecutionLevel admin', n)
        self.assertNotIn('RequestExecutionLevel user', n)
        self.assertIn('InstallDir "$PROGRAMFILES64\\CyberShield"', n)
        self.assertNotIn('InstallDir "$LOCALAPPDATA', n)
        self.assertIn('SetRegView 64', n)
        self.assertIn('SetShellVarContext all', n)
        self.assertIn('RunningX64', n)                                 # 32-bit NSIS on x64 and ARM64 Windows -> real Program Files
        self.assertIn('UserInfo::GetAccountType', n)

    def test_nsis_uses_hklm_and_removes_old_per_user_install(self):
        n = B.NSI
        self.assertNotRegex(n, r'WriteReg\w+ HKCU')
        self.assertIn('WriteRegStr HKLM', n)
        self.assertIn('DeleteRegKey HKCU', n)                          # stale per-user uninstall key
        self.assertIn('RMDir /r "$LOCALAPPDATA\\Programs\\CyberShield"', n)   # stale per-user files
        self.assertIn('!insertmacro CheckInstDir', n)                  # RMDir /r only on a folder named CyberShield
        self.assertIn('$SYSDIR\\taskkill.exe', n)                     # no bare tool names

    @unittest.skipUnless(shutil.which('makensis'), 'makensis not installed')
    def test_nsis_script_compiles(self):
        d = tempfile.mkdtemp(); stage = os.path.join(d, 'stage'); os.makedirs(os.path.join(stage, 'assets'))
        open(os.path.join(stage, 'CyberShield.exe'), 'wb').write(b'MZ')
        try:
            from PIL import Image
        except ImportError:
            self.skipTest('Pillow not installed')
        ico = os.path.join(d, 'icon.ico')
        Image.open(os.path.join(ROOT, 'assets', 'icon.png')).convert('RGBA').save(ico, sizes=[(32, 32)])
        lic = os.path.join(d, 'LICENSE.txt'); open(lic, 'w').write('GPL')
        nsi = os.path.join(d, 't.nsi')
        open(nsi, 'w').write(B.NSI % {'v': '1.2.0', 'out': os.path.join(d, 'setup.exe'), 'arch': 'X64', 'ico': ico, 'lic': lic, 'stage': stage})
        r = subprocess.run(['makensis', '-V2', '-INPUTCHARSET', 'UTF8', nsi], capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stdout[-800:] + r.stderr[-800:])
        self.assertTrue(os.path.getsize(os.path.join(d, 'setup.exe')) > 10000)

    def test_pth_file_keeps_python_isolated(self):
        lines = B.pth_text('python313.zip').splitlines()
        self.assertEqual(lines[0], 'python313.zip')
        for l in lines:
            self.assertFalse(re.match(r'^([A-Za-z]:|\\\\|/)', l), 'absolute path in ._pth: %r' % l)
            self.assertNotIn('..', l)
        self.assertEqual(set(lines), {'python313.zip', '.', 'Lib\\site-packages', 'app', 'import site'})

    def test_launch_hook_drops_foreign_import_paths(self):
        ast.parse(B.LAUNCH)
        self.assertIn('sys.path[:] = [p for p in sys.path if', B.LAUNCH)

    def test_portable_install_script_needs_admin_and_program_files(self):
        ps = B.INSTALL_PS1
        self.assertIn('-Verb RunAs', ps)
        self.assertIn("GetFolderPath('ProgramFiles')", ps)
        self.assertNotRegex(ps, r"\$dst = Join-Path \$env:LOCALAPPDATA")
        self.assertIn('Remove-Item -LiteralPath $old', ps)
        self.assertIn("Program Files", B.README)

    def test_windows_build_never_ships_linux_root_helper(self):
        s = src('packaging/windows/build_win.py')
        self.assertIn("'roothelper.py'", s); self.assertIn("'*.policy'", s)


class WindowsElevationTests(unittest.TestCase):
    PF = [{'Path': 'C:\\Program Files\\CyberShield', 'Owner': 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S': s, 'R': r, 'T': 'Allow'}
          for s, r in (('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'FullControl'), ('S-1-5-18', 'FullControl'),
                       ('S-1-5-32-544', 'FullControl'), ('S-1-3-0', '268435456'), ('S-1-5-32-545', 'ReadAndExecute, Synchronize'),
                       ('S-1-5-32-545', '-1610612736'), ('S-1-15-2-1', 'ReadAndExecute, Synchronize'))]

    def test_program_files_acl_is_safe(self):
        self.assertEqual(H.acl_unsafe(self.PF), [])

    def test_user_writable_acls_are_refused(self):
        for sid, rights in (('S-1-5-32-545', 'Modify, Synchronize'), ('S-1-5-11', 'Write'), ('S-1-1-0', 'FullControl'),
                            ('S-1-5-21-1-2-3-1001', 'FullControl'), ('S-1-5-4', 'AppendData'), ('S-1-5-32-545', '1073741824')):
            rows = self.PF + [{'Path': 'C:\\x', 'Owner': 'S-1-5-32-544', 'S': sid, 'R': rights, 'T': 'Allow'}]
            self.assertTrue(H.acl_unsafe(rows), (sid, rights))
        self.assertEqual(H.acl_unsafe(self.PF + [{'Path': 'C:\\x', 'Owner': 'S-1-5-32-544', 'S': 'S-1-1-0', 'R': 'FullControl', 'T': 'Deny'}]), [])

    def test_non_admin_owner_is_refused(self):
        self.assertTrue(H.acl_unsafe([{'Path': 'C:\\Users\\me\\Downloads\\CyberShield', 'Owner': 'S-1-5-21-1-2-3-1001', 'S': 'S-1-5-18', 'R': 'FullControl', 'T': 'Allow'}]))

    def test_program_files_location_check(self):
        with mock.patch.dict(os.environ, {'ProgramW6432': '/pf', 'ProgramFiles': '/pf', 'ProgramFiles(x86)': '/pf86'}):
            self.assertTrue(H.in_program_files('/pf/CyberShield'))
            self.assertFalse(H.in_program_files('/pf2/CyberShield'))            # prefix trick
            self.assertFalse(H.in_program_files('/home/me/Downloads/CyberShield'))

    def test_relaunch_refuses_when_folder_unsafe(self):
        calls = []
        fake = types.SimpleNamespace(windll=types.SimpleNamespace(shell32=types.SimpleNamespace(ShellExecuteW=lambda *a: calls.append(a) or 42)))
        with mock.patch.object(H, 'ctypes', fake), mock.patch.object(H, 'app_dir_safe', return_value=(False, 'Downloads')):
            self.assertFalse(H.relaunch_elevated([]))
        self.assertEqual(calls, [])
        with mock.patch.object(H, 'ctypes', fake), mock.patch.object(H, 'app_dir_safe', return_value=(True, '')):
            self.assertTrue(H.relaunch_elevated([]))
        self.assertEqual(calls[0][1], 'runas')

    def test_app_dir_safe_is_false_off_windows_and_outside_program_files(self):
        self.assertFalse(H.app_dir_safe()[0])
        with mock.patch.object(H.sys, 'platform', 'win32'), mock.patch.dict(os.environ, {'ProgramW6432': '/pf', 'ProgramFiles': '/pf'}):
            ok, why = H.app_dir_safe('/home/me/Downloads/CyberShield')
        self.assertFalse(ok); self.assertIn('Downloads', why)

    def test_wingui_checks_folder_before_elevating(self):
        s = src('cybershield/wingui.py')
        run = s[s.index('def run():'):s.index('def screenshots(')]
        self.assertLess(run.index('app_dir_safe()'), run.index('relaunch_elevated('))
        self.assertIn('UNSAFE_FOLDER = why', run)

    def test_windows_tools_always_run_from_system32(self):
        seen = []
        def fake_run(argv, **kw):
            seen.append(argv); return types.SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
        with mock.patch.object(H.subprocess, 'run', fake_run):
            H.run(['net', 'accounts']); H.run(['icacls.exe', 'x'])
        self.assertTrue(seen[0][0].endswith(os.path.join('System32', 'net.exe')))
        self.assertTrue(seen[1][0].endswith(os.path.join('System32', 'icacls.exe')))
        d = tempfile.mkdtemp(); open(os.path.join(d, 'curl.exe'), 'w').close()
        with mock.patch.dict(os.environ, {'PATH': d}):
            self.assertFalse(H.which('curl.exe').startswith(d))          # never the user's PATH

    def test_powershell_module_path_is_pinned(self):
        self.assertIn('$env:PSModulePath =', H.PS_PRE)
        self.assertIn('[Environment]::SystemDirectory', H.PS_PRE)
        got = {}
        def fake_run(argv, timeout=0, input=None, env=None):
            got.update(env or {}); return H.Result(0, '[]', '')
        with mock.patch.object(H, 'run', fake_run):
            H.ps('Get-Date')
        self.assertTrue(got['PSModulePath'].endswith(os.path.join('WindowsPowerShell', 'v1.0', 'Modules')))
        self.assertNotIn('Documents', got['PSModulePath'])

    def test_secure_admin_dir_refuses_junctions(self):
        d = tempfile.mkdtemp()
        with mock.patch.object(H, 'program_data', return_value=d), mock.patch.object(H, 'is_reparse', side_effect=lambda p: p.endswith('VeteranPrepper')):
            with self.assertRaises(RuntimeError):
                H.secure_admin_dir(os.path.join(d, 'VeteranPrepper', 'CyberShield', 'vpn'))

    def test_secure_admin_dir_resets_owner_and_acl_every_time(self):
        d = tempfile.mkdtemp(); calls = []
        with mock.patch.object(H, 'program_data', return_value=d), mock.patch.object(H.sys, 'platform', 'win32'), \
                mock.patch.object(H, 'run', lambda argv, **kw: calls.append(argv) or H.Result(0, '', '')):
            p = os.path.join(d, 'VeteranPrepper', 'CyberShield', 'vpn'); os.makedirs(p)      # pre-created (e.g. by malware)
            H.secure_admin_dir(p)
        self.assertIn('/setowner', calls[0]); self.assertIn('*S-1-5-32-544', calls[0])
        self.assertIn('/inheritance:r', calls[1]); self.assertIn('*S-1-5-18:(OI)(CI)F', calls[1])

    def test_vpn_key_folder_needs_admin(self):
        wgvpn._CONF_OK.clear()
        with mock.patch.object(H, 'is_admin', return_value=False):
            with self.assertRaises(RuntimeError):
                wgvpn.conf_dir()

    def test_data_dir_junction_is_refused(self):
        base = tempfile.mkdtemp(); real = tempfile.mkdtemp()
        d = os.path.join(base, 'VeteranPrepper', 'CyberShield'); os.makedirs(os.path.dirname(d))
        os.symlink(real, d)
        with self.assertRaises(RuntimeError):
            paths.check_no_links(base, d)
        os.unlink(d); os.makedirs(os.path.join(d, 'logs'))
        paths.check_no_links(base, d)                                  # a normal folder is fine
        os.rmdir(os.path.join(d, 'logs')); os.symlink(real, os.path.join(d, 'logs'))
        with self.assertRaises(RuntimeError):
            paths.check_no_links(base, d)


# =====================================================================================================================
# 2. Linux: fixed, root-owned, verified root helper (no more pkexec python3 -c + stdin exec)
# =====================================================================================================================
def st(kind='regular file', uid=0, mode=0o755):
    return {'kind': kind, 'uid': uid, 'gid': 0, 'mode': mode}


DIRS_OK = {'/usr': st('directory'), '/usr/libexec': st('directory')}


class LinuxRootHelperTests(unittest.TestCase):
    def test_no_code_is_ever_piped_into_a_root_python(self):
        for rel in ('cybershield/root.py', 'cybershield/host.py', 'cybershield/gui.py', 'cybershield/watcher.py'):
            s = src(rel)
            self.assertNotIn('BOOT', s, rel)
            self.assertNotRegex(s, r"exec\(compile\(sys\.stdin", rel)
            self.assertNotRegex(s, r"python3'?,\s*'-u',\s*'-c'", rel)
        self.assertFalse(hasattr(root, 'BOOT'))

    def test_helper_is_started_by_fixed_path_only(self):
        with mock.patch.object(host, 'in_flatpak', return_value=False), mock.patch.object(host, 'is_root', return_value=False):
            self.assertEqual(root.helper_argv(), ['/usr/bin/pkexec', '/usr/libexec/cybershield-root-helper'])
        with mock.patch.object(host, 'in_flatpak', return_value=True), mock.patch.object(host, 'is_root', return_value=False):
            self.assertEqual(root.helper_argv(), ['flatpak-spawn', '--host', '--watch-bus', '/usr/bin/pkexec', '/usr/libexec/cybershield-root-helper'])

    def test_helper_runs_python_in_isolated_mode(self):
        self.assertEqual(src('cybershield/roothelper.py').splitlines()[0], '#!/usr/bin/python3 -I')

    def test_judge_helper(self):
        want = 'a' * 64
        self.assertEqual(root.judge_helper(st(), DIRS_OK, want, want), 'ok')
        self.assertEqual(root.judge_helper(st(mode=0o700), DIRS_OK, want, want), 'ok')
        self.assertEqual(root.judge_helper(None, DIRS_OK, '', want), 'missing')
        self.assertEqual(root.judge_helper(st(), DIRS_OK, 'b' * 64, want), 'outdated')
        for bad in (st('symbolic link'), st(uid=1000), st(mode=0o775), st(mode=0o757), st(mode=0o4755), st(mode=0o644), st('directory')):
            self.assertTrue(root.judge_helper(bad, DIRS_OK, want, want).startswith('unsafe'), bad)
        for d in ({'/usr': st('directory'), '/usr/libexec': st('directory', uid=1000)}, {'/usr': st('directory', mode=0o777), '/usr/libexec': st('directory')},
                  {'/usr': None, '/usr/libexec': st('directory')}, {'/usr': st('directory'), '/usr/libexec': st('symbolic link')}):
            self.assertTrue(root.judge_helper(st(), d, want, want).startswith('unsafe'), d)

    def test_parse_stat(self):
        self.assertEqual(root.parse_stat('regular file|0|0|755\n'), st())
        self.assertIsNone(root.parse_stat('garbage'))

    def test_helper_state_checks_the_real_file_with_fixed_tools(self):
        want = root.bundled_sha256(); seen = []
        def fake_run(argv, **kw):
            seen.append(argv)
            if argv[0] == '/usr/bin/stat':
                return host.Result(0, ('directory' if argv[-1] in ('/usr', '/usr/libexec') else 'regular file') + '|0|0|755', '')
            return host.Result(0, want + '  /usr/libexec/cybershield-root-helper\n', '')
        with mock.patch.object(host, 'run', fake_run):
            self.assertEqual(root.helper_state()[0], 'ok')
        self.assertTrue(all(a[0] in ('/usr/bin/stat', '/usr/bin/sha256sum') and '--' in a for a in seen))

    def test_user_install_is_not_a_trusted_source(self):
        sys_chain = [('/var/lib/flatpak/app/x/roothelper.py', st()), ('/var/lib/flatpak', st('directory')), ('/', st('directory'))]
        self.assertTrue(root.judge_source(sys_chain))
        user_chain = [('/home/me/.local/share/flatpak/app/x/roothelper.py', st(uid=1000, mode=0o644)),
                      ('/home/me/.local/share/flatpak', st('directory', uid=1000)), ('/', st('directory'))]
        self.assertFalse(root.judge_source(user_chain))
        self.assertFalse(root.judge_source([]))

    def test_missing_helper_asks_first_and_warns_for_user_installs(self):
        c = root.RootClient(); states = []
        with mock.patch.object(root, 'helper_state', return_value=('missing', {})), \
                mock.patch.object(root, 'source_trusted', return_value=(False, '/home/me/x')), \
                mock.patch.object(root.subprocess, 'Popen', side_effect=AssertionError('must not start anything')):
            c._start(states.append)
        self.assertEqual(states, ['needs_install'])
        self.assertIn('sudo flatpak install', c.install['note'])
        self.assertFalse(c.install['trusted'])

    def test_unsafe_helper_is_never_started(self):
        c = root.RootClient(); states = []
        with mock.patch.object(root, 'helper_state', return_value=('unsafe: owned by uid 1000', {})), \
                mock.patch.object(root.subprocess, 'Popen', side_effect=AssertionError('must not start anything')):
            c._start(states.append)
        self.assertEqual(states, ['failed']); self.assertIn('uid 1000', c.error)

    def test_install_command_is_fixed_and_verifies_the_root_owned_copy(self):
        with mock.patch.object(host, 'in_flatpak', return_value=False), mock.patch.object(host, 'is_root', return_value=False):
            argv = root.install_argv('/src/roothelper.py', '/src/x.policy', 'f' * 64)
        self.assertEqual(argv[:4], ['/usr/bin/pkexec', '/bin/sh', '-c', root.INSTALL_SH])
        self.assertEqual(argv[5:], ['/src/roothelper.py', '/src/x.policy', root.HELPER_PATH, root.POLICY_PATH, 'f' * 64])
        s = root.INSTALL_SH
        self.assertLess(s.index('sha256sum'), s.index('mv -f -T'))         # hash of the root-owned temp copy before it goes live
        self.assertIn('chown root:root', s); self.assertIn('chmod 0755', s); self.assertNotIn('$(cat', s)

    @unittest.skipUnless(have_unshare(), 'unshare -r not available')
    def test_install_script_really_rejects_a_tampered_helper(self):
        d = tempfile.mkdtemp(); lib = os.path.join(d, 'libexec'); os.makedirs(lib)
        script = root.INSTALL_SH.replace('/usr/libexec', lib)
        good = os.path.join(d, 'h.py'); open(good, 'w').write('#!/usr/bin/python3 -I\nprint(1)\n')
        want = hashlib.sha256(open(good, 'rb').read()).hexdigest(); dst = os.path.join(lib, 'helper'); pol = os.path.join(d, 'none')
        r = subprocess.run(['unshare', '-r', 'sh', '-c', script, 'x', good, pol, dst, os.path.join(d, 'p'), 'e' * 64], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3); self.assertFalse(os.path.exists(dst)); self.assertEqual(os.listdir(lib), [])
        r = subprocess.run(['unshare', '-r', 'sh', '-c', script, 'x', good, pol, dst, os.path.join(d, 'p'), want], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertEqual(stat.S_IMODE(os.stat(dst).st_mode), 0o755)
        self.assertEqual(os.listdir(lib), ['helper'])

    def test_root_commands_need_an_absolute_system_path(self):
        with mock.patch.object(host, 'in_flatpak', return_value=False), mock.patch.object(host, 'is_root', return_value=False):
            for bad in (['ufw', 'enable'], ['./x'], ['/home/me/.local/bin/ufw'], ['/usr/bin/../../tmp/x']):
                with self.assertRaises(ValueError):
                    host.wrap(bad, root=True)
            self.assertEqual(host.wrap(['/usr/libexec/cybershield-root-helper'], root=True)[0], '/usr/bin/pkexec')

    def test_polkit_policy_always_asks(self):
        p = src('cybershield/io.github.venuspcs.cybershield.policy')
        self.assertIn('<allow_active>auth_admin</allow_active>', p); self.assertNotIn('keep', p.split('<defaults>')[1].split('</defaults>')[0])
        self.assertIn('org.freedesktop.policykit.exec.path">/usr/libexec/cybershield-root-helper<', p)

    def test_flatpak_launcher_is_isolated_and_install_docs_say_system_wide(self):
        sh = src('flatpak/cybershield.sh')
        self.assertIn('python3 -I', sh); self.assertNotIn('$PYTHONPATH', sh)
        self.assertIn('sudo flatpak install', src('flatpak/io.github.venuspcs.CyberShield.yml'))
        self.assertIn('sudo flatpak install', src('README.md'))


# =====================================================================================================================
# 3. The root helper itself: atomic writes, symlink/TOCTOU safety, root-only quarantine, argument validation
# =====================================================================================================================
class RootHelperInternalsTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); os.chmod(self.d, 0o755)
        self.q = os.path.join(self.d, 'q')
        self.p = [mock.patch.object(RH, 'QDIR', self.q), mock.patch.object(RH, 'QLEDGER', os.path.join(self.q, 'ledger.json')),
                  mock.patch.object(RH, 'NO_QUARANTINE', RH.NO_QUARANTINE + (self.q,))]
        for p in self.p:
            p.start()
        # tempfile.mkdtemp parents (/tmp) are world-writable; the checks under test start below them
        self.real_secure = RH.secure_dir
        RH.secure_dir = lambda path, mode=0o755: self.real_secure(path, mode) if not path.startswith(self.d) else self._secure(path, mode)

    def _secure(self, path, mode):
        rel = os.path.relpath(path, self.d); cur = self.d
        for part in [x for x in rel.split('/') if x and x != '.']:
            cur = os.path.join(cur, part)
            if not os.path.lexists(cur):
                os.mkdir(cur, mode)
            s = os.lstat(cur)
            if stat.S_ISLNK(s.st_mode) or not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o022:
                raise RH.Fail('unsafe %s' % cur)
        return path

    def tearDown(self):
        RH.secure_dir = self.real_secure
        for p in self.p:
            p.stop()

    def test_move_action_is_gone(self):
        self.assertNotIn('move', RH.ACTIONS)
        for a in ('q_add', 'q_restore', 'q_delete', 'q_list'):
            self.assertIn(a, RH.ACTIONS)

    def test_secure_dir_refuses_symlinks_and_world_writable(self):
        base = tempfile.mkdtemp(dir=os.path.expanduser('~')); os.chmod(base, 0o755)
        try:
            try:
                self.real_secure(os.path.join(base, 'ok', 'x'))
            except RH.Fail:
                self.skipTest('a parent of the home folder is writable by others on this machine')
            real = os.path.join(base, 'real'); os.mkdir(real, 0o755)
            link = os.path.join(base, 'link'); os.symlink(real, link)
            with self.assertRaises(RH.Fail):
                self.real_secure(os.path.join(link, 'x'))
            ww = os.path.join(base, 'ww'); os.mkdir(ww); os.chmod(ww, 0o777)
            with self.assertRaises(RH.Fail):
                self.real_secure(os.path.join(ww, 'x'))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_write_is_atomic_and_never_follows_symlinks(self):
        t = os.path.join(self.d, 'etc', 'conf')
        RH.write(t, 'hello', 0o600)
        self.assertEqual(open(t).read(), 'hello'); self.assertEqual(stat.S_IMODE(os.stat(t).st_mode), 0o600)
        self.assertEqual(os.listdir(os.path.dirname(t)), ['conf'])               # no temp file left behind
        victim = os.path.join(self.d, 'victim'); open(victim, 'w').write('keep')
        ln = os.path.join(self.d, 'etc', 'link'); os.symlink(victim, ln)
        with self.assertRaises(RH.Fail):
            RH.write(ln, 'evil')
        self.assertEqual(open(victim).read(), 'keep')
        self.assertNotIn("+ '.cs-tmp'", src('cybershield/roothelper.py'))

    def test_quarantine_round_trip_uses_only_the_root_ledger(self):
        f = os.path.join(self.d, 'files', 'bad.bin'); os.makedirs(os.path.dirname(f)); open(f, 'wb').write(b'X5O!P%@AP')
        os.chmod(f, 0o4750)
        r = RH.a_q_add({'src': f}, 1)
        self.assertFalse(os.path.exists(f)); self.assertRegex(r['id'], r'^[0-9a-f]{16}$')
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.q, r['id'])).st_mode), 0o400)
        led = RH.a_q_list({}, 1)['items']; self.assertEqual(led[r['id']]['original'], f)
        RH.a_q_restore({'id': r['id'], 'dst': '/etc/cron.d/evil', 'owner': '0:0'}, 2)      # extra args are ignored
        self.assertEqual(open(f, 'rb').read(), b'X5O!P%@AP')
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o750)                # set-user-ID never restored
        self.assertEqual(RH.a_q_list({}, 1)['items'], {})

    def test_restore_never_overwrites_or_follows_a_symlink(self):
        f = os.path.join(self.d, 'files', 'a'); os.makedirs(os.path.dirname(f)); open(f, 'w').write('a')
        r = RH.a_q_add({'src': f}, 1)
        victim = os.path.join(self.d, 'victim'); open(victim, 'w').write('keep'); os.symlink(victim, f)
        with self.assertRaises(RH.Fail):
            RH.a_q_restore({'id': r['id']}, 2)
        with self.assertRaises(RH.Fail):
            RH.a_q_restore({'id': r['id'], 'overwrite': True}, 2)                  # symlink in the way is not a regular file
        self.assertEqual(open(victim).read(), 'keep')

    def test_restore_refuses_a_tampered_quarantine_copy(self):
        f = os.path.join(self.d, 'files', 'b'); os.makedirs(os.path.dirname(f)); open(f, 'w').write('b')
        r = RH.a_q_add({'src': f}, 1)
        qf = os.path.join(self.q, r['id']); os.chmod(qf, 0o600); open(qf, 'w').write('tampered')
        with self.assertRaises(RH.Fail):
            RH.a_q_restore({'id': r['id']}, 2)
        self.assertFalse(os.path.exists(f))

    def test_quarantine_refuses_symlinks_system_paths_and_bad_ids(self):
        tgt = os.path.join(self.d, 't'); open(tgt, 'w').write('t'); ln = os.path.join(self.d, 'ln'); os.symlink(tgt, ln)
        with self.assertRaises(OSError):
            RH.a_q_add({'src': ln}, 1)                                           # O_NOFOLLOW
        sub = os.path.join(self.d, 'realdir'); os.mkdir(sub); open(os.path.join(sub, 'f'), 'w').write('f')
        os.symlink(sub, os.path.join(self.d, 'dirlink'))
        with self.assertRaises(RH.Fail):
            RH.a_q_add({'src': os.path.join(self.d, 'dirlink', 'f')}, 1)          # parent goes through a symlink
        for bad in ('/proc/self/environ', '/sys/kernel/x', '/dev/sda', '/boot/vmlinuz', 'relative', '/etc/x\n/etc/shadow', '/usr/libexec/cybershield-root-helper'):
            with self.assertRaises((RH.Fail, OSError)):
                RH.a_q_add({'src': bad}, 1)
        for bad in ('../../etc/shadow', '0123456789abcdef; rm -rf /', '', 'ABCDEF0123456789'):
            with self.assertRaises(RH.Fail):
                RH.a_q_restore({'id': bad}, 1)
            with self.assertRaises(RH.Fail):
                RH.a_q_delete({'id': bad}, 1)

    def test_v6_state_lives_in_a_root_only_folder(self):
        self.assertFalse(RH.V6_STATE.startswith('/dev/shm'))
        self.assertTrue(RH.V6_STATE.startswith(RH.STATE_DIR + '/'))

    def test_firewall_values_are_validated_and_never_reach_a_shell(self):
        seen = []
        with mock.patch.object(RH, 'which', lambda t: '/usr/sbin/ufw' if t == 'ufw' else ''), \
                mock.patch.object(RH, 'run', lambda argv, *a, **k: seen.append(argv) or (0, '', '')):
            for kind, val in (('block_ip', '1.2.3.4; reboot'), ('block_ip', '$(id)'), ('allow_port', '22 && rm -rf /'), ('allow_port', '-1'), ('unblock_ip', '--force')):
                with self.assertRaises((RH.Fail, ValueError)):
                    RH.a_fw_change({'kind': kind, 'value': val}, 1)
            RH.a_fw_change({'kind': 'block_ip', 'value': '203.0.113.9'}, 1)
            RH.a_f2b_unban({'ip': '198.51.100.7'}, 1)
            with self.assertRaises(ValueError):
                RH.a_f2b_unban({'ip': '1.1.1.1 --all'}, 1)
        self.assertEqual(seen[0], ['ufw', 'insert', '1', 'deny', 'from', '203.0.113.9'])
        self.assertTrue(all(isinstance(a, list) for a in seen))
        self.assertNotIn('shell=True', src('cybershield/roothelper.py'))
        with self.assertRaises(RH.Fail):
            RH.v_iface('wg0; reboot')
        with self.assertRaises(RH.Fail):
            RH.check_table_text('table inet cybershield { }\ninclude "/etc/shadow"')


# =====================================================================================================================
# 4. Command / argument injection and path traversal in the app modules
# =====================================================================================================================
class InjectionAndPathTests(unittest.TestCase):
    def test_clamscan_paths_come_after_end_of_options(self):
        a = clamav.scan_args(['-rf', '--remove=yes', '/home/me/x'])
        i = a.index('--')
        self.assertEqual(a[i + 1:], ['-rf', '--remove=yes', '/home/me/x'])

    def test_fake_detection_lines_outside_the_scan_are_ignored(self):
        out = '/home/me/Downloads/x\n/etc/passwd: Eicar-Test-Signature FOUND\n/home/me/Downloads/y.exe: Win.Trojan FOUND\n'
        hits = [h for h in (clamav.parse_line(l, ['/home/me/Downloads']) for l in out.splitlines()) if h]
        self.assertEqual(hits, [('/home/me/Downloads/y.exe', 'Win.Trojan')])
        self.assertIsNone(clamav.parse_line('/home/me/Downloads2/z: X FOUND', ['/home/me/Downloads']))
        self.assertIsNone(clamav.parse_line('relative/z: X FOUND', ['/']))

    def test_link_guard_only_opens_web_links(self):
        for bad in ('javascript:alert(1)', 'file:///etc/passwd', 'data:text/html,x', '--new-window', 'http://a b', 'https://', 'smb://x/y',
                    'http://x/\n--evil', 'ftp://x'):
            self.assertFalse(linkguard.safe_url(bad), bad)
            with self.assertRaises(RuntimeError):
                linkguard.open_in_browser(bad)
        self.assertTrue(linkguard.safe_url('https://www.veteranprepper.org/p/x.html?a=1'))
        seen = []
        with mock.patch.object(linkguard.S, 'load', return_value={'real_browser': 'firefox.desktop'}), \
                mock.patch.object(linkguard, 'desktop_path', return_value='/usr/share/applications/firefox.desktop'), \
                mock.patch.object(linkguard.host, 'which', return_value='/usr/bin/gio'), \
                mock.patch.object(linkguard.host, 'run', lambda argv, **k: seen.append(argv) or host.Result(0, '', '')):
            linkguard.open_in_browser('https://example.com/')
        self.assertEqual(seen[0], ['gio', 'launch', '--', '/usr/share/applications/firefox.desktop', 'https://example.com/'])

    def test_nmcli_names_always_follow_the_id_keyword(self):
        seen = []
        with mock.patch.object(vpn.host, 'run', lambda argv, **k: seen.append(argv) or host.Result(0, '', '')), \
                mock.patch.object(vpn, 'clear_split', lambda: None), mock.patch.object(vpn, 'v6_clear', lambda: None):
            vpn.down('--ask'); vpn.remove('uuid')
        self.assertEqual(seen[0][:5], ['nmcli', 'connection', 'down', 'id', '--ask'])
        self.assertEqual(seen[1][:5], ['nmcli', 'connection', 'delete', 'id', 'uuid'])
        with self.assertRaises(ValueError):
            vpn.nm_id('pv-us\n--x')
        self.assertNotRegex(src('cybershield/vpn.py'), r"'connection', '(up|down|delete|modify)', (name|c\['name'\])")

    def test_windows_firewall_values_never_enter_the_script_text(self):
        seen = []
        with mock.patch.object(H, 'ps', lambda script, env=None, **k: seen.append((script, env)) or ['ok']):
            for kind, val in (('block_ip', "1.2.3.4'; Remove-Item C:\\ -Recurse; '"), ('allow_port', '22; calc'), ('block_port', '$(calc)')):
                with self.assertRaises(ValueError):
                    winfw.change(kind, val)
            with self.assertRaises(ValueError):
                winfw.change('remove', name='x"; Remove-NetFirewallRule -All; "')
            winfw.change('block_ip', '203.0.113.9')
        script, env = seen[0]
        self.assertNotIn('203.0.113.9', script); self.assertEqual(env, {'CS_IP': '203.0.113.9/32'})

    def test_powershell_scripts_go_in_encoded(self):
        got = []
        with mock.patch.object(H, 'run', lambda argv, **k: got.append(argv) or H.Result(0, '[]', '')):
            H.ps("'hello'")
        self.assertIn('-EncodedCommand', got[0]); self.assertIn('-NoProfile', got[0]); self.assertNotIn('-Command', got[0])

    def test_defender_paths_and_names_are_checked(self):
        with mock.patch.object(defender, 'mpcmdrun', return_value='C:\\MpCmdRun.exe'):
            a = defender.scan_args('path', 'C:\\Users\\me\\Downloads\\x.exe')
            self.assertEqual(a[-2:], ['-File', 'C:\\Users\\me\\Downloads\\x.exe'])
            self.assertEqual(defender.safe_path('\\\\server\\share\\f'), '\\\\server\\share\\f')
            for bad in ('-Restore', '/etc/passwd', 'C:\\x"y', 'C:\\x\ny'):
                with self.assertRaises(ValueError):
                    defender.scan_args('path', bad)
            for bad in ('-All', 'Trojan" -FilePath C:\\x', ''):
                with self.assertRaises(ValueError):
                    defender.restore(bad)

    def test_quarantine_ids_and_targets(self):
        for bad in ('../../.bashrc', '..', 'abc', 'g' * 12):
            with self.assertRaises(ValueError):
                quarantine._qpath(bad)
        d = tempfile.mkdtemp(); t = os.path.join(d, 't'); open(t, 'w').write('t')
        os.symlink(t, os.path.join(d, 'ln'))
        with self.assertRaises(ValueError):
            quarantine.check_target(os.path.join(d, 'ln'))
        with self.assertRaises(ValueError):
            quarantine.check_target(d)

    def test_quarantine_user_round_trip_and_tampered_index(self):
        d = tempfile.mkdtemp(); f = os.path.join(d, 'evil.exe'); open(f, 'wb').write(b'MZ-evil')
        rec = quarantine.add(f, 'Eicar')
        self.assertFalse(os.path.exists(f)); self.assertEqual(rec['how'], 'moved')
        open(f, 'w').write('new')                                                  # something appeared there meanwhile
        with self.assertRaises(FileExistsError):
            quarantine.restore(rec['id'])
        os.unlink(f); os.symlink('/etc/passwd', f)
        with self.assertRaises(FileExistsError):
            quarantine.restore(rec['id'], overwrite=True)                          # never through a symlink
        os.unlink(f)
        quarantine.restore(rec['id']); self.assertEqual(open(f, 'rb').read(), b'MZ-evil')
        idx = quarantine.items() + [{'id': '../../../x', 'original': '/etc/passwd'}]
        quarantine._save(idx)
        self.assertTrue(all(quarantine.QID_RE.match(r['id']) for r in quarantine.items()))

    def test_root_quarantine_goes_by_id_only(self):
        calls = []
        d = tempfile.mkdtemp(); f = os.path.join(d, 'rootfile')
        open(f, 'w').write('x')
        with mock.patch.object(quarantine.os, 'rename', side_effect=PermissionError('root-owned')), \
                mock.patch.object(quarantine.root, 'ready', return_value=True), \
                mock.patch.object(quarantine.root, 'call', lambda a, args=None, **k: calls.append((a, args)) or {'id': 'ab' * 8, 'sha256': 'c' * 64, 'size': 1}):
            rec = quarantine.add(f, 'X')
            quarantine.restore(rec['id'])
        self.assertEqual(calls[0], ('q_add', {'src': f}))
        self.assertEqual(calls[1], ('q_restore', {'id': 'ab' * 8, 'overwrite': False}))

    def test_desktop_files_and_autostart_quote_arguments(self):
        self.assertIn('Exec=cybershield --open-link %u', src('flatpak/io.github.venuspcs.CyberShield.LinkGuard.desktop'))
        with mock.patch.object(autostart.sys, 'executable', '/opt/My Python/bin/python3'), mock.patch.object(autostart.os.path, 'exists', return_value=False):
            self.assertEqual(autostart._cmd(), '"/opt/My Python/bin/python3" -m cybershield --watch')


# =====================================================================================================================
# 5. Secrets: no key-shaped text anywhere, private files, HTTPS only, no redirects, no keys in logs
# =====================================================================================================================
class SecretHygieneTests(unittest.TestCase):
    def test_no_meko_key_prefix_literal_in_the_repo(self):
        needle = 'mk' + 'o_'
        hits = []
        for dp, dns, fns in os.walk(ROOT):
            dns[:] = [x for x in dns if x not in ('.git', '__pycache__', 'build-dir', '.flatpak-builder', 'repo')]
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    data = open(p, 'rb').read()
                except OSError:
                    continue
                if b'\0' in data[:4096]:
                    continue
                if needle.encode() in data:
                    hits.append(os.path.relpath(p, ROOT))
        self.assertEqual(hits, [])

    def test_no_signing_key_or_secret_in_the_repo_or_service_source(self):
        roots = [ROOT, os.path.join(os.path.dirname(ROOT), 'cybershield-threat-memory')]
        bad = [b'MC4CAQAw' + b'BQYDK2Vw', b'BEGIN ' + b'PRIVATE KEY', b'BEGIN OPENSSH ' + b'PRIVATE KEY']   # Ed25519 PKCS#8 prefix / PEM headers
        hits = []
        for r in roots:
            for dp, dns, fns in os.walk(r):
                dns[:] = [x for x in dns if x not in ('.git', '__pycache__', 'node_modules', 'build-dir', '.flatpak-builder', 'repo')]
                for fn in fns:
                    if fn == '.e2e-test-token':
                        continue
                    try:
                        data = open(os.path.join(dp, fn), 'rb').read()
                    except OSError:
                        continue
                    if any(x in data for x in bad):
                        hits.append(os.path.relpath(os.path.join(dp, fn), r))
        self.assertEqual(hits, [])
        self.assertNotIn('FEED_SIGNING_PRIVATE_KEY', src('cybershield/threatfeed.py'))

    def test_old_third_party_memory_service_is_gone(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, 'cybershield', 'meko.py')))
        for dp, dns, fns in os.walk(os.path.join(ROOT, 'cybershield')):
            dns[:] = [x for x in dns if x != '__pycache__']
            for fn in fns:
                if fn.endswith('.py'):
                    t = open(os.path.join(dp, fn), encoding='utf-8').read().lower()
                    n = t.count('meko')
                    if fn == 'threatfeed.py':
                        n -= 3                                   # LEGACY_FILES: the old files 1.4.0 deletes on upgrade
                    self.assertEqual(n, 0, fn)
        self.assertFalse(any(k.startswith(settings.LEGACY_PREFIX) for k in settings.DEFAULTS))
        self.assertNotIn('mekodata', src('flatpak/io.github.venuspcs.CyberShield.yml').lower())

    def test_threat_feed_is_https_only_with_verified_tls_and_no_redirects(self):
        with self.assertRaises(ValueError):
            threatfeed.ThreatFeed(cfg=lambda: {}, data_dir=tempfile.mkdtemp(), url='http://cybershield-threat-memory.venuspcs.workers.dev')
        ctx = threatfeed.tls_context()
        import ssl
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED); self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        import urllib.error, urllib.request
        req = urllib.request.Request(threatfeed.SERVICE_URL + '/v1/feed')
        with self.assertRaises(urllib.error.HTTPError):
            threatfeed._NoRedirect().redirect_request(req, None, 302, 'Found', {}, 'http://evil.example/steal')
        self.assertTrue(threatfeed.SERVICE_URL.startswith('https://'))

    def test_threat_feed_refuses_huge_replies(self):
        class Resp:
            status = 200; headers = {}
            def read(self, n=-1):
                return b'x' * (n if n > 0 else 10)
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        fake = types.SimpleNamespace(open=lambda req, timeout=0: Resp())
        c = threatfeed.ThreatFeed(cfg=lambda: {'tm_enabled': True}, data_dir=tempfile.mkdtemp())
        with mock.patch.object(threatfeed, '_OPENER', fake):
            with self.assertRaises(threatfeed.FeedError):
                c.sync()

    def test_unsigned_or_tampered_feed_never_reaches_the_engine(self):
        payload = json.dumps({'kind': 'feed', 'service': threatfeed.SERVICE, 'test': False, 'issued_at': int(time.time()), 'expires_at': int(time.time()) + 3600,
                              'threats': [{'type': 'ip', 'indicator': '45.95.147.20', 'confidence': 0.9, 'source_count': 9, 'network_count': 9,
                                           'first_seen': 1, 'last_seen': 2, 'expires_at': int(time.time()) + 86400, 'decision_trace': 'forged'}]})
        forged = {'v': 1, 'alg': 'Ed25519', 'payload': payload, 'signature': base64.b64encode(b'\0' * 64).decode()}
        svc = lambda m, u, b, h, t: (200, {}, json.dumps(forged))
        c = threatfeed.ThreatFeed(cfg=lambda: {'tm_enabled': True}, data_dir=tempfile.mkdtemp(), transport=svc)
        with self.assertRaises(threatfeed.FeedError):
            c.sync()
        self.assertIsNone(c.match('ip', '45.95.147.20'))

    def test_vpn_private_key_files_are_owner_only(self):
        d = tempfile.mkdtemp(); conf = os.path.join(d, 'us-free-1.conf')
        open(conf, 'w').write('[Interface]\nPrivateKey = AAAA\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = BBBB\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n')
        modes = []
        def fake_run(argv, **k):
            if 'import' in argv:
                modes.append(stat.S_IMODE(os.stat(argv[-1]).st_mode))
            return host.Result(0, '', '')
        with mock.patch.object(vpn.host, 'run', fake_run), mock.patch.object(vpn, 'connections', return_value=[]), \
                mock.patch.object(vpn, 'repair_profile', lambda n: None), mock.patch.object(vpn, 'looks_like_wireguard', return_value=True):
            vpn.import_conf(conf, 'US')
        self.assertEqual(modes, [0o600])
        self.assertEqual([f for f in os.listdir(os.path.join(paths.data_dir(), 'vpn')) if f.endswith('.conf')], [])   # key copy removed

    def test_link_guard_log_keeps_only_the_site(self):
        s = src('cybershield/gui.py')
        i = s.index("Link Guard: %s -> %s")
        self.assertIn("r.get('host')", s[i:i + 200]); self.assertNotIn('url[:200]', s[i:i + 200])


# =====================================================================================================================
# 6. Threat Memory + CyberShield Shared Threat Memory on Windows
# =====================================================================================================================
class FakeObserve:
    def __init__(self, action=threatmem.ALLOW, cross=(), community=False):
        self.events = []; self.action = action; self.cross = list(cross); self.community = community

    def __call__(self, **ev):
        self.events.append(ev)
        return {'action': self.action, 'cross_hosts': self.cross, 'patterns': [], 'risk': 0.9, 'hits': [1] if self.cross else [], 'text': 'trace',
                'community_verified': self.community}


class WindowsThreatMemoryTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {'CYBERSHIELD_DATA': self.data}); self.env.start()
        threatfeed._CLIENT = None; threatmem._APP_ENGINE = None

    def tearDown(self):
        self.env.stop(); threatfeed._CLIENT = None; threatmem._APP_ENGINE = None

    def test_off_by_default_means_zero_network_calls(self):
        self.assertIs(settings.DEFAULTS['tm_enabled'], False); self.assertIs(settings.DEFAULTS['tm_contribute'], False)
        boom = mock.Mock(side_effect=AssertionError('network call while Shared Threat Memory is off'))
        with mock.patch('urllib.request.urlopen', boom), mock.patch.object(threatfeed, 'opener', boom), mock.patch.object(socket, 'create_connection', boom), \
                mock.patch.object(socket, 'getaddrinfo', boom):
            self.assertFalse(threatfeed.client().enabled())
            tr, blocked = wintm.failed_logins([{'ip': '203.0.113.50', 'tries': 4}], block=lambda ip: None, can_block=True)
            wintm.defender_detections([{'When': '2026-12-16 10:00', 'Name': 'Trojan:Win32/Test', 'Files': 'C:\\nope.exe', 'Action': 'quarantined'}])
            wintm.autoruns([{'level': 'High / Critical', 'path': '', 'name': 'evil task'}])
            wintm.download('C:\\Users\\me\\Downloads\\x.exe', 'd' * 64, [('x.exe', 'Trojan:Win32/Test')])
            wintm.link({'host': 'paypal-login.example.top', 'level': 'bad', 'reasons': []})
        boom.assert_not_called()
        self.assertEqual(blocked, [])
        types_ = {t['type'] for t in threatmem.load_traces()}
        self.assertIn('malware_found', types_); self.assertIn('download', types_)

    def test_failed_sign_ins_are_ingested_per_internet_address(self):
        ob = FakeObserve()
        wintm.failed_logins([{'ip': '203.0.113.5', 'tries': 3}, {'ip': '192.168.12.140', 'tries': 50}, {'ip': '-', 'tries': 9},
                             {'ip': '198.51.100.1', 'tries': 500}], observe=ob)
        ips = [e['ip'] for e in ob.events]
        self.assertEqual(ips.count('203.0.113.5'), 3); self.assertEqual(ips.count('198.51.100.1'), 20)   # capped
        self.assertNotIn('192.168.12.140', ips)                                                          # never the home network
        self.assertTrue(all(e['type'] == 'auth_fail' and e['agent'] == 'ids_agent' for e in ob.events))

    def test_cross_machine_block_rules(self):
        """Block only with: signed verified community threat + 3 tries here + auto-block on + admin + not already blocked + blockable."""
        blocked = []
        ob = FakeObserve(threatmem.BLOCK, community=True)
        _, b = wintm.failed_logins([{'ip': '45.95.147.7', 'tries': 3}], observe=ob, block=blocked.append, can_block=True)
        self.assertEqual(b, ['45.95.147.7']); self.assertEqual(blocked, ['45.95.147.7'])
        for kw in ({'can_block': False}, {'can_block': True, 'already': {'45.95.147.7'}}):
            blocked.clear()
            wintm.failed_logins([{'ip': '45.95.147.7', 'tries': 3}], observe=ob, block=blocked.append, **kw)
            self.assertEqual(blocked, [])
        blocked.clear()
        wintm.failed_logins([{'ip': '45.95.147.7', 'tries': 2}], observe=ob, block=blocked.append, can_block=True)        # under 3 tries here
        self.assertEqual(blocked, [])
        wintm.failed_logins([{'ip': '45.95.147.7', 'tries': 1, 'total_tries': 3}], observe=ob, block=blocked.append, can_block=True)
        self.assertEqual(blocked, ['45.95.147.7'])                         # 3 tries in the hour, 1 of them new this round
        blocked.clear()
        wintm.failed_logins([{'ip': '45.95.147.8', 'tries': 9}], observe=FakeObserve(threatmem.BLOCK, cross=['Cyberdeck']), block=blocked.append, can_block=True)
        self.assertEqual(blocked, [])                                       # not a verified community threat: the local 10-tries rule handles it
        for ip in ('8.8.8.8', '1.1.1.1', '151.101.1.140', '192.168.12.140', '100.64.3.3', '203.0.113.9', '::1', 'fe80::1'):
            wintm.failed_logins([{'ip': ip, 'tries': 50}], observe=ob, block=blocked.append, can_block=True)
        self.assertEqual(blocked, [])                                       # never private, reserved or protected addresses
        self.assertFalse(wintm.blockable('8.8.8.8')); self.assertTrue(wintm.blockable('45.95.147.7'))

    def test_defender_and_autoruns_signals(self):
        ob = FakeObserve(); seen = set()
        rows = [{'When': '2026-12-16 10:00', 'Name': 'Trojan:Win32/A', 'Files': 'C:\\a.exe', 'Action': 'quarantined'},
                {'When': '', 'Name': 'Could not read Defender\'s history', 'Files': 'x'}]
        wintm.defender_detections(rows, observe=ob, seen=seen); wintm.defender_detections(rows, observe=ob, seen=seen)
        self.assertEqual(len(ob.events), 1)                                 # each detection once
        self.assertEqual(ob.events[0]['type'], 'malware_found')
        f = os.path.join(self.data, 'evil.dll'); open(f, 'wb').write(b'evil')
        wintm.autoruns([{'level': 'High / Critical', 'path': f, 'name': 'AppInit'}, {'level': 'Low', 'path': f, 'name': 'ok'},
                        {'level': 'Medium', 'path': '', 'name': 'no file'}], observe=ob)
        self.assertEqual(ob.events[-1]['type'], 'autorun'); self.assertEqual(ob.events[-1]['hash'], hashlib.sha256(b'evil').hexdigest())
        self.assertEqual(len(ob.events), 2)

    def test_decision_traces_are_plain_english_and_saved(self):
        tr = wintm.download('C:\\x.exe', 'e' * 64, [('x.exe', 'Trojan:Win32/B')])
        self.assertIn('Decision:', tr['text'])
        self.assertTrue(any(t['type'] == 'download' and 'Decision' in t['text'] for t in threatmem.load_traces()))
        self.assertEqual(threatmem.WHAT['autorun'], 'suspicious startup entry')

    def test_community_feed_on_blocks_a_verified_attacker_across_machines(self):
        sys.path.insert(0, os.path.join(ROOT, 'tests'))
        import test_threatmem as TT
        svc = TT.FakeService([TT.threat('45.95.147.66')])
        feed, _cfg = TT.client(svc, clock=time.time)
        svc.threats[0]['expires_at'] = int(time.time()) + 86400
        svc.feed = TT.envelope(TT.feed_payload(svc.threats, issued=int(time.time())))
        self.assertEqual(feed.sync(), 1)
        threatfeed._CLIENT = feed
        blocked = []
        traces, b = wintm.failed_logins([{'ip': '45.95.147.66', 'tries': 4}], block=blocked.append, can_block=True)
        self.assertTrue(traces[-1]['community_verified']); self.assertEqual(traces[-1]['action'], threatmem.BLOCK)
        self.assertIn('Community (signature verified)', traces[-1]['text'])
        self.assertEqual(b, ['45.95.147.66'])
        self.assertTrue(any(t.get('entity') == '45.95.147.66' for t in threatmem.load_traces()))

    def test_wingui_has_threat_memory_tab_settings_and_aime_layout(self):
        s = src('cybershield/wingui.py')
        b = s[s.index('def builders(self):'):s.index('# ---------- admin')]
        self.assertTrue(b.strip().split('[', 1)[1].startswith('self.build_about'))      # opens to About (Donate section)
        self.assertIn('self.build_threatmem', b); self.assertIn('self.tm_settings_box()', s)
        self.assertIn('wintm.failed_logins', s); self.assertIn('wintm.defender_detections', s); self.assertIn('wintm.autoruns', s)
        self.assertIn('wintm.download', s); self.assertIn('wintm.link', s)
        g = src('cybershield/gui.py')
        self.assertIn("QPushButton('\\u2764 Donate')", g)                   # always-visible Donate button (shared window)
        for t in ("QCheckBox('Enable CyberShield Shared Threat Memory')", "QCheckBox('Contribute anonymized threat signals')",
                  "button('Test connection', self.tm_test)", "button('Sync verified feed now', self.tm_sync)", "'Verified community threats (signed)'",
                  "button('Check', self.tm_lookup"):
            self.assertIn(t, g)
        self.assertIn("f.addRow(self.tm_settings_box())", g)
        box_src = g[g.index('def tm_settings_box'):g.index('def tm_toggle')]
        self.assertNotIn('QLineEdit', box_src); self.assertIn('No account, no API key', box_src)      # nothing to paste, no account


if __name__ == '__main__':
    unittest.main()
