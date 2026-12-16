"""Runs Windows tools without flashing console windows. PowerShell scripts go in as -EncodedCommand and every value from
the user goes in through environment variables (CS_*), never pasted into the script text, so nothing can be injected."""
import re
import base64, ctypes, json, ntpath, os, subprocess, sys

NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0


def _win_folder(csidl, fallback):
    """Known folders straight from Windows (not from environment variables, which the user can change)."""
    if sys.platform == 'win32':
        try:
            buf = ctypes.create_unicode_buffer(1024)
            if ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf) == 0 and buf.value:
                return buf.value
        except Exception:
            pass
    return fallback


SYSROOT = _win_folder(0x24, os.environ.get('SystemRoot', r'C:\Windows'))          # CSIDL_WINDOWS
POWERSHELL = os.path.join(SYSROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')


class Result:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out or '', err or ''

    @property
    def ok(self):
        return self.rc == 0


def sys_exe(name):
    """Absolute path of a Windows tool in System32. CyberShield never lets Windows search the current folder, the app
    folder or the user's PATH for a program, so a planted 'net.exe' or 'icacls.exe' can't run with admin rights."""
    n = name if name.lower().endswith(('.exe', '.com')) else name + '.exe'
    return os.path.join(SYSROOT, 'System32', n)


def run(argv, timeout=120, input=None, env=None):
    argv = list(argv)
    if argv and not (os.path.isabs(argv[0]) or ntpath.isabs(argv[0])):
        argv[0] = sys_exe(argv[0])
    e = dict(os.environ); e.update(env or {})
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, input=input.encode() if isinstance(input, str) else input,
                           env=e, creationflags=NO_WINDOW)
    except FileNotFoundError:
        return Result(127, '', '%s was not found' % argv[0])
    except subprocess.TimeoutExpired:
        return Result(124, '', 'timed out')
    dec = lambda b: (b or b'').decode('utf-8', 'replace') if not (b or b'').startswith(b'\xff\xfe') else b.decode('utf-16', 'replace')
    return Result(r.returncode, dec(r.stdout), dec(r.stderr))


# Module search path pinned to Windows' own admin-only module folders before any cmdlet loads: the user's
# Documents\WindowsPowerShell\Modules is normally searched FIRST, so malware could plant a fake "Defender" or "NetSecurity"
# module there and have it run with CyberShield's admin rights the next time a cmdlet auto-loads.
PS_PRE = (r"$env:PSModulePath = (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules') + ';' + "
          r"(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WindowsPowerShell\Modules'); "
          "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
          "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ")


def ps(script, env=None, timeout=180, as_json=True):
    """Runs a PowerShell script. With as_json the script's output objects come back parsed (always a list)."""
    body = script
    if as_json:
        body = '$__r = @(& { %s }); if ($__r.Count -eq 0) { "[]" } else { ConvertTo-Json -InputObject $__r -Depth 5 -Compress }' % script
    enc = base64.b64encode((PS_PRE + body).encode('utf-16-le')).decode()
    e = {k: str(v) for k, v in (env or {}).items()}
    e['PSModulePath'] = os.path.join(SYSROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'Modules')
    r = run([POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', enc], timeout=timeout, env=e)
    if not as_json:
        return r
    if not r.ok:
        raise RuntimeError(_clean_err(r.err) or 'PowerShell failed (%s)' % r.rc)
    txt = r.out.strip()
    if not txt:
        return []
    try:
        v = json.loads(txt[txt.find('['):] if not txt.startswith(('[', '{')) else txt)
    except ValueError:
        raise RuntimeError('Unexpected answer from Windows: ' + txt[:200])
    return v if isinstance(v, list) else [v]


def _clean_err(e):
    e = e or ''
    if '#< CLIXML' in e:
        parts = re.findall(r'<S S="Error">(.*?)</S>', e, re.S)
        e = '\n'.join(re.sub(r'_x000[DA]_', '', x) for x in parts)
        e = e.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&').replace('&quot;', '"').replace('&apos;', "'")
    lines = [l.strip() for l in (e or '').splitlines() if l.strip() and not l.strip().startswith(('At line', '+ ', 'CategoryInfo', 'FullyQualifiedErrorId', '~'))]
    return ' '.join(lines)[:400]


NEEDS_ADMIN = 'needs administrator rights: close CyberShield, open it again and answer "Yes" to the Windows prompt'


def need_admin(what):
    if not is_admin():
        raise PermissionError('%s %s' % (what, NEEDS_ADMIN))


def is_admin():
    if sys.platform != 'win32':
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------- 1.2.0: never elevate code that ordinary users can change ----------
ADMIN_SIDS = {'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'}   # SYSTEM, Administrators, CREATOR OWNER, TrustedInstaller
WRITE_RIGHTS = ('FullControl', 'Modify', 'Write', 'WriteData', 'CreateFiles', 'AppendData', 'CreateDirectories', 'WriteAttributes',
                'WriteExtendedAttributes', 'Delete', 'DeleteSubdirectoriesAndFiles', 'ChangePermissions', 'TakeOwnership')
GENERIC_WRITE_BITS = 0x10000000 | 0x40000000 | 0x00010000 | 0x00040000 | 0x00080000 | 0x00000002 | 0x00000004 | 0x00000040   # GENERIC_ALL/WRITE, DELETE, WRITE_DAC, WRITE_OWNER, WriteData, AppendData, DeleteChild


def rights_allow_write(rights):
    r = str(rights or '').strip()
    if r.lstrip('-').isdigit():
        return bool(int(r) & GENERIC_WRITE_BITS)
    return any(p.strip() in WRITE_RIGHTS for p in r.split(','))


def acl_unsafe(rows):
    """Pure check (unit-tested). rows: [{'Path', 'Owner' (SID), 'S' (SID), 'R' (FileSystemRights), 'T' ('Allow'|'Deny')}] from
    Get-Acl. Returns a list of plain-English problems: any Allow entry that gives write/delete/permission rights to anyone
    other than SYSTEM, Administrators or TrustedInstaller, or an owner that is not one of them."""
    bad = []
    for r in rows or []:
        sid = str(r.get('S') or ''); owner = str(r.get('Owner') or '')
        if owner and owner not in ADMIN_SIDS and ('owner', r.get('Path')) not in bad:
            bad.append(('owner', r.get('Path')))
        if str(r.get('T')) == 'Allow' and sid not in ADMIN_SIDS and not sid.startswith('S-1-15-') and rights_allow_write(r.get('R')):
            bad.append((sid, r.get('Path')))
    return ['%s can be changed by %s' % (p, 'its non-admin owner' if s == 'owner' else s) for s, p in bad]


def in_program_files(path):
    p = os.path.normcase(os.path.realpath(path))
    roots = {os.path.normcase(os.path.realpath(x)) for x in (os.environ.get('ProgramW6432'), os.environ.get('ProgramFiles'),
                                                             os.environ.get('ProgramFiles(x86)'), r'C:\Program Files') if x}
    return any(p == r or p.startswith(r.rstrip('\\/') + os.sep) for r in roots)


def protected_paths(app):
    """The files that decide what code runs: the app folder, the program, Python's path file and DLL, the app code."""
    out = [app, sys.executable]
    for pat in ('python3*._pth', 'python3*.dll', 'python3*.zip'):
        import glob
        out += glob.glob(os.path.join(app, pat))
    for sub in ('app', os.path.join('app', 'cybershield'), os.path.join('app', 'cybershield', 'win'), 'Lib', os.path.join('Lib', 'site-packages')):
        p = os.path.join(app, sub)
        if os.path.exists(p):
            out.append(p)
    return out


ACL_PS = ("$out = foreach ($p in $env:CS_PATHS.Split([char]124)) { if (-not $p) { continue }; $a = Get-Acl -LiteralPath $p; "
          "$o = try { $a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { '' }; "
          "foreach ($e in $a.Access) { $s = try { $e.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { [string]$e.IdentityReference }; "
          "[pscustomobject]@{ Path=$p; Owner=$o; S=$s; R=[string]$e.FileSystemRights; T=[string]$e.AccessControlType } } }; $out")


def app_dir_safe(app=None):
    """(safe?, reason). Safe = the running program and its code are in Program Files and only admins can change them.
    A portable copy in Downloads/Desktop is NOT safe to run as administrator: malware running as the user could edit its
    Python files and inherit admin rights at the next launch."""
    if sys.platform != 'win32':
        return False, 'not Windows'
    app = app or os.path.dirname(os.path.abspath(sys.executable))
    if not in_program_files(app):
        return False, 'CyberShield is running from %s, a folder ordinary programs can change.' % app
    try:
        rows = ps(ACL_PS, env={'CS_PATHS': '|'.join(protected_paths(app))}, timeout=60)
    except Exception as e:
        return False, 'Could not check the permissions of %s (%s).' % (app, str(e)[:120])
    bad = acl_unsafe(rows)
    if bad:
        return False, bad[0]
    return True, ''


UNSAFE_FOLDER_NOTE = ('Admin features are off because %s\n\nRunning a copy like this with admin rights would let malware edit its files '
                      'and take over your computer. Install CyberShield with CyberShield-<version>-windows-<arch>-setup.exe: it goes into '
                      'C:\\Program Files\\CyberShield, where only administrators can change it, and then CyberShield asks for admin rights as usual.')


def user_sid():
    """The current user's SID (S-1-5-21-...), or ''."""
    r = run(['whoami', '/user', '/fo', 'csv', '/nh'], timeout=20)
    m = re.search(r'"(S-1-[0-9-]+)"', r.out)
    return m.group(1) if m else ''


def is_reparse(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, 'st_file_attributes', 0) & 0x400) or os.path.islink(path)   # FILE_ATTRIBUTE_REPARSE_POINT (junctions too)


def secure_admin_dir(path):
    """Creates (or repairs) a folder under ProgramData that only SYSTEM and Administrators can use. Ordinary users may create
    folders in ProgramData, so an existing folder is never trusted: its owner and permissions are reset every time, and a
    junction or symlink anywhere below ProgramData is refused."""
    base = os.path.normcase(os.path.realpath(program_data()))
    cur = program_data()
    for part in os.path.relpath(path, program_data()).split(os.sep):
        cur = os.path.join(cur, part)
        if is_reparse(cur):
            raise RuntimeError('%s is a link to somewhere else; CyberShield will not use it.' % cur)
        os.makedirs(cur, exist_ok=True)
    if not os.path.normcase(os.path.realpath(path)).startswith(base):
        raise RuntimeError('unsafe folder %s' % path)
    if sys.platform == 'win32':
        run(['icacls', path, '/setowner', '*S-1-5-32-544', '/T', '/C', '/L', '/Q'], timeout=60)
        r = run(['icacls', path, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '/T', '/C', '/L', '/Q'], timeout=60)
        if not r.ok:
            raise RuntimeError('Could not lock down %s: %s' % (path, (r.err or r.out).strip()[:200]))
    return path


def relaunch_elevated(args):
    """Shows the one UAC prompt and starts an elevated copy. True if Windows started it. Refuses (False) when the program's
    folder can be changed by ordinary users (see app_dir_safe)."""
    safe, _why = app_dir_safe()
    if not safe:
        return False
    exe = sys.executable
    params = subprocess.list2cmdline(list(args))
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, None, 1)
    except Exception:
        return False
    return int(rc) > 32


def arch():
    a = (os.environ.get('PROCESSOR_ARCHITEW6432') or os.environ.get('PROCESSOR_ARCHITECTURE') or '').upper()
    return {'AMD64': 'x64', 'ARM64': 'ARM64', 'X86': 'x86'}.get(a, a or 'unknown')


def program_files():
    return _win_folder(0x26, os.environ.get('ProgramW6432') or os.environ.get('ProgramFiles') or r'C:\Program Files')   # CSIDL_PROGRAM_FILES


def program_data():
    return _win_folder(0x23, os.environ.get('ProgramData') or r'C:\ProgramData')   # CSIDL_COMMON_APPDATA


def which(name):
    """System32 only (never the user's PATH, the current folder or the app folder): CyberShield runs with admin rights."""
    p = sys_exe(name)
    return p if os.path.isfile(p) else ''


def curl():
    return which('curl.exe')
