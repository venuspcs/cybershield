#!/usr/bin/env python3
"""Builds the portable Windows packages (x64 and ARM64) on Linux, without running anything Windows:
python.org's embeddable Python + PyQt6 wheels + the Microsoft C++ runtime + CyberShield, zipped per architecture.
CyberShield.exe is the embeddable pythonw.exe renamed; a .pth hook starts the app when it is launched under that name."""
import glob, os, shutil, subprocess, sys, zipfile

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
DL = os.environ.get('CS_DL', '/workspace/cybershield-win/dl')
OUT = os.environ.get('CS_OUT', '/workspace/cybershield-build')
PYV = '3.13.12'
sys.path.insert(0, SRC)
from cybershield import VERSION   # noqa: E402

DROP = ('PyQt6/Qt6/qml', 'PyQt6/Qt6/translations', 'PyQt6/Qt6/bin/Qt6WebEngine', 'PyQt6/Qt6/bin/Qt6Quick', 'PyQt6/Qt6/bin/Qt6Qml', 'PyQt6/Qt6/bin/Qt6Pdf',
        'PyQt6/Qt6/bin/Qt63D', 'PyQt6/Qt6/bin/Qt6Designer', 'PyQt6/Qt6/bin/Qt6Multimedia', 'PyQt6/Qt6/bin/Qt6Sensors', 'PyQt6/Qt6/bin/Qt6Bluetooth',
        'PyQt6/Qt6/bin/Qt6Nfc', 'PyQt6/Qt6/bin/Qt6Positioning', 'PyQt6/Qt6/bin/Qt6Location', 'PyQt6/Qt6/bin/Qt6SerialPort', 'PyQt6/Qt6/bin/Qt6RemoteObjects',
        'PyQt6/Qt6/bin/Qt6SpatialAudio', 'PyQt6/Qt6/bin/Qt6TextToSpeech', 'PyQt6/Qt6/bin/Qt6WebSockets', 'PyQt6/Qt6/bin/Qt6WebChannel', 'PyQt6/Qt6/bin/Qt6Help',
        'PyQt6/Qt6/bin/Qt6Test', 'PyQt6/Qt6/bin/Qt6Sql', 'PyQt6/Qt6/bin/Qt6Pdf', 'PyQt6/Qt6/bin/opengl32sw', 'PyQt6/Qt6/plugins/multimedia',
        'PyQt6/Qt6/plugins/sqldrivers', 'PyQt6/Qt6/plugins/position', 'PyQt6/Qt6/plugins/sensors', 'PyQt6/Qt6/plugins/qmltooling', 'PyQt6/Qt6/plugins/scenegraph',
        'PyQt6/Qt6/plugins/designer', 'PyQt6/Qt6/plugins/texttospeech', 'PyQt6/Qt6/plugins/webview', 'PyQt6/Qt6/plugins/renderers', 'PyQt6/Qt6/plugins/geometryloaders',
        'PyQt6/Qt6/plugins/sceneparsers', 'PyQt6/Qt6/plugins/canbus', 'PyQt6/Qt6/plugins/networkinformation')
KEEP_PYD_PREFIX = ('QtCore', 'QtGui', 'QtWidgets', 'sip', 'QtNetwork', 'QtSvg', 'QtDBus')

LAUNCH = '''"""Starts CyberShield when this Python is launched as CyberShield.exe (the window app, no console)."""
import os, sys
if os.path.basename(sys.executable).lower() == 'cybershield.exe' and not getattr(sys, '_cs_started', False):
    sys._cs_started = True
    try:
        here = os.path.dirname(os.path.abspath(sys.executable))
        os.chdir(here)
        # 1.2.0: only code from the install folder can be imported (the ._pth file already puts Python in isolated mode:
        # no PYTHONPATH, no user site-packages, no current folder). Drop anything else that slipped onto the path.
        _h = os.path.normcase(here).rstrip(os.sep) + os.sep
        sys.path[:] = [p for p in sys.path if os.path.normcase(os.path.abspath(p)).startswith(_h) or os.path.normcase(os.path.abspath(p)) == _h[:-1]]
        from cybershield.winmain import main
        code = main([])
    except BaseException:
        import traceback
        d = os.path.join(os.environ.get('LOCALAPPDATA') or here, 'VeteranPrepper', 'CyberShield', 'logs')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, 'crash.log'), 'a', encoding='utf-8') as f:
            traceback.print_exc(file=f)
        code = 1
    os._exit(code if isinstance(code, int) else 0)
'''

INSTALL_PS1 = r'''# Installs CyberShield for everyone on this computer into C:\Program Files\CyberShield (admin-only folder) and adds
# Start menu and desktop shortcuts. Run "Install CyberShield.cmd" (Windows asks for admin rights).
# 1.2.0: no more per-user install in %LOCALAPPDATA%\Programs: CyberShield runs with admin rights, so its files must not be
# changeable by ordinary programs. An old per-user copy is removed.
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $MyInvocation.MyCommand.Path + '"'))
  exit
}
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CyberShield'
Get-Process -Name CyberShield -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$old = Join-Path $env:LOCALAPPDATA 'Programs\CyberShield'
if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force }
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item -Path (Join-Path $src '*') -Destination $dst -Recurse -Force -Exclude 'Install-CyberShield.ps1', 'Install CyberShield.cmd'
Get-ChildItem -LiteralPath $dst -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
$ws = New-Object -ComObject WScript.Shell
foreach ($lnk in @((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CyberShield.lnk'), (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CyberShield.lnk'))) {
  $s = $ws.CreateShortcut($lnk); $s.TargetPath = (Join-Path $dst 'CyberShield.exe'); $s.WorkingDirectory = $dst
  $s.IconLocation = (Join-Path $dst 'assets\icon.ico'); $s.Description = 'CyberShield security suite'; $s.Save() }
Write-Host 'CyberShield is installed. Open it from the Start menu or the desktop icon.'
'''
INSTALL_CMD = '@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-CyberShield.ps1"\r\npause\r\n'
UNINSTALL_PS1 = r'''$ErrorActionPreference = 'SilentlyContinue'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $MyInvocation.MyCommand.Path + '"'))
  exit
}
Get-Process -Name CyberShield | Stop-Process -Force
Remove-Item -Force (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CyberShield.lnk'), (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CyberShield.lnk')
Remove-Item -Force (Join-Path ([Environment]::GetFolderPath('Programs')) 'CyberShield.lnk'), (Join-Path ([Environment]::GetFolderPath('Desktop')) 'CyberShield.lnk')
Remove-Item -Recurse -Force (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CyberShield')
Remove-Item -Recurse -Force (Join-Path $env:LOCALAPPDATA 'Programs\CyberShield')
Write-Host 'CyberShield was removed. Your settings stay in %LOCALAPPDATA%\VeteranPrepper\CyberShield (delete that folder too if you want).'
'''
README = '''CyberShield %(v)s for Windows %(arch)s
=====================================================

Install:   use CyberShield-%(v)s-windows-%(arch_l)s-setup.exe (recommended), or double-click "Install CyberShield.cmd".
           Both install into C:\\Program Files\\CyberShield, where only administrators can change the files.
Portable:  double-click CyberShield.exe in this folder to look around. Admin features stay OFF when it runs from a folder
           like Downloads or the Desktop: any program could change these files, so giving them admin rights would be unsafe.

After installing, Windows asks once "Do you want to allow this app to make changes to your device?" - answer Yes.
That single prompt gives CyberShield admin rights for this session (firewall, Security log, quarantine, VPN).

If Windows SmartScreen says "Windows protected your PC": click "More info", then "Run anyway".
(CyberShield is not code-signed yet; it is free and open source: https://github.com/venuspcs/cybershield)

Uses: Microsoft Defender, Windows Firewall, the Security event log, and WireGuard for Windows (installed with one click for the VPN).
Donate: https://github.com/sponsors/venuspcs
'''


def ico():
    from PIL import Image
    p = os.path.join(DL, 'icon.ico')
    im = Image.open(os.path.join(SRC, 'assets', 'icons', '256x256', 'io.github.venuspcs.CyberShield.png')).convert('RGBA')
    im.save(p, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return p


def unzip_whl(path, dest):
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if n.startswith(DROP) or '.dist-info/' in n and not n.endswith(('METADATA', 'LICENSE', 'RECORD')):
                continue
            if n.startswith('PyQt6/') and n.endswith('.pyd') and n.count('/') == 1 and not os.path.basename(n).startswith(KEEP_PYD_PREFIX):
                continue
            if n.startswith('PyQt6/') and n.endswith('.pyi'):
                continue
            z.extract(n, dest)


NSI = r'''Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"
!define VER "%(v)s"
Name "CyberShield ${VER}"
OutFile "%(out)s"
; 1.2.0 security fix: install for all users into C:\Program Files\CyberShield (admin-only), never into the user-writable
; %%LOCALAPPDATA%%\Programs folder. CyberShield runs with admin rights, so its files must only be changeable by administrators.
; NSIS itself is a 32-bit program: $PROGRAMFILES64 is the real "C:\Program Files" on both x64 and ARM64 Windows.
InstallDir "$PROGRAMFILES64\CyberShield"
RequestExecutionLevel admin
ManifestSupportedOS all
SetCompressor /SOLID lzma
BrandingText "CyberShield ${VER} - free and open source - Veteran Prepper"
VIProductVersion "%(v)s.0"
VIAddVersionKey "ProductName" "CyberShield"
VIAddVersionKey "CompanyName" "Veteran Prepper"
VIAddVersionKey "FileDescription" "CyberShield ${VER} setup (%(arch)s)"
VIAddVersionKey "FileVersion" "%(v)s"
VIAddVersionKey "ProductVersion" "%(v)s"
VIAddVersionKey "LegalCopyright" "GPL-3.0-or-later"
!define MUI_ICON "%(ico)s"
!define MUI_UNICON "%(ico)s"
!define MUI_WELCOMEPAGE_TITLE "CyberShield ${VER} for Windows %(arch)s"
!define MUI_WELCOMEPAGE_TEXT "One free app to protect this computer, in plain language: Microsoft Defender scans, the Windows Firewall explained, password-guessing alerts, a startup and rootkit check, and Proton VPN free through WireGuard.$\r$\n$\r$\nIt installs into C:\Program Files\CyberShield for everyone on this computer, where only administrators can change it. When CyberShield starts, Windows asks once for admin rights: answer Yes."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open CyberShield now"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchAsUser
!define MUI_FINISHPAGE_LINK "Keep CyberShield free: donate on GitHub Sponsors"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/sponsors/venuspcs"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "%(lic)s"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!define UK "Software\Microsoft\Windows\CurrentVersion\Uninstall\CyberShield"

!macro CheckInstDir
  ; RMDir /r on $INSTDIR is only ever allowed on a folder that is really named CyberShield (a /D=C:\ typo can't wipe a drive)
  ${GetFileName} "$INSTDIR" $0
  ${If} $0 != "CyberShield"
    MessageBox MB_ICONSTOP "CyberShield must be installed in a folder named CyberShield."
    Abort
  ${EndIf}
!macroend

Function .onInit
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "admin"
    MessageBox MB_ICONSTOP "Installing CyberShield needs administrator rights."
    SetErrorLevel 740
    Quit
  ${EndIf}
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "This CyberShield needs 64-bit Windows (x64 or ARM64)."
    Quit
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function LaunchAsUser
  ; start CyberShield like Explorer would (not as the installer's admin process); it asks for admin rights itself
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\CyberShield.exe"'
FunctionEnd

Section "CyberShield"
  !insertmacro CheckInstDir
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM CyberShield.exe'
  ; remove an old per-user (pre-1.2.0) install: its files were changeable without admin rights
  SetShellVarContext current
  Delete "$SMPROGRAMS\CyberShield.lnk"
  Delete "$DESKTOP\CyberShield.lnk"
  RMDir /r "$LOCALAPPDATA\Programs\CyberShield"
  DeleteRegKey HKCU "${UK}"
  SetShellVarContext all
  RMDir /r "$INSTDIR"
  SetOutPath "$INSTDIR"
  File /r "%(stage)s\*.*"
  CreateShortcut "$SMPROGRAMS\CyberShield.lnk" "$INSTDIR\CyberShield.exe" "" "$INSTDIR\assets\icon.ico"
  CreateShortcut "$DESKTOP\CyberShield.lnk" "$INSTDIR\CyberShield.exe" "" "$INSTDIR\assets\icon.ico"
  WriteUninstaller "$INSTDIR\Uninstall CyberShield.exe"
  WriteRegStr HKLM "${UK}" "DisplayName" "CyberShield"
  WriteRegStr HKLM "${UK}" "DisplayVersion" "${VER}"
  WriteRegStr HKLM "${UK}" "Publisher" "Veteran Prepper"
  WriteRegStr HKLM "${UK}" "DisplayIcon" "$INSTDIR\assets\icon.ico"
  WriteRegStr HKLM "${UK}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UK}" "URLInfoAbout" "https://github.com/venuspcs/cybershield"
  WriteRegStr HKLM "${UK}" "UninstallString" '"$INSTDIR\Uninstall CyberShield.exe"'
  WriteRegDWORD HKLM "${UK}" "NoModify" 1
  WriteRegDWORD HKLM "${UK}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  !insertmacro CheckInstDir
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM CyberShield.exe'
  Delete "$SMPROGRAMS\CyberShield.lnk"
  Delete "$DESKTOP\CyberShield.lnk"
  DeleteRegKey HKLM "${UK}"
  RMDir /r "$INSTDIR"
SectionEnd
'''


def setup_exe(root, name, arch):
    out = os.path.join(OUT, name + '-setup.exe')
    lic = os.path.join(OUT, 'win-stage', 'LICENSE-setup.txt')
    open(lic, 'w', newline='\r\n').write(open(os.path.join(SRC, 'LICENSE')).read())
    nsi = os.path.join(OUT, 'win-stage', name + '.nsi')
    open(nsi, 'w').write(NSI % {'v': VERSION, 'out': out, 'arch': arch.upper(), 'ico': os.path.join(root, 'assets', 'icon.ico'), 'lic': lic, 'stage': root})
    if os.path.exists(out):
        os.remove(out)
    if not shutil.which('makensis'):
        return None
    r = subprocess.run(['makensis', '-V2', '-INPUTCHARSET', 'UTF8', nsi], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit('makensis failed: ' + (r.stdout + r.stderr)[-1500:])
    return out


def pth_text(zipname):
    """Python's ._pth file. Its presence puts the embedded Python in isolated mode (PYTHONPATH, PYTHONHOME, the registry and
    user site-packages are ignored, the current folder is not searched); every entry is relative to the install folder."""
    return '%s\n.\nLib\\site-packages\napp\nimport site\n' % zipname


def build(arch):
    plat = {'x64': 'win_amd64', 'arm64': 'win_arm64'}[arch]
    name = 'CyberShield-%s-windows-%s' % (VERSION, arch)
    root = os.path.join(OUT, 'win-stage', name)
    shutil.rmtree(root, ignore_errors=True); os.makedirs(root)
    with zipfile.ZipFile(os.path.join(DL, 'python-%s-embed-%s.zip' % (PYV, 'amd64' if arch == 'x64' else 'arm64'))) as z:
        z.extractall(root)
    sp = os.path.join(root, 'Lib', 'site-packages'); os.makedirs(sp)
    for w in glob.glob(os.path.join(DL, 'whl-' + plat, '*.whl')):
        unzip_whl(w, sp)
    rt = glob.glob(os.path.join(DL, 'msvc-' + plat, '*.whl'))
    with zipfile.ZipFile(rt[0]) as z:
        for n in z.namelist():
            if n.lower().endswith('.dll'):
                open(os.path.join(root, os.path.basename(n)), 'wb').write(z.read(n))
    shutil.copytree(os.path.join(SRC, 'cybershield'), os.path.join(root, 'app', 'cybershield'), ignore=shutil.ignore_patterns('__pycache__', 'roothelper.py', 'watcher.py.bak', '*.policy'))
    shutil.copytree(os.path.join(SRC, 'assets'), os.path.join(root, 'assets'))
    shutil.copytree(os.path.join(SRC, 'assets'), os.path.join(root, 'app', 'assets'))
    shutil.copy(ico(), os.path.join(root, 'assets', 'icon.ico'))
    open(os.path.join(sp, 'cslaunch.py'), 'w').write(LAUNCH)
    open(os.path.join(sp, 'cslaunch.pth'), 'w').write('import cslaunch\n')
    pth = glob.glob(os.path.join(root, 'python3*._pth'))[0]
    zipname = [l for l in open(pth).read().splitlines() if l.endswith('.zip')][0]
    open(pth, 'w').write(pth_text(zipname))
    shutil.copy(os.path.join(root, 'pythonw.exe'), os.path.join(root, 'CyberShield.exe'))
    if shutil.which('wine'):
        rc = subprocess.run(['wine', os.path.join(DL, 'rcedit-x64.exe'), os.path.join(root, 'CyberShield.exe'), '--set-icon', os.path.join(root, 'assets', 'icon.ico'),
                             '--set-version-string', 'FileDescription', 'CyberShield security suite', '--set-version-string', 'ProductName', 'CyberShield',
                             '--set-version-string', 'CompanyName', 'Veteran Prepper', '--set-version-string', 'OriginalFilename', 'CyberShield.exe',
                             '--set-file-version', VERSION, '--set-product-version', VERSION],
                            capture_output=True, text=True, env=dict(os.environ, WINEDEBUG='-all'))
        icon_ok = rc.returncode == 0
    else:
        rc = type('R', (), {'stderr': 'wine not installed; skipped optional rcedit'})()
        icon_ok = False
    open(os.path.join(root, 'Install-CyberShield.ps1'), 'w', newline='\r\n').write(INSTALL_PS1)
    open(os.path.join(root, 'Install CyberShield.cmd'), 'w', newline='').write(INSTALL_CMD)
    open(os.path.join(root, 'Uninstall-CyberShield.ps1'), 'w', newline='\r\n').write(UNINSTALL_PS1)
    open(os.path.join(root, 'README.txt'), 'w', newline='\r\n').write(README % {'v': VERSION, 'arch': arch.upper(), 'arch_l': arch})
    shutil.copy(os.path.join(SRC, 'LICENSE'), os.path.join(root, 'LICENSE.txt'))
    zp = os.path.join(OUT, name + '.zip')
    if os.path.exists(zp):
        os.remove(zp)
    with zipfile.ZipFile(zp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for dp, _, fs in os.walk(root):
            for f in fs:
                full = os.path.join(dp, f)
                z.write(full, os.path.join(name, os.path.relpath(full, root)))
    return zp, setup_exe(root, name, arch), icon_ok, (rc.stderr or '')[-300:]


if __name__ == '__main__':
    for a in (sys.argv[1:] or ['x64', 'arm64']):
        print(build(a))
