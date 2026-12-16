"""Rootkit-style check for Windows: everything that starts by itself (Run keys, Startup folders, scheduled tasks, services,
Winlogon, Image File Execution Options, AppInit DLLs), each file's digital signature, Defender's exclusions and the hosts
file, sorted into risk levels with plain explanations. Read-only: nothing is changed."""
import os, re
from . import winhost as H
from .. import risk

SCRIPT = r"""
$out = New-Object System.Collections.ArrayList
function Add($where, $name, $cmd) { [void]$out.Add([pscustomobject]@{ Where=$where; Name=[string]$name; Cmd=[string]$cmd }) }
$keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
          'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
          'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce')
foreach ($k in $keys) { $i = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if ($i) { $i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { Add ('Run key ' + ($k -replace ':\\.*\\',' ...\')) $_.Name $_.Value } } }
foreach ($d in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
  Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
    $t = $_.FullName; if ($_.Extension -eq '.lnk') { try { $t = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName).TargetPath } catch {} }
    Add 'Startup folder' $_.Name $t } }
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object {
  $n = $_.TaskPath + $_.TaskName; foreach ($a in @($_.Actions)) { if ($a.Execute) { Add 'Scheduled task' $n ($a.Execute + ' ' + $a.Arguments) } } }
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName } | ForEach-Object { Add 'Service' ($_.DisplayName + ' (' + $_.Name + ')') $_.PathName }
$wl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wl) { Add 'Winlogon Shell' 'Shell' $wl.Shell; Add 'Winlogon Userinit' 'Userinit' $wl.Userinit }
Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
  $dbg = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger; if ($dbg) { Add 'IFEO debugger' $_.PSChildName $dbg } }
$w = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
if ($w -and $w.AppInit_DLLs) { Add 'AppInit DLLs' ('LoadAppInit=' + $w.LoadAppInit_DLLs) $w.AppInit_DLLs }
$sig = @{}
foreach ($e in $out) {
  $c = [Environment]::ExpandEnvironmentVariables($e.Cmd.Trim())
  if ($c -match '^"([^"]+)"') { $p = $Matches[1] } elseif ($c -match '^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|com|scr))(\s|,|$)') { $p = $Matches[1] } else { $p = ($c -split ' ')[0] }
  if ($p -match '^\\\?\?\\') { $p = $p.Substring(4) }
  if ($p -match '^\\SystemRoot\\') { $p = $env:SystemRoot + $p.Substring(11) }
  if ($p -notmatch '[\\/]' -and $p) { $f = (Get-Command $p -ErrorAction SilentlyContinue | Select-Object -First 1).Source; if ($f) { $p = $f } }
  $e | Add-Member Path $p
  if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
    if (-not $sig.ContainsKey($p)) { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
      $sig[$p] = @([string]$s.Status, $(if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '' })) }
    $e | Add-Member Exists $true; $e | Add-Member Sig $sig[$p][0]; $e | Add-Member Signer $sig[$p][1]
  } else { $e | Add-Member Exists $false; $e | Add-Member Sig ''; $e | Add-Member Signer '' }
}
$out
"""
USER_WRITABLE = re.compile(r'\\(appdata|temp|tmp|downloads|users\\public|programdata\\[^\\]+\.(exe|dll))\\?', re.I)
LOLBIN = re.compile(r'(powershell|pwsh)(\.exe)?\s.*(-e(nc|ncodedcommand)?\s|iex|downloadstring|frombase64)|mshta(\.exe)?\s+(https?|vbscript|javascript)|'
                    r'rundll32(\.exe)?\s+.*(javascript|https?:)|regsvr32(\.exe)?\s.*/i:https?|certutil.*-urlcache|bitsadmin.*/transfer|wscript.*\\(appdata|temp)\\', re.I)
MICROSOFT = re.compile(r'^microsoft\b|^microsoft windows', re.I)


def classify(e):
    """(risk level, what it means, what to do)"""
    where, cmd, path = e.get('Where', ''), e.get('Cmd', ''), e.get('Path', '') or ''
    sig, signer = e.get('Sig', ''), e.get('Signer', '') or ''
    if where == 'Winlogon Shell':
        if cmd.strip().lower() in ('explorer.exe', ''):
            return risk.SAFE, 'The normal Windows desktop starts at sign-in.', 'Nothing to do.'
        return risk.HIGH, 'Something other than the normal desktop (explorer.exe) starts when you sign in. Malware does this to load before everything else.', 'Look up the program named; if you do not know it, run a Defender Offline scan.'
    if where == 'Winlogon Userinit':
        if re.fullmatch(r'[a-z]:\\windows\\system32\\userinit\.exe,?', cmd.strip().lower()):
            return risk.SAFE, 'The normal Windows sign-in program.', 'Nothing to do.'
        return risk.HIGH, 'An extra program was added to the Windows sign-in step. This is a classic way malware hides.', 'Run a Defender Offline scan, then remove the extra entry.'
    if where == 'IFEO debugger':
        return risk.HIGH, 'Windows is told to start "%s" instead of %s. Malware uses this to block security tools or to hijack programs.' % (cmd, e.get('Name')), 'Unless you set this up for a debugger, run a Defender Offline scan.'
    if where == 'AppInit DLLs':
        on = 'LoadAppInit=1' in e.get('Name', '')
        return (risk.HIGH if on else risk.MEDIUM), 'A DLL is loaded into every program that starts%s.' % ('' if on else ' (currently switched off)'), 'Look up the DLL named; old keyboard or display software sometimes does this, malware too.'
    if LOLBIN.search(cmd):
        return risk.HIGH, 'Starts a built-in Windows tool in a way malware uses to download or hide code (%s).' % cmd[:80], 'If you do not recognise it, run a Defender Offline scan and remove the entry.'
    if sig == 'HashMismatch':
        return risk.HIGH, 'The program\'s signature is broken: the file was changed after it was signed.', 'Run a Defender Offline scan. Reinstall the program it belongs to.'
    if not e.get('Exists'):
        return risk.LOW, 'Points to a file that no longer exists (left over from removed software).', 'Harmless; you can remove it with Task Manager > Startup apps or the program\'s uninstaller.'
    if sig == 'Valid' and MICROSOFT.search(signer):
        return risk.SAFE, 'Part of Windows or Microsoft software (signed by Microsoft).', 'Nothing to do.'
    if sig == 'Valid':
        who = (signer or '').strip().rstrip('.') or 'a known publisher'
        return risk.LOW, 'Signed by %s.' % who, 'Fine if you installed software from %s.' % (who if signer else 'them')
    if USER_WRITABLE.search(path):
        return risk.HIGH, 'An unsigned program starts by itself from a personal or temporary folder, where malware usually lives.', 'Scan it with Malware Detection; if you do not know it, remove the entry and the file.'
    return risk.MEDIUM, 'Unsigned program that starts by itself. Many small free programs are unsigned, but so is malware.', 'Make sure you recognise it. Scan the file with Malware Detection.'


def check():
    rows = []
    for e in H.ps(SCRIPT, timeout=600):
        lvl, what, todo = classify(e)
        rows.append({'level': lvl, 'where': e.get('Where'), 'name': e.get('Name'), 'cmd': e.get('Cmd'), 'path': e.get('Path'), 'signer': e.get('Signer') or '',
                     'what': what, 'todo': todo})
    from . import defender
    ex = defender.exclusions()
    if ex:
        rows.append({'level': risk.MEDIUM, 'where': 'Defender exclusions', 'name': '%d item(s)' % len(ex), 'cmd': '; '.join(ex)[:300], 'path': '', 'signer': '',
                     'what': 'Defender skips these files/folders. You or a program added them; malware sometimes adds itself here to hide.',
                     'todo': 'Remove any you did not add: Windows Security > Virus & threat protection > Manage settings > Exclusions.'})
    hosts = os.path.join(H.SYSROOT, 'System32', 'drivers', 'etc', 'hosts')
    try:
        lines = [l.strip() for l in open(hosts, errors='replace') if l.strip() and not l.strip().startswith('#')]
    except OSError:
        lines = []
    bad = [l for l in lines if re.search(r'(microsoft|windowsupdate|google|bank|paypal|amazon|apple|github|x\.com|grok)', l, re.I)]
    if bad:
        rows.append({'level': risk.MEDIUM, 'where': 'hosts file', 'name': '%d redirect(s)' % len(bad), 'cmd': '; '.join(bad)[:300], 'path': hosts, 'signer': '',
                     'what': 'Well-known websites are redirected by the hosts file. Malware does this to block updates or fake bank sites; ad blockers do it too.',
                     'todo': 'Open the hosts file in Notepad (as admin) and remove lines you did not add.'})
    rows.sort(key=lambda r: (risk.ORDER.get(r['level'], 9), r['where'] or '', r['name'] or ''))
    return rows
