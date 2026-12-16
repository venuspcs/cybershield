"""Microsoft Defender (built into Windows): status, definition updates, scans, threats and its quarantine."""
import glob, ntpath, os, re
from . import winhost as H


def mpcmdrun():
    """Newest MpCmdRun.exe (the platform folder is updated monthly; the Program Files copy can be old)."""
    plat = sorted(glob.glob(os.path.join(H.program_data(), 'Microsoft', 'Windows Defender', 'Platform', '*', 'MpCmdRun.exe')),
                  key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r'[.-]', os.path.basename(os.path.dirname(p)))])
    if plat:
        return plat[-1]
    p = os.path.join(H.program_files(), 'Windows Defender', 'MpCmdRun.exe')
    return p if os.path.isfile(p) else ''


def available():
    return bool(mpcmdrun())


def status():
    """Plain dict, or {'error': ...}."""
    try:
        r = H.ps("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
                 "AntivirusSignatureVersion,AntivirusSignatureAge,QuickScanAge,FullScanAge,IsTamperProtected,AMRunningMode,"
                 "@{n='SigUpdated';e={$_.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm')}}", timeout=60)
        return r[0] if r else {'error': 'Defender did not answer'}
    except Exception as e:
        return {'error': str(e)}


def plain_status(s):
    """[(protection, ok?, state, meaning)]"""
    if s.get('error'):
        return [('Microsoft Defender', False, 'not answering', 'Windows\' built-in antivirus did not answer (%s). Another antivirus may have replaced it.' % s['error'][:120])]
    mode = str(s.get('AMRunningMode') or '')
    rows = []
    if mode.lower().startswith('passive') or not s.get('AntivirusEnabled'):
        rows.append(('Microsoft Defender', False, 'passive / off', 'Another antivirus is in charge, or Defender is turned off. CyberShield scans still work in passive mode.'))
    else:
        rows.append(('Microsoft Defender', True, 'on', 'Windows\' built-in antivirus is protecting this computer.'))
    rt = bool(s.get('RealTimeProtectionEnabled'))
    rows.append(('Real-time protection', rt, 'on' if rt else 'OFF', 'Files are checked the moment they are opened or downloaded.' if rt else
                 'Files are NOT checked as they arrive. Turn it on in Windows Security > Virus & threat protection > Manage settings.'))
    age = s.get('AntivirusSignatureAge')
    fresh = isinstance(age, int) and age <= 3
    rows.append(('Virus definitions', fresh, ('%s day(s) old' % age) if isinstance(age, int) else 'unknown',
                 'Version %s, updated %s. %s' % (s.get('AntivirusSignatureVersion', '?'), s.get('SigUpdated', '?'),
                                                  'Up to date.' if fresh else 'Press "Update definitions" to get the newest ones.')))
    tp = s.get('IsTamperProtected')
    rows.append(('Tamper protection', bool(tp), 'on' if tp else 'off', 'Stops malware from switching Defender off.' if tp else
                 'Malware could switch Defender off. Turn it on in Windows Security > Virus & threat protection settings.'))
    qa = s.get('QuickScanAge')
    rows.append(('Last quick scan', isinstance(qa, int) and qa < 8, ('%s day(s) ago' % qa) if isinstance(qa, int) and qa < 10000 else 'never', 'A quick scan checks the places malware usually hides.'))
    return rows


def update_args():
    return [mpcmdrun(), '-SignatureUpdate']


def scan_args(kind, path=''):
    """kind: quick | full | path. Defender removes or quarantines what it finds on its own."""
    exe = mpcmdrun()
    if kind == 'quick':
        return [exe, '-Scan', '-ScanType', '1']
    if kind == 'full':
        return [exe, '-Scan', '-ScanType', '2']
    return [exe, '-Scan', '-ScanType', '3', '-File', safe_path(path)]


def safe_path(path):
    """A custom-scan target is always a full, existing-style Windows path (C:\\... or \\\\server\\share): never something that
    starts with '-' or '/', which MpCmdRun would read as another option, and never quotes or control characters."""
    p = str(path or '')
    if not ntpath.isabs(p):
        p = os.path.abspath(p)
    if not re.match(r'^([A-Za-z]:\\|\\\\[^\\])', p) or re.search(r'[\x00-\x1f"]', p) or len(p) > 32000:
        raise ValueError('bad scan path')
    return p


def parse_scan(text):
    """(threat count, [(file, threat)]) from MpCmdRun output."""
    m = re.findall(r'found (\d+) threats?', text, re.I)
    n = int(m[-1]) if m else (0 if re.search(r'found no threats', text, re.I) else 0)
    hits = []
    for block in re.split(r'-{5,}', text):
        t = re.search(r'Threat\s*:\s*(.+)', block)
        f = re.search(r'file\s*:\s*(.+)', block)
        if t:
            hits.append(((f.group(1).strip() if f else '(see Defender)'), t.group(1).strip()))
    return max(n, len(hits)), hits


HANDLED_CODES = ('0x80508033', '0x80508023')


def already_handled(text, n):
    """True when Defender found threats but its clean-up step failed only because real-time protection had already removed or
    quarantined them (MpCmdRun hr=0x80508033)."""
    t = (text or '').lower()
    return n > 0 and (any(c in t for c in HANDLED_CODES) or 'cleaning failed' in t)


def rows_from_history(n, path='', days=1):
    """[(file, threat, what happened)] for the newest detections, when MpCmdRun counted threats but did not name them."""
    rows = [((t.get('Files') or '(see Defender)'), t.get('Name') or '?', t.get('Action') or 'handled') for t in recent_threats(days) if t.get('When')]
    if path:
        p = path.lower().replace('/', '\\')
        mine = [r for r in rows if p in r[0].lower()]
        rows = mine or rows
    return rows[:max(n, 1)]


def recent_threats(days=30):
    try:
        return H.ps("$t = @{}; Get-MpThreat | ForEach-Object { $t[[string]$_.ThreatID] = $_ }; "
                    "Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-%d) } | Sort-Object InitialDetectionTime -Descending | "
                    "Select-Object -First 200 | ForEach-Object { $th = $t[[string]$_.ThreatID]; [pscustomobject]@{ "
                    "When=$_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'); Name=$(if ($th) { $th.ThreatName } else { [string]$_.ThreatID }); "
                    "Files=(($_.Resources | ForEach-Object { $_ -replace '^file:_','' }) -join '; '); "
                    "Action=$(switch ([int]$_.ThreatStatusID) { 1 {'found'} 2 {'cleaned'} 3 {'quarantined'} 4 {'removed'} 5 {'allowed'} 6 {'blocked'} 102 {'quarantine failed'} 103 {'removal failed'} 107 {'blocked'} default {'status ' + $_.ThreatStatusID} }) } }" % int(days), timeout=90)
    except Exception as e:
        return [{'When': '', 'Name': 'Could not read Defender\'s history', 'Files': str(e)[:200], 'Action': ''}]


def remove_active():
    H.ps('Remove-MpThreat; "ok"', timeout=600)


def quarantine_list():
    """[(threat name, file, when)] from Defender's quarantine. Needs admin."""
    r = H.run([mpcmdrun(), '-Restore', '-ListAll'], timeout=120)
    out = []
    name = ''
    for line in (r.out + '\n' + r.err).splitlines():
        m = re.match(r'\s*ThreatName\s*=\s*(.+)', line)
        if m:
            name = m.group(1).strip(); continue
        m = re.match(r'\s*file:(.+?)\s+quarantined at\s+(.+)$', line.strip(), re.I)
        if m and name:
            out.append((name, m.group(1).strip(), m.group(2).strip()))
    if not out and r.rc != 0 and 'No items' not in r.out:
        raise RuntimeError((r.out + r.err).strip()[:300] or 'Defender did not list its quarantine (admin needed).')
    return out


NAME_OK = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 :/._!@#()+-]{0,200}$')


def restore(name, path=''):
    if not NAME_OK.match(str(name or '')):
        raise ValueError('bad threat name')
    args = [mpcmdrun(), '-Restore', '-Name', name]
    if path:
        args += ['-FilePath', safe_path(path)]
    r = H.run(args, timeout=180)
    if r.rc != 0:
        raise RuntimeError((r.out + r.err).strip()[:300] or 'restore failed')
    return r.out.strip()


def purge_days():
    try:
        v = H.ps('(Get-MpPreference).QuarantinePurgeItemsAfterDelay', timeout=60)
        return int(v[0]) if v else 90
    except Exception:
        return 90


def offline_scan():
    """Microsoft Defender Offline scan: the computer restarts in about a minute and scans before Windows loads."""
    H.ps('Start-MpWDOScan; "ok"', timeout=120)


def exclusions():
    try:
        r = H.ps("$p = Get-MpPreference; @($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch 'N/A' }", timeout=60)
        return [str(x) for x in r if x]
    except Exception:
        return None
