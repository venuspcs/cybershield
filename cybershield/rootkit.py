"""Rootkit checks with rkhunter or chkrootkit, run by the root helper, with risk levels from risk.py."""
from . import host, root, risk


def tools():
    return [t for t in ('rkhunter', 'chkrootkit') if host.which(t)]


def check(tool, on_line=None):
    """Blocking (worker thread). Returns sorted rows with level/finding/explain/action."""
    d = root.call('rkhunter_check' if tool == 'rkhunter' else 'chkrootkit_check', on_line=on_line)
    out = d.get('out', '')
    findings = risk.group_rkhunter(out) if tool == 'rkhunter' else risk.group_chkrootkit(out)
    paths = sorted({p for f in findings for p in risk.paths_in(f)})[:200]
    verify = {}
    if paths:
        try:
            verify = root.call('dpkg_verify', {'paths': paths}, timeout=1800).get('results', {})
        except Exception:
            verify = {}
    return {'rc': d.get('rc'), 'rows': risk.classify_all(findings, verify), 'raw': out}


def accept_changes(on_line=None):
    return root.call('rkhunter_propupd', on_line=on_line)
