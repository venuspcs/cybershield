"""Command line for the Windows build: python -m cybershield [--selftest | --scan PATH | --rootkit | --intrusion | --vpn-check | --screenshots DIR]."""
import argparse, json, sys


def main(argv=None):
    ap = argparse.ArgumentParser(prog='cybershield', description='CyberShield for Windows')
    ap.add_argument('--version', action='store_true')
    ap.add_argument('--selftest', action='store_true', help='what CyberShield can see on this computer (read-only)')
    ap.add_argument('--scan', metavar='PATH', help='Defender scan of one file or folder')
    ap.add_argument('--rootkit', action='store_true', help='startup and rootkit check (read-only)')
    ap.add_argument('--intrusion', action='store_true')
    ap.add_argument('--firewall', action='store_true')
    ap.add_argument('--vpn-check', action='store_true')
    ap.add_argument('--split-preview', action='store_true')
    ap.add_argument('--linkcheck', metavar='URL')
    ap.add_argument('--screenshots', metavar='DIR'); ap.add_argument('--scan-path', metavar='PATH')
    a, _ = ap.parse_known_args(argv)
    from . import VERSION, linkcheck
    from .win import winhost as H, defender, winfw, winevents, autoruns, wgvpn
    out = None
    if a.version:
        print('CyberShield', VERSION); return 0
    if a.selftest:
        out = {'version': VERSION, 'arch': H.arch(), 'python': sys.version.split()[0], 'admin': H.is_admin(), 'defender': defender.available(),
               'defender_status': defender.status(), 'mpcmdrun': defender.mpcmdrun(), 'firewall_on': winfw.is_on(), 'lockout': winevents.lockout_policy(),
               'wireguard': wgvpn.wireguard_exe(), 'vpn': wgvpn.connections() if wgvpn.wireguard_exe() else None, 'curl': H.curl()}
    elif a.scan:
        r = H.run(defender.scan_args('path', a.scan), timeout=900)
        n, hits = defender.parse_scan(r.out)
        found = [(f, t, 'removed or quarantined') for f, t in hits] or (defender.rows_from_history(n, a.scan) if n else [])
        handled = defender.already_handled(r.out, n)
        result = ('no threats found' if n == 0 and r.rc == 0 else
                  '%d threat(s) found and already handled by Defender' % n if handled else
                  '%d threat(s) found and handled by Defender' % n if n else 'the scan did not finish (code %s)' % r.rc)
        out = {'code': r.rc, 'result': result, 'threats': n, 'found': found,
               'tail': [l for l in r.out.strip().splitlines()[-6:] if not (handled and ('Cleaning failed' in l or 'CmdTool: Failed' in l))]}
    elif a.rootkit:
        rows = autoruns.check()
        out = {'counts': {lvl: sum(1 for r in rows if r['level'] == lvl) for lvl in sorted({r['level'] for r in rows})},
               'not_safe': [r for r in rows if not r['level'].startswith('Safe')][:40]}
    elif a.intrusion:
        out = {'ports': winevents.listening(), 'lockout': winevents.plain_lockout(winevents.lockout_policy())}
        try:
            d = winevents.failed_logins(24); out['failed'] = {'events': d['events'], 'local': d['local'], 'by_ip': [{k: v for k, v in e.items()} for e in d['by_ip'][:20]]}
        except Exception as e:
            out['failed'] = 'not readable: %s' % str(e)[:200]
    elif a.firewall:
        out = {'profiles': winfw.plain_profiles(winfw.profiles())}
        try:
            rules = winfw.rules()
            out.update({'rules': len(rules), 'sample': [winfw.plain_rule(r) for r in rules[:15]]})
        except Exception as e:
            out['rules'] = str(e)[:300]
    elif a.vpn_check:
        out = wgvpn.checkup()
    elif a.split_preview:
        out = wgvpn.split_targets({'apps': ['Grok Bot'], 'destinations': []})
    elif a.linkcheck:
        out = linkcheck.check(a.linkcheck)
    elif a.screenshots:
        from .wingui import screenshots
        out = screenshots(a.screenshots, a.scan_path)
    if out is not None:
        sys.stdout.write(json.dumps(out, indent=1, default=str) + '\n'); return 0
    from .wingui import run
    return run()
