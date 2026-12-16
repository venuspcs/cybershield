import argparse, json, os, subprocess, sys


def main():
    if sys.platform == 'win32':
        from .winmain import main as wmain
        return wmain()
    ap = argparse.ArgumentParser(prog='cybershield', description='CyberShield: free security suite')
    ap.add_argument('--version', action='store_true')
    ap.add_argument('--watch', action='store_true', help='background protection (tray, intrusion alerts, Downloads/USB watch, scheduled scans)')
    ap.add_argument('--open-link', metavar='URL', help='Link Guard: check a link, then open it in the real browser')
    ap.add_argument('--minimized', action='store_true', help='same as --watch (kept for old autostart entries)')
    ap.add_argument('--selftest', action='store_true', help='print what CyberShield can see on this computer (no admin service)')
    ap.add_argument('--scan', metavar='PATH'); ap.add_argument('--quarantine', action='store_true')
    ap.add_argument('--q-list', action='store_true'); ap.add_argument('--q-restore', metavar='ID'); ap.add_argument('--q-delete', metavar='ID')
    ap.add_argument('--linkcheck', metavar='URL'); ap.add_argument('--intrusion', action='store_true')
    ap.add_argument('--classify', metavar='FILE', help='risk-classify saved rkhunter output (testing)')
    ap.add_argument('--defs', metavar='FILE', help='summarize saved freshclam output (testing)')
    ap.add_argument('--split-preview', action='store_true', help='show which apps/addresses would skip the VPN (no changes)')
    ap.add_argument('--screenshots', metavar='DIR'); ap.add_argument('--scan-path', metavar='PATH'); ap.add_argument('--rk-sample', metavar='FILE')
    a, rest = ap.parse_known_args()
    from . import VERSION, host, clamav, quarantine, firewall, intrusion, rootkit, vpn, linkcheck, components, risk, defs, watcher, autostart, linkguard
    if a.version:
        print('CyberShield', VERSION); return 0
    if a.open_link or (rest and rest[0].startswith(('http://', 'https://'))):
        from .gui import open_link
        return open_link(a.open_link or rest[0])
    if a.watch or a.minimized:
        return watcher.run()
    if a.selftest:
        d = {'version': VERSION, 'flatpak': host.in_flatpak(), 'platform_ok': host.platform_ok(), 'components': components.check(),
             'clamav': clamav.version(), 'firewall': firewall.backend(), 'firewall_on': firewall.is_on(), 'rootkit_tools': rootkit.tools(),
             'pkexec': host.which('pkexec'), 'python3_host': host.which('python3'), 'nmcli': vpn.nmcli_ok(), 'full_journal': intrusion.can_read_full_journal(),
             'background_running': watcher.running(), 'autostart': autostart.enabled(), 'link_default': linkguard.current_default(),
             'vpn_connections': vpn.connections() if vpn.nmcli_ok() else None, 'quarantine_items': len(quarantine.items())}
        print(json.dumps(d, indent=1)); return 0
    if a.split_preview:
        cg, ips, found = vpn.split_targets({'apps': ['Grok Bot'], 'destinations': []})
        print(json.dumps({'apps_found': found, 'cgroups': cg, 'addresses': ips}, indent=1)); return 0
    if a.classify:
        rows = risk.classify_all(risk.group_rkhunter(open(a.classify).read()))
        print(json.dumps(rows, indent=1)); return 0
    if a.defs:
        print(json.dumps(defs.summarize(open(a.defs).read()), indent=1)); return 0
    if a.scan:
        if not clamav.available():
            print('ClamAV not installed'); return 2
        r = subprocess.run(clamav.scan_args([a.scan]), capture_output=True, text=True)
        hits = [h for h in (clamav.parse_line(l, [os.path.abspath(a.scan)]) for l in r.stdout.splitlines()) if h]
        out = {'code': r.returncode, 'found': hits, 'summary': clamav.parse_summary(r.stdout)}
        if a.quarantine:
            out['quarantined'] = [quarantine.add(p, s) for p, s in hits]
        print(json.dumps(out, indent=1)); return 0
    if a.q_list:
        print(json.dumps(quarantine.items(), indent=1)); return 0
    if a.q_restore:
        print(json.dumps(quarantine.restore(a.q_restore))); return 0
    if a.q_delete:
        quarantine.delete(a.q_delete); print('deleted'); return 0
    if a.linkcheck:
        print(json.dumps(linkcheck.check(a.linkcheck), indent=1)); return 0
    if a.intrusion:
        d = intrusion.failed_logins(24, as_root=False); d['local_lines'] = len(d['local_lines'])
        print(json.dumps({'logins': d, 'ports': intrusion.listening()}, indent=1)); return 0
    if a.screenshots:
        from .gui import screenshots
        print(json.dumps(screenshots(a.screenshots, a.scan_path, demo_rootkit=a.rk_sample), indent=1)); return 0
    from .gui import run
    return run()


if __name__ == '__main__':
    sys.exit(main())
