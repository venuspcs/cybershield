"""Drives roothelper.py over its pipe exactly like the app does since 1.2.0: the helper is started as a fixed program
(python3 -I roothelper.py, like pkexec /usr/libexec/cybershield-root-helper) and spoken to with JSON lines. No code is piped in.
Run it inside 'unshare -rn' to give the helper a private network namespace where it is 'root'."""
import json, os, subprocess, sys
helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'cybershield', 'roothelper.py')
p = subprocess.Popen([sys.executable, '-I', helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, CYBERSHIELD_HELPER_TEST='1'))
print('ready:', p.stdout.readline().decode().strip())
n = 0
def call(action, args=None):
    global n; n += 1
    p.stdin.write((json.dumps({'id': n, 'action': action, 'args': args or {}}) + '\n').encode()); p.stdin.flush()
    lines = 0
    while True:
        m = json.loads(p.stdout.readline())
        if 'line' in m:
            lines += 1; continue
        if m.get('done'):
            r = m.get('result') if m['ok'] else 'ERROR: ' + m['error']
            print(action, '->', (json.dumps(r) if not isinstance(r, str) else r)[:400], '(streamed %d lines)' % lines if lines else '')
            return m
call('ping')
call('rm_everything', {'path': '/'})
call('fw_change', {'kind': 'allow_port', 'value': '22; rm -rf /', 'proto': 'tcp'})
call('fw_change', {'kind': 'block_ip', 'value': '1.2.3.4; reboot'})
call('install', {'components': ['nmap']})
call('nft_table_apply', {'text': 'table inet filter { }'})
call('nft_table_apply', {'text': 'table inet cybershield { }\ntable ip other { }'})
call('nft_table_apply', {'text': 'include "/etc/passwd"'})
tpl = open(os.path.join(os.path.dirname(__file__), 'nft_template.txt')).read()
call('nft_table_apply', {'text': tpl})
call('nft_table_apply', {'text': 'table inet cybershield { chain input { type filter hook input priority 0; bogus syntax } }'})
call('nft_table_get')
cg = sys.argv[1] if len(sys.argv) > 1 else ''
call('split_apply', {'mark': 51820, 'iface': 'pv-test', 'cgroups': [cg] if cg else [], 'ips': ['52.21.130.202', '34.225.159.174', '2a03:2880::1', 'not-an-ip'], 'src4': ['10.2.0.2', 'bad'], 'src6': ['2a07:b944::2:2']})
print(subprocess.run(['/usr/sbin/nft', 'list', 'table', 'inet', 'cybershield_split'], capture_output=True, text=True).stdout)
call('split_apply', {'mark': 51820, 'iface': 'bad name with spaces', 'ips': []})
call('split_clear')
call('dpkg_verify', {'paths': ['/usr/bin/ls', '/etc/hostname', 'relative/path']})
call('move', {'src': '/etc/passwd', 'dst': '/tmp/x'})          # removed in 1.2.0: must say "action not allowed"
call('q_add', {'src': '/proc/self/environ'})                     # refused: never quarantine /proc, /sys, /dev, /run, /boot
call('q_add', {'src': 'relative/path'})                          # refused: bad path
call('q_restore', {'id': '../../etc/shadow'})                    # refused: bad quarantine id
call('q_delete', {'id': '0123456789abcdef; rm -rf /'})           # refused: bad quarantine id
p.stdin.close(); print('helper exit code after window closed:', p.wait(timeout=10))
