"""Disposable, internal-network Linux fixture; SHUTDOWNCMD only writes a marker.

Run only in the named fixture container, never on a host or production guest.
The real Debian upsmon/upssched/upsc run against a tiny synthetic NUT server.
"""
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

sys.path.insert(0, '/src/proxmox/bootstrap')
import host_ups
import ups_backup_cleanup


def wait_for(predicate, seconds):
    end = time.monotonic()+seconds
    while time.monotonic() < end:
        if predicate(): return
        time.sleep(.2)
    raise AssertionError('The isolated package fixture exceeded its allowance')


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    flags = 'OL'
    login = False
    forbidden = False


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        while raw := self.rfile.readline(512):
            command = raw.decode('ascii').strip()
            if command.startswith(('USERNAME ', 'PASSWORD ')):
                reply = 'OK'
            elif command == 'LOGIN ups':
                self.server.login = True; reply = 'OK'
            elif command == 'GET VAR ups ups.status':
                reply = 'VAR ups ups.status "'+self.server.flags+'"'
            elif command == 'GET NUMLOGINS ups':
                reply = 'NUMLOGINS ups 1'
            elif command == 'LOGOUT':
                self.wfile.write(b'OK Goodbye\n'); return
            else:
                if command.startswith(('SET ', 'INSTCMD ', 'FSD ', 'MASTER ', 'PRIMARY ')):
                    self.server.forbidden = True
                reply = 'ERR FEATURE-NOT-SUPPORTED'
            self.wfile.write((reply+'\n').encode())


def main():
    assert socket.gethostname() == 'homelab-ups-fixture' and os.geteuid() == 0
    assert Path('/.dockerenv').is_file()
    assert sys.argv[1:] in ([], ['critical'])
    nut = pwd.getpwnam('nut')
    root = Path('/tmp/ups-fixture'); root.mkdir(mode=0o755)
    directory = Path('/run/nut'); directory.mkdir(exist_ok=True)
    directory.chmod(0o770); os.chown(directory, 0, nut.pw_gid)
    address = socket.gethostbyname(socket.gethostname())
    assert address.startswith('198.18.250.')
    value = {'schema':host_ups.SCHEMA, 'enabled':True, 'node':socket.gethostname(),
        'host_address':'198.18.249.10', 'server':{'address':address,'port':3493,
        'ups':'ups','username':'fixture'}, 'on_battery_seconds':30,
        'cleanup_timeout_seconds':30,'cleanup_failure':'hold-shutdown',
        'backup':{'runner_vmid':900,'runner_hostname':'fixture-runner','actor_uid':1000,
        'actor':'runner','group':'nightly','members':[610]}}
    # This is the sole substitution: the root shutdown action records a UID.
    recorder = root/'record.py'
    recorder.write_text("import os,pathlib\npathlib.Path('/tmp/ups-fixture/shutdown-uid').write_text(str(os.geteuid()))\n")
    launcher = root/'hook'
    launcher.write_text('#!/usr/bin/python3 -I\nimport sys\nsys.dont_write_bytecode=True\nsys.path.insert(0,"/src/proxmox/bootstrap")\n'
                        'import ups_runtime\nraise SystemExit(ups_runtime.main())\n')
    launcher.chmod(0o755)
    rendered = host_ups.render(value,'public-fixture-only')
    rendered['upsmon.conf'] = rendered['upsmon.conf'].replace(
        'SHUTDOWNCMD "'+host_ups.HELPER+' shutdown"',
        'SHUTDOWNCMD "/usr/bin/python3 '+str(recorder)+'"')
    rendered['upssched.conf'] = rendered['upssched.conf'].replace(host_ups.HELPER,str(launcher))
    for name, text in rendered.items():
        path = Path('/etc/nut')/name; path.write_text(text)
        os.chown(path,0,nut.pw_gid); path.chmod(0o640)
    Path(host_ups.CONFIG).write_text(json.dumps(value)); Path(host_ups.CONFIG).chmod(0o644)
    server = Server((address,3493),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    check = subprocess.run(['/usr/sbin/runuser','-u','nut','--',str(launcher),'check'],
                           capture_output=True,timeout=12)
    assert check.returncode == 0, (check.stdout,check.stderr)
    log = (root/'monitor.log').open('wb')
    monitor = subprocess.Popen(['/usr/sbin/upsmon','-F'],stdout=log,stderr=subprocess.STDOUT,
                               start_new_session=True)
    marker = root/'shutdown-uid'
    try:
        wait_for(lambda:server.login,15)
        pidfile = Path('/run/nut/upsmon.pid')
        assert pidfile.is_file()
        child = int(pidfile.read_text())
        assert Path('/proc',str(child)).stat().st_uid == nut.pw_uid
        if sys.argv[1:] == ['critical']:
            # NAS-origin critical/FSD must bypass the 30-second local timer.
            begin = time.monotonic(); server.flags = 'OB LB FSD'
            wait_for(marker.exists,20)
            assert marker.read_text() == '0' and not server.forbidden
            print(json.dumps({'critical_server_signal':True,'shutdown_hook_uid':0,
                'elapsed_seconds':round(time.monotonic()-begin,2),'local_timer_seconds':30,
                'server_power_commands':False}),flush=True)
            return
        # An outage long enough for NUT to observe it, then restored power.
        server.flags = 'OB'
        wait_for(lambda:Path('/run/nut/homelab-upssched.pipe').exists(),12)
        server.flags = 'OL'
        end = time.monotonic()+36
        while time.monotonic() < end:
            assert not marker.exists(); time.sleep(.5)
        print(json.dumps({'online_cancel':True,'monitor_child_unprivileged':True}),flush=True)
        # The second complete timer must signal the same unprivileged monitor.
        server.flags = 'OB'
        wait_for(marker.exists,47)
        assert marker.read_text() == '0' and not server.forbidden
        print(json.dumps({'battery_expiry':True,'shutdown_hook_uid':0,
            'server_power_commands':False,'custom_systemd_units':False}),flush=True)
    except BaseException:
        log.flush()
        print((root/'monitor.log').read_text()[-5000:],file=sys.stderr)
        raise
    finally:
        if monitor.poll() is None:
            os.killpg(monitor.pid,signal.SIGTERM)
            try: monitor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(monitor.pid,signal.SIGKILL);monitor.wait(timeout=5)
        log.close();server.shutdown();server.server_close()


if __name__ == '__main__': main()
