"""Run the installed immutable UPS launchers in disposable Linux custody."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys

sys.path.insert(0,'/src/proxmox/bootstrap')
import ups_access


def main():
    assert os.geteuid()==0 and socket.gethostname()=='homelab-ups-bundle-fixture'
    assert Path('/.dockerenv').is_file()
    out=Path('/tmp/ups-bundle-fixture');out.mkdir(mode=0o700)
    value=ups_access.bundle(out);destination=Path(value['ups_destination'])
    destination.parent.mkdir(parents=True,mode=0o755)
    shutil.copytree(out/'host-bundle/applications',destination)
    # Source bundle preparation is private; installed ancestors must be public
    # executable so the unprivileged NUT timer can verify the same root files.
    for parent in (destination,destination.parent,destination.parent.parent):parent.chmod(0o755)
    launcher=out/'host-ups-launcher.py'
    def call(command,payload=b'{}\n'):
        return subprocess.run(['/usr/bin/python3','-I','-B',str(launcher)],input=payload,capture_output=True,
            env={'PATH':'/usr/bin:/bin','SSH_ORIGINAL_COMMAND':command},timeout=8)
    good=call('version');assert good.returncode==0,good.stderr.decode()
    assert json.loads(good.stdout)=={'schema':'homelab-ups-capability-v1','source_hash':value['ups_source_hash'],'changed':False}
    assert call('arbitrary-shell').returncode!=0
    invalid=call('plan');assert invalid.returncode==1 and json.loads(invalid.stdout)['status']=='held'
    runtime=out/'host-ups-runtime';runtime.chmod(0o755)
    launch=subprocess.run([str(runtime),'invalid'],capture_output=True,timeout=8)
    assert launch.returncode==1 and json.loads(launch.stdout)['status']=='unconfirmed'
    target=destination/'ups_runtime.py';target.chmod(0o644);target.write_text(target.read_text()+'\n# changed\n');target.chmod(0o444)
    assert call('version').returncode!=0
    print(json.dumps({'actual_dependency_closure':True,'exact_version':True,'arbitrary_command_refused':True,
        'configuration_imported':True,'executable_runtime_hook':True,'changed_bundle_refused':True,
        'target_or_power_operations':False}))


if __name__=='__main__':main()
