"""Execute the unchanged runner cleanup reader with synthetic Linux custody.

Only systemctl is substituted: this container has no systemd user manager.
The real runuser, identities, proc inspection, locks and records are exercised.
"""
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

sys.path.insert(0,'/src/proxmox/bootstrap')
from ups_backup_cleanup import RUNNER


def main():
    assert os.geteuid()==0 and socket.gethostname()=='homelab-ups-runner-fixture'
    assert Path('/.dockerenv').is_file()
    subprocess.run(['useradd','-u','1234','-M','fixture-runner'],check=True)
    root=Path('/var/lib/homelab-applications');root.mkdir()
    schedule=root/'backup-controller/schedules';schedule.mkdir(parents=True)
    cfg={'runner_vmid':900,'runner_hostname':socket.gethostname(),'actor_uid':1234,
         'actor':'fixture-runner','group':'fixture','members':[610,611]}
    def save(path,value):
        path.write_text(json.dumps(value));path.chmod(0o600);os.chown(path,1234,1234)
    save(schedule/'homelab-backup-fixture.json',{'group':{'name':'fixture','members':{
        'first':{'vmid':610,'state_root':str(root)},'second':{'vmid':611,'state_root':str(root)}}}})
    paths=[root/'database-network.lock']
    for vmid in cfg['members']:
        (root/str(vmid)).mkdir();paths.extend(root/str(vmid)/name for name in ('workflow.lock','deployment.lock'))
    for path in paths:path.touch();os.chown(path,1234,1234)
    def call(action,ok=True):
        p=subprocess.run(['/usr/bin/python3','-I','-B','-c',RUNNER,json.dumps(cfg),action],capture_output=True,timeout=8)
        assert (p.returncode==0)==ok,p.stderr.decode(errors='replace')[-1000:]
        return json.loads(p.stdout) if ok else None
    assert call('cancel')=={'gate_closed':True,'stop_requested':True}
    call('cancel',False)  # exclusive boot gate prevents a repeated stop
    assert call('status')=={'stopped':True,'locks_free':True,'views_released':True}
    with paths[-1].open('rb') as stream:
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB);call('status',False)
    worker=subprocess.Popen(['/usr/bin/python3','-c','import time;time.sleep(30)','backup_controller.py'],user=1234)
    try:assert call('status')['stopped'] is False
    finally:worker.terminate();worker.wait(timeout=5)
    generation='a'*32;operation=root/'backup-groups'/generation;member=operation/'first';member.mkdir(parents=True)
    save(root/'610/BACKUP-HOLD.json',{'generation':generation,'operation':str(operation),'member':'first'})
    save(member/'file-view-request.json',{'generation':generation})
    call('status',False)
    save(member/'file-view-released.json',{'schema':'homelab-backup-file-view-v1','generation':generation,'status':'released'})
    assert call('status')['views_released'] is True
    assert (root/'610/BACKUP-HOLD.json').is_file() and (Path('/run')/'homelab-backup-shutdown').is_file()
    print(json.dumps({'one_stop_only':True,'actual_user_and_locks':True,'active_worker_refused':True,
        'missing_view_release_refused':True,'released_view_accepted':True,'hold_preserved':True,
        'systemctl_is_test_substitute':True}))


if __name__=='__main__':main()
