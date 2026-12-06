"""Exercise the exact cleanup reader in a disposable, networkless Linux guest."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

sys.path.insert(0,'/src/proxmox/bootstrap')
from ups_backup_cleanup import GUEST


def main():
    assert os.geteuid()==0 and socket.gethostname()=='homelab-ups-guest-fixture'
    assert Path('/.dockerenv').is_file()
    coverage=Path('/etc/homelab-backup/coverage.json')
    coverage.write_text(json.dumps({'owner':{'vmid':610,'hostname':socket.gethostname()},
                                   'job':{'staging':{'path':'/backup-stage'}}}))
    coverage.chmod(0o600)
    root=Path('/backup-stage/.homelab-backup');root.mkdir(mode=0o700)
    def check(success=True):
        value=subprocess.run(['/usr/bin/python3','-I','-B','-c',GUEST,'610'],
                             capture_output=True,timeout=5)
        assert (value.returncode==0)==success, value.stderr.decode('utf-8','replace')[-2000:]
        return json.loads(value.stdout) if success else None
    assert check()=={'worker_stopped':True,'cleanup_settled':True}
    worker=subprocess.Popen(['/usr/bin/python3','-c','import time;time.sleep(30)','backup_worker.py'])
    try:
        assert check()=={'worker_stopped':False,'cleanup_settled':True}
    finally:worker.terminate();worker.wait(timeout=5)
    generation='a'*32;operation=root/generation;operation.mkdir(mode=0o700)
    pending=root/'PENDING';pending.write_text(json.dumps({'generation':generation}));pending.chmod(0o600)
    payload=operation/'payload';payload.mkdir();(payload/'retained').write_bytes(b'preserve partial evidence')
    check(False)
    proof=operation/'settled.json'
    proof.write_text(json.dumps({'schema':'homelab-backup-settled-v1','generation':generation,
        'services_resumed':True,'staging_cleanup':'complete','backup_success':False}));proof.chmod(0o600)
    assert check()=={'worker_stopped':True,'cleanup_settled':True}
    assert pending.is_file() and (payload/'retained').read_bytes()==b'preserve partial evidence'
    proof.rename(operation/'original-proof.json');proof.symlink_to(operation/'original-proof.json')
    check(False)
    print(json.dumps({'idle':True,'active_worker_refused':True,'missing_settlement_refused':True,
        'settled_failure_accepted':True,'linked_proof_refused':True,'payload_and_pending_preserved':True}))


if __name__=='__main__':main()
