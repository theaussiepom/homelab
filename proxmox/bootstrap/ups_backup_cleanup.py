"""Bounded cancellation of the existing backup unit; never delete backup data.

Fixed programs run through the host's pct, without a root SSH key in the runner.
Only control metadata and process identities are inspected, never payloads.
"""
import json
import time

from host_ups import require, validate

# Shared stdlib-only readers are included verbatim in both fixed pct programs.
READERS = r'''
import fcntl,json,os,pwd,re,socket,stat,subprocess,sys
from pathlib import Path
from contextlib import ExitStack
def need(ok):
    if not ok: raise ValueError('UPS cleanup state is unconfirmed')
def read(path, owner, limit=1048576):
    path=Path(path)
    for parent in path.parents:
        need(stat.S_ISDIR(parent.lstat().st_mode))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid==owner and before.st_nlink==1
             and not before.st_mode&0o022 and before.st_size<=limit)
        raw=stream.read(limit+1);after=os.fstat(stream.fileno())
        need(len(raw)<=limit and (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
             ==(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns))
    return json.loads(raw)
def absent(path):
    return not path.exists() and not path.is_symlink()
def active(owner, needles):
    entries=list(Path('/proc').iterdir());need(len(entries)<65536)
    for row in entries:
        if not row.name.isdigit(): continue
        try:
            if row.stat().st_uid!=owner: continue
            raw=(row/'cmdline').read_bytes()
            need(len(raw)<1048576)
            # Exclude this fixed observer, whose argv embeds these literals.
            if int(row.name)==os.getpid(): continue
            if any(token in raw for token in needles): return True
        except FileNotFoundError: continue
    return False
'''

RUNNER = READERS + r'''
cfg=json.loads(sys.argv[1]);mode=sys.argv[2]
need(os.geteuid()==0 and socket.gethostname()==cfg['runner_hostname'])
uid=cfg['actor_uid'];actor=cfg['actor'];need(pwd.getpwuid(uid).pw_name==actor)
unit='homelab-backup-'+cfg['group'];root=Path('/var/lib/homelab-applications')
schedule=read(root/'backup-controller/schedules'/(unit+'.json'),uid)
rows=schedule['group']['members']
need(schedule['group']['name']==cfg['group'] and {r['vmid'] for r in rows.values()}==set(cfg['members'])
     and all(r['state_root']==str(root) for r in rows.values()))
gate=Path('/run/homelab-backup-shutdown')
prefix=['/usr/sbin/runuser','-u',actor,'--','/usr/bin/env','-i','PATH=/usr/bin:/bin',
        'XDG_RUNTIME_DIR=/run/user/'+str(uid),
        'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/'+str(uid)+'/bus','/usr/bin/systemctl','--user']
if mode=='cancel':
    fd=os.open(gate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    with os.fdopen(fd,'w') as stream:
        stream.write('UPS shutdown: no new captures until reboot\n');stream.flush();os.fsync(stream.fileno())
    subprocess.run(prefix+['stop','--no-block',unit+'.timer',unit+'.service'],check=True,
                   stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    print(json.dumps({'gate_closed':True,'stop_requested':True}))
else:
    need(mode=='status' and gate.is_file() and gate.lstat().st_uid==0 and not gate.is_symlink())
    result=subprocess.run(prefix+['show',unit+'.service','-p','ActiveState','-p','MainPID'],
        check=True,capture_output=True,text=True,timeout=5)
    state=dict(line.split('=',1) for line in result.stdout.splitlines())
    stopped=state.get('ActiveState') in ('inactive','failed') and state.get('MainPID')=='0'
    stopped=stopped and not active(uid,[b'backup_controller.py',b'backup_worker.py',b'homelab-host-backup.py'])
    views=True;locks=False
    if stopped:
        with ExitStack() as opened:
            paths=[root/'database-network.lock']+[root/str(vmid)/leaf for vmid in sorted(cfg['members'])
                   for leaf in ('workflow.lock','deployment.lock')]
            for path in paths:
                stream=opened.enter_context(os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb'))
                info=os.fstat(stream.fileno());need(stat.S_ISREG(info.st_mode) and info.st_uid==uid and info.st_nlink==1)
                fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
            locks=True
            for member,row in rows.items():
                need(re.fullmatch('[A-Za-z0-9_.-]+',member))
                hold=root/str(row['vmid'])/'BACKUP-HOLD.json'
                if absent(hold): continue
                value=read(hold,uid);generation=value['generation']
                need(re.fullmatch('[0-9a-f]{32}',generation))
                operation=root/'backup-groups'/generation
                need(value['operation']==str(operation) and value['member']==member)
                evidence=operation/member
                if not absent(evidence/'file-view-request.json'):
                    released=read(evidence/'file-view-released.json',uid)
                    views=views and released=={'schema':'homelab-backup-file-view-v1',
                        'generation':generation,'status':'released'}
    print(json.dumps({'stopped':stopped,'locks_free':locks,'views_released':views}))
'''

GUEST = READERS + r'''
vmid=int(sys.argv[1]);need(os.geteuid()==0)
coverage=read('/etc/homelab-backup/coverage.json',0)
need(coverage['owner']['vmid']==vmid and coverage['owner']['hostname']==socket.gethostname())
root=Path(coverage['job']['staging']['path'])/'.homelab-backup'
need(root.is_absolute() and '..' not in root.parts and str(root)==str(root.resolve()))
quiet=not active(0,[b'backup_worker.py',b'proxmox-backup-client'])
settled=True
if not absent(root/'PENDING'):
    generation=read(root/'PENDING',0)['generation'];need(re.fullmatch('[0-9a-f]{32}',generation))
    value=read(root/generation/'settled.json',0)
    settled=value=={'schema':'homelab-backup-settled-v1','generation':generation,
        'services_resumed':True,'staging_cleanup':'complete','backup_success':False}
print(json.dumps({'worker_stopped':quiet,'cleanup_settled':settled}))
'''


def query(execute, vmid, program, *args, timeout=10):
    """Use the existing root pct transport, bounded stdin-free output and fixed code."""
    result = execute(['/usr/sbin/pct', 'exec', str(vmid), '--', '/usr/bin/python3', '-I', '-B',
                      '-c', program, *args], timeout=timeout)
    require(result.returncode == 0, 'Backup shutdown verification is not complete')
    return json.loads(result.stdout)


def cleanup(value, execute, *, clock=time.monotonic, sleep=time.sleep):
    """Close admission once, cancel once, then await affirmative cleanup evidence.

    Exceptions remain uncertain, never successful cleanup. A later retry only
    observes status; it never resubmits stop or removes a failure/hold record.
    """
    validate(value)
    cfg = value['backup']; end = clock()+value['cleanup_timeout_seconds']
    bound = json.dumps(cfg, separators=(',', ':'))
    start = query(execute, cfg['runner_vmid'], RUNNER, bound, 'cancel')
    require(start == {'gate_closed': True, 'stop_requested': True})
    while clock() < end:
        try:
            status = query(execute, cfg['runner_vmid'], RUNNER, bound, 'status',
                           timeout=min(10, max(.1, end-clock())))
            if status == {'stopped': True, 'locks_free': True, 'views_released': True}:
                for vmid in cfg['members']:
                    require(clock() < end, 'Backup cleanup exhausted its finite allowance')
                    proof = query(execute, vmid, GUEST, str(vmid), timeout=min(10, max(.1,end-clock())))
                    require(proof == {'worker_stopped': True, 'cleanup_settled': True},
                            'A backup worker has not confirmed cleanup')
                return {'settled': True, 'gate_closed': True, 'failed_evidence_preserved': True}
        except (OSError, ValueError, TimeoutError):
            pass
        sleep(min(1, max(0, end-clock())))
    return {'settled': False, 'gate_closed': True, 'failed_evidence_preserved': True}
