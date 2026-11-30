"""Restricted host transport for enrolled guests' temporary selected-file views.

Install only with the protected root-owned public bundle and a restricted SSH
forced command. The caller selects an enrolled guest and a new operation, never
an arbitrary host path, command, dataset or snapshot to delete.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import select
import time

import backup_group
import backup_policy
import backup_snapshot
from backup_group import require
from private_io import decode_json, encoded, private_directory, write_new

SCHEMA='homelab-backup-file-view-v1'
ROOT=Path('/var/lib/homelab-backup-host')


def command(argv, *, timeout=30):
    """Fixed bounded local host tools; no inherited environment or shell."""
    process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    raw=bytearray();deadline=time.monotonic()+timeout
    try:
        while True:
            remaining=deadline-time.monotonic()
            require(remaining>0 and select.select([process.stdout],[],[],remaining)[0],
                    'The host file-view command exceeded its deadline')
            chunk=os.read(process.stdout.fileno(),min(65536,1024**2+1-len(raw)))
            if not chunk:break
            raw.extend(chunk)
            require(len(raw)<=1024**2,'The host file-view command exceeded its output bound')
        require(process.wait(timeout=max(.01,deadline-time.monotonic()))==0,
                'The selected host file-view command failed; preserve the operation')
        return raw.decode('utf-8')
    finally:
        if process.poll() is None:
            process.kill();process.wait()
        process.stdout.close()


def root_uid(raw):
    """Support split unprivileged maps while refusing any host-root mapping."""
    require(isinstance(raw,str) and 0<len(raw)<=65536,'Bound the guest UID mapping')
    rows=[]
    for line in raw.splitlines():
        fields=line.split()
        require(len(fields)==3 and all(part.isdigit() for part in fields), 'Use complete guest UID mappings')
        start,host,count=map(int,fields)
        require(host>0 and count>0 and start+count<=2**32 and host+count<=2**32,
                'Refuse a host-root or overflowing UID mapping')
        rows.append((start,host,count))
    require(0<len(rows)<=64 and sum(start==0 for start,_,_ in rows)==1,
            'Bind exactly one mapped guest root')
    for offset in (0,1):
        ordered=sorted(rows,key=lambda row:row[offset])
        require(all(left[offset]+left[2]<=right[offset] for left,right in zip(ordered,ordered[1:])),
                'Refuse overlapping UID mappings')
    return next(host for start,host,_ in rows if start==0)


def request(value):
    """A caller can name only the current guest, exact inventory and fresh run."""
    require(isinstance(value,dict) and set(value)=={'schema','vmid','generation','inventory_sha256'}
            and value['schema']==SCHEMA and type(value['vmid']) is int
            and 100<=value['vmid']<=999999999
            and isinstance(value['generation'],str) and re.fullmatch('[0-9a-f]{32}',value['generation'])
            and isinstance(value['inventory_sha256'],str)
            and re.fullmatch('[0-9a-f]{64}',value['inventory_sha256']),
            'Use the closed enrolled file-view request')
    return value


def directory(root,relative):
    """Walk only real directories beneath a pinned guest-root descriptor."""
    require(isinstance(relative,str) and relative and not relative.startswith('/')
            and all(part not in ('','.','..') for part in relative.split('/')),
            'Use a literal guest-relative directory')
    fd=os.dup(root)
    try:
        for part in relative.split('/'):
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=child
        return fd
    except BaseException:
        os.close(fd);raise


def read_coverage(root,uid):
    """Read one protected installed inventory, without opening secrets or app data."""
    parent=directory(root,'etc/homelab-backup')
    try:
        info=os.fstat(parent)
        require(info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700,
                'Preserve the installed guest backup directory owner')
        fd=os.open('coverage.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_uid==uid and before.st_nlink==1
                    and stat.S_IMODE(before.st_mode)==0o600 and before.st_size<=1024**2,
                    'Read the protected installed backup inventory')
            raw=stream.read(1024**2+1)
            after=os.fstat(stream.fileno())
            require(len(raw)==before.st_size and (before.st_dev,before.st_ino,before.st_mtime_ns,before.st_ctime_ns)
                    ==(after.st_dev,after.st_ino,after.st_mtime_ns,after.st_ctime_ns),
                    'Preserve a changing installed backup inventory')
        return decode_json(raw)
    finally:
        os.close(parent)


def mounts(config,vmid,execute=command):
    """Derive actual storage from PVE, with non-ZFS mounts represented explicitly."""
    result=[]
    for name,raw in config.items():
        if name!='rootfs' and not re.fullmatch(r'mp[0-9]+',name):
            continue
        require(isinstance(raw,str) and 0<len(raw)<=4096,'Bind the current PVE mount declaration')
        fields=raw.split(',');volume=fields[0];options={}
        for field in fields[1:]:
            key,separator,value=field.partition('=')
            require(separator and key not in options,'Refuse duplicate PVE mount options')
            options[key]=value
        target='/' if name=='rootfs' else options.get('mp')
        backup_snapshot.path(target)
        source=None
        if not volume.startswith('/'):
            require(re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]*:subvol-'+str(vmid)+r'-disk-[0-9]+',volume),
                    'Use this guest\'s existing managed subvolume')
            host=execute(['/usr/sbin/pvesm','path',volume]).strip()
            backup_snapshot.path(host)
            fs=json.loads(execute(['/usr/bin/findmnt','--json','--target',host,
                                  '--output','SOURCE,FSTYPE,TARGET,FSROOT']))['filesystems']
            require(isinstance(fs,list) and len(fs)==1 and fs[0]['target']==host and fs[0]['fsroot']=='/',
                    'Bind the exact host mount for the managed subvolume')
            if fs[0]['fstype']=='zfs':
                source=backup_snapshot.dataset(fs[0]['source'])
        result.append({'path':target,'dataset':source})
    return result


def open_guest(value,opened,execute=command):
    """Pin the running guest's root/mount namespace and current coverage identity."""
    vmid=value['vmid'];base='/nodes/'+socket.gethostname()+'/lxc/'+str(vmid)
    config=json.loads(execute(['/usr/bin/pvesh','get',base+'/config','--current','1','--output-format','json']))
    require(config.get('unprivileged')==1 and config.get('protection')==1 and not config.get('lock'),
            'Use only a protected running unprivileged enrolled guest')
    pid=execute(['/usr/bin/lxc-info','-n',str(vmid),'-pH']).strip()
    require(re.fullmatch('[1-9][0-9]*',pid),'Bind the running guest init process')
    proc=Path('/proc')/pid
    uid=root_uid((proc/'uid_map').read_text())
    root=os.open(proc/'root',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);opened.callback(os.close,root)
    namespace=os.open(proc/'ns/mnt',os.O_RDONLY|os.O_CLOEXEC);opened.callback(os.close,namespace)
    inventory=read_coverage(root,uid)
    require(backup_group.inventory_digest(inventory)==value['inventory_sha256']
            and inventory.get('schema')=='homelab-pbs-coverage-v1'
            and inventory.get('owner')=={'node':socket.gethostname(),'vmid':vmid,'hostname':config.get('hostname')},
            'Bind the exact installed guest backup enrollment')
    backup_policy.validate(inventory['job'])
    require(inventory['job']['capture'].get('file_views')=='zfs',
            'Deploy the selected live file-view policy before host capture')
    selected=backup_snapshot.select(inventory,mounts(config,vmid,execute))
    def unchanged():
        require(execute(['/usr/bin/lxc-info','-n',str(vmid),'-pH']).strip()==pid
                and os.stat(proc/'ns/mnt').st_ino==os.fstat(namespace).st_ino
                and (os.stat(proc/'root').st_dev,os.stat(proc/'root').st_ino)
                    ==(os.fstat(root).st_dev,os.fstat(root).st_ino)
                and json.loads(execute(['/usr/bin/pvesh','get',base+'/config','--current','1','--output-format','json']))==config,
                'The selected guest identity or mounts changed')
    unchanged()
    return root,namespace,inventory,selected,unchanged


def prepare_views(root,namespace,views):
    """Resolve read-only snapshot views in the owning guest's mount namespace.

    Only this trusted Python process enters the namespace; no guest executable
    runs with host privilege. The pinned root descriptor prevents path escape.
    """
    original=os.open('/proc/self/ns/mnt',os.O_RDONLY|os.O_CLOEXEC)
    try:
        os.setns(namespace,0)
        for row in views:
            fd=directory(root,row['view'].lstrip('/'))
            try:
                require(os.fstatvfs(fd).f_flag & os.ST_RDONLY,'Require a read-only owning-guest snapshot view')
            finally:
                os.close(fd)
    finally:
        os.setns(original,0);os.close(original)


def serve(incoming,outgoing,execute=command):
    """Lease one view set over its existing SSH connection, then exact cleanup."""
    require(os.geteuid()==0,'Install the restricted host file-view capability before capture')
    value=request(backup_group.message(incoming,timeout=15))
    private_directory(ROOT)
    parent=ROOT/str(value['vmid']);private_directory(parent,create=not parent.exists())
    operation=parent/value['generation'];private_directory(operation,create=True)
    records=0
    def record(stage,result):
        nonlocal records
        write_new(operation/(str(records)+'-'+stage+'.json'),encoded(result));records+=1
    record('request',value)
    try:
        with ExitStack() as opened:
            root,namespace,inventory,selected,unchanged=open_guest(value,opened,execute)
            with backup_snapshot.views(selected,value['generation'],execute,record) as views:
                prepare_views(root,namespace,views);unchanged()
                backup_group.send(outgoing,{'schema':SCHEMA,'generation':value['generation'],'views':views})
                finish=backup_group.message(incoming,timeout=inventory['job']['limits']['timeout_seconds'])
                require(finish=={'action':'release','generation':value['generation']},
                        'Release only this connection\'s owned file views')
        record('complete',{'status':'released'})
        backup_group.send(outgoing,{'schema':SCHEMA,'generation':value['generation'],'status':'released'})
    except BaseException as error:
        record('failed',{'status':'failed','automatic_retry':False,**backup_group.failure(error,'file-view')})
        raise


def main():
    """A forced command supplies no shell or arbitrary snapshot operation."""
    os.umask(0o077)
    require(sys.argv[1:]==[] and os.environ.get('SSH_ORIGINAL_COMMAND')=='views',
            'Use only the restricted file-view transport')
    def interrupted(signum,frame):
        raise InterruptedError('The file-view connection was interrupted')
    for signum in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(signum,interrupted)
    serve(sys.stdin.buffer,sys.stdout.buffer)


if __name__=='__main__':
    try:main()
    except Exception:
        raise SystemExit('File-view operation refused or failed; preserve its protected evidence') from None
