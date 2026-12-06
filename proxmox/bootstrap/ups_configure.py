"""Fixed host UPS configuration capability; never accept code or shell commands.

Operator bootstrap installs the package and this immutable public bundle.
Protected CD may subsequently apply only the closed NUT configuration. Failed
updates remain held with private preimages; this is not a recovery interface.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import sys
import time

import host_ups
import ups_runtime

ROOT = Path('/etc/nut')
STATE = Path('/var/lib/homelab-ups')
FILES = ('nut.conf', 'upsmon.conf', 'upssched.conf', 'homelab-ups.json')
PACKAGE = '2.8.1-5+deb13u1'


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit=65536):
    ups_runtime.directory(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        host_ups.require(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1
                         and not before.st_mode&0o022 and before.st_size<=limit)
        raw=stream.read(limit+1);after=os.fstat(stream.fileno())
        host_ups.require(len(raw)<=limit and (before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                         ==(after.st_size,after.st_mtime_ns,after.st_ctime_ns))
        return raw


def command(run, argv):
    result=run(argv,timeout=15)
    host_ups.require(result.returncode==0,'The fixed UPS configuration operation did not complete')
    return result.stdout.decode('utf-8')


def service(run):
    raw=command(run,['/usr/bin/systemctl','show','nut-monitor.service','-p','ActiveState','-p','MainPID',
                     '-p','UnitFileState','-p','FragmentPath','-p','DropInPaths'])
    return dict(line.split('=',1) for line in raw.splitlines())


def standard_service(state):
    host_ups.require(state.get('FragmentPath') in ('/usr/lib/systemd/system/nut-monitor.service',
        '/lib/systemd/system/nut-monitor.service') and state.get('DropInPaths')=='',
        'Use the packaged NUT monitor without custom units or drop-ins')


def verify_service(value,run):
    state=service(run);standard_service(state)
    if value['enabled']:
        host_ups.require(state.get('ActiveState')=='active' and state.get('MainPID','0').isdigit()
                         and int(state['MainPID'])>0 and state.get('UnitFileState')=='enabled',
                         'The packaged NUT monitor did not become active and boot-enabled')
    else:
        host_ups.require(state.get('ActiveState') in ('inactive','failed') and state.get('MainPID')=='0'
                         and state.get('UnitFileState')=='disabled')


def current(run):
    """Adopt only untouched package defaults, or the exact previously owned files."""
    ups_runtime.directory(ROOT);ups_runtime.directory(STATE)
    host_ups.require(not (STATE/'configuration-pending.json').exists()
                     and not (STATE/'configuration-pending.json').is_symlink(),
                     'Preserve the incomplete UPS configuration attempt')
    host_ups.require(not (ups_runtime.RUNTIME/'committed.json').exists()
                     and not (ups_runtime.RUNTIME/'committed.json').is_symlink(),
                     'Host shutdown is already committed')
    version=command(run,['/usr/bin/dpkg-query','-W','-f=${Version}','nut-client']).strip()
    host_ups.require(version==PACKAGE,'Use the qualified Debian NUT client version')
    state=service(run);standard_service(state)
    owner=STATE/'configuration-owner.json'
    files={name:read(ROOT/name) for name in FILES[:3]}
    if owner.exists() or owner.is_symlink():
        files[FILES[3]]=read(ROOT/FILES[3])
        proof=json.loads(read(owner))
        host_ups.require(proof=={'schema':'homelab-ups-owned-v1','files':{k:digest(v) for k,v in files.items()}},
                         'Preserve changed NUT configuration instead of overwriting it')
    else:
        host_ups.require(not (ROOT/FILES[3]).exists() and not (ROOT/FILES[3]).is_symlink())
        raw=command(run,['/usr/bin/dpkg-query','-W','-f=${Conffiles}','nut-client'])
        defaults={parts[0]:parts[1] for line in raw.splitlines() if len(parts:=line.split())==2}
        host_ups.require(all(defaults.get(str(ROOT/name))==hashlib.md5(data).hexdigest()
                             for name,data in files.items()),'Preserve an existing nondefault NUT installation')
        host_ups.require(state.get('ActiveState') in ('inactive','failed') and state.get('MainPID')=='0')
    return files


def desired(value,password):
    files={key:text.encode() for key,text in host_ups.render(value,password).items()}
    files[FILES[3]]=encoded(value)
    return files


def plan(value,password,run=ups_runtime.execute):
    host_ups.validate(value)
    host_ups.require(os.geteuid()==0 and socket.gethostname()==value['node'])
    previous=current(run); following=desired(value,password)
    identity={'before':{k:digest(v) for k,v in previous.items()},
              'after':{k:digest(v) for k,v in following.items()},'package':PACKAGE}
    return {'plan_sha256':digest(encoded(identity)),'changed':previous!=following},previous,following


def authenticate(value,password):
    """Qualify this one monitor credential, without requesting primary privileges."""
    with socket.create_connection((value['server']['address'],value['server']['port']),timeout=8) as channel:
        with channel.makefile('rwb',buffering=0) as stream:
            def exchange(line):
                stream.write(line.encode('ascii')+b'\n');raw=stream.readline(1025)
                host_ups.require(len(raw)<=1024 and raw.endswith(b'\n'))
                return raw.decode('ascii').strip()
            for line in ('USERNAME '+value['server']['username'],
                         'PASSWORD "'+password.replace('\\','\\\\').replace('"','\\"')+'"',
                         'LOGIN '+value['server']['ups']):
                host_ups.require(exchange(line)=='OK','The selected NUT monitor login was not accepted')
            host_ups.require(exchange('LOGOUT').startswith('OK'))


def replace(path,data,group,mode):
    """Replace only a checked fixed pathname from its root-owned sibling directory."""
    temporary=path.with_name('.'+path.name+'.new')
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as stream:
        os.fchown(stream.fileno(),0,group);os.fchmod(stream.fileno(),mode)
        stream.write(data);stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def apply(value,password,selected,run=ups_runtime.execute,login=authenticate):
    ups_runtime.directory(STATE)
    fd=os.open(STATE/'configuration.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as lock:
        info=os.fstat(lock.fileno())
        host_ups.require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and not info.st_mode&0o077)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        proposal,previous,following=plan(value,password,run)
        host_ups.require(selected==proposal['plan_sha256'],'The UPS configuration preimage changed')
        if not proposal['changed']:
            verify_service(value,run)
            return {**proposal,'status':'unchanged'}
        host_ups.require(ups_runtime.status(value,run)=={'OL'},'Change UPS configuration only on stable mains power')
        login(value,password)
        event=str(time.time_ns())+'-'+str(os.getpid());attempt=STATE/('configuration-'+event)
        attempt.mkdir(mode=0o700)
        for name,raw in previous.items():
            descriptor=os.open(attempt/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(descriptor,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        pending=STATE/'configuration-pending.json'
        ups_runtime.write(pending,{'attempt':attempt.name,**proposal})
        # Stop only the packaged monitor, never a guest or a backup operation.
        command(run,['/usr/bin/systemctl','stop','nut-monitor.service'])
        group=pwd.getpwnam('nut').pw_gid
        for name,raw in following.items():replace(ROOT/name,raw,group,0o640)
        if value['enabled']:
            command(run,['/usr/bin/systemctl','enable','nut.target','nut-monitor.service'])
            command(run,['/usr/bin/systemctl','start','nut-monitor.service'])
        else:
            command(run,['/usr/bin/systemctl','disable','nut-monitor.service'])
        verify_service(value,run)
        host_ups.require({name:read(ROOT/name) for name in FILES}==following)
        replace(STATE/'configuration-owner.json',encoded({'schema':'homelab-ups-owned-v1',
            'files':{k:digest(v) for k,v in following.items()}}),0,0o600)
        result={**proposal,'status':'applied','monitor_enabled':value['enabled'],'preimages_preserved':True}
        ups_runtime.write(attempt/'result.json',result)
        pending.unlink()
        directory=os.open(STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
        return result


def main():
    try:
        action=os.environ.get('SSH_ORIGINAL_COMMAND','')
        host_ups.require(not sys.argv[1:] and action in ('plan','apply'))
        raw=sys.stdin.buffer.read(65537);host_ups.require(len(raw)<=65536)
        value=json.loads(raw)
        host_ups.closed(value,('configuration','password') if action=='plan' else ('configuration','password','plan_sha256'))
        if action=='plan':result=plan(value['configuration'],value['password'])[0]
        else:
            host_ups.require(re.fullmatch('[0-9a-f]{64}',value['plan_sha256']))
            result=apply(value['configuration'],value['password'],value['plan_sha256'])
        print(json.dumps(result));return 0
    except Exception as error:
        print(json.dumps({'status':'held','error_type':type(error).__name__,'automatic_retry':False}));return 1


if __name__=='__main__':raise SystemExit(main())
