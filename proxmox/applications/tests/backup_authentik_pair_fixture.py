"""Native PostgreSQL dump/reference/strict restore fixture; no app or host contact."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_authentik_pair as pair


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True); parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    if not re.fullmatch('sha256:[0-9a-f]{64}',args.image) or args.out.exists():
        raise ValueError('Use an exact local image and new fixture receipt')
    os.umask(0o077); owned=[]; report={'image':args.image,'production_contact':False,'checks':{}}
    def run(argv,data=None,timeout=30):
        result=subprocess.run(argv,input=data,capture_output=True,timeout=timeout)
        if result.returncode:
            raise RuntimeError(str(argv[:3])+': '+result.stderr.decode()[:1500])
        return result.stdout
    def sql(cid,user,text,database='postgres'):
        return run(['docker','exec','-i',cid,'psql','-X','-U',user,'-d',database,'-v','ON_ERROR_STOP=1','-At'],text.encode())
    def create(user):
        name='homelab-authentik-file-fixture-'+uuid.uuid4().hex[:12]
        cid=run(['docker','create','--pull','never','--name',name,'--restart','no',
            '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--user','70:70','--memory','384m','--cpus','1','--pids-limit','128',
            '--tmpfs','/var/lib/postgresql:rw,nosuid,nodev,uid=70,gid=70,mode=0700,size=256m',
            '--tmpfs','/var/run/postgresql:rw,nosuid,nodev,uid=70,gid=70,mode=0700,size=16m',
            '--tmpfs','/tmp:rw,nosuid,nodev,uid=70,gid=70,mode=0700,size=32m',
            '-e','POSTGRES_HOST_AUTH_METHOD=trust','-e','POSTGRES_USER='+user,
            args.image,'postgres','-c','listen_addresses=','-c','max_connections=12',
            '-c','shared_buffers=32MB']).decode().strip()
        owned.append((cid,name))
        actual=json.loads(run(['docker','inspect',cid]))[0]
        assert actual['Image']==args.image and actual['HostConfig']['NetworkMode']=='none'
        assert actual['HostConfig']['ReadonlyRootfs'] and actual['HostConfig']['CapDrop']==['ALL']
        assert actual['Config']['User']=='70:70' and not actual['Mounts']
        run(['docker','start',cid]); deadline=time.monotonic()+60
        while True:
            ready=subprocess.run(['docker','exec',cid,'pg_isready','-U',user],capture_output=True,timeout=5)
            identity=subprocess.run(['docker','exec',cid,'cat','/proc/1/comm'],capture_output=True,timeout=5)
            if ready.returncode==0 and identity.returncode==0 and identity.stdout==b'postgres\n': break
            if time.monotonic()>=deadline: raise TimeoutError('Private PostgreSQL fixture startup expired')
            time.sleep(.25)
        return cid
    try:
        source=create('postgres')
        report['server']=sql(source,'postgres','SHOW server_version;').decode().strip()
        sql(source,'postgres','CREATE DATABASE identity;')
        for table,(_,fields) in pair.FIELDS.items():
            columns=['id integer',*[field+' text' for field in fields]]
            values=['1',*["'logo.png'" if field=='meta_icon' else "''" for field in fields]]
            if table=='authentik_reports_dataexport': columns+=['completed boolean']; values+=['true']
            sql(source,'postgres','CREATE TABLE '+table+' ('+', '.join(columns)+'); '
                'INSERT INTO '+table+' VALUES ('+', '.join(values)+');','identity')
        started=time.time_ns()
        raw=run(['docker','exec',source,'pg_dumpall','--no-password','-U','postgres'])
        with tempfile.TemporaryDirectory(prefix='authentik-file-fixture-') as temporary:
            path=Path(temporary)/'cluster.sql'; path.write_bytes(raw)
            index=pair.extract(path,'identity',started,max_bytes=1024**2,deadline=time.monotonic()+10)
            assert index['references']==[{'storage':'media','path':'public/logo.png'}]
        report['checks']['actual_dump_reference_index']=True; report['dump_bytes']=len(raw)
        target=create('restore_admin')
        run(['docker','exec','-i',target,'psql','-X','-U','restore_admin','-d','postgres',
             '-v','ON_ERROR_STOP=1'],raw)
        restored=sql(target,'restore_admin','SELECT meta_icon FROM authentik_core_application;','identity')
        assert restored==b'logo.png\n'
        report['checks']['strict_cluster_restore']=True; report['passed']=True
    except BaseException as error:
        report.update(passed=False,error_type=type(error).__name__,error=str(error))
    finally:
        removed=[]
        for cid,name in reversed(owned):
            actual=json.loads(run(['docker','inspect',cid]))[0]
            assert actual['Id']==cid and actual['Image']==args.image and actual['Name']=='/'+name
            run(['docker','rm','-f','-v',cid]); removed.append(name)
        report['disposables_removed']=removed
        args.out.write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report))
    return 0 if report.get('passed') else 1


if __name__=='__main__': raise SystemExit(main())
