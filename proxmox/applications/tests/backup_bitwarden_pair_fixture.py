"""Exercise the selected MariaDB dump format against synthetic attachment data.

Runs one local image by immutable ID, without a network or production mounts.
The container and private synthetic copies are removed after retaining results.
"""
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_bitwarden_pair


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True)
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    if not re.fullmatch('sha256:[0-9a-f]{64}',args.image) or args.out.exists():
        raise ValueError('Use one immutable local fixture image and a new result path')
    os.umask(0o077)
    name='homelab-attachment-fixture-'+uuid.uuid4().hex[:16]
    report={'image':args.image,'container':name,'production_contact':False,'checks':{}}
    cid=None
    def run(argv, data=None, timeout=30):
        result=subprocess.run(argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
        if result.returncode:
            raise RuntimeError('Fixture command failed: '+str(argv[:3])+' '+result.stderr.decode()[:1000])
        return result.stdout
    def sql(text):
        return run(['docker','exec','-i',cid,'mariadb','--no-defaults','--protocol=socket','-uroot',
                    '--batch','--skip-column-names'],text.encode())
    try:
        owner=str(os.getuid())+':'+str(os.getgid())
        mounts=[]
        for path,size in (('/var/lib/mysql','768m'),('/run/mysqld','16m'),('/capture','32m'),('/tmp','64m')):
            mounts += ['--tmpfs',path+':rw,nosuid,nodev,uid='+str(os.getuid())+',gid='+str(os.getgid())+',mode=0700,size='+size]
        cid=run(['docker','create','--pull','never','--name',name,'--label','homelab.fixture=attachment-pair',
            '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--user',owner,'--memory','768m','--cpus','1','--pids-limit','128','--restart','no',
            *mounts,'--mount','type=bind,src='+str(Path(__file__).resolve().parents[1])+',dst=/source,readonly',
            '-e','MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1',args.image,'mariadbd','--skip-networking',
            '--event-scheduler=OFF','--skip-log-bin','--character-set-server=utf8mb4',
            '--collation-server=utf8mb4_uca1400_ai_ci']).decode().strip()
        actual=json.loads(run(['docker','inspect',cid]))[0]
        assert re.fullmatch('[0-9a-f]{64}',cid) and actual['Image']==args.image
        assert actual['HostConfig']['NetworkMode']=='none' and actual['HostConfig']['ReadonlyRootfs']
        assert actual['HostConfig']['CapDrop']==['ALL'] and actual['Config']['User']==owner
        assert len(actual['Mounts'])==1 and actual['Mounts'][0]['Destination']=='/source' and not actual['Mounts'][0]['RW']
        run(['docker','start',cid]); deadline=time.monotonic()+90
        while True:
            ready=subprocess.run(['docker','exec',cid,'mariadb-admin','--no-defaults','-uroot','ping'],capture_output=True,timeout=5)
            if ready.returncode==0: break
            if time.monotonic()>=deadline: raise TimeoutError('Fixture database did not start')
            time.sleep(.25)
        version=sql('SELECT VERSION(),@@event_scheduler;').decode().strip()
        assert version.startswith('12.3.3-') and version.endswith('\tOFF')
        report['server']=version
        cipher='d678e3df-4ffd-4119-bbb5-668bc527192a'; attachment='a'*32
        metadata=json.dumps({attachment:{'Size':'23','Validated':True,'FileName':'encrypted-test',
                                         'Key':'synthetic-only','TempMetadata':None}})
        sql("CREATE DATABASE vault; CREATE TABLE vault.Cipher(Id CHAR(36) PRIMARY KEY, Attachments LONGTEXT, Data LONGTEXT) ENGINE=InnoDB; "
            "INSERT INTO vault.Cipher VALUES ('"+cipher+"',CONVERT(0x"+metadata.encode().hex()+" USING utf8mb4),'apostrophe '' and unicode é'),"
            "('e678e3df-4ffd-4119-bbb5-668bc527192a',NULL,'second native dump tuple');")
        run(['docker','exec',cid,'python3','/source/backup_mariadb.py','--target','/capture',
             '--datadir','/var/lib/mysql','--schema','vault','--timeout','60'],timeout=90)
        with tempfile.TemporaryDirectory(prefix='attachment-pair-fixture-') as temporary:
            scratch=Path(temporary); scratch.chmod(0o700)
            for leaf in ('applications.sql','metadata.json'):
                (scratch/leaf).write_bytes(run(['docker','exec',cid,'cat','/capture/'+leaf]))
            exported=json.loads((scratch/'metadata.json').read_text())
            dump=(scratch/'applications.sql').read_bytes()
            report['tuple_separators']={name:dump.count(value) for name,value in
                (('compact',b'),('),('space',b'), ('),('newline',b'),\n('))}
            index=backup_bitwarden_pair.extract(scratch/'applications.sql','vault',exported['export_started_ns'],
                                                max_bytes=1024**2,deadline=time.monotonic()+10)
            assert index['references']==[{'path':cipher+'/'+attachment,'size':23}]
            report['checks']['actual_dump_reference_index']=True
            sql('DROP DATABASE vault;')
            run(['docker','exec','-i',cid,'mariadb','--no-defaults','--protocol=socket','-uroot'],
                (scratch/'applications.sql').read_bytes())
            restored=sql("SELECT Attachments FROM vault.Cipher WHERE Id='"+cipher+"';").decode().strip()
            assert json.loads(restored)==json.loads(metadata)
            assert sql('SELECT COUNT(*) FROM vault.Cipher;').strip()==b'2'
            report['checks']['complete_insert_restore']=True
            report['dump_bytes']=(scratch/'applications.sql').stat().st_size
        report['passed']=True
    except BaseException as error:
        report.update(passed=False,error_type=type(error).__name__,error=str(error))
    finally:
        if cid:
            current=json.loads(run(['docker','inspect',cid]))[0]
            assert current['Id']==cid and current['Name']=='/'+name and current['Image']==args.image
            run(['docker','rm','-f','-v',cid]); report['disposable_removed']=True
        args.out.write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report))
    return 0 if report.get('passed') else 1


if __name__=='__main__':
    raise SystemExit(main())
