"""Persist and recover retained MQTT state with one signal and no source restart."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_mosquitto


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True);parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    assert re.fullmatch('sha256:[0-9a-f]{64}',args.image) and not args.out.exists()
    os.umask(0o077); owned=[]; report={'image':args.image,'production_contact':False,'checks':{}}
    def run(argv,timeout=20):
        result=subprocess.run(argv,capture_output=True,timeout=timeout)
        if result.returncode:raise RuntimeError(str(argv[:3])+': '+result.stderr.decode()[:1000])
        return result.stdout
    temporary=tempfile.TemporaryDirectory(prefix='mqtt-persistence-fixture-')
    try:
        root=Path(temporary.name).resolve()
        for name in ('config','data','restored','operation'):(root/name).mkdir(mode=0o700)
        (root/'config/mosquitto.conf').write_text('listener 1883 127.0.0.1\nallow_anonymous true\n'
            'persistence true\npersistence_location /mosquitto/data/\nautosave_interval 1800\n')
        def create(data):
            name='homelab-mqtt-persist-fixture-'+uuid.uuid4().hex[:12]
            cid=run(['docker','create','--pull','never','--name',name,'--restart','no',
                '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--user',str(os.getuid())+':'+str(os.getgid()),'--memory','128m','--cpus','1','--pids-limit','32',
                '--label','com.docker.compose.project=fixture','--label','com.docker.compose.service=mqtt',
                '--mount','type=bind,src='+str(root/'config')+',dst=/mosquitto/config,readonly',
                '--mount','type=bind,src='+str(data)+',dst=/mosquitto/data',
                '--tmpfs','/tmp:rw,nosuid,nodev,mode=1777,size=16m',args.image]).decode().strip()
            owned.append((cid,name));run(['docker','start',cid])
            deadline=time.monotonic()+15
            while True:
                p=subprocess.run(['docker','exec',cid,'mosquitto_pub','-h','127.0.0.1',
                    '-t','fixture-ready','-m','ready'],capture_output=True,timeout=5)
                if p.returncode==0:break
                if time.monotonic()>=deadline:raise TimeoutError('Private broker did not start')
                time.sleep(.2)
            return cid
        source=create(root/'data')
        before=json.loads(run(['docker','inspect',source]))[0]
        run(['docker','exec',source,'mosquitto_pub','-h','127.0.0.1','-q','1','-r',
             '-t','fixture/retained','-m','invented captured value'])
        class Engine:
            deadline=time.monotonic()+30
            signals=0
            def run(self,argv,output=None):
                if argv[:2]==['docker','compose']:
                    raw=(source+'\n').encode()
                else:
                    if argv[:3]==['docker','kill','--signal=USR1']:self.signals+=1
                    raw=run(argv)
                if output is not None:
                    with output.open('xb') as stream:stream.write(raw)
        engine=Engine()
        producer={'type':'compose','project':'fixture','services':['mqtt'],
                  'file':'/opt/homelab-app/compose.yml'}
        # Use the normal helper with actual Docker identity/mount/signal checks.
        # Only compose lookup is local fixture identity instead of a production project.
        app={'adapter':'mqtt','storage':{role:{'path':str(root/role),'include':True}
            for role in ('config','data')},'producer':producer}
        report['checks']['persistence']=backup_mosquitto.flush(app,root/'operation',engine)
        assert engine.signals==1
        shutil.copyfile(root/'data/mosquitto.db',root/'restored/mosquitto.db')
        run(['docker','exec',source,'mosquitto_pub','-h','127.0.0.1','-q','1','-r',
             '-t','fixture/retained','-m','later source value'])
        target=create(root/'restored')
        def retained(cid):return run(['docker','exec',cid,'mosquitto_sub','-h','127.0.0.1',
            '-t','fixture/retained','-C','1','-W','5'])
        assert retained(target)==b'invented captured value\n'
        assert retained(source)==b'later source value\n'
        after=json.loads(run(['docker','inspect',source]))[0]
        assert before['State']['StartedAt']==after['State']['StartedAt'] and after['State']['Running']
        assert before['State']['Pid']==after['State']['Pid']
        report['checks']['independent_restore_and_source_continuity']=True
        report['passed']=True
    except BaseException as error:
        report.update(passed=False,error_type=type(error).__name__,error=str(error))
    finally:
        removed=[]
        for cid,name in reversed(owned):
            current=json.loads(run(['docker','inspect',cid]))[0]
            assert current['Id']==cid and current['Image']==args.image and current['Name']=='/'+name
            run(['docker','rm','-f','-v',cid]);removed.append(name)
        temporary.cleanup()
        report['disposables_removed']=removed
        args.out.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
    return 0 if report.get('passed') else 1


if __name__=='__main__':raise SystemExit(main())
