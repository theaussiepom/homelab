"""Owned NUT configuration and fixed CD transport; no target or power calls."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ups_configure as config
import ups_deploy as deploy
import ups_access as access
import ups_runtime as runtime
from test_host_ups import configuration


class ConfigureTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        self.base=Path(folder.name);self.root=self.base/'nut';self.root.mkdir()
        self.state=self.base/'state';self.state.mkdir(mode=0o700)
        self.value=configuration();self.password='synthetic-fixture'
        self.defaults={name:('package '+name+'\n').encode() for name in config.FILES[:3]}
        for name,raw in self.defaults.items():(self.root/name).write_bytes(raw)
        self.calls=[];self.running=False;self.enabled=False;self.fail=None;self.flags=b'OL\n'
        stack=contextlib.ExitStack();self.addCleanup(stack.close)
        for obj,name,value in [(config,'ROOT',self.root),(config,'STATE',self.state),
            (runtime,'RUNTIME',self.base/'run')]:stack.enter_context(patch.object(obj,name,value))
        stack.enter_context(patch.object(runtime,'directory'))
        stack.enter_context(patch.object(config.os,'geteuid',return_value=0))
        stack.enter_context(patch.object(config.socket,'gethostname',return_value=self.value['node']))
        stack.enter_context(patch.object(config.pwd,'getpwnam',return_value=SimpleNamespace(pw_gid=os.getgid())))
        stack.enter_context(patch.object(config.os,'fchown'))
        realstat=os.fstat
        def owned(fd):
            original=realstat(fd)
            return SimpleNamespace(**{name:(0 if name=='st_uid' else getattr(original,name))
                for name in dir(original) if name.startswith('st_')})
        stack.enter_context(patch.object(config.os,'fstat',side_effect=owned))

    def execute_fake(self,argv,**kwargs):
        self.calls.append(argv)
        if argv[0]=='/usr/bin/dpkg-query':
            raw=(config.PACKAGE if '-f=${Version}' in argv else ''.join(' '+str(self.root/name)+' '+hashlib.md5(data).hexdigest()+'\n' for name,data in self.defaults.items())).encode()
        elif argv[0]=='/usr/bin/upsc':raw=self.flags
        else:
            self.assertEqual(argv[:2],['/usr/bin/systemctl',argv[1]])
            if argv[1]=='start':self.running=True
            if argv[1]=='stop':self.running=False
            if argv[1]=='enable':self.enabled=True
            if argv[1]=='disable':self.enabled=False
            raw=('ActiveState='+('active' if self.running else 'inactive')+'\nMainPID='+('123' if self.running else '0')+'\nUnitFileState='+('enabled' if self.enabled else 'disabled')+'\nFragmentPath=/usr/lib/systemd/system/nut-monitor.service\nDropInPaths=\n').encode() if argv[1]=='show' else b''
        return subprocess.CompletedProcess(argv,int(self.fail==argv[1]),raw,b'')

    def test_first_apply_preserves_defaults_and_repeat_does_not_restart(self):
        plan,old,new=config.plan(self.value,self.password,self.execute_fake)
        self.assertTrue(plan['changed']);self.assertEqual(old,self.defaults)
        with patch.object(config,'authenticate') as login:
            result=config.apply(self.value,self.password,plan['plan_sha256'],self.execute_fake,login)
            login.assert_called_once_with(self.value,self.password)
        self.assertEqual(result['status'],'applied');self.assertTrue(self.running)
        attempts=list(self.state.glob('configuration-*'));attempt=next(p for p in attempts if p.is_dir())
        for name,raw in self.defaults.items():self.assertEqual((attempt/name).read_bytes(),raw)
        for name,raw in new.items():
            self.assertEqual((self.root/name).read_bytes(),raw)
            self.assertEqual((self.root/name).stat().st_mode&0o777,0o640)
        self.assertFalse((self.state/'configuration-pending.json').exists())
        selected,_,_=config.plan(self.value,self.password,self.execute_fake);self.calls=[]
        self.assertEqual(config.apply(self.value,self.password,selected['plan_sha256'],self.execute_fake)['status'],'unchanged')
        self.assertFalse(any(a[1] in ('stop','start','enable','disable') for a in self.calls))
        self.running=False
        with self.assertRaises(ValueError):config.apply(self.value,self.password,selected['plan_sha256'],self.execute_fake)

    def test_disabled_update_stops_only_monitor_and_keeps_owned_preimages(self):
        self.value['enabled']=False
        selected,_,_=config.plan(self.value,self.password,self.execute_fake)
        result=config.apply(self.value,self.password,selected['plan_sha256'],self.execute_fake,lambda *a:None)
        self.assertFalse(result['monitor_enabled']);self.assertFalse(self.running)
        self.assertIn(['/usr/bin/systemctl','disable','nut-monitor.service'],self.calls)
        self.assertFalse(any('shutdown' in str(a) for a in self.calls))
        self.running=True
        with self.assertRaises(ValueError):config.verify_service(self.value,self.execute_fake)

    def test_drift_and_uncertain_apply_preserve_hold_without_replay(self):
        selected,_,_=config.plan(self.value,self.password,self.execute_fake)
        for wrong in ('0'*64,):
            with self.assertRaises(ValueError):config.apply(self.value,self.password,wrong,self.execute_fake)
        self.flags=b'OB'
        with self.assertRaises(ValueError):config.apply(self.value,self.password,selected['plan_sha256'],self.execute_fake)
        self.flags=b'OL';self.fail='start'
        with self.assertRaises(ValueError):config.apply(self.value,self.password,selected['plan_sha256'],self.execute_fake,lambda *a:None)
        self.assertTrue((self.state/'configuration-pending.json').exists())
        self.calls=[]
        with self.assertRaises(ValueError):config.apply(self.value,self.password,selected['plan_sha256'],self.execute_fake)
        self.assertEqual(self.calls,[])

    def test_nondefault_package_or_changed_owned_files_are_not_adopted(self):
        (self.root/'nut.conf').write_text('foreign')
        with self.assertRaises(ValueError):config.current(self.execute_fake)
        (self.root/'nut.conf').write_bytes(self.defaults['nut.conf'])
        self.running=True
        with self.assertRaises(ValueError):config.current(self.execute_fake)
        self.running=False
        (self.root/config.FILES[3]).write_text('{}')
        with self.assertRaises(ValueError):config.current(self.execute_fake)
        (self.state/'configuration-owner.json').write_text('{}')
        with self.assertRaises(ValueError):config.current(self.execute_fake)

    def test_foreign_unit_and_boot_enablement_drift_are_refused(self):
        for foreign in ({'FragmentPath':'/etc/systemd/system/nut-monitor.service','DropInPaths':''},
                        {'FragmentPath':'/usr/lib/systemd/system/nut-monitor.service','DropInPaths':'/etc/systemd/system/nut-monitor.service.d/local.conf'}):
            with patch.object(config,'service',return_value=foreign),self.assertRaises(ValueError):config.current(self.execute_fake)
        self.running=True;self.enabled=False
        with self.assertRaises(ValueError):config.verify_service(self.value,self.execute_fake)

    def test_reader_rejects_link_oversize_and_unsafe_mode(self):
        target=self.root/'test';target.write_bytes(b'ok')
        self.assertEqual(config.read(target),b'ok')
        with self.assertRaises(ValueError):config.read(target,1)
        target.chmod(0o666)
        with self.assertRaises(ValueError):config.read(target)
        linked=self.root/'link';linked.symlink_to(target)
        with self.assertRaises(OSError):config.read(linked)

    def test_monitor_login_uses_only_secondary_compatible_commands(self):
        stream=io.BytesIO();written=[]
        channel=unittest.mock.MagicMock();channel.__enter__.return_value=channel
        wire=unittest.mock.MagicMock();wire.__enter__.return_value=wire
        channel.makefile.return_value=wire;wire.readline.return_value=b'OK\n'
        wire.write.side_effect=written.append
        with patch.object(config.socket,'create_connection',return_value=channel):
            config.authenticate(self.value,'quoted " value')
            self.assertEqual([r.split(b' ')[0].strip() for r in written],[b'USERNAME',b'PASSWORD',b'LOGIN',b'LOGOUT'])
            self.assertIn(b'\\"',written[1])
            wire.readline.return_value=b'ERR ACCESS-DENIED\n'
            with self.assertRaises(ValueError):config.authenticate(self.value,self.password)
            wire.readline.return_value=b'not terminated'
            with self.assertRaises(ValueError):config.authenticate(self.value,self.password)

    def test_fixed_capability_cli_and_failure_never_print_private_values(self):
        for action in ('plan','apply','other'):
            payload={'configuration':self.value,'password':'PRIVATE'}
            if action=='apply':payload['plan_sha256']='a'*64
            with patch.dict(os.environ,SSH_ORIGINAL_COMMAND=action),patch.object(sys,'argv',['fixed']), \
                patch.object(sys,'stdin',SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode()))), \
                patch.object(config,'plan',return_value=({'changed':True},None,None)), \
                patch.object(config,'apply',return_value={'status':'applied'}),patch('sys.stdout',new_callable=io.StringIO) as output:
                self.assertEqual(config.main(),int(action=='other'));self.assertNotIn('PRIVATE',output.getvalue())
        with patch.dict(os.environ,SSH_ORIGINAL_COMMAND='invalid'),patch.object(sys,'argv',['fixed']), \
                patch('sys.stdout',new_callable=io.StringIO),self.assertRaises(SystemExit) as end:
            runpy.run_path(config.__file__,run_name='__main__')
        self.assertEqual(end.exception.code,1)


class DeployTests(unittest.TestCase):
    def test_version_plan_apply_are_exact_and_unknown_outcome_is_not_retried(self):
        value=configuration();calls=[];changed=True;failure=None
        def run(argv,**kwargs):
            action=argv[-1];calls.append(action)
            self.assertNotIn('PRIVATE',str(argv));payload=json.loads(kwargs['input'])
            if action=='version':result={'schema':'homelab-ups-capability-v1','source_hash':deploy.identity(),'changed':False}
            elif action=='plan':result={'plan_sha256':'a'*64,'changed':changed}
            else:
                self.assertEqual(payload['password'],'PRIVATE')
                result={'plan_sha256':'a'*64,'changed':changed,'status':'applied' if changed else 'unchanged'}
                if changed:result.update(monitor_enabled=True,preimages_preserved=True)
            if action==failure:raise TimeoutError('PRIVATE')
            return subprocess.CompletedProcess(argv,0,json.dumps(result).encode(),b'')
        with patch.object(deploy,'transport',return_value=['ssh']):
            self.assertEqual(deploy.deploy(value,'PRIVATE','key','hosts',run)['status'],'applied')
            self.assertEqual(calls,['version','plan','apply'])
            changed=False;calls=[]
            self.assertEqual(deploy.deploy(value,'PRIVATE','key','hosts',run)['status'],'unchanged')
            failure='apply';calls=[]
            with self.assertRaises(TimeoutError):deploy.deploy(value,'PRIVATE','key','hosts',run)
            self.assertEqual(calls,['version','plan','apply'])
        with self.assertRaises(ValueError):deploy.call(['ssh'],'plan',{},lambda *a,**k:subprocess.CompletedProcess(a,1,b'PRIVATE',b''))

    def test_exact_transport_and_cli_custody_errors_do_not_contact_host(self):
        with patch.object(deploy.bootstrap_ssh,'trust') as trust:
            argv=deploy.transport(configuration(),'/private/key','/private/hosts')
            self.assertEqual(argv[-1],'root@198.18.25.10');self.assertIn('ClearAllForwardings=yes',argv)
            self.assertEqual(trust.call_args.args[0],{'address':'198.18.25.10','hostname':'example-pve'})
        for fail in (False,True):
            with patch.object(sys,'argv',['deploy','--config','/config','--key','/key','--known-hosts','/hosts']), \
                patch.dict(os.environ,HOMELAB_UPS_PASSWORD='PRIVATE'),patch.object(deploy.authored_config,'read',return_value=configuration()), \
                patch.object(deploy,'deploy',return_value={'status':'applied'},side_effect=ValueError('PRIVATE') if fail else None), \
                patch('sys.stdout',new_callable=io.StringIO) as out:
                self.assertEqual(deploy.main(),int(fail));self.assertNotIn('PRIVATE',out.getvalue())
                self.assertNotIn('HOMELAB_UPS_PASSWORD',os.environ)
        with patch.object(sys,'argv',['deploy']),patch('sys.stderr',new_callable=io.StringIO),self.assertRaises(SystemExit) as end:
            runpy.run_path(deploy.__file__,run_name='__main__')
        self.assertEqual(end.exception.code,2)

    def test_complete_example_and_check_need_no_credentials_or_target(self):
        import yaml
        root=Path(access.ROOT);example=root/'proxmox/bootstrap/examples/host-ups.yaml'
        value=yaml.safe_load(example.read_text())
        self.assertEqual(value['cleanup_failure'],'continue-shutdown')
        with patch.object(sys,'argv',['deploy','--config',str(example),'--check']),patch('sys.stdout',new_callable=io.StringIO) as output,patch.object(deploy,'deploy') as native:
            self.assertEqual(deploy.main(),0);native.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())['status'],'valid')
        with patch.object(sys,'argv',['deploy','--config',str(example)]),patch('sys.stdout',new_callable=io.StringIO):
            self.assertEqual(deploy.main(),1)
        reference=(root/'docs/reference/host-ups.md').read_text()
        for path in ('schema','enabled','node','host_address','on_battery_seconds','cleanup_timeout_seconds','cleanup_failure',
                     'server.address','server.port','server.ups','server.username','backup.runner_vmid','backup.runner_hostname','backup.actor_uid','backup.actor','backup.group','backup.members'):
            self.assertIn('`'+path+'`',reference)
        plays=yaml.safe_load((root/'proxmox/bootstrap/ansible/host-ups.yml').read_text())
        self.assertEqual([p['hosts'] for p in plays],['deploy','pve','deploy'])
        tasks=[task for play in plays for task in play['tasks']]
        packages=[t['ansible.builtin.apt'] for t in tasks if 'ansible.builtin.apt' in t]
        self.assertEqual(packages,[{'name':'nut-client=2.8.1-5+deb13u1','state':'present','install_recommends':False,'update_cache':False,'policy_rc_d':101,'auto_install_module_deps':False}])
        self.assertIn('restrict,from=',plays[1]['vars']['ups_line'])
        self.assertIn('/usr/local/libexec/homelab-host-ups.py',plays[1]['vars']['ups_line'])
        self.assertNotIn('/etc/systemd/system',json.dumps(plays))
        for task in tasks:
            argv=task.get('ansible.builtin.command',{}).get('argv',[])
            if argv[:4]==['/usr/bin/python3','-I','-B','-c'] and '{{ ups_verifier }}' not in argv[4]:
                compile(argv[4],task['name'],'exec')

    def test_bootstrap_selects_only_ups_capability_and_retained_secret(self):
        from test_nfs_access import NfsAccessTests
        fixture=NfsAccessTests();fixture.setUp()
        try:
            with fixture.mocks() as services,patch.object(access.nfs_access.subprocess,'run',side_effect=fixture.execute):
                services['github'].return_value={'name':'PROXMOX_UPS_SSH_KEY'}
                result=access.nfs_access.setup('example/site',['bootstrap'],'198.18.25.10','198.18.25.11',fixture.root/'attempt',capability='ups',node='example-pve')
                self.assertEqual(result['status'],'ready')
                self.assertIn('/src/proxmox/bootstrap/ansible/host-ups.yml',fixture.calls[0][0])
                self.assertEqual(json.loads(fixture.calls[0][0][-1])['ups_node'],'example-pve')
                self.assertEqual(fixture.calls[1][0][3],'PROXMOX_UPS_SSH_KEY')
                for node in (None,'bad;command',123):
                    with self.assertRaises(access.nfs_access.Refused):
                        access.nfs_access.setup('example/site',['bootstrap'],'198.18.25.10','198.18.25.11',fixture.root/'invalid',capability='ups',node=node)
        finally:fixture.doCleanups()

    def test_bundle_pins_complete_dependency_closure_and_fixed_actions(self):
        with tempfile.TemporaryDirectory() as folder:
            out=Path(folder);bundle=access.bundle(out)
            self.assertEqual(bundle['ups_source_hash'],deploy.identity())
            launcher=(out/'host-ups-launcher.py').read_text();runtime=(out/'host-ups-runtime').read_text()
            compile(launcher,'launcher','exec');compile(runtime,'runtime','exec')
            self.assertIn('("version","plan","apply")',launcher)
            self.assertTrue(runtime.startswith('#!/usr/bin/python3 -I\n'))
            self.assertEqual({p.name for p in (out/'host-bundle/applications').iterdir()},set(access.FILES))
        for fail in (False,True):
            with patch.object(sys,'argv',['access','--repository','example/site','--host','198.18.25.10','--runner','198.18.25.11','--node','example-pve','--environment','bootstrap','--out','/new']), \
                patch.object(access.nfs_access,'setup',return_value={'status':'ready'},side_effect=ValueError('PRIVATE') if fail else None), \
                patch('sys.stdout',new_callable=io.StringIO) as out:
                self.assertEqual(access.main(),int(fail));self.assertNotIn('PRIVATE',out.getvalue())
        with patch.object(sys,'argv',['access']),patch('sys.stderr',new_callable=io.StringIO),self.assertRaises(SystemExit) as end:
            runpy.run_path(access.__file__,run_name='__main__')
        self.assertEqual(end.exception.code,2)


if __name__=='__main__':unittest.main()
