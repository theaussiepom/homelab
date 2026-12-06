"""Power policy, cancellation and failure behavior without target or power actions."""
import copy
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import host_ups as contract
import ups_backup_cleanup as backup
import ups_runtime as runtime


def configuration():
    return {'schema': contract.SCHEMA, 'enabled': True, 'node': 'example-pve',
        'host_address': '198.18.25.10', 'server': {'address': '198.18.25.2', 'port': 3493,
        'ups': 'ups', 'username': 'monitor'}, 'on_battery_seconds': 300,
        'cleanup_timeout_seconds': 180, 'cleanup_failure': 'hold-shutdown',
        'backup': {'runner_vmid': 900, 'runner_hostname': 'example-runner', 'actor_uid': 1000,
                   'actor': 'runner', 'group': 'nightly', 'members': [610, 611]}}


class ContractTests(unittest.TestCase):
    def test_standard_nut_secondary_configuration_without_custom_services(self):
        value = configuration(); result = contract.render(value, 'private "quoted" \\ password')
        self.assertEqual(set(result), {'nut.conf', 'upsmon.conf', 'upssched.conf'})
        self.assertEqual(result['nut.conf'], 'MODE=netclient\n')
        self.assertIn(' secondary\n', result['upsmon.conf'])
        self.assertIn('RUN_AS_USER nut\n', result['upsmon.conf'])
        self.assertIn('NOTIFYCMD /usr/sbin/upssched\n', result['upsmon.conf'])
        self.assertIn('START-TIMER on-battery 300\n', result['upssched.conf'])
        self.assertIn('AT ONLINE ups@198.18.25.2:3493 CANCEL-TIMER on-battery\n', result['upssched.conf'])
        self.assertNotIn('sudo', ''.join(result.values()))
        self.assertIn('\\"quoted\\" \\\\ password', result['upsmon.conf'])
        value['enabled'] = False
        self.assertEqual(contract.render(value, 'private')['nut.conf'], 'MODE=none\n')

    def test_closed_inputs_reject_ambiguous_or_executable_values(self):
        changes = [('schema', 'other'), ('extra', True), ('enabled', 1), ('node', 'host;halt'),
            ('host_address', '127.0.0.1'), ('host_address', '0.0.0.0'), ('host_address', '224.0.0.1'),
            ('host_address', '169.254.0.2'), ('host_address', '240.0.0.2'), ('host_address', 10),
            ('host_address', 'bad'), ('on_battery_seconds', True), ('on_battery_seconds', 0),
            ('on_battery_seconds', 1801), ('cleanup_timeout_seconds', 0), ('cleanup_failure', 'guess')]
        for key, value in changes:
            cfg = configuration(); cfg[key] = value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError): contract.validate(cfg)
        for key, value in [('port', 65536), ('port', True), ('address', '198.18.25.10'),
                           ('username', 'a\nSHUTDOWNCMD halt'), ('ups', ''), ('extra', 'x')]:
            cfg=configuration();cfg['server'][key]=value
            with self.subTest(key=key), self.assertRaises(ValueError): contract.validate(cfg)
        for key, value in [('members', []), ('members', [610,610]), ('members', [900]),
            ('members', [True]), ('members', '610'), ('runner_vmid', 0), ('actor_uid', 0),
            ('actor', 'root user'), ('runner_hostname', ''), ('group', '../name'), ('extra', 1)]:
            cfg=configuration();cfg['backup'][key]=value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError): contract.validate(cfg)
        for bad in (None, [], {}, {'schema': contract.SCHEMA}):
            with self.assertRaises(ValueError): contract.validate(bad)
        for password in ('', '\n', 'x\x00y', 'x'*257, None):
            with self.assertRaises(ValueError): contract.render(configuration(), password)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.value=configuration();self.calls=[]
        self.flags=b'OB\n';self.code=0

    def execute_fake(self, argv, **kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, self.flags if argv[0]=='/usr/bin/upsc' else b'', b'')

    def test_online_at_expiry_cancels_and_battery_requests_only_local_monitor(self):
        for flags in (b'OL\n', b'OL OB\n', b'CHRG\n'):
            self.flags=flags;self.calls=[]
            self.assertEqual(runtime.timer(self.value,self.execute_fake)['status'],'cancelled')
            self.assertEqual(len(self.calls),1)
        self.flags=b'OB';self.calls=[]
        self.assertEqual(runtime.timer(self.value,self.execute_fake)['status'],'local-shutdown-requested')
        self.assertEqual(self.calls[-1], ['/usr/sbin/upsmon','-c','fsd'])
        self.assertFalse(any('upscmd' in x or 'shutdown.return' in x for row in self.calls for x in row))

    def test_bad_status_and_disabled_configuration_never_commit(self):
        for flags in (b'', b'OB;halt', b'private', b'OL '*33):
            self.flags=flags
            with self.assertRaises(ValueError): runtime.timer(self.value,self.execute_fake)
        self.code=1;self.flags=b'OB'
        with self.assertRaises(ValueError): runtime.timer(self.value,self.execute_fake)
        self.value['enabled']=False
        with self.assertRaises(ValueError): runtime.timer(self.value,self.execute_fake)
        self.value['enabled']=True;self.code=0
        def fail(argv,**kwargs):
            return self.execute_fake(argv,**kwargs) if argv[0]=='/usr/bin/upsc' else subprocess.CompletedProcess(argv,1,b'',b'')
        with self.assertRaises(ValueError):runtime.timer(self.value,fail)

    def shutdown(self, proof, failure=False):
        with patch.object(runtime,'STATE',self.root), patch.object(runtime,'RUNTIME',self.root/'run'), \
                patch.object(runtime,'directory'), patch.object(runtime.os,'geteuid',return_value=0), \
                patch.object(runtime.socket,'gethostname',return_value=self.value['node']):
            return runtime.shutdown(self.value,self.execute_fake,
                lambda *args: (_ for _ in ()).throw(RuntimeError('PRIVATE')) if failure else proof)

    def test_cleanup_precedes_shutdown_and_commit_is_never_replayed(self):
        proof={'settled':True,'gate_closed':True,'failed_evidence_preserved':True}
        answer=self.shutdown(proof)
        self.assertEqual(answer['status'],'shutdown-requested')
        self.assertEqual(self.calls,[['/usr/sbin/shutdown','-h','now']])
        receipt=list(self.root.glob('*-cleanup.json'));self.assertEqual(len(receipt),1)
        self.assertEqual(json.loads(receipt[0].read_text()),proof)
        self.assertEqual(self.shutdown(proof)['status'],'already-committed')
        self.assertEqual(len(self.calls),1)

    def test_full_evidence_disk_does_not_block_declared_shutdown_policy(self):
        self.value['cleanup_failure']='continue-shutdown'
        with patch.object(runtime,'receipt',return_value=False):
            answer=self.shutdown(None,True)
        self.assertEqual(answer['status'],'shutdown-requested')
        self.assertFalse(answer['receipts_saved'])
        self.assertEqual(self.calls,[['/usr/sbin/shutdown','-h','now']])
        with patch.object(runtime,'write',side_effect=OSError('full')):
            self.assertFalse(runtime.receipt(self.root/'receipt',{}))

    def test_cleanup_failure_holds_without_inventing_success(self):
        answer=self.shutdown(None,True)
        self.assertEqual(answer['status'],'held');self.assertFalse(answer['cleanup']['settled'])
        self.assertNotIn('PRIVATE',json.dumps(answer));self.assertEqual(self.calls,[])

    def test_explicit_timeout_policy_can_continue_with_failure_evidence(self):
        self.value['cleanup_failure']='continue-shutdown';self.code=1
        answer=self.shutdown({'settled':False,'gate_closed':True,'failed_evidence_preserved':True})
        self.assertEqual(answer['status'],'shutdown-command-failed')
        self.assertFalse(answer['cleanup']['settled'])
        self.assertEqual(len(list(self.root.glob('*-cleanup.json'))),1)

    def test_commands_are_bounded_and_environment_has_no_inherited_secrets(self):
        with patch.object(runtime.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'OL',b'')) as run:
            runtime.execute(['/usr/bin/upsc','declared','ups.status'],timeout=8)
            self.assertEqual(set(run.call_args.kwargs['env']),{'PATH','LC_ALL'})
            self.assertEqual(run.call_args.kwargs['stdin'],subprocess.DEVNULL)
        with patch.object(runtime.subprocess,'run',side_effect=subprocess.TimeoutExpired([],8)):
            with self.assertRaises(TimeoutError):runtime.execute(['fixed'],timeout=8)
        with patch.object(runtime.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'x'*1048577,b'')):
            with self.assertRaises(ValueError):runtime.execute(['fixed'],timeout=8)

    def test_root_directory_custody_rejects_links_and_untrusted_ancestors(self):
        runtime.directory(Path('/'))
        linked=self.root/'linked';linked.symlink_to('/')
        with self.assertRaises(ValueError):runtime.directory(linked)
        with self.assertRaises(ValueError):runtime.directory(self.root)

    def test_configuration_is_closed_bounded_regular_and_never_follows_a_link(self):
        path=self.root/'configuration.json';path.write_text(json.dumps(self.value));path.chmod(0o600)
        real_fstat=os.fstat
        def root_stat(fd):
            fields=list(real_fstat(fd));fields[4]=0
            return os.stat_result(fields)
        with patch.object(contract,'CONFIG',str(path)),patch.object(runtime,'directory'), \
                patch.object(runtime.os,'fstat',side_effect=root_stat):
            self.assertEqual(runtime.configuration(),self.value)
            path.chmod(0o666)
            with self.assertRaises(ValueError):runtime.configuration()
            path.chmod(0o600);path.write_bytes(b'x'*65537)
            with self.assertRaises(ValueError):runtime.configuration()
            path.unlink();path.symlink_to(self.root/'absent')
            with self.assertRaises(OSError):runtime.configuration()

    def test_cli_routes_only_fixed_actions_and_reports_no_private_error_text(self):
        cases=[('on-battery','timer',{'status':'cancelled'},0),
            ('shutdown','shutdown',{'status':'held'},1),
            ('shutdown','shutdown',{'status':'shutdown-requested'},0)]
        for action, target, response, code in cases:
            output=io.StringIO()
            with patch.object(sys,'argv',['hook',action]),patch.object(runtime,'configuration',return_value=self.value), \
                    patch.object(runtime,target,return_value=response),contextlib.redirect_stdout(output):
                self.assertEqual(runtime.main(),code)
            self.assertEqual(json.loads(output.getvalue()),response)
        with patch.object(sys,'argv',['hook','check']),patch.object(runtime,'configuration',return_value=self.value), \
                patch.object(runtime,'status',return_value={'OL'}),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(runtime.main(),0)
        self.assertEqual(json.loads(output.getvalue()),{'status':'reachable','ups_status':['OL']})
        with patch.object(sys,'argv',['hook','on-battery']),patch.object(runtime,'configuration',side_effect=ValueError('PRIVATE')), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(runtime.main(),1)
        self.assertNotIn('PRIVATE',output.getvalue())
        with patch.object(sys,'argv',['hook','arbitrary']),contextlib.redirect_stdout(io.StringIO()), \
                self.assertRaises(SystemExit) as outcome:
            runpy.run_path(runtime.__file__,run_name='__main__')
        self.assertEqual(outcome.exception.code,1)


class CleanupTests(unittest.TestCase):
    def test_cancel_once_then_require_every_worker_and_view_to_settle(self):
        value=configuration();calls=[];now=[0];fail=[True]
        def run(argv,**kwargs):
            calls.append(argv)
            if argv[-1]=='cancel': result={'gate_closed':True,'stop_requested':True}
            elif argv[-1]=='status':result={'stopped':True,'locks_free':True,'views_released':True}
            elif argv[-1]=='610' and fail[0]:
                fail[0]=False;raise TimeoutError('transient observer')
            else:result={'worker_stopped':True,'cleanup_settled':True}
            return subprocess.CompletedProcess(argv,0,json.dumps(result).encode(),b'')
        result=backup.cleanup(value,run,clock=lambda:now[0],sleep=lambda n:now.__setitem__(0,now[0]+n))
        self.assertTrue(result['settled']);self.assertTrue(result['failed_evidence_preserved'])
        self.assertEqual(sum(row[-1]=='cancel' for row in calls),1)
        self.assertTrue(any(row[-1]=='610' for row in calls));self.assertTrue(any(row[-1]=='611' for row in calls))
        self.assertFalse(any('rm' in row or 'reset-failed' in row or 'disable' in row for row in calls))

    def test_timeout_and_failed_admission_do_not_replay_or_report_settlement(self):
        value=configuration();value['cleanup_timeout_seconds']=30;now=[0];calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            result={'gate_closed':True,'stop_requested':True} if argv[-1]=='cancel' else {}
            return subprocess.CompletedProcess(argv,0,json.dumps(result).encode(),b'')
        result=backup.cleanup(value,run,clock=lambda:now[0],sleep=lambda n:now.__setitem__(0,now[0]+n))
        self.assertFalse(result['settled']);self.assertEqual(now[0],30)
        self.assertEqual(sum(row[-1]=='cancel' for row in calls),1)
        with self.assertRaises(ValueError):
            backup.cleanup(value,lambda *a,**k:subprocess.CompletedProcess([],1,b'',b''))

    def test_fixed_remote_programs_compile_without_importing_target_code(self):
        for source in (backup.RUNNER,backup.GUEST):
            compile(source,'<fixed-ups-observer>','exec')
            self.assertNotIn('import backup_worker',source)
            self.assertNotIn('unlink(',source)
            self.assertNotIn('rmtree',source)


if __name__=='__main__': unittest.main()
