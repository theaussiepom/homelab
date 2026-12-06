"""Actual private generations with fake native services/PBS, never production paths."""
import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_worker as worker
from private_io import encoded, write_new
from test_backup_capture import operational


class FakeEngine:
    def __init__(self, failure=None):
        self.failure = failure; self.calls = []; self.upload = None; self.stamp = None

    def begin_phase(self):
        pass

    def run(self, argv, *, output=None, environment=None, restore=False):
        self.calls.append((argv, environment, restore))
        action = ('route' if argv[0] == 'ip' else 'preflight' if argv[:3] == ['proxmox-backup-client', 'snapshot', 'list'] and self.upload is None
            else 'snapshot' if argv[:3] == ['proxmox-backup-client', 'snapshot', 'list']
            else 'upload' if argv[:2] == ['proxmox-backup-client', 'backup']
            else 'envelope' if argv[:2] == ['proxmox-backup-client', 'restore'] and argv[3] == 'rsa-encrypted.key'
            else 'restore' if argv[:2] == ['proxmox-backup-client', 'restore']
            else 'health' if 'ps' in argv and '--format' in argv else 'ps' if '--services' in argv else 'start' if restore
            else 'stop' if 'stop' in argv else 'tar' if argv[0] == 'tar' else 'database')
        if self.failure == action: raise RuntimeError('synthetic '+action+' failure')
        if action == 'route': output.write_text(json.dumps([{'dev': 'eth1', 'prefsrc': '192.0.2.10'}]))
        elif action == 'health':
            output.write_text(json.dumps([{'Service':'service','State':'running','Health':'unhealthy' if self.failure=='unhealthy' else 'healthy'}]))
        elif action == 'ps': output.write_text('service\n' if self.failure != 'not_running' else '')
        elif action == 'upload':
            self.upload = Path(next(value.removeprefix('recovery.pxar:') for value in argv if value.startswith('recovery.pxar:')))
            self.stamp = int(argv[argv.index('--backup-time')+1])
        elif action in ('preflight', 'snapshot'):
            output.write_text(json.dumps([] if action == 'preflight' else [{
                'backup-id': 'example-node-610', 'backup-type': 'host',
                'backup-time': self.stamp if self.failure != 'wrong_snapshot' else self.stamp-1}]))
        elif action == 'envelope':
            output.write_bytes(b'e' * (511 if self.failure == 'short_envelope' else 513 if self.failure == 'oversize_envelope' else 512))
        elif action == 'restore':
            shutil.copytree(self.upload, Path(argv[4]))
            if self.failure == 'corrupt_readback': (Path(argv[4])/'inventory.json').write_text('corrupt')
        elif action == 'tar':
            Path(argv[argv.index('--file')+1]).write_bytes(b'synthetic archived file bytes')
        elif action == 'database':
            if output is not None: output.write_bytes(b'' if self.failure == 'empty_database' else b'native database fixture')
            else:
                target = Path(argv[-1]); target.mkdir(); (target/'native.bin').write_bytes(b'native Influx fixture')


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.previous_mask = os.umask(0o077); self.addCleanup(os.umask, self.previous_mask)
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()
        self.root = self.tmp/'state'; self.config = self.tmp/'config'
        self.root.mkdir(mode=0o700); self.config.mkdir(mode=0o700)
        for name in ('pbs-password', 'pbs-key', 'pbs-key-password', 'influx-app'):
            write_new(self.config/name, b'synthetic-private-input\n')
        import backup_recovery
        public = (Path(__file__).parent/'backup-synthetic-recovery-public.pem.fixture').read_bytes()
        write_new(self.config/'pbs-recovery-public.pem', public)
        value = operational()
        value['job']['recovery_public_key'] = backup_recovery.public_key(public)
        value['configuration'] = {}
        app = value['applications']['app']; app['configuration'] = {}; app['runtime_files'] = []
        app['storage'] = {'state': {'path': str(self.tmp/'data'), 'kind': 'directory', 'include': True,
            'category': 'state', 'capture': 'application-export'}}
        (self.tmp/'data').mkdir(); (self.tmp/'data'/'private.txt').write_text('synthetic private material')
        value['job'].update(destination={'server': '192.0.2.50', 'port': 8007, 'datastore': 'recovery',
            'namespace': 'guests', 'fingerprint': ':'.join(['ab']*32), 'auth_id': 'one@pbs!backup'},
            schedule={'calendar': 'daily', 'jitter_seconds': 60},
            staging={'path': '/srv/backup-stage', 'size_bytes': 1024**3},
            transport={'device': 'eth1', 'address': '192.0.2.10'},
            limits={'max_bytes': 1024*1024, 'max_files': 100, 'timeout_seconds': 60},
            secrets={'password': {'type': 'file', 'path': '/controller/password'},
                     'encryption_key': {'type': 'file', 'path': '/controller/key'}})
        value['job']['destination']['backup_id'] = 'example-node-610'
        value['job']['group'] = {'name': 'example', 'member': 'example-node-610'}
        self.value = value

    def run_worker(self, engine=None, value=None, generation='a'*32):
        return worker.run(self.value if value is None else value, root=self.root, config=self.config,
                          engine=FakeEngine() if engine is None else engine, generation=generation)

    def test_deployment_readiness_checks_never_pause_capture_upload_or_open_pending_window(self):
        engine=FakeEngine()
        result=worker.run(self.value,root=self.root,config=self.config,engine=engine,generation='a'*32,preflight=True)
        self.assertEqual(result['status'],'ready');self.assertFalse((self.root/'PENDING').exists())
        self.assertTrue((self.root/('a'*32)/'ready.json').exists())
        self.assertFalse(any(argv[0] in ('tar','pg_dumpall','mysqldump') or 'stop' in argv
                             or argv[:2] == ['proxmox-backup-client','backup'] for argv,_,_ in engine.calls))
        self.assertFalse(any(restored for _,_,restored in engine.calls))
        for options in ({'preflight':'yes'}, {'preflight':True,'barrier':lambda *a:None}):
            with self.assertRaisesRegex(ValueError,'cannot open'):worker.run(self.value,**options)

    def test_readiness_cli_uses_the_same_installed_coverage_and_only_preflight(self):
        with patch.object(worker,'read_json',return_value=self.value),patch.object(worker,'staging') as staging, \
             patch.object(worker,'run',return_value={'status':'ready'}) as run,patch.object(sys,'argv',['worker','--check-ready']), \
             patch.object(worker.signal,'signal'),patch('builtins.print') as output:
            worker.main();staging.assert_called_once_with(self.value);run.assert_called_once_with(self.value,preflight=True)
            self.assertEqual(json.loads(output.call_args.args[0]),{'status':'ready'})

    def test_missing_public_key_refuses_before_service_pause(self):
        (self.config/'pbs-recovery-public.pem').unlink()
        engine = FakeEngine()
        with self.assertRaises(FileNotFoundError): self.run_worker(engine)
        self.assertEqual(engine.calls, [])

    def test_changed_public_key_refuses_before_service_pause(self):
        (self.config/'pbs-recovery-public.pem').write_bytes(b'wrong public key')
        engine = FakeEngine()
        with self.assertRaisesRegex(ValueError, 'public-key identity'): self.run_worker(engine)
        self.assertEqual(engine.calls, [])

    def test_latest_failure_replaces_previous_details_and_keeps_attempt_records(self):
        for generation, mode in (('a'*32, 'preflight'), ('b'*32, 'not_running')):
            with self.assertRaises((RuntimeError, ValueError)):
                self.run_worker(FakeEngine(mode), generation=generation)
            latest = json.loads((self.root/'latest-failure.json').read_text())
            self.assertEqual(latest['generation'], generation)
            self.assertEqual(latest['stage'], 'preflight')
            self.assertTrue((self.root/generation/'failed.json').exists())
            self.assertFalse((self.root/generation/'payload').exists())
        self.assertEqual(latest['error_type'], 'ValueError')
        self.assertIn('Every selected service must be running', latest['reason'])

    def test_failed_readback_releases_scratch_and_keeps_capture_and_pending(self):
        with self.assertRaisesRegex(ValueError, 'readback does not match'):
            self.run_worker(FakeEngine('corrupt_readback'))
        attempt = self.root/('a'*32)
        self.assertFalse((attempt/'readback').exists())
        self.assertTrue((attempt/'payload'/'inventory.json').is_file())
        self.assertTrue((self.root/'PENDING').is_file())
        latest = json.loads((self.root/'latest-failure.json').read_text())
        self.assertEqual(latest['stage'], 'verify-readback')
        self.assertEqual(latest['staging_cleanup'], 'complete')

    def test_failed_staging_cleanup_preserves_linked_readback(self):
        attempt = self.root/'attempt'; attempt.mkdir(mode=0o700)
        outside = self.tmp/'outside'; outside.write_text('preserve')
        (attempt/'readback').symlink_to(outside)
        self.assertEqual(worker.cleanup_failed_staging(attempt), 'retained-for-review')
        self.assertTrue((attempt/'readback').is_symlink())
        self.assertEqual(outside.read_text(), 'preserve')

    def test_upload_requires_immutable_complete_encrypted_readback_and_keeps_history(self):
        engine = FakeEngine(); result = self.run_worker(engine)
        upload = next(argv for argv, _, _ in engine.calls if argv[:2] == ['proxmox-backup-client', 'backup'])
        self.assertEqual(upload[upload.index('--master-pubkey-file')+1], str(self.config/'pbs-recovery-public.pem'))
        self.assertEqual(result['status'], 'uploaded'); self.assertFalse(result['restore_verified'])
        receipt = json.loads((self.root/('a'*32)/'complete.json').read_text())
        self.assertTrue(receipt['archive_readback_verified']); self.assertFalse(receipt['cross_guest_transaction'])
        self.assertEqual(receipt['recovery_public_fingerprint'], self.value['job']['recovery_public_key']['fingerprint'])
        self.assertEqual(receipt['recovery_envelope_sha256'], worker.digest(b'e'*512))
        envelope = next(argv for argv, _, _ in engine.calls if argv[:2] == ['proxmox-backup-client', 'restore'] and argv[3] == 'rsa-encrypted.key')
        self.assertEqual(envelope[4], '-')
        self.assertIn('--keyfile', envelope)
        self.assertFalse((self.root/'PENDING').exists())
        self.assertEqual(engine.calls[0][0][:3], ['ip', '-j', 'route'])
        self.assertTrue(any(restored for _, _, restored in engine.calls))
        for argv, _, _ in engine.calls: self.assertNotIn('synthetic-private-input', ' '.join(argv))
        self.run_worker(generation='b'*32)
        self.assertTrue((self.root/('a'*32)/'complete.json').is_file())
        self.assertTrue((self.root/('b'*32)/'complete.json').is_file())

    def test_every_controlled_failure_preserves_evidence_and_restarts_only_prior_running_services(self):
        for failure in ('preflight', 'not_running', 'stop', 'tar', 'start', 'upload',
                        'snapshot', 'wrong_snapshot', 'envelope', 'short_envelope', 'oversize_envelope',
                        'restore', 'corrupt_readback', 'unhealthy'):
            with self.subTest(failure=failure):
                self.root = self.tmp/failure; self.root.mkdir(mode=0o700)
                engine = FakeEngine(failure)
                with self.assertRaises((ValueError, RuntimeError)): self.run_worker(engine)
                self.assertEqual((self.root/'PENDING').exists(), failure not in ('preflight', 'not_running'))
                self.assertTrue((self.root/('a'*32)/'failed.json').exists())
                self.assertFalse((self.root/('a'*32)/'complete.json').exists())
                settled = self.root/('a'*32)/'settled.json'
                self.assertEqual(settled.exists(), failure != 'start')
                if settled.exists():
                    self.assertEqual(json.loads(settled.read_text()), {
                        'schema': 'homelab-backup-settled-v1', 'generation': 'a'*32,
                        'services_resumed': True, 'staging_cleanup': 'complete', 'backup_success': False})
                if failure not in ('preflight', 'not_running'):
                    self.assertTrue(any(restored for _, _, restored in engine.calls))
                count = len(engine.calls)
                with self.assertRaises((ValueError, FileExistsError)): self.run_worker(engine)
                self.assertEqual(len(engine.calls), count)

    def test_uncertain_cleanup_never_writes_settlement_receipt(self):
        with patch.object(worker, 'cleanup_failed_staging', return_value='retained-for-review'):
            with self.assertRaises(RuntimeError): self.run_worker(FakeEngine('upload'))
        attempt=self.root/('a'*32)
        self.assertFalse((attempt/'settled.json').exists())
        self.assertTrue((attempt/'failed.json').exists())
        self.assertTrue((self.root/'PENDING').exists())

    def test_native_database_exports_are_not_raw_engine_directory_copies(self):
        for adapter in ('postgresql', 'mariadb', 'influxdb'):
            with self.subTest(adapter=adapter):
                self.root = self.tmp/adapter; self.root.mkdir(mode=0o700)
                value = copy.deepcopy(self.value); app = value['applications']['app']
                app.update(adapter=adapter, storage={}, producer={'type': adapter,
                    'packages': ['postgresql-client-16=16.10-1']})
                if adapter == 'influxdb': app['producer']['endpoint'] = 'http://192.0.2.60:8086'
                value['job']['capture'].update(pause=[], database_lock=['app'],
                    influx_tokens={'app': {'type': 'file', 'path': '/controller/token'}})
                value['job']['secrets']['key_password'] = {'type': 'file', 'path': '/controller/key-password'}
                self.run_worker(FakeEngine(), value)
                receipt = json.loads((self.root/('a'*32)/'complete.json').read_text())
                self.assertEqual(receipt['completed_databases'], ['app'])
        self.root = self.tmp/'empty'; self.root.mkdir(mode=0o700)
        value['applications']['app'].update(adapter='mariadb', producer={'type': 'mariadb', 'packages': []})
        with self.assertRaises(ValueError): self.run_worker(FakeEngine('empty_database'), value)

    def test_coordinated_run_embeds_exact_member_manifest_after_resume(self):
        import backup_group
        from test_backup_group import scope, destination
        stages = []
        def barrier(stage, metadata):
            stages.append(stage)
            if stage == 'captured': self.capture_sha = metadata['data_manifest_sha256']
            if stage == 'resumed':
                return backup_group.recovery_set(scope(), 'a'*32, 1,
                    {'example-node-610': self.capture_sha}, destination())
        result = worker.run(self.value, root=self.root, config=self.config, engine=FakeEngine(), generation='a'*32,
            backup_time=1, barrier=barrier, group_config=scope())
        self.assertEqual(stages, ['prepared', 'paused', 'captured', 'resumed', 'uploaded'])
        self.assertEqual(result['status'], 'uploaded')
        receipt = json.loads((self.root/('a'*32)/'complete.json').read_text())
        self.assertTrue(receipt['coordinated_window'])

    def test_declared_transient_paths_remain_excluded_from_native_archive(self):
        value = copy.deepcopy(self.value)
        excluded = str(self.tmp/'data'/'logs')
        value['applications']['app']['storage']['logs'] = {
            'path':excluded,'kind':'directory','include':False,'reason':'transient'}
        Path(excluded).mkdir(); (Path(excluded)/'transient.txt').write_text('not a recovery input')
        engine = FakeEngine(); self.run_worker(engine,value)
        command = next(argv for argv,_,_ in engine.calls if argv[0]=='tar')
        self.assertIn('--exclude='+excluded.lstrip('/'), command)

    def test_private_inputs_invalid_generations_and_insufficient_capacity_refuse(self):
        for generation in ('../escape', 'x'*32, 'a'*31):
            with self.subTest(generation=generation), self.assertRaises(ValueError):
                self.run_worker(generation=generation)
        with patch.object(worker.shutil, 'disk_usage', return_value=type('Disk', (), {'free': 1})()):
            with self.assertRaises(ValueError): self.run_worker()
        self.assertFalse((self.root/'PENDING').exists())
        (self.config/'pbs-password').chmod(0o644)
        with self.assertRaises(ValueError): self.run_worker()
        self.assertFalse((self.root/'PENDING').exists())

    def test_each_effective_capacity_retains_exact_three_times_free_space_gate(self):
        """Exercise both sides of the unchanged worker gate for different complete budgets."""
        for index, limit in enumerate((1024**2, 2*1024**2)):
            value = copy.deepcopy(self.value); value['job']['limits']['max_bytes'] = limit
            self.root = self.tmp/('capacity-'+str(index)); self.root.mkdir(mode=0o700)
            engine = FakeEngine()
            with patch.object(worker.shutil, 'disk_usage', return_value=type('Disk', (), {'free': 3*limit-1})()):
                with self.assertRaisesRegex(ValueError, 'Reserve capacity'): self.run_worker(engine, value)
            self.assertEqual(engine.calls, [])
            self.assertEqual(list(self.root.iterdir()), [])
            with patch.object(worker.shutil, 'disk_usage', return_value=type('Disk', (), {'free': 3*limit})()):
                self.assertEqual(self.run_worker(FakeEngine(), value)['status'], 'uploaded')
            self.assertFalse((self.root/('a'*32)/'payload').exists())
            self.assertFalse((self.root/('a'*32)/'readback').exists())
            self.assertTrue((self.root/('a'*32)/'complete.json').is_file())


if __name__ == '__main__': unittest.main()
