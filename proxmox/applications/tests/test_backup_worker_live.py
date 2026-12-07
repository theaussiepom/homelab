"""Worker live flow uses selected views and completes without stopping apps."""
import copy
import io
import json
import os
from pathlib import Path
import shutil
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import backup_group
import backup_worker as subject
import test_backup_worker as fixture_worker
from test_backup_group import scope, destination


class LiveWorkerTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture_worker.WorkerTests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.value=copy.deepcopy(self.fixture.value)
        self.value['job']['capture'].update(pause=[],file_views='zfs')
        self.value['applications']['app']['live_capture']={'method':'files'}
        self.value['applications']['app']['adapter']='home_assistant'
        self.group=scope(); self.member='example-node-610'
        self.group['dependencies']={self.member:[]}
        self.view=self.fixture.tmp/'.zfs/snapshot'/('homelab-backup-'+'a'*32)
        self.view.mkdir(parents=True)
        shutil.copytree(self.fixture.tmp/'data',self.view/'data')
        self.views=[{'path':str(self.fixture.tmp),'view':str(self.view),'dataset':'pool/guest','guid':'1'}]
        self.engine=fixture_worker.FakeEngine(); self.engine.deadline=time.monotonic()+60
        self.stages=[]; self.captured=None

    def barrier(self,stage,metadata):
        self.stages.append(stage)
        if stage=='paused': return self.views
        if stage=='captured':
            self.captured=metadata
            self.captured_calls=list(self.engine.calls)
            payload=self.fixture.root/('a'*32)/'payload'
            self.live_record=json.loads((payload/'live-capture.json').read_text())
        if stage=='resumed':
            return backup_group.live_set(self.group,self.member,'a'*32,1,
                {self.member:self.captured['data_manifest_sha256']},destination())

    def execute(self):
        original=os.statvfs
        def readonly(path):
            value=original(path)
            if str(path)==str(self.view):
                return SimpleNamespace(f_flag=value.f_flag|os.ST_RDONLY)
            return value
        # Only the readonly-view flag is synthetic. Paths, copies, manifests,
        # closure records and fake-PBS readback all use actual private files.
        with patch.object(os,'statvfs',side_effect=readonly):
            return subject.run(self.value,root=self.fixture.root,config=self.fixture.config,
                engine=self.engine,generation='a'*32,backup_time=1,barrier=self.barrier,
                group_config=self.group,file_pairs={})

    def test_live_capture_never_stops_apps_and_records_honest_file_consistency(self):
        self.assertEqual(self.execute()['status'],'uploaded')
        self.assertEqual(self.stages,['prepared','paused','captured','resumed','uploaded'])
        self.assertEqual(self.captured['file_pairs'],{})
        self.assertFalse(self.live_record['memory_only_state_captured'])
        self.assertFalse(self.live_record['distributed_transaction'])
        self.assertFalse(any('stop' in argv or 'start' in argv or 'freeze' in argv for argv,_,_ in self.engine.calls))
        tar=next(argv for argv,_,_ in self.engine.calls if argv[0]=='tar')
        self.assertEqual(tar[tar.index('--directory')+1],str(self.view))
        attempt=self.fixture.root/('a'*32)
        self.assertFalse((attempt/'live-copies').exists())
        self.assertFalse((self.fixture.root/'PENDING').exists())
        self.assertFalse(json.loads((attempt/'complete.json').read_text())['coordinated_window'])

    def test_failed_live_archive_or_readback_preserves_failure_without_service_actions(self):
        for failure in ('tar','corrupt_readback'):
            self.fixture.root=self.fixture.tmp/failure; self.fixture.root.mkdir(mode=0o700)
            self.engine=fixture_worker.FakeEngine(failure); self.engine.deadline=time.monotonic()+60
            with self.subTest(failure=failure), self.assertRaises((RuntimeError,ValueError)): self.execute()
            self.assertTrue((self.fixture.root/'PENDING').exists())
            self.assertTrue((self.fixture.root/('a'*32)/'failed.json').exists())
            self.assertFalse((self.fixture.root/('a'*32)/'live-copies').exists())
            self.assertFalse(any('stop' in argv or 'start' in argv for argv,_,_ in self.engine.calls))

    def test_readback_retries_only_the_same_archive_and_records_differences(self):
        native = self.engine.run
        reads = []
        def fail_first(argv, **options):
            native(argv, **options)
            if argv[3:4] != ['recovery.pxar']:
                return
            reads.append(argv)
            if len(reads) == 1:
                restored = Path(argv[4])
                (restored/'inventory.json').write_text('changed')
                (restored/'group.json').unlink()
                (restored/'extra').write_text('extra')
        self.engine.run = fail_first
        self.assertEqual(self.execute()['status'], 'uploaded')
        self.assertEqual(len(reads), 2)
        self.assertEqual(reads[0], reads[1])
        self.assertEqual(sum(argv[:2] == ['proxmox-backup-client', 'backup']
                             for argv, _, _ in self.engine.calls), 1)
        attempt = self.fixture.root/('a'*32)
        first, second = [json.loads((attempt/f'readback-{index}.json').read_text()) for index in (1, 2)]
        self.assertEqual(first['staged']['status'], 'matched')
        files = first['restored']['files']
        self.assertEqual(set(files), {'inventory.json', 'group.json', 'extra'})
        self.assertIsNone(files['group.json']['actual'])
        self.assertIsNone(files['extra']['expected'])
        self.assertNotEqual(files['inventory.json']['expected']['sha256'], files['inventory.json']['actual']['sha256'])
        self.assertEqual(second['restored']['status'], 'matched')
        self.assertEqual(json.loads((attempt/'complete.json').read_text())['readback_attempts'], 2)

    def test_failed_retry_attests_only_after_exact_pending_and_cleanup(self):
        self.engine.failure = 'corrupt_readback'
        with self.assertRaises(subject.ReadbackUnverified) as failed:
            self.execute()
        attempt = self.fixture.root/('a'*32)
        from private_io import sha
        self.assertEqual(failed.exception.settlement, {
            'pending_sha256': sha(self.fixture.root/'PENDING'), 'settled_sha256': sha(attempt/'settled.json'),
            'readback_sha256': [sha(attempt/f'readback-{index}.json') for index in (1, 2)]})
        self.assertFalse((attempt/'readback').exists())
        self.assertTrue((attempt/'payload'/'inventory.json').exists())
        self.assertNotIn('uploaded', self.stages)
        self.assertFalse((attempt/'complete.json').exists())

    def test_native_restore_exit_allows_retry_but_does_not_establish_verification(self):
        native = self.engine.run
        reads = []
        def fail_after_extract(argv, **options):
            native(argv, **options)
            if argv[3:4] == ['recovery.pxar']:
                reads.append(argv)
                raise subject.NativeCommandFailed('synthetic native exit')
        self.engine.run = fail_after_extract
        with self.assertRaises(subject.ReadbackUnverified):
            self.execute()
        self.assertEqual(len(reads), 2)
        first = json.loads((self.fixture.root/('a'*32)/'readback-1.json').read_text())
        self.assertEqual(first['restore_command'], 'failed')
        self.assertEqual(first['restored']['status'], 'matched')

    def test_unsafe_first_read_does_not_start_a_retry(self):
        limits = self.value['job']['limits']
        for mode in ('staged', 'failed-with-changed-staging', 'linked', 'capacity', 'disconnected'):
            with self.subTest(mode=mode):
                self.fixture.root = self.fixture.tmp/mode
                self.fixture.root.mkdir(mode=0o700)
                self.engine = fixture_worker.FakeEngine()
                self.engine.deadline = time.monotonic()+60
                native = self.engine.run
                argv_seen = []
                def alter(argv, **options):
                    native(argv, **options)
                    if argv[3:4] == ['recovery.pxar']:
                        argv_seen.append(argv)
                        scratch = Path(argv[4])
                        if mode == 'linked':
                            (scratch/'linked').symlink_to(self.fixture.root)
                        else:
                            folder = self.engine.upload if mode in ('staged', 'failed-with-changed-staging') else scratch
                            (folder/'inventory.json').write_text('changed')
                            if mode == 'failed-with-changed-staging':
                                raise subject.NativeCommandFailed('synthetic native exit')
                self.engine.run = alter
                options = {'free': 0} if mode == 'capacity' else {'free': 9*1024*1024}
                if mode == 'disconnected':
                    # Pass an EOF pipe directly to the same verification helper.
                    operation = self.fixture.root
                    payload = operation/'payload'
                    payload.mkdir()
                    (payload/'inventory.json').write_text('original')
                    self.engine.upload = payload
                    argv = ['proxmox-backup-client', 'restore', 'snapshot', 'recovery.pxar', str(operation/'readback')]
                    reader, writer = os.pipe()
                    os.close(writer)
                    with os.fdopen(reader, 'rb') as abort_stream:
                        with self.assertRaisesRegex(ValueError, 'coordinator disconnected'):
                            subject.verify_readback(operation, subject.manifest(payload, limits),
                                limits, self.engine, argv, {}, retry=True, abort_stream=abort_stream)
                else:
                    disk = shutil.disk_usage
                    with patch.object(shutil, 'disk_usage', side_effect=lambda path:
                            SimpleNamespace(**options) if Path(path).name == 'a'*32 else disk(path)):
                        with self.assertRaises(ValueError):
                            self.execute()
                    operation = self.fixture.root/('a'*32)
                self.assertEqual(len(argv_seen), 1)
                self.assertTrue((operation/'readback-1.json').exists())
                self.assertFalse((operation/'readback-2.json').exists())

    def test_serve_reports_settled_failure_without_an_uploaded_barrier(self):
        begin = {'action': 'begin', 'generation': 'a'*32, 'backup_time': 1, 'group': self.group,
                 'inventory_sha256': backup_group.inventory_digest(self.value),
                 'lease_seconds': 30, 'controls': {}, 'file_pairs': {}}
        error = subject.ReadbackUnverified(['a'*64, 'b'*64])
        def fail(value, **options):
            raise error
        output = io.BytesIO()
        with self.assertRaises(subject.ReadbackUnverified):
            subject.serve(self.value, None, output, runner=fail, receive=lambda *args, **kwargs: begin)
        self.assertEqual(output.getvalue(), b'')
        error.settlement = {'readback_sha256': error.readback_receipts}
        subject.serve(self.value, None, output, runner=fail, receive=lambda *args, **kwargs: begin)
        self.assertEqual(json.loads(output.getvalue()), {
            'generation': 'a'*32, 'member': self.member, 'stage': 'readback-failed',
            'settlement': error.settlement})

    def test_only_cloudbeaver_may_pause_and_it_resumes_before_upload(self):
        app=self.value['applications']['app']; app.pop('live_capture'); app['adapter']='cloudbeaver'
        self.value['job']['capture']['pause']=['app']
        self.execute()
        actions=[('start' if restored else 'stop' if 'stop' in argv else 'upload' if argv[:2]==['proxmox-backup-client','backup'] else '')
                 for argv,_,restored in self.engine.calls]
        self.assertLess(actions.index('stop'),actions.index('start'))
        self.assertLess(actions.index('start'),actions.index('upload'))
        self.assertEqual(sum('start' in argv and restored for argv,_,restored in self.captured_calls),1)

    def test_cloudbeaver_resumes_before_a_disconnected_capture_coordinator(self):
        app=self.value['applications']['app'];app.pop('live_capture');app['adapter']='cloudbeaver'
        self.value['job']['capture']['pause']=['app']
        normal=self.barrier
        def disconnected(stage,metadata):
            if stage=='captured':
                self.assertEqual(sum('start' in argv and restore for argv,_,restore in self.engine.calls),1)
                raise BrokenPipeError('synthetic coordinator disconnect')
            return normal(stage,metadata)
        self.barrier=disconnected
        with self.assertRaises(BrokenPipeError):self.execute()
        self.assertEqual(sum('start' in argv and restore for argv,_,restore in self.engine.calls),1)

    def test_cloudbeaver_capture_failure_resumes_and_already_stopped_service_is_never_started(self):
        app=self.value['applications']['app']; app.pop('live_capture'); app['adapter']='cloudbeaver'
        self.value['job']['capture']['pause']=['app']
        for failure in ('tar','not_running'):
            self.fixture.root=self.fixture.tmp/failure; self.fixture.root.mkdir(mode=0o700)
            self.engine=fixture_worker.FakeEngine(failure); self.engine.deadline=time.monotonic()+60
            with self.assertRaises((ValueError,RuntimeError)): self.execute()
            starts=[argv for argv,_,restore in self.engine.calls if restore and 'start' in argv]
            self.assertEqual(len(starts), 1 if failure=='tar' else 0)



    def test_postgresql_export_has_its_own_clock_without_raw_database_files(self):
        app=self.value['applications']['app'];app.pop('live_capture')
        app.update(adapter='postgresql',storage={},producer={'type':'postgresql','packages':['postgresql-client-16=16.10-1']})
        self.value['configuration']={'config':{'path':str(self.fixture.tmp/'data'),'kind':'directory'}}
        original=self.barrier
        def barrier(stage,metadata):
            if stage=='captured':
                target=self.fixture.root/('a'*32)/'payload/app'
                self.clock=json.loads((target/'export-clock.json').read_text())
            return original(stage,metadata)
        self.barrier=barrier
        self.execute()
        self.assertGreater(self.clock['export_started_ns'],0)
        self.assertEqual(self.live_record['exports'],[])

    def test_private_database_replacements_are_inserted_before_manifest_and_upload(self):
        from contextlib import nullcontext
        with patch('backup_file_export.prepare',return_value=nullcontext({'exports':[],'exclude':[],'replacements':[
                ['tar','--file','{archive}','--append','--','fixture']]})):
            self.execute()
        tar=[argv for argv,_,_ in self.engine.calls if argv[0]=='tar']
        self.assertEqual(len(tar),2)
        self.assertNotIn('{archive}',tar[-1])
        self.assertEqual(tar[0][tar[0].index('--file')+1],tar[-1][2])

    def test_wire_protocol_requires_views_only_at_the_live_capture_boundary(self):
        import io
        begin={'action':'begin','generation':'a'*32,'backup_time':1,'group':self.group,
               'inventory_sha256':backup_group.inventory_digest(self.value),'lease_seconds':300,
               'controls':{},'file_pairs':{}}
        messages=[begin]+[{'action':action,'generation':'a'*32,
            **({'views':self.views} if action=='capture' else {'group':{}} if action=='upload' else {})}
            for _,action in backup_group.STAGES]
        def runner(value,**kw):
            for stage,_ in backup_group.STAGES:
                result=kw['barrier'](stage,{})
                if stage=='paused':self.assertEqual(result,self.views)
            return 'done'
        result=subject.serve(self.value,None,io.BytesIO(),runner=runner,receive=lambda *a,**k:messages.pop(0))
        self.assertEqual(result,'done')

if __name__=='__main__': unittest.main()
