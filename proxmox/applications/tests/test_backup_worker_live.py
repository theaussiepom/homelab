"""Worker live flow uses selected views and completes without stopping apps."""
import copy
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
