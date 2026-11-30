"""Readiness uses real ordinary receipts/payloads; only native boundaries are replaced."""
import copy
import base64
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_controller
import backup_readiness as subject
import backup_setup
import component_ansible
import component_inputs
import component_payload
import component_prepare
import deploy
import proxmox_guest
from private_io import digest, encoded, read_json, sha, write_bytes, write_new
from test_backup_enrollment import API
import test_backup_reconciliation_lifecycle as lifecycle_fixture

ENROLL = backup_setup.enroll
RUN_PHASE = component_ansible.run_phase


class GuestReadinessTests(unittest.TestCase):
    def setUp(self):
        self.mask=os.umask(0o077);self.addCleanup(os.umask,self.mask)
        self.fixture=lifecycle_fixture.BackupReconciliationLifecycleTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.fixture.publish(backup=True,data=False)
        self.api=API();self.api.datastore=Mock();self.events=[];self.legacy=False
        def fetch(cfg,identity,*,create):
            self.assertIn('helpers',self.events);self.events.append('create-key' if create else 'read-key')
            return b'fixture-native-client-key'
        def enroll(cfg,environment):
            return ENROLL(cfg,environment,api_factory=lambda destination,token:self.api,fetch=fetch)
        def ansible(argv,environment,log):
            self.assertNotIn('PBS_API_TOKEN',environment)
            variables=read_json(Path(argv[-1][1:]),private=True)
            if log.parent.name=='preparation':
                self.assertIn('backup_agent',variables);self.events.append('helpers')
            if log.parent.name=='pbs-agent':
                self.events.append('worker')
                self.assertEqual('credentials' in variables['backup_agent'],not self.legacy)
                self.assertNotIn('backup_controller',variables)
                self.assertNotIn('management-sentinel',json.dumps(variables))
            return self.fixture.ansible(argv,environment,log)
        for target, options in [
            ('proxmox_guest.infrastructure',{'side_effect':self.fixture.seed}),
            ('component_ansible.quiet',{'side_effect':ansible}),
            ('backup_setup.enroll',{'side_effect':enroll}),
            ('backup_controller.installation',{}),
        ]:
            guard=patch(target,**options);guard.start();self.addCleanup(guard.stop)

    def ordinary(self):
        for phase in ['infrastructure',*self.fixture.cfg['deployment']['phases']]:
            deploy.run(phase,self.fixture.fixture.packet,inputs=self.fixture.fixture.inputs,
                environment={'PBS_API_TOKEN':'management-sentinel'} if phase=='pbs-agent' else {})

    def admitted(self):
        cfg=self.fixture.cfg
        value=read_json(Path(cfg['deployment']['input_directory'])/'backup-group.json',private=True)
        admitted={name:backup_controller.admit(name,row) for name,row in value['group']['members'].items()}
        return value,admitted

    def test_prepare_backup_defaults_to_process_environment_and_preserves_explicit_override(self):
        for phase in ['infrastructure', *self.fixture.cfg['deployment']['phases'][:-1]]:
            deploy.run(phase,self.fixture.fixture.packet,inputs=self.fixture.fixture.inputs,environment={})
        enrollment = backup_setup.enroll  # Existing native API/key boundaries remain fakes.
        explicit = {'PBS_API_TOKEN':'explicit-management-sentinel'}
        with patch.dict(os.environ, {'PBS_API_TOKEN':'process-management-sentinel'}, clear=True):
            default = component_prepare.prepare_backup(self.fixture.cfg)
            self.assertIs(enrollment.call_args.args[1],os.environ)
            self.assertEqual(enrollment.call_args.args[1]['PBS_API_TOKEN'],'process-management-sentinel')
            override = component_prepare.prepare_backup(self.fixture.cfg,explicit)
            self.assertIs(enrollment.call_args.args[1],explicit)
            default.check();override.check()
        self.assertEqual((default.directory,default.manifest),(override.directory,override.manifest))
        self.assertEqual(self.events,['helpers','create-key','read-key'])
        self.assertTrue(all(b'management-sentinel' not in path.read_bytes()
            for path in default.directory.iterdir() if path.is_file()))

    def test_own_completed_deployment_is_ready_without_final_job_and_repeat_preserves_keys(self):
        with patch.dict(os.environ,{'PBS_API_TOKEN':'management-sentinel'}):self.ordinary()
        value,admitted=self.admitted();subject.verify(value,admitted)
        subject.verify(value,admitted,member=next(iter(admitted)))
        with self.assertRaises(ValueError): subject.verify(value,admitted,member='foreign')
        self.assertEqual(self.events,['helpers','create-key','worker'])
        cfg=next(iter(admitted.values()))[0]
        credential=Path(cfg['app']['backup']['job']['secrets']['password']['path']).parent
        before={p.name:(p.stat().st_ino,p.read_bytes()) for p in credential.iterdir()}
        receipt=read_json(self.fixture.work/'ordinary-complete.json',private=True)
        old_immutable=Path(receipt['operation'])/'complete.json';old_bytes=old_immutable.read_bytes()
        with patch.dict(os.environ,{'GITHUB_RUN_ID':'102','GITHUB_RUN_NUMBER':'11'}):self.ordinary()
        value,admitted=self.admitted();subject.verify(value,admitted)
        self.assertEqual(self.events[-3:],['helpers','read-key','worker'])
        self.assertEqual(before,{p.name:(p.stat().st_ino,p.read_bytes()) for p in credential.iterdir()})
        self.assertEqual(old_immutable.read_bytes(),old_bytes)
        self.assertFalse((self.fixture.fixture.state/'backup-activation').exists())
        self.assertTrue(all(b'management-sentinel' not in p.read_bytes()
            for p in self.fixture.fixture.inputs.rglob('*') if p.is_file()))

    def test_verified_rollback_and_reconciled_owner_remain_admissible_without_rotating_backup_keys(self):
        import component_recovery
        import component_restore
        import component_current
        trust = self.fixture.root
        self.fixture.source['secret_sources']['ssh']['path'] = str(trust/'ssh-key')
        self.fixture.source['contexts']['lab']['trust']['known_hosts'] = str(trust/'known-hosts')
        write_new(trust/'ssh-key', b'synthetic-test-key\n'); write_new(trust/'known-hosts', b'synthetic-pinned-host\n')
        self.fixture.publish(backup=True, data=False)
        self.ordinary(); value, admitted = self.admitted(); subject.verify(value, admitted)
        cfg = self.fixture.cfg; work = self.fixture.work
        receipt = read_json(work/'ordinary-complete.json', private=True)
        immutable = Path(receipt['operation'])/'complete.json'; original = immutable.read_bytes()
        credentials = Path(cfg['app']['backup']['job']['secrets']['password']['path']).parent
        before = {path.name: (path.stat().st_ino, path.read_bytes()) for path in credentials.iterdir()}
        stale = {'backup': False}
        def controls(cfg, operation, selection, *, mode, captured=None, **kwargs):
            if '/etc/homelab-backup/coverage.json' in selection['files']:
                import backup_agent
                raw = {'/etc/homelab-backup/coverage.json': backup_agent.configuration(cfg)['inventory'].encode(),
                       '/opt/homelab-backup/OWNER.json': encoded({'schema': 'homelab-backup-source-v1'}),
                       **{'/etc/homelab-backup/'+name: value for name, value in backup_agent.inputs(cfg['app']['backup']).items()}}
                if stale['backup']:
                    raw['/etc/homelab-backup/coverage.json'] = b'{"old_worker_inventory":true}\n'
                return {'files': {path: {'exists': True, 'content': base64.b64encode(raw[path]).decode(),
                    'sha256': digest(raw[path]), 'uid': 0, 'gid': 0, 'mode': 0o600} for path in selection['files']},
                    'packages': [], 'images': []}
            return captured or {'files': {path: {'exists': False} for path in selection['files']}, 'packages': [], 'images': []}
        with patch.dict(os.environ, {'GITHUB_RUN_ID': '102', 'GITHUB_RUN_NUMBER': '11', 'HOMELAB_CD_RECOVERY': 'v1',
                'HOMELAB_CD_DEPENDENCIES': '{"resolver": []}', 'GITHUB_ACTOR': 'example-engineer'}), \
                patch.object(component_restore, 'execute', side_effect=controls):
            deploy.run('infrastructure', self.fixture.fixture.packet, inputs=self.fixture.fixture.inputs, environment={})
            deploy.run('preparation', self.fixture.fixture.packet, inputs=self.fixture.fixture.inputs, environment={})
            operation = work/'ordinary-102-1'
            self.assertEqual(component_recovery.restore(cfg, operation)['status'], 'failed_rolled_back')
            value, admitted = self.admitted(); subject.verify(value, admitted)
            self.assertEqual(component_current.read(work)[0]['kind'], 'rollback')
            self.assertNotEqual(next(iter(admitted.values()))[1], digest(original))
            # Reconciliation is a separate legitimate owner, never a fabricated
            # ordinary success. Scheduled backup still uses the same keys.
            with patch.dict(os.environ, {'GITHUB_RUN_ID': '103', 'GITHUB_RUN_NUMBER': '12'}):
                deploy.run('infrastructure', self.fixture.fixture.packet, inputs=self.fixture.fixture.inputs, environment={})
                deploy.run('preparation', self.fixture.fixture.packet, inputs=self.fixture.fixture.inputs, environment={})
            with patch.dict(os.environ, {'GITHUB_RUN_ID': '104', 'GITHUB_RUN_NUMBER': '13'}):
                hold = (work/'ORDINARY-HOLD.json').read_bytes()
                pointer = (work/'current-state.json').read_bytes()
                stale['backup'] = True
                with self.assertRaisesRegex(ValueError, 'differs from selected source'):
                    component_recovery.reconcile(cfg, work/'ordinary-103-1', immutable, receipt,
                        reason='Engineer has not yet repaired the worker inventory',
                        actor_context='protected-main-reconciliation',
                        expected_controls=read_json(work/'ordinary-103-1/controls-before.json', private=True))
                self.assertEqual((work/'ORDINARY-HOLD.json').read_bytes(), hold)
                self.assertEqual((work/'current-state.json').read_bytes(), pointer)
                stale['backup'] = False
                component_recovery.reconcile(cfg, work/'ordinary-103-1', immutable, receipt,
                    reason='Engineer verified repair', actor_context='protected-main-reconciliation',
                    expected_controls=read_json(work/'ordinary-103-1/controls-before.json', private=True))
            value, admitted = self.admitted(); subject.verify(value, admitted)
            self.assertEqual(component_current.read(work)[0]['kind'], 'reconciled')
        self.assertEqual(before, {path.name: (path.stat().st_ino, path.read_bytes()) for path in credentials.iterdir()})
        self.assertEqual(immutable.read_bytes(), original)

    def test_disabled_or_failed_changed_member_cannot_borrow_an_old_ready_receipt(self):
        self.ordinary();old_value,admitted=self.admitted();subject.verify(old_value,admitted)
        self.fixture.source['backup']['job']['limits']['max_files']+=1
        self.fixture.publish(backup=True,data=False)
        packet=read_json(self.fixture.fixture.packet,private=True)
        desired=json.loads(packet['files']['backup-group.json'])
        with self.assertRaisesRegex(ValueError,'including disabled'):subject.verify(desired,admitted)
        # An unchanged member may retain its older genuinely completed deployment.
        subject.verify(old_value,admitted)
        canonical=self.fixture.work/'ordinary-complete.json';before=(canonical.stat().st_ino,canonical.read_bytes())
        def failed_worker(argv,environment,log):
            if log.parent.name=='pbs-agent':raise ValueError('worker readiness failed')
            return self.fixture.ansible(argv,environment,log)
        with patch.dict(os.environ,{'GITHUB_RUN_ID':'102','GITHUB_RUN_NUMBER':'11'}), \
             patch.object(component_ansible,'quiet',side_effect=failed_worker):
            with self.assertRaisesRegex(ValueError,'readiness failed'):self.ordinary()
        self.assertEqual(before,(canonical.stat().st_ino,canonical.read_bytes()))
        self.assertTrue((self.fixture.work/'ORDINARY-HOLD.json').exists())
        with self.assertRaises(ValueError):backup_controller.admit(next(iter(desired['group']['members'])),next(iter(desired['group']['members'].values())))

    def test_private_input_drift_missing_member_and_wrong_receipt_stop_capture(self):
        self.ordinary();value,admitted=self.admitted()
        with self.assertRaisesRegex(ValueError,'complete declared group'):subject.verify(value,{})
        legacy={key:copy.deepcopy(row) for key,row in value.items() if key!='coverage'};legacy['schema']='homelab-pbs-schedule-v1'
        with self.assertRaisesRegex(ValueError,'guest-owned'):subject.verify(legacy,admitted)
        name,(cfg,proof)=next(iter(admitted.items()))
        with self.assertRaisesRegex(ValueError,'admitted completed'):subject.verify(value,{name:(cfg,'f'*64)})
        path=Path(cfg['app']['backup']['job']['secrets']['encryption_key']['path']);raw=path.read_bytes()
        path.write_bytes(b'changed-private-key')
        with self.assertRaisesRegex(ValueError,'exact current private inputs'):subject.verify(value,admitted)
        path.write_bytes(raw);subject.verify(value,admitted)
        receipt=read_json(self.fixture.work/'ordinary-complete.json',private=True)
        payload=Path(receipt['binding']['app_inputs_directory'])/'backup-agent'/'pbs-key'
        payload.write_bytes(b'changed-sealed-key')
        with self.assertRaises(ValueError):subject.verify(value,admitted)

    def test_existing_coverage_only_deployment_transitions_through_cd_without_key_rotation(self):
        def legacy_prepare(cfg,environment):
            backup_setup.enroll(cfg,environment)
            parent=component_inputs.app_directory(cfg,create=True)
            return component_payload.prepare(parent,cfg['deployment']['input_identity'],'backup-agent',
                {'application.json':encoded(cfg['app']['backup'])})
        def legacy_phase(cfg,site,work,operation,expected,phase,**options):
            if phase!='pbs-agent':return RUN_PHASE(cfg,site,work,operation,expected,phase,**options)
            self.events.append('worker')
            self.assertEqual(set(json.loads(options['payload'].manifest)['files']),{'application.json'})
            return {'status':'passed','changed':False}
        self.legacy=True
        with patch.object(component_prepare,'prepare_backup',side_effect=legacy_prepare), \
             patch.object(component_ansible,'run_phase',side_effect=legacy_phase):self.ordinary()
        value,admitted=self.admitted()
        parent=self.fixture.fixture.state/'backup-activation'/value['group']['name']
        operation=parent/('a'*64);operation.mkdir(parents=True,mode=0o700)
        record=operation/'complete.json';write_new(record,encoded({'identity':{'schema':'homelab-pbs-activation-v1'}}))
        old=(record.stat().st_ino,record.read_bytes())
        with self.assertRaisesRegex(ValueError,'Complete this guest Backup'):subject.verify(value,admitted)
        # A new compiled input tree is installed by ordinary CD, never by editing the old payload.
        self.fixture.source['backup']['job']['limits']['max_files']+=1
        self.fixture.publish(backup=True,data=False);self.legacy=False
        with patch.dict(os.environ,{'GITHUB_RUN_ID':'102','GITHUB_RUN_NUMBER':'11'}):self.ordinary()
        value,admitted=self.admitted();subject.verify(value,admitted)
        self.assertEqual(self.events.count('create-key'),1);self.assertEqual(self.events.count('read-key'),1)
        self.assertEqual(old,(record.stat().st_ino,record.read_bytes()))
        failure=operation/'failed.json';write_new(failure,b'{}')
        with self.assertRaisesRegex(ValueError,'no automatic recovery'):subject.verify(value,admitted)
        self.assertEqual(old,(record.stat().st_ino,record.read_bytes()))


if __name__=='__main__':unittest.main()
