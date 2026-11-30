"""Complete live backup example and its real compiler refusal boundaries."""
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest
import yaml

import component_packet
import component_plan
from component_errors import ComponentError

ROOT=Path(__file__).resolve().parents[1]


class LiveBackupDocumentationTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()/'example'
        shutil.copytree(ROOT/'docs/examples/backup',self.root)
        self.site=yaml.safe_load((self.root/'live-site.yaml').read_text())

    def packet(self):
        path=self.root/'live-site.yaml';path.write_text(yaml.safe_dump(self.site))
        return component_packet.lower_plan(component_plan.resolve(self.root,path))['resolver']

    def test_live_example_compiles_distinct_host_credential_and_disabled_schedule(self):
        cfg=json.loads(self.packet()['files']['site.json']);job=cfg['app']['backup']['job']
        self.assertEqual(job['capture']['file_views'],'zfs')
        self.assertEqual(job['capture']['pause'],[])
        self.assertFalse(job['schedule']['enabled'])
        import component_workflows
        model=component_workflows.model(component_plan.resolve(self.root,self.root/'live-site.yaml'))
        self.assertIn('PROXMOX_BACKUP_SSH_KEY',model['backup']['workflow_secrets'])
        self.assertEqual(cfg['paths']['host_backup_key'],'/never-read/backup-host-key')
        self.assertNotEqual(cfg['paths']['private_key'],cfg['paths']['host_backup_key'])
        self.assertEqual([app['live_capture'] for app in cfg['app']['backup']['applications'].values()],
                         [{'method':'files'}])

    def test_missing_ambiguous_or_shared_capability_refuses(self):
        original=copy.deepcopy(self.site['contexts']['lab']['capabilities'])
        for capabilities in ({},{**original,'duplicate':copy.deepcopy(original['backup_views'])},
                             {'backup_views':{**original['backup_views'],'ssh_private_key':'ssh'}}):
            self.site['contexts']['lab']['capabilities']=capabilities
            with self.subTest(capabilities=capabilities),self.assertRaisesRegex(ComponentError,'component.backup-file-view-capability'):
                self.packet()

    def test_declared_profile_capability_does_not_switch_legacy_sites(self):
        plan=component_plan.resolve(self.root,self.root/'site.yaml')
        cfg=json.loads(component_packet.lower_plan(plan)['resolver']['files']['site.json'])
        self.assertNotIn('file_views',cfg['app']['backup']['job']['capture'])
        self.assertNotIn('host_backup_key',cfg['paths'])
        self.assertTrue(all('live_capture' not in app for app in cfg['app']['backup']['applications'].values()))

    def test_unsupported_profile_method_reaches_documented_boundary(self):
        path=self.root/'stack.json';library=json.loads(path.read_text())
        library['app_profiles']['recursive']['backup']['live_capture']={'method':'shell'}
        path.write_text(json.dumps(library))
        with self.assertRaisesRegex(ComponentError,'component.backup-live-capture'):self.packet()

    def test_public_field_records_have_unique_anchors(self):
        page=(ROOT/'docs/reference/live-backup.md').read_text()
        for anchor in ('file-views','capability-type','capability-key','capability-trust','method','databases',
                       'database-storage','database-path','database-when','key-file','database-files',
                       'excluded-paths','excluded-storage','excluded-path','excluded-reason'):
            self.assertEqual(page.count('<a id="'+anchor+'"></a>'),1)
        self.assertTrue((ROOT/'proxmox/bootstrap/BACKUP-FILE-VIEWS.md').is_file())


if __name__=='__main__':unittest.main()
