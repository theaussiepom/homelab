"""Real physical compiler/custody/Ansible boundary, with fake remote execution."""
import copy
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT/'blueprints'), str(ROOT/'proxmox/applications')]
import component_ansible
import component_current
import component_generation
import component_packet
import component_plan
import component_recovery
import component_restore
import component_target
import deploy
import physical_host
OBSERVE = physical_host.observe
from physical_onboarding import digest as configuration_digest
from private_io import encoded, read_json, write_new, sha
from test_component_physical import thread_library, thread_site


class PhysicalDeployment(unittest.TestCase):
    def test_control_capture_rechecks_commissioned_identity_before_ansible(self):
        self.run_all()
        operation = self.work/'ordinary-101-1'
        selection = {key: [] for key in ('files', 'packages', 'images', 'projects', 'units', 'native_files', 'health')}
        expected = {'files': {}, 'packages': [], 'images': []}
        def capture(argv, environment, log):
            inventory = read_json(log.parent/'inventory.json', private=True)
            self.assertEqual(inventory['application']['hosts']['pi-router']['ansible_user'], 'homelab')
            write_new(log.parent/'result.json', encoded(expected))
        with patch.object(component_ansible, 'quiet', side_effect=capture) as invoked:
            self.assertEqual(component_restore.execute(self.cfg, operation, selection, mode='capture'), expected)
            invoked.assert_called_once()
        self.facts['machine_id'] = 'e'*32
        with patch.object(component_ansible, 'quiet') as invoked, self.assertRaisesRegex(ValueError, 'physical identity'):
            component_restore.execute(self.cfg, operation, selection, mode='capture')
        invoked.assert_not_called()

    def test_remote_admission_uses_only_pinned_ssh_and_bounded_readonly_facts(self):
        from types import SimpleNamespace
        def runner(argv, **options):
            self.assertEqual(argv[-2:], ['homelab@198.18.25.7', 'sudo -n /usr/bin/python3 -I -B -'])
            for option in ('StrictHostKeyChecking=yes', 'IdentitiesOnly=yes', 'UpdateHostKeys=no',
                'GlobalKnownHostsFile=/dev/null', 'ConnectionAttempts=1'):
                self.assertIn(option, argv)
            self.assertEqual(options['timeout'], 45)
            self.assertEqual(options['input'], (ROOT/'proxmox/applications/physical_host_facts.py').read_bytes())
            return SimpleNamespace(returncode=0, stdout=json.dumps(self.facts).encode(), stderr=b'')
        with patch.object(physical_host.subprocess, 'run', side_effect=runner):
            self.assertEqual(OBSERVE(self.cfg)['machine_id'], self.facts['machine_id'])
        for changed in ({'returncode': 1}, {'stderr': b'warning'}, {'stdout': b'x'*32769}):
            result = dict(returncode=0, stdout=json.dumps(self.facts).encode(), stderr=b''); result.update(changed)
            with patch.object(physical_host.subprocess, 'run', return_value=SimpleNamespace(**result)), self.assertRaisesRegex(ValueError, 'bounded successful'):
                OBSERVE(self.cfg)
        self.assertFalse(component_target.same_owner({'schema': component_target.GUEST_SCHEMA}, self.cfg))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(); self.root.chmod(0o700)
        self.state = self.root/'state'; self.state.mkdir(mode=0o700)
        self.inputs = self.root/'inputs'
        self.stack = self.root/'stack'; self.stack.mkdir(mode=0o700)
        self.bootstrap = self.root/'bootstrap'; self.bootstrap.mkdir(mode=0o700)
        source = thread_site(); context = source['contexts']['pis']
        context['paths']['state_root'] = str(self.state)
        context['trust'] = {'known_hosts_directory': str(self.root/'trust'), 'bootstrap_directory': str(self.bootstrap)}
        (self.root/'trust').mkdir(mode=0o700)
        source['secret_sources']['ssh']['path'] = str(self.root/'key')
        (self.stack/'stack.json').write_text(json.dumps(thread_library()))
        (self.stack/'images.json').write_text(json.dumps({'otbr': {'repository': 'example/otbr',
            'tag': '1', 'digest': 'sha256:'+'a'*64}}))
        (self.root/'site.json').write_text(json.dumps(source))
        plan = component_plan.resolve(self.stack, self.root/'site.json')
        packet = component_packet.lower_guest(plan, 'pi-router', inputs=self.inputs)
        self.cfg = json.loads(packet['files']['site.json'])
        self.packet = self.root/'packet.json'; write_new(self.packet, encoded(packet))
        import component_physical
        settings = component_physical.onboarding(plan, 'pi-router',
            {'framework': 'a'*40, 'stack': 'b'*40, 'site': 'c'*40})
        self.public = 'ssh-ed25519 ' + 'A'*68
        marker = {'schema': 'homelab-physical-bootstrap-v1', 'configuration': settings,
            'configuration_sha256': configuration_digest(settings), 'host_public_key': self.public,
            'access_public_key': 'ssh-ed25519 ' + 'B'*68, 'os_image': {'fixture': 'public-image'}}
        write_new(self.bootstrap/'pi-router.json', encoded(marker))
        write_new(self.root/'trust/pi-router', ('198.18.25.7 '+self.public+'\n').encode())
        write_new(self.root/'key', b'synthetic-private-key\n')
        self.facts = {'cloud_init_done': True, 'architecture': 'aarch64',
            'board': 'Raspberry Pi 4 Model B Rev 1.5', 'release': '13', 'hostname': 'pi-router',
            'ethernet_mac': '02:00:00:00:00:07', 'ssd_root': True, 'root_filesystem': 'ext4',
            'machine_id': 'd'*32, 'root_uuid': '12345678-abcd-1234-abcd-123456789abc',
            'host_public_key': self.public, 'bootstrap': marker}
        self.work = self.state/'pi-router'
        self.calls = []
        for name, options in [
            ('deploy.bootstrap_closed', {'return_value': None}),
            ('physical_host.observe', {'side_effect': lambda cfg: physical_host.qualify(cfg, self.facts)}),
            ('commands.is_ancestor', {'return_value': True}),
            ('component_ansible.quiet', {'side_effect': self.ansible}),
            ('proxmox_guest.infrastructure', {'side_effect': AssertionError('No PVE operation')}),
            ('proxmox_guest.guest_trust', {'side_effect': AssertionError('No trust learning')})]:
            selected = patch(name, **options); selected.start(); self.addCleanup(selected.stop)
        selected = patch.dict(os.environ, {'GITHUB_RUN_ID': '101', 'GITHUB_RUN_ATTEMPT': '1',
            'GITHUB_RUN_NUMBER': '10', 'GITHUB_REPOSITORY': 'example/private',
            'HOMELAB_DEPLOYMENT_WORKFLOW': 'example/private/.github/workflows/deploy.yml@'+'b'*40,
            'GITHUB_SHA': 'c'*40, 'GITHUB_WORKSPACE': str(self.root), 'HOMELAB_CD_RECOVERY': 'v1',
            'GITHUB_ACTOR': 'example-engineer'})
        selected.start(); self.addCleanup(selected.stop)

    def ansible(self, argv, environment, log):
        self.assertTrue((self.work/'ORDINARY-HOLD.json').exists())
        variables = read_json(Path(argv[-1][1:]), private=True)
        self.assertEqual(variables['component_physical']['host_id'], 'pi-router')
        inventory = read_json(log.parent/'inventory.json', private=True)
        self.assertEqual(inventory['application']['hosts']['pi-router']['ansible_user'], 'homelab')
        self.assertEqual(variables['network_ready_interfaces'], ['eth0.25', 'eth0.50'])
        self.assertNotIn('component_root_keys', variables)
        if log.parent.name != 'preparation':
            self.assertEqual(variables['otbr_state']['argv'][-1], '/srv/homelab/thread/data')
            self.calls.append(variables['component_preflight']['previously_owned'])
        write_new(log, b'pi-router : ok=1 changed=0 failed=0\n')

    def run_all(self):
        for phase in ['infrastructure', *self.cfg['deployment']['phases']]:
            result = deploy.run(phase, self.packet, inputs=self.inputs, environment={})
            self.assertEqual(result['host_id'], 'pi-router')
            self.assertNotIn('vmid', result)
        with component_recovery.locked(self.cfg):
            component_recovery.accept(self.cfg, self.work/('ordinary-'+os.environ['GITHUB_RUN_ID']+'-1'))

    def controls(self, cfg, operation, selection, *, mode, captured=None, allowed=None):
        """Native service I/O fake; descriptors and every custody receipt are real."""
        import physical_network
        self.assertNotIn('root_ssh_keys', selection)
        sources = [*Path(cfg['deployment']['input_directory']).rglob('*'),
                   ROOT/'proxmox/applications/component-preflight.py',
                   ROOT/'proxmox/applications/otbr_runtime.py', ROOT/'proxmox/applications/private_io.py']
        raw = {sha(path): path.read_bytes() for path in sources if path.is_file()}
        from private_io import digest
        network = physical_network.render(cfg, read_json(Path(cfg['deployment']['runtime_file']), private=True))
        raw.update({digest(row['content'].encode()): row['content'].encode()
                    for row in physical_network.controls(network)})
        files = {}
        for path in selection['files']:
            wanted = selection['expected'].get(path)
            files[path] = ({'exists': True, 'content': base64.b64encode(raw[wanted]).decode(),
                'sha256': wanted, **selection['metadata'][path]} if wanted else {'exists': False})
        return {'files': files, 'packages': [], 'images': []}

    def test_repeat_deployment_preserves_machine_and_custody_without_recommissioning(self):
        self.run_all()
        state = (self.work/'physical-state.json').read_bytes()
        first = (self.work/'ordinary-101-1/complete.json').read_bytes()
        with patch.dict(os.environ, {'GITHUB_RUN_ID': '102', 'GITHUB_RUN_NUMBER': '11'}),\
            patch('component_restore.execute', side_effect=self.controls):
            self.run_all()
        self.assertEqual(self.calls, [False, True])
        self.assertEqual((self.work/'physical-state.json').read_bytes(), state)
        self.assertEqual((self.work/'ordinary-101-1/complete.json').read_bytes(), first)
        self.assertEqual(component_current.read(self.work)[1]['operation'], str(self.work/'ordinary-102-1'))
        self.assertFalse((self.work/'ORDINARY-HOLD.json').exists())

    def test_known_application_failure_rolls_back_controls_and_keeps_original_failure(self):
        self.run_all()
        first = (self.work/'ordinary-101-1/complete.json').read_bytes()
        with patch.dict(os.environ, {'GITHUB_RUN_ID': '102', 'GITHUB_RUN_NUMBER': '11'}),\
            patch('component_restore.execute', side_effect=self.controls):
            deploy.run('infrastructure', self.packet, inputs=self.inputs, environment={})
            deploy.run('preparation', self.packet, inputs=self.inputs, environment={})
            phase = next(iter(self.cfg['deployment']['applications']))
            with patch('component_ansible.run_phase', side_effect=ValueError('synthetic application failure')):
                with self.assertRaises(ValueError): deploy.run(phase, self.packet, inputs=self.inputs, environment={})
            failed = self.work/'ordinary-102-1'
            failure = (failed/'forward-failure.json').read_bytes()
            with component_recovery.locked(self.cfg):
                result = component_recovery.restore(self.cfg, failed)
            self.assertEqual(result['status'], 'failed_rolled_back')
            self.assertEqual(result['host_id'], 'pi-router')
            self.assertEqual((failed/'forward-failure.json').read_bytes(), failure)
        self.assertEqual(component_current.read(self.work)[0]['kind'], 'rollback')
        self.assertEqual((self.work/'ordinary-101-1/complete.json').read_bytes(), first)
        self.assertFalse((self.work/'ORDINARY-HOLD.json').exists())

    def test_engineer_reconciliation_is_read_only_and_does_not_adopt_another_ssd(self):
        self.run_all()
        with patch.dict(os.environ, {'GITHUB_RUN_ID': '102', 'GITHUB_RUN_NUMBER': '11'}),\
            patch('component_restore.execute', side_effect=self.controls):
            deploy.run('infrastructure', self.packet, inputs=self.inputs, environment={})
            failed = self.work/'ordinary-102-1'
            owner_path = self.work/'ordinary-101-1/complete.json'
            selected = read_json(owner_path, private=True)
            with component_recovery.locked(self.cfg):
                self.facts['machine_id'] = 'e'*32
                with self.assertRaisesRegex(ValueError, 'exact physical machine'):
                    component_recovery.reconcile(self.cfg, failed, owner_path, selected,
                        reason='Verify the existing machine', actor_context='protected-main-reconciliation')
                self.facts['machine_id'] = 'd'*32
                result = component_recovery.reconcile(self.cfg, failed, owner_path, selected,
                    reason='Verify unchanged installed controls', actor_context='protected-main-reconciliation')
                self.assertEqual(result['status'], 'reconciled')
        self.assertFalse((self.work/'ORDINARY-HOLD.json').exists())
        self.assertFalse(component_recovery.reconcile_staging_growth(self.cfg, failed))

    def test_complete_physical_deployment_uses_shared_custody_and_never_pve(self):
        self.run_all()
        owner = read_json(self.work/'ordinary-complete.json', private=True)
        self.assertEqual(owner['binding']['host_id'], 'pi-router')
        self.assertNotIn('vmid', owner['binding'])
        self.assertEqual(component_current.read(self.work)[0]['kind'], 'ordinary')
        self.assertFalse((self.work/'terraform.tfstate').exists())
        self.assertFalse((self.work/'ORDINARY-HOLD.json').exists())
        self.assertEqual(self.calls, [False])
        with patch('physical_host.observe', side_effect=AssertionError('Completed replay cannot contact host')):
            self.assertFalse(deploy.run('infrastructure', self.packet, inputs=self.inputs)['target_contacted'])

    def test_wrong_bootstrap_hardware_or_key_is_refused_before_configuration(self):
        for key, value in [('cloud_init_done', False), ('hostname', 'old-router'), ('ssd_root', False),
            ('architecture', 'x86_64'), ('release', '12'), ('ethernet_mac', '02:00:00:00:00:08'),
            ('host_public_key', 'ssh-ed25519 '+'C'*68)]:
            facts = copy.deepcopy(self.facts); facts[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                physical_host.qualify(self.cfg, facts)
        facts = copy.deepcopy(self.facts); facts['bootstrap']['configuration']['target'] = 'another'
        with self.assertRaises(ValueError): physical_host.qualify(self.cfg, facts)
        self.assertEqual(self.calls, [])

    def test_changed_ssd_or_interrupted_phase_keeps_hold_and_original_state(self):
        deploy.run('infrastructure', self.packet, inputs=self.inputs, environment={})
        original = (self.work/'physical-state.json').read_bytes()
        self.facts['root_uuid'] = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            deploy.run('preparation', self.packet, inputs=self.inputs, environment={})
        self.assertEqual((self.work/'physical-state.json').read_bytes(), original)
        self.assertTrue((self.work/'ORDINARY-HOLD.json').exists())
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
