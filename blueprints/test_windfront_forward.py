"""Exact first-UI recovery preserves failures and never runs an application phase."""
import copy
from contextlib import nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import guest_recovery
import windfront_forward as m
from private_io import encoded, sha


class ForwardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.site = Path(temporary.name).resolve(); self.work = self.site/'state'; self.work.mkdir(mode=0o700)
        self.op = self.work/'ordinary-14-1'; self.op.mkdir(mode=0o700)
        self.folder = self.work/'recovery-14-1'; self.folder.mkdir(mode=0o700)
        self.ticket = self.site/'windfront-forward.json'; self.hold = self.work/'ORDINARY-HOLD.json'
        self.agent_phases = ['zabbix-agent', 'pbs-agent']
        self.phases = ['preparation', 'proxy', 'ui', *self.agent_phases]
        self.cfg = {'guest': {'vmid': 1}, 'site': {'node': 'node'}, 'app': {'backup': {}}, 'paths': {'state_root': str(self.work)}, 'deployment': {
            'phases': self.phases, 'input_directory': str(self.site), 'input_identity': 'identity',
            'payload_phases': {'proxy': 'proxy', 'ui': 'ui'}}}
        self.prior_cfg = copy.deepcopy(self.cfg); self.prior_cfg['deployment']['phases'].remove('ui')
        self.binding = {'source_sha256': 'old', 'app_inputs_directory': str(self.site/'apps')}
        self.marker = {'operation': str(self.op), 'binding': self.binding,
                       'workflow': ['o/r', 'o/r/.github/workflows/deploy.yml']}
        self.env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_WORKFLOW_REF': self.marker['workflow'][1]+'@refs/heads/main',
                    'GITHUB_SHA': 'a'*40, 'HOMELAB_APP_SECRET_IGNORED': 'private'}
        self.app = {'identity': {'phase': 'ui'}, 'adapter': 'windfront', 'lifecycle': 'fresh', 'storage_paths': {}}
        self.apps = {'proxy': {'adapter': 'traefik'}, 'ui': self.app}; self.prior_apps = {'proxy': {'adapter': 'traefik'}}
        self.proofs = {p: {'app': p} for p in self.phases[1:]}
        self.write(self.hold, self.marker)
        self.request = {'guest': 'edge', 'operation': self.op.name, 'hold_sha256': sha(self.hold)}
        self.write(self.ticket, self.request)
        for step in self.phases[:-2]:
            proof = self.proofs.get(step)
            self.write(self.op/(step+'-started.json'), self.marker if proof is None else dict(self.marker, phase_inputs=proof))
            if step != 'ui':
                complete = {'binding': self.binding, 'result': {'status': 'passed'}}
                if proof: complete['phase_inputs'] = proof
                self.write(self.op/(step+'-complete.json'), complete)
        self.write(self.op/'infrastructure-complete.json', {'binding': self.binding, 'state_sha256': 'state', 'state_identity': {'id': 1}})
        self.write(self.op/'ui-rollback-limit.json', {'schema': 'homelab-component-rollback-limit-v1', 'phase': 'ui', 'new_control_paths': ['ui']})
        self.write(self.op/'controls-before.json', {'files': {'proxy': {}}})
        self.write(self.folder/'result.json', {'status': 'recovery_required'})
        self.ownerfile = self.work/'owner.json'; self.write(self.ownerfile, {'owner': 1})
        self.saved = {'marker': self.marker}
        self.mock(m.recovery, 'enabled', True); self.mock(m.recovery, 'locked', nullcontext(self.work))
        self.state = self.mock(m.current, 'read', None); self.mock(m.recovery, 'baseline', self.saved)
        self.prior_binding = {'prior': True, 'app_inputs_directory': str(self.site/'old')}
        self.mock(m.recovery, 'owner', (self.ownerfile, {'binding': self.prior_binding, 'phase_inputs': self.proofs}, self.prior_cfg))
        self.mock(m.recovery, 'monitoring_ownership', {})
        self.mock(m.generation, 'backup_continuity', None)
        self.mock(m.current, 'owner_path', self.ownerfile)
        self.settled = self.mock(m.recovery, 'forward_settled', None)
        self.sealed = self.mock(m.generation, 'sealed_inputs', None)
        self.sealed.side_effect = lambda binding: (self.prior_cfg, self.prior_apps) if binding == self.prior_binding else (self.cfg, self.apps)
        self.mock(m.generation, 'backend', ('state', {'id': 1}))
        self.payload = self.mock(m.component_payload.AppPayload, 'load', Mock(manifest=encoded({'files': {'credential': 'same'}})))
        self.prepare = self.mock(m.component_inputs, 'prepare', (self.cfg, self.site/'site.json'))
        self.current_binding = dict(self.binding, source_sha256='fixed')
        self.mock(m.component_inputs, 'binding', self.current_binding)
        self.selection = {'files': {'ui': None}}
        self.mock(m.component_restore, 'descriptor', self.selection)
        self.native = Mock()
        self.infra = self.mock(m.proxmox_guest, 'infrastructure', None); self.native.attach_mock(self.infra, 'infrastructure')
        self.capture = self.mock(m.component_restore, 'execute', {}); self.native.attach_mock(self.capture, 'capture')
        self.expected = self.mock(m.component_restore, 'expected', None); self.native.attach_mock(self.expected, 'expected')
        self.agent = self.mock(m.component_prepare, 'prepare_agent', Mock(check=Mock(return_value=self.proofs['zabbix-agent']),
            manifest=encoded({'files': {'application.json': 'different', 'credential': 'same'}})))
        self.mock(m.component_inputs, 'app_directory', self.site/'apps')
        self.backup = self.mock(m.component_payload, 'prepare', Mock(check=Mock(return_value=self.proofs['pbs-agent']),
            manifest=encoded({'files': {'application.json': 'different', 'credential': 'same'}})))
        self.mock(m.backup_agent, 'inputs', {})
        (self.work/'monitoring-credentials').mkdir(mode=0o700)
        self.write(self.work/'monitoring-credentials/guest-1.json', {'fixture': 'existing custody'})
        self.apply = self.mock(m.component_ansible, 'run_phase', {'status': 'passed'})
        self.native.attach_mock(self.apply, 'apply')
        self.finish = self.mock(m.recovery, 'reconcile', {}); self.native.attach_mock(self.finish, 'reconcile')

    def write(self, path, value):
        path.write_bytes(encoded(value)); path.chmod(0o600)

    def mock(self, module, name, result):
        return self.enterContext(patch.object(module, name, return_value=result))

    def call(self, guest='edge'):
        m.requested(self.site, guest, {}, self.cfg, self.env)

    def test_exact_recovery_verifies_before_agents_and_reconciles_without_rewriting_failure(self):
        original = {p: p.read_bytes() for p in self.op.iterdir()}
        self.call()
        self.assertEqual([call.args[5] for call in self.apply.call_args_list], self.agent_phases)
        self.assertEqual([call[0] for call in self.native.mock_calls], ['infrastructure', 'capture', 'expected', 'apply', 'apply', 'reconcile'])
        self.assertTrue(self.infra.call_args.kwargs['verify_only'])
        self.assertEqual(self.capture.call_args.kwargs, {'mode': 'capture'})
        self.assertNotIn('HOMELAB_APP_SECRET_IGNORED', self.agent.call_args.args[1])
        self.assertTrue(all(set(call.kwargs) == {'previously_owned', 'payload'}
                            and call.kwargs['previously_owned'] for call in self.apply.call_args_list))
        selected = self.finish.call_args.args[3]
        self.assertEqual(selected['phase_inputs'], {'preparation': None, **self.proofs})
        self.assertTrue(self.finish.call_args.kwargs['pending_forward'])
        self.assertEqual({p: p.read_bytes() for p in self.op.iterdir()}, original)
        self.assertEqual(sha(self.hold), self.request['hold_sha256'])
        # A failed final readback can resume verification but cannot reapply completed agents.
        self.call(); self.assertEqual(self.apply.call_count, 2)
        self.assertEqual(self.finish.call_count, 2)

    def test_absent_other_spent_and_published_tickets_are_inert(self):
        self.call('other'); self.state.return_value = ({'resolved': {self.op.name: {}}}, {})
        self.call(); self.write(self.hold, dict(self.marker, operation=str(self.work/'ordinary-15-1'))); self.call()
        self.hold.unlink(); self.call(); self.ticket.unlink(); self.call()
        self.apply.assert_not_called(); self.infra.assert_not_called(); self.finish.assert_not_called()

    def test_changed_scope_provenance_inputs_or_phase_order_refuses_before_native_write(self):
        mutations = {
            'digest': lambda c: c.write(c.ticket, dict(c.request, hold_sha256='0'*64)),
            'ticket': lambda c: c.write(c.ticket, dict(c.request, operation='../elsewhere')),
            'ticket-type': lambda c: c.write(c.ticket, dict(c.request, hold_sha256=1)),
            'guest-type': lambda c: c.write(c.ticket, dict(c.request, guest=1)),
            'workflow': lambda c: c.env.update(GITHUB_WORKFLOW_REF='o/r/.github/workflows/other.yml@refs/heads/main'),
            'sealed-marker': lambda c: c.saved.update(marker={}),
            'removed-app': lambda c: c.prior_apps.update(removed={}),
            'not-proxy': lambda c: c.prior_apps['proxy'].update(adapter='other'),
            'two-added': lambda c: c.apps.update(extra={}),
            'not-windfront': lambda c: c.app.update(adapter='other'),
            'not-fresh': lambda c: c.app.update(lifecycle='retained'),
            'storage': lambda c: c.app.update(storage_paths={'data': {}}),
            'devices': lambda c: c.app.update(devices={'radio': {}}),
            'phase-order': lambda c: c.phases.reverse(),
            'old-agent': lambda c: c.prior_cfg['deployment']['phases'].pop(),
            'completed-ui': lambda c: c.write(c.op/'ui-complete.json', {}),
            'started-agent': lambda c: c.write(c.op/'pbs-agent-started.json', {}),
            'missing-start': lambda c: (c.op/'proxy-started.json').unlink(),
            'changed-start': lambda c: c.write(c.op/'ui-started.json', {'phase_inputs': c.proofs['ui']}),
            'changed-proof': lambda c: c.write(c.op/'ui-started.json', dict(c.marker, phase_inputs={'app': 'other'})),
            'changed-completion': lambda c: c.write(c.op/'proxy-complete.json', {'binding': {}, 'result': {}, 'phase_inputs': c.proofs['proxy']}),
            'limits': lambda c: c.write(c.op/'ui-rollback-limit.json', {}),
            'extra-limit': lambda c: c.write(c.op/'proxy-rollback-limit.json', {}),
            'backend': lambda c: c.write(c.op/'infrastructure-complete.json', {'binding': c.binding, 'state_sha256': 'changed', 'state_identity': {}}),
            'result': lambda c: c.write(c.folder/'result.json', {'status': 'passed'}),
            'input': lambda c: c.current_binding.update(app_inputs_directory='/different'),
            'packet': lambda c: setattr(c.prepare, 'return_value', ({}, c.site/'site.json')),
        }
        for name, change in mutations.items():
            with self.subTest(name=name):
                case = ForwardTests(); case.setUp()
                try:
                    change(case)
                    with self.assertRaises((ValueError, KeyError)): case.call()
                    case.apply.assert_not_called(); case.finish.assert_not_called()
                finally: case.doCleanups()

    def test_uncertain_forward_or_failed_readonly_admission_never_runs_agents(self):
        for point in (self.settled, self.infra, self.expected):
            point.side_effect = ValueError('refused')
            with self.assertRaises(ValueError): self.call()
            point.side_effect = None
        self.apply.assert_not_called(); self.finish.assert_not_called()

    def test_interrupted_agent_cannot_be_replayed_and_original_hold_remains(self):
        self.apply.side_effect = ValueError('connection lost')
        with self.assertRaises(ValueError): self.call()
        self.apply.side_effect = None
        with self.assertRaises(FileNotFoundError): self.call()
        self.assertEqual(self.apply.call_count, 1); self.finish.assert_not_called()
        self.assertEqual(sha(self.hold), self.request['hold_sha256'])

    def test_changed_or_orphan_forward_completion_refuses(self):
        self.call(); folder = self.folder/'windfront-forward'
        self.write(folder/'zabbix-agent-complete.json', {})
        with self.assertRaises(ValueError): self.call()
        (folder/'zabbix-agent-started.json').unlink()
        with self.assertRaises(ValueError): self.call()
        self.assertEqual(self.apply.call_count, 2)

    def test_missing_or_changed_agent_credentials_cannot_be_adopted(self):
        self.agent.return_value.manifest = encoded({'files': {'credential': 'rotated'}})
        with self.assertRaisesRegex(ValueError, 'credential byte'): self.call()
        self.apply.assert_not_called(); self.finish.assert_not_called()
        (self.work/'monitoring-credentials/guest-1.json').unlink()
        self.agent.reset_mock()
        with self.assertRaises(FileNotFoundError): self.call()
        self.agent.assert_not_called()


if __name__ == '__main__':
    unittest.main()
