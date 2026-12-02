from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import backup_retention as retention


POLICY = {'schema': 'homelab-pbs-retention-v1', 'schedule': '10:00',
          'gc-schedule': 'Sun 12:00', 'max-depth': 1,
          'keep-daily': 7, 'keep-weekly': 4, 'keep-monthly': 3}
JOB = retention.job_options(POLICY, 'recovery', 'applications')
PATH = '/backup/recovery'
STORE = '/config/datastore/recovery'
GC = POLICY['gc-schedule']
DIGEST = 'a' * 64


class FakePBS(retention.RetentionPBS):
    def __init__(self):
        self.store = 'recovery'
        self.job_list = [{'store': 'spare', 'id': 'existing-job'}]
        self.config = {'name': self.store, 'path': PATH}
        self.digest = DIGEST
        self.writes = []
        self.ignore_writes = False

    def _request(self, method, path, fields=None):
        if method == 'GET':
            if path == '/config/prune':
                return {'data': self.job_list}
            assert path == STORE
            return {'data': self.config, 'digest': self.digest}
        self.writes.append((method, path, fields))
        if not self.ignore_writes:
            if method == 'POST':
                self.job_list.append(fields)
            else:
                self.config['gc-schedule'] = fields['gc-schedule']


class Retention(unittest.TestCase):
    def test_documented_policy_is_complete_and_uses_the_real_validator(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / 'docs/examples/backup/retention-policy.json').read_text())
        document = (root / 'docs/reference/pbs-retention.md').read_text()
        excerpt = re.search(r'<!-- example: pbs-retention-policy -->\s*```json\n(.*?)\n```',
                            document, re.S)
        self.assertIsNotNone(excerpt)
        self.assertEqual(json.loads(excerpt.group(1)), policy)
        job = retention.job_options(policy, 'example-store', 'example-namespace')
        self.assertEqual((job['store'], job['ns']), ('example-store', 'example-namespace'))
        self.assertEqual(set(job), {'id', 'store', 'ns', 'schedule', 'max-depth', *retention.KEEP})
        for field in policy:
            with self.subTest(missing=field), self.assertRaisesRegex(ValueError, 'closed PBS retention policy'):
                retention.job_options({k: v for k, v in policy.items() if k != field},
                                      'example-store', 'example-namespace')

    def test_closed_policy_and_exact_namespace(self):
        self.assertEqual(JOB, {'id': 'homelab-recovery-retention', 'store': 'recovery',
                              'ns': 'applications', 'max-depth': 1, 'schedule': '10:00',
                              'keep-daily': 7, 'keep-weekly': 4, 'keep-monthly': 3})
        for invalid in (None, dict(POLICY, extra=True), dict(POLICY, schema='other'),
                        dict(POLICY, **{'keep-daily': True}), dict(POLICY, **{'keep-weekly': 0}),
                        dict(POLICY, **{'max-depth': '1'}), dict(POLICY, **{'max-depth': 8}),
                        dict(POLICY, schedule=10), dict(POLICY, schedule='24:00'),
                        dict(POLICY, **{'gc-schedule': 7}), dict(POLICY, **{'gc-schedule': 'daily'})):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                retention.job_options(invalid, 'recovery', 'applications')

    def test_create_then_verify_exact_options_without_repeat_writes(self):
        api = FakePBS()
        first = api.configure(JOB, GC, PATH)
        self.assertTrue(first['created_prune_job'] and first['updated_gc_schedule'])
        self.assertEqual(api.writes, [('POST', '/config/prune', JOB),
                                     ('PUT', STORE, {'gc-schedule': GC, 'digest': DIGEST})])
        second = api.configure(JOB, GC, PATH)
        self.assertFalse(second['created_prune_job'] or second['updated_gc_schedule'])
        self.assertEqual(len(api.writes), 2)
        self.assertEqual(second['prune'], JOB)

    def test_refuse_conflicts_and_unexpected_preimages_before_writing(self):
        for jobs in ({}, [None], [{'store': 'recovery', 'id': 'other'}],
                     [dict(JOB, disable=True)], [dict(JOB, **{'keep-last': 1})], [JOB, JOB]):
            with self.subTest(jobs=jobs):
                api = FakePBS()
                api.job_list = jobs
                with self.assertRaises(ValueError):
                    api.configure(JOB, GC, PATH)
                self.assertEqual(api.writes, [])
        for store in (None, {'name': 'wrong', 'path': PATH},
                      {'name': 'recovery', 'path': '/wrong'},
                      {'name': 'recovery', 'path': PATH, 'prune-schedule': 'daily'},
                      {'name': 'recovery', 'path': PATH, 'gc-schedule': 'Sat 12:00'}):
            with self.subTest(store=store):
                api = FakePBS()
                api.config = store
                with self.assertRaises(ValueError):
                    api.configure(JOB, GC, PATH)
                self.assertEqual(api.writes, [])
        for digest in (None, 'invalid'):
            api = FakePBS()
            api.digest = digest
            with self.assertRaises(ValueError):
                api.configure(JOB, GC, PATH)
            self.assertEqual(api.writes, [])

    def test_require_readback_of_both_schedules(self):
        for jobs in ([], [JOB]):
            api = FakePBS()
            api.job_list = jobs
            api.ignore_writes = True
            with self.assertRaisesRegex(ValueError, 'readback'):
                api.configure(JOB, GC, PATH)

    def test_require_main_and_use_compiled_pbs_binding(self):
        environment = {'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': 'refs/heads/main',
                       'PBS_API_TOKEN': 'fixture'}
        stack, site = Path('/stack'), Path('/site')
        for changes in ({'GITHUB_EVENT_NAME': 'pull_request'}, {'GITHUB_REF': 'refs/heads/topic'}):
            with patch.object(retention.deployment_state, 'bootstrap_closed') as closed:
                with self.assertRaisesRegex(ValueError, 'protected main'):
                    retention.run(stack, site, POLICY, environment=dict(environment, **changes))
                closed.assert_not_called()
        plan = SimpleNamespace(site={'backup': {'job': {'destination': {'namespace': 'applications'}}}})
        destination = {'datastore': 'recovery'}
        binding = {'destination': destination, 'datastore_path': PATH}
        with patch.object(retention.deployment_state, 'bootstrap_closed') as closed, \
             patch.object(retention.backup_deploy.compiler, 'site_path', return_value=site / 'site.yaml'), \
             patch.object(retention.backup_deploy.compiler, 'resolve_plan', return_value=plan) as resolve, \
             patch.object(retention.backup_deploy, 'descriptor', return_value=binding) as descriptor, \
             patch.object(retention, 'RetentionPBS') as cls:
            result = retention.run(stack, site, POLICY, environment=environment)
            self.assertEqual(result, cls.return_value.configure.return_value)
            closed.assert_called_once_with()
            resolve.assert_called_once_with(stack, site / 'site.yaml', [], admit=True)
            descriptor.assert_called_once_with(plan)
            cls.assert_called_once_with(destination, 'fixture')
            cls.return_value.configure.assert_called_once_with(JOB, GC, PATH)

    def test_cli_reports_verified_state_and_refuses_errors(self):
        args = ['backup_retention', '--stack', '/stack', '--site-root', '/site', '--policy', '/policy.json']
        with patch('sys.argv', args), patch.object(retention, 'read_json', return_value=POLICY) as read, \
             patch.object(retention, 'run', return_value={'status': 'passed'}) as run, \
             redirect_stdout(StringIO()) as out:
            retention.main()
            self.assertEqual(json.loads(out.getvalue()), {'status': 'passed'})
            read.assert_called_once_with(Path('/policy.json'))
            run.side_effect = ValueError('Refused')
            with self.assertRaisesRegex(SystemExit, 'Refused'):
                retention.main()
        with patch('sys.argv', args), patch('private_io.read_json', return_value=POLICY), \
             patch.dict('os.environ', {'GITHUB_EVENT_NAME': 'pull_request'}):
            with self.assertRaisesRegex(SystemExit, 'protected main'):
                runpy.run_path(retention.__file__, run_name='__main__')
