"""Install a previewed PBS prune job and weekly garbage-collection schedule."""
import argparse
import json
import os
from pathlib import Path
import re

import backup_deploy
import deployment_state
from backup_api import PBS
from private_io import read_json, require


KEEP = ('keep-daily', 'keep-weekly', 'keep-monthly')
CLOCK = r'(?:[01][0-9]|2[0-3]):[0-5][0-9]'


def job_options(policy, store, namespace):
    require(isinstance(policy, dict)
            and set(policy) == {'schema', 'schedule', 'gc-schedule', 'max-depth', *KEEP}
            and policy['schema'] == 'homelab-pbs-retention-v1',
            'Use the closed PBS retention policy')
    require(all(type(policy[key]) is int and policy[key] > 0 for key in KEEP)
            and type(policy['max-depth']) is int and 0 <= policy['max-depth'] <= 7,
            'Select positive retention counts and a literal namespace depth')
    require(isinstance(policy['schedule'], str) and re.fullmatch(CLOCK, policy['schedule'])
            and isinstance(policy['gc-schedule'], str)
            and re.fullmatch(r'(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ' + CLOCK, policy['gc-schedule']),
            'Select a daily prune time and one weekly garbage collection time')
    return {'id': f'homelab-{store}-retention', 'store': store, 'ns': namespace,
            **{key: policy[key] for key in ('schedule', 'max-depth', *KEEP)}}


class RetentionPBS(PBS):
    def existing_job(self, job):
        rows = self._request('GET', '/config/prune')['data']
        require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
                'Read the PBS prune job inventory')
        selected = [row for row in rows if row.get('store') == self.store or row.get('id') == job['id']]
        if not selected:
            return False
        require(len(selected) == 1
                and all(selected[0].get(key) == value for key, value in job.items())
                and selected[0].get('disable', False) is False
                and all(selected[0].get(key) is None for key in ('keep-last', 'keep-hourly', 'keep-yearly')),
                'Preserve other or conflicting PBS prune jobs')
        return True

    def read_store(self, path, expected_path):
        response = self._request('GET', path)
        store = response['data']
        require(isinstance(store, dict) and store.get('name') == self.store
                and store.get('path') == expected_path and store.get('prune-schedule') is None,
                'Preserve the declared datastore, path and any legacy prune schedule')
        return store, response.get('digest')

    def configure(self, job, gc_schedule, expected_path):
        path = '/config/datastore/' + self.store
        store, digest = self.read_store(path, expected_path)
        current_gc = store.get('gc-schedule')
        require(current_gc in (None, gc_schedule), 'Preserve an existing different garbage collection schedule')
        create_job = not self.existing_job(job)
        update_gc = current_gc is None
        if update_gc:
            require(isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest),
                    'Require the PBS datastore configuration digest')
        if create_job:
            self._request('POST', '/config/prune', job)
        if update_gc:
            self._request('PUT', path, {'gc-schedule': gc_schedule, 'digest': digest})
        confirmed, _ = self.read_store(path, expected_path)
        require(self.existing_job(job) and confirmed.get('gc-schedule') == gc_schedule,
                'PBS retention and garbage collection readback differs')
        return {'status': 'passed', 'prune': job, 'gc-schedule': gc_schedule,
                'created_prune_job': create_job, 'updated_gc_schedule': update_gc}


def run(stack, site_root, policy, *, environment=os.environ):
    require(environment.get('GITHUB_EVENT_NAME') == 'push'
            and environment.get('GITHUB_REF') == 'refs/heads/main',
            'Only protected main CD may configure PBS retention')
    deployment_state.bootstrap_closed()
    compiler = backup_deploy.compiler
    plan = compiler.resolve_plan(stack, compiler.site_path(site_root), [], admit=True)
    binding = backup_deploy.descriptor(plan)
    destination = binding['destination']
    namespace = plan.site['backup']['job']['destination']['namespace']
    job = job_options(policy, destination['datastore'], namespace)
    api = RetentionPBS(destination, environment.get('PBS_API_TOKEN', ''))
    return api.configure(job, policy['gc-schedule'], binding['datastore_path'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stack', type=Path, required=True)
    parser.add_argument('--site-root', type=Path, required=True)
    parser.add_argument('--policy', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run(args.stack, args.site_root, read_json(args.policy))
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from None
    print(json.dumps(result))


if __name__ == '__main__':
    main()
