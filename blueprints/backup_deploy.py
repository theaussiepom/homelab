"""Early protected Backup job: verify PBS and maintain the one controller schedule."""
import argparse
import json
import os
from pathlib import Path
import ssl
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import compile as compiler
import component_packet
import backup_api
import backup_setup
from private_io import require, digest, encoded


def bind_file_view_keys(plan, environment):
    """Only shared backup CD receives the separate restricted host-key Secret."""
    import credentials
    from private_io import private_directory, regular, write_new
    cfgs = [json.loads(packet['files']['site.json']) for packet in component_packet.lower_plan(plan).values()]
    selected = [cfg for cfg in cfgs if cfg['app'].get('backup', {}).get('job', {}).get('capture', {}).get('file_views') == 'zfs']
    if not selected:
        return
    key = environment.get('PROXMOX_BACKUP_SSH_KEY', '').rstrip('\n')
    paths = {Path(cfg['paths']['host_backup_key']) for cfg in selected}
    # The existing runner path is bootstrapped; CD may restore its same private
    # identity from the protected Secret, never rotate or create a directory.
    for path in sorted(paths):
        private_directory(path.parent)
        public = credentials.public_key(key, path.parent)
        require(all(public not in cfg['ssh_public_keys'] and path != Path(cfg['paths']['private_key'])
                    for cfg in selected), 'Keep file-view and application SSH identities separate')
        if path.exists() or path.is_symlink():
            require(regular(path, private=True).decode().rstrip('\n') == key,
                    'Preserve the existing restricted file-view key; no implicit rotation')
    for path in sorted(paths):
        if not path.exists():
            write_new(path, (key+'\n').encode())


def descriptor(plan):
    plan.check()
    selected = plan.resolved.get('backup', {})
    require(selected.get('mode') == 'scheduled-recovery', 'Select a complete operational backup job')
    inventories = [json.loads(packet['files']['site.json'])['app'].get('backup', {})
                   for packet in component_packet.lower_plan(plan).values()]
    inventories = [value for value in inventories if 'job' in value]
    coverage = {value['job']['group']['member']: digest(encoded(value)) for value in inventories}
    require(coverage == selected['group']['coverage'], 'Bind all enrolled members, including disabled guests')
    first = inventories[0]['job']['destination']
    require(all({key: item for key, item in value['job']['destination'].items()
                 if key not in ('auth_id', 'backup_id')} ==
                {key: item for key, item in first.items() if key not in ('auth_id', 'backup_id')}
                for value in inventories), 'Use one declared PBS worker destination')
    management = selected['management']
    result = {'schedule': selected['group'],
              'destination': backup_api.management_destination(first, management),
              'datastore_path': management['datastore_path']}
    server = plan.resolved.get('monitoring', {}).get('server')
    pbs = plan.resolved.get('apps', {}).get(server, {}).get('settings', {}).get('pbs')
    if pbs is not None:
        require(pbs['address'] == first['server'] and pbs['port'] == first['port']
                and digest(ssl.PEM_cert_to_DER_cert(pbs['certificate'])) == first['fingerprint'].replace(':', '')
                and pbs['token_id'] == backup_api.MONITOR_TOKEN,
                'Bind monitoring provisioning to the same managed PBS endpoint, certificate and audit identity')
        result['monitoring_token_file'] = pbs['token_file']
        result['monitoring_destination'] = first
    return result


def run(stack, site, disabled, *, environment=os.environ):
    require(environment.get('GITHUB_EVENT_NAME') == 'push' and environment.get('GITHUB_REF') == 'refs/heads/main',
            'Only protected main CD may maintain the backup schedule')
    plan = compiler.resolve_plan(stack, compiler.site_path(site), compiler.parse_disabled(disabled), admit=True)
    value = descriptor(plan)
    bind_file_view_keys(plan, environment)
    return backup_setup.install(value['schedule'], destination=value['destination'],
        datastore_path=value['datastore_path'], token=environment.get('PBS_API_TOKEN', ''),
        monitoring_token_file=value.get('monitoring_token_file'),
        monitoring_destination=value.get('monitoring_destination'))


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stack',type=Path,required=True)
    parser.add_argument('--site-root',type=Path,required=True)
    parser.add_argument('--disabled',default='[]')
    args=parser.parse_args()
    try:
        result=run(args.stack,args.site_root,args.disabled)
    except Exception:
        raise SystemExit('Backup setup stopped; preserve protected records and review the failed boundary.') from None
    print(json.dumps(result))


if __name__=='__main__':main()
