"""Finite database/file pairing through the existing protected worker protocol."""
from pathlib import Path
import re
import time

import backup_bitwarden_pair
import backup_authentik_pair
import backup_capture
import backup_files
import backup_group
from backup_group import require
from private_io import encoded, read_json, regular, write_new


def handler(method):
    return {'bitwarden-attachments':backup_bitwarden_pair, 'authentik-files':backup_authentik_pair}[method]


def runtime_settings(adapter, environment, database):
    """Reject alternate file stores; never return private environment values."""
    require(isinstance(environment,list) and len(environment) <= 512
            and all(isinstance(item,str) and '=' in item for item in environment),
            'Inspect the owned runtime environment without logging values')
    values = {}
    for item in environment:
        key, value = item.split('=',1); key=key.lower()
        require(key not in values, 'Refuse duplicate runtime setting names')
        values[key]=value
    if adapter == 'bitwarden':
        require(values.get('bw_db_database') == database, 'Bind the running vault database')
        require(values.get('globalsettings__attachment__basedirectory','/etc/bitwarden/attachments')
                == '/etc/bitwarden/attachments'
                and not values.get('globalsettings__attachment__connectionstring',''),
                'Attachment pairing requires the enrolled local store')
        require(not any(key.startswith('globalsettings:attachment:')
                        or key.startswith('globalsettings__attachment__') and key.endswith(('_file','__file'))
                        for key in values), 'Refuse indirect attachment storage overrides')
    else:
        require(adapter == 'authentik' and values.get('authentik_postgresql__name') == database,
                'Bind the running identity database')
        allowed = {key:'file' for key in ('authentik_storage__backend',
                   'authentik_storage__media__backend','authentik_storage__reports__backend')}
        allowed.update({key:'/data' for key in ('authentik_storage__file__path',
                   'authentik_storage__media__file__path','authentik_storage__reports__file__path')})
        for key, value in values.items():
            if key.startswith('authentik_storage__'):
                require(key in allowed and value == allowed[key], 'Pair only qualified local Authentik storage')


def runtime(value, group, operation, engine):
    """Bind runtime storage mounts and settings before the worker opens capture.

    Docker emits environment bytes only to an exclusive private scratch file.
    They are parsed in memory and removed immediately, never added to receipts.
    """
    member = value['job']['group']['member']
    for app, row in selected(group, member, 'consumer').items():
        record = value['applications'][app]; producer = backup_capture.compose_producer(app,record['producer'])
        identities = operation/(app+'-pair-containers')
        engine.run(backup_capture.compose(producer,'container'),output=identities)
        ids = regular(identities,private=True).decode().splitlines()
        require(len(ids) == len(producer['services']) and len(set(ids)) == len(ids)
                and all(re.fullmatch('[0-9a-f]{64}',item) for item in ids), 'Bind every owned file-store service')
        services = set()
        for index, identity in enumerate(ids):
            path = operation/(app+'-pair-runtime-'+str(index)+'.json')
            template = '{"id":{{json .Id}},"running":{{json .State.Running}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"environment":{{json .Config.Env}},"mounts":{{json .Mounts}}}'
            try:
                engine.run(['docker','inspect','--type','container','--format',template,identity],output=path)
                actual = read_json(path,private=True)
                require(actual['id'] == identity and actual['running'] is True
                        and actual['project'] == producer['project'] and actual['service'] in producer['services']
                        and actual['service'] not in services, 'Bind the running owned file store')
                services.add(actual['service'])
                runtime_settings(record['adapter'],actual['environment'],row['database'])
                targets = {'data':'/etc/bitwarden'} if record['adapter'] == 'bitwarden' else {'data':'/data','media':'/data/media'}
                mounts = actual['mounts']
                require(isinstance(mounts,list), 'Bind the actual application file mounts')
                for role, target in targets.items():
                    selected_mounts = [mount for mount in mounts if mount.get('Destination') == target]
                    require(len(selected_mounts) == 1 and selected_mounts[0].get('Type') == 'bind'
                            and selected_mounts[0].get('Source') == record['storage'][role]['path'],
                            'Pair the exact included application data mount')
                    require(all(mount.get('Destination') in targets.values()
                                or not mount.get('Destination','').startswith(target+'/') for mount in mounts),
                            'Refuse an undeclared nested file-store mount')
            finally:
                try:
                    regular(path,private=True)
                except FileNotFoundError:
                    pass
                else:
                    path.unlink()


def selected(group, member, role):
    """Select compiler-derived owners, never caller-supplied paths or SQL."""
    backup_group.configuration(group)
    return {app: row for app, row in group.get('file_pairs', {}).items() if row[role] == member}


def validate_produced(group, member, value):
    """Bind every published reference index to the correct native producer."""
    expected = selected(group, member, 'producer')
    require(isinstance(value, dict) and set(value) == set(expected),
            'The database producer must publish every declared file reference index')
    for app, index in value.items():
        handler(expected[app]['method']).validate(index)
        require(index['database'] == expected[app]['database'], 'Bind the captured file-reference schema')
    require(len(encoded(value)) <= 768*1024, 'Bound aggregate file references in the worker protocol')
    return value


def received(group, member, value):
    """External indexes arrive only after their database backup has passed readback."""
    expected = selected(group, member, 'consumer')
    require(isinstance(value, dict) and set(value) == set(expected),
            'Bind every required external captured file-reference index')
    for app, index in value.items():
        handler(expected[app]['method']).validate(index)
        require(index['database'] == expected[app]['database'], 'Refuse a foreign file-reference schema')
    return value


def produce(value, group, payload, deadline):
    """Extract from actual exported bytes and include indexes in that PBS archive."""
    member = value['job']['group']['member']; result = {}
    for app, row in selected(group, member, 'producer').items():
        producer = value['applications'].get(row['producer_app'], {})
        target = payload/row['producer_app']
        if row['method'] == 'bitwarden-attachments':
            require(producer.get('adapter') == 'mariadb'
                    and row['producer_app'] in value['job']['capture'].get('database_live', {}),
                    'Attachment references require the owning live MariaDB producer')
            metadata = read_json(target/'metadata.json', private=True)
            require(metadata.get('schema') == 'homelab-mariadb-live-export-v1'
                    and row['database'] in metadata['schemas'], 'Bind the actual completed native export metadata')
            source = target/'applications.sql'
        else:
            require(producer.get('adapter') == 'postgresql', 'File references require their native PostgreSQL producer')
            metadata = read_json(target/'export-clock.json', private=True)
            require(set(metadata) == {'export_started_ns'}, 'Bind the native PostgreSQL export clock')
            source = target/'cluster.sql'
        result[app] = handler(row['method']).extract(source, row['database'],
            metadata['export_started_ns'], max_bytes=value['job']['limits']['max_bytes'], deadline=deadline)
    validate_produced(group, member, result)
    if result: write_new(payload/'database-file-references.json', encoded(result))
    return result


def verify(value, group, views, external):
    """Verify required files from the same selected view used by the tar archive."""
    member = value['job']['group']['member']; received(group, member, external)
    results = {}
    for app, row in selected(group, member, 'consumer').items():
        record = value['applications'].get(app, {})
        require(record.get('adapter') == {'bitwarden-attachments':'bitwarden','authentik-files':'authentik'}[row['method']]
                and record.get('live_capture', {}).get('database_files') == row['method']
                and record.get('storage', {}).get('data', {}).get('include') is True,
                'Pair only the enrolled application data directory')
        index = external[app]
        require(index['database'] == row['database'], 'Preserve the selected captured database schema')
        if row['method'] == 'bitwarden-attachments':
            directory = str(Path(record['storage']['data']['path'])/'attachments')
            result = backup_bitwarden_pair.verify(index, backup_files.locate(views, directory))
        else:
            require(record['storage'].get('media', {}).get('include') is True, 'Include Authentik local media')
            roots = {role:backup_files.locate(views, record['storage'][role]['path']) for role in ('data','media')}
            result = backup_authentik_pair.verify(index, roots)
        results[app] = {**result,
                        'producer':row['producer'], 'database':row['database'],
                        'export_started_ns':index['export_started_ns'],
                        'verified_ns':time.time_ns(), 'distributed_transaction':False}
    return results
