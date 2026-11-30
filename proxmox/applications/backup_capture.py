"""Finite capture recipes and path normalization; never execute authored commands."""
from pathlib import Path, PurePosixPath
import re

from private_io import require


def normalize(inventory):
    """Coalesce identical paths and retain explicit nested exclusions."""
    included, excluded = {}, set()

    def add(path, kind, capture):
        require(isinstance(path, str) and path.startswith('/') and path != '/'
                and not path.startswith('//') and str(PurePosixPath(path)) == path
                and not any(part in ('.', '..') for part in path.split('/'))
                and not any(ord(char) < 32 for char in path), 'Use canonical explicit capture paths')
        row = {'path': path, 'kind': kind, 'capture': capture}
        require(path not in included or included[path] == row,
                'One path cannot have conflicting recovery classifications')
        included[path] = row

    for row in inventory['configuration'].values():
        add(row['path'], row['kind'], 'files')
    for app in inventory['applications'].values():
        if 'live_capture' in app:
            import backup_live
            excluded.update(backup_live.paths(app)['exclude'])
        for row in app['configuration'].values():
            add(row['path'], row['kind'], 'files')
        for path in app['runtime_files']:
            add(path, 'file', 'files')
        for row in app['storage'].values():
            if row['include']:
                add(row['path'], row['kind'], row['capture'])
            else:
                excluded.add(row['path'])
    for path in included:
        require(not any(path == root or path.startswith(root + '/') for root in excluded),
                'An excluded directory cannot contain required recovery material')
    result = []
    for path, row in sorted(included.items(), key=lambda pair: (len(PurePosixPath(pair[0]).parts), pair[0])):
        parent = next((other for other in result if path.startswith(other['path'] + '/')), None)
        if parent:
            require(parent['kind'] == 'directory' and parent['capture'] == row['capture'],
                    'Overlapping paths must have the same consistency boundary')
        else:
            result.append(row)
    return {'include': result, 'exclude': sorted(excluded)}


def compose_producer(app_id, producer):
    """Validate the same finite owned Compose control for pause, flush and copies."""
    require(isinstance(producer, dict) and producer.get('type') == 'compose'
            and set(producer) - {'overlay'} == {'type', 'project', 'file', 'services'}
            and isinstance(producer['services'], list) and producer['services']
            and len(set(producer['services'])) == len(producer['services'])
            and all(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name)
                    for name in [producer['project'], *producer['services']])
            and isinstance(producer['file'], str) and re.fullmatch(
                r'/opt/homelab-app/[A-Za-z0-9_.-]+\.ya?ml', producer['file']),
            'Use only owned Compose services for backup control')
    require('overlay' not in producer or producer['overlay'] == '/opt/homelab-app/component-'+app_id+'-environment.yml',
            'Bind only this app owned private environment overlay')
    return {'app': app_id, **producer}


def recipes(inventory):
    """Select only compiler-bound local services and owning native producers."""
    job = inventory['job']; result = {'pause': [], 'databases': [], 'controls': []}
    apps = inventory['applications']
    live = job['capture'].get('database_live', {})
    require(isinstance(apps, dict) and all(isinstance(key, str) and re.fullmatch(
        r'[a-z][a-z0-9_-]{0,62}', key) for key in apps), 'Use compiler-owned application identifiers')
    require(set(live) <= {key for key, row in apps.items() if row['adapter'] == 'mariadb'},
            'Bind live capture only to this guest MariaDB producer')
    require(set(job['capture']['pause']) <= set(apps), 'Bind quiescence to this guest')
    for app_id, app in apps.items():
        state = any(row.get('capture') == 'application-export' for row in app['storage'].values())
        producer = app.get('producer')
        if 'live_capture' in app:
            import backup_live
            backup_live.paths(app)
            require(job['capture'].get('file_views') == 'zfs'
                    and app_id not in job['capture']['pause'],
                    'Live capture requires stable file views and forbids service pauses')
            if app['live_capture']['method'] in ('sqlcipher', 'leveldb', 'mosquitto') or 'database_files' in app['live_capture']:
                result['controls'].append(compose_producer(app_id, producer))
        if state:
            require('live_capture' in app or app_id in job['capture']['pause'] and producer is not None
                    and producer['type'] == 'compose',
                    'Changing app state needs a declared live method or explicitly permitted quiesce')
        if app_id in job['capture']['pause']:
            require(job['capture'].get('file_views') != 'zfs' or app['adapter'] == 'cloudbeaver',
                    'The live capture policy permits only the CloudBeaver stop exception')
            row = compose_producer(app_id, producer)
            result['pause'].append(row); result['controls'].append(row)
        if app['adapter'] in ('postgresql', 'mariadb', 'influxdb'):
            require(producer is not None and producer['type'] == app['adapter'],
                    'Native database exports belong to their owning guest')
            require(set(producer) == {'type', 'packages'} | (
                        {'endpoint'} if app['adapter'] == 'influxdb' else set())
                    and isinstance(producer['packages'], list)
                    and all(isinstance(item, str) for item in producer['packages']),
                    'Use a closed package-owned native database producer')
            if app['adapter'] == 'influxdb':
                require(isinstance(producer['endpoint'], str) and re.fullmatch(
                    r'http://[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:8086', producer['endpoint']),
                    'Use the owning native Influx listener')
            if app['adapter'] == 'postgresql':
                postgresql_client(producer['packages'])
            if app['adapter'] == 'mariadb':
                require((app_id in job['capture']['database_lock']) != (app_id in live),
                        'Select exactly one MariaDB capture method')
            if app['adapter'] == 'influxdb':
                require(app_id in job['capture']['influx_tokens'], 'Bind the Influx operator-token reference')
            recipe = {'app': app_id, **producer}
            if app_id in live:
                import backup_mariadb
                roots = [row['path'] for row in app['storage'].values() if row.get('category') == 'database']
                require(len(roots) == 1, 'Bind one native MariaDB data volume')
                recipe.update(live_schemas=backup_mariadb.schemas(live[app_id]['schemas']),
                              datadir=roots[0], timeout=job['limits']['timeout_seconds'])
            result['databases'].append(recipe)
    return result


def compose(row, action):
    require(action in ('stop', 'start', 'ps', 'health', 'container'), 'Use a finite backup service action')
    args = ['docker', 'compose', '--project-name', row['project'], '-f', row['file']]
    if 'overlay' in row: args += ['-f', row['overlay']]
    return args + ({'stop': ['stop', '--timeout', '60'], 'start': ['start'],
                    'ps': ['ps', '--status', 'running', '--services'],
                    'container': ['ps', '--all', '--quiet'],
                    'health': ['ps', '--all', '--format', 'json']}[action]) + row['services']


def database(row, destination):
    """Use package-owned local authentication; never put passwords in argv."""
    adapter = row['type']
    if adapter == 'postgresql':
        return ['runuser', '-u', 'postgres', '--', postgresql_client(row['packages']), '--no-password'], 'cluster.sql'
    if adapter == 'mariadb':
        if 'live_schemas' in row:
            return ['/usr/bin/python3', str(Path(__file__).with_name('backup_mariadb.py')),
                    '--target', str(destination), '--datadir', row['datadir'], '--timeout', str(row['timeout']),
                    *[part for name in row['live_schemas'] for part in ('--schema', name)]], None
        return ['mariadb-dump', '--protocol=socket', '--user=root', '--all-databases',
                '--lock-all-tables', '--routines', '--events', '--triggers', '--hex-blob'], 'cluster.sql'
    require(adapter == 'influxdb', 'Use an admitted native database producer')
    return ['influx', 'backup', '--host', row['endpoint'], str(destination/'native')], None


def postgresql_client(packages):
    """Resolve the installed major from the effective guest selection before pause."""
    versions = [item.split('=')[0].removeprefix('postgresql-client-')
                for item in packages if item.startswith('postgresql-client-')
                and item.split('=')[0] != 'postgresql-client-common']
    require(len(versions) == 1 and re.fullmatch(r'[1-9][0-9]*', versions[0]),
            'Bind one installed PostgreSQL client major')
    return '/usr/lib/postgresql/' + versions[0] + '/bin/pg_dumpall'


def archive(selected, target):
    """GNU tar receives literal root-anchored exclusions, never glob patterns."""
    argv = ['tar', '--create', '--file', str(target), '--acls', '--xattrs', '--numeric-owner',
        '--sparse', '--one-file-system', '--directory', '/', '--anchored', '--no-wildcards']
    for excluded in selected['exclude']:
        argv += ['--exclude='+excluded.lstrip('/')]
    return argv + ['--', *[row['path'].lstrip('/') for row in selected['include']]]
