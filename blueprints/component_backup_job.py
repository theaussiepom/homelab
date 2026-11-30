"""Operational backup bindings; source resolution never opens a private input."""
import copy
import re

from component_sources import closed, identifier, named, require
import component_types as types
import component_backup_key
import backup_group
import backup_capture
import backup_policy
import backup_identity
import backup_mariadb
from private_io import digest, encoded
from component_errors import ComponentError, at


def client(value, complete=False):
    """Validate one authored binding; only guest enrollment also accepts null."""
    fields = ('staging_volume', 'interface')
    closed(value, fields if complete else (),
           ('backup_id', 'limits') if complete else (*fields, 'backup_id', 'limits'))
    require(all(identifier(value[key]) for key in fields if key in value)
            and ('backup_id' not in value or backup_group.identifier(value['backup_id'])
                 and len(value['backup_id']) <= 32), 'component.backup-client')
    if 'limits' in value:
        limits = closed(value['limits'], (), ('max_bytes', 'max_files'))
        require(limits, 'component.backup-client-limits')
        if 'max_bytes' in limits:
            types.integer(limits['max_bytes'], 1024*1024, 2**50)
        if 'max_files' in limits:
            types.integer(limits['max_files'], 1, 1000000)


def enrollment(value):
    """Presence enrolls a guest; optional fields select its operational bindings."""
    if value is not None:
        client(value)


def clients(resolver):
    """Resolve authored bindings before coverage replaces guest backup markers."""
    root = resolver.site['backup'] or {}
    defaults = root.get('defaults', {})
    closed(defaults, (), ('interface', 'staging_volume'))
    require(all(identifier(value) for value in defaults.values()), 'component.backup-client')
    enrolled = {key: guest['backup'] or {} for key, guest in resolver.site['guests'].items()
                if 'backup' in guest}
    if 'job' not in root:
        require('defaults' not in root and not any(enrolled.values()),
                'component.backup-job-required')
        return None
    if 'clients' in root['job']:
        require('defaults' not in root and not any(enrolled.values()),
                'component.backup-client-form')
        return copy.deepcopy(root['job']['clients'])
    result = {}
    for guest_id, row in enrolled.items():
        with at('guests', guest_id, 'backup'):
            result[guest_id] = copy.deepcopy({**defaults, **row})
            client(result[guest_id], complete=True)
    return result


def _limits(value):
    """Validate a complete effective worker budget with the existing bounds."""
    closed(value, ('max_bytes', 'max_files', 'timeout_seconds'))
    types.integer(value['max_bytes'], 1024*1024, 2**50)
    types.integer(value['max_files'], 1, 1000000)
    types.integer(value['timeout_seconds'], 60, 86400)


def job(value):
    """Validate the closed public job shape before resolving any references."""
    closed(value, ('name', 'destination', 'schedule', 'capture', 'limits'), ('clients',))
    require(identifier(value['name']), 'component.backup-job-name')
    destination = value['destination']
    closed(destination, ('endpoint', 'datastore', 'namespace', 'fingerprint'))
    closed(destination['endpoint'], ('external',))
    require(identifier(destination['endpoint']['external']), 'component.backup-destination')
    require(backup_policy.destination_names(destination), 'component.backup-destination')
    require(isinstance(destination['fingerprint'], str) and re.fullmatch(
        r'[0-9a-f]{2}(?::[0-9a-f]{2}){31}', destination['fingerprint']),
        'component.backup-fingerprint')
    schedule = value['schedule']
    closed(schedule, ('calendar', 'jitter_seconds'), ('enabled',))
    require(type(schedule.get('enabled', True)) is bool, 'component.backup-schedule')
    require(isinstance(schedule['calendar'], str) and re.fullmatch(
        r'hourly|daily|[0-2][0-9]:[0-5][0-9]', schedule['calendar'])
        and (':' not in schedule['calendar'] or int(schedule['calendar'][:2]) < 24),
        'component.backup-schedule')
    types.integer(schedule['jitter_seconds'], 0, 3600)
    _limits(value['limits'])
    for row in named(value.get('clients', {})).values():
        client(row, complete=True)
    capture = value['capture']
    closed(capture, ('pause', 'database_lock', 'influx_tokens'), ('database_live', 'file_views'))
    require('file_views' not in capture or capture['file_views'] == 'zfs',
            'component.backup-file-views')
    types.strings(capture['pause'], ids=True)
    types.strings(capture['database_lock'], ids=True)
    for row in named(capture.get('database_live', {})).values():
        closed(row, ('schemas',))
        try:
            backup_mariadb.schemas(row['schemas'])
        except ValueError:
            raise ComponentError('component.backup-live-schemas') from None
    require(not set(capture['database_lock']) & set(capture.get('database_live', {})),
            'component.backup-capture-selection')
    require(all(identifier(ref) for ref in named(capture['influx_tokens']).values()),
            'component.backup-secret')


def bind(resolver, value, bindings=None):
    """Resolve endpoint/credential references and explicit capture permissions."""
    job(value)
    enrolled = {key: row for key, row in resolver.guests.items() if 'backup' in row}
    bindings = value['clients'] if bindings is None else bindings
    require(bool(enrolled) and set(bindings) == set(enrolled), 'component.backup-client-coverage')
    recovery = component_backup_key.bind(resolver, resolver.site['backup']['recovery_public_key'])
    endpoint = resolver.endpoint(value['destination']['endpoint'])
    require(endpoint['protocol'] == 'https', 'component.backup-destination')
    capture = value['capture']
    apps = {key: app for key, app in resolver.apps.items() if app['guest'] in enrolled}
    require(set(capture['pause']) <= set(apps)
            and set(capture['database_lock']) | set(capture.get('database_live', {})) == {key for key, app in apps.items()
                if app['adapter'] == 'mariadb'}
            and set(capture['influx_tokens']) == {key for key, app in apps.items()
                if app['adapter'] == 'influxdb'}, 'component.backup-capture-selection')

    def secret(ref):
        require(ref in resolver.site['secret_sources'], 'component.backup-secret')
        source = resolver.site['secret_sources'][ref]
        require(source['type'] == 'file', 'component.backup-file-secret')
        return copy.deepcopy(source)

    for guest_id, guest in enrolled.items():
        selected = bindings[guest_id]
        limits = {**value['limits'], **selected.get('limits', {})}
        stage = selected['staging_volume']
        require(stage in guest.get('volumes', {}), 'component.backup-staging-volume')
        volume = guest['volumes'][stage]
        interface = selected['interface']
        require(interface in guest['interfaces']
                and guest['interfaces'][interface].get('address', {}).get('mode') == 'static'
                and guest['interface_addresses'].get(interface) is not None,
                'component.backup-interface')
        require('backup' not in volume and volume['size_gib']*1024**3 >= 4*limits['max_bytes']
                and not any(binding.get('volume') == stage for app in resolver.apps.values()
                    if app['guest'] == guest_id for binding in app.get('storage', {}).values()),
                'component.backup-staging-volume')
        context = resolver.site['contexts'][guest['context']]
        destination = {**{key: copy.deepcopy(row) for key, row in value['destination'].items()
            if key != 'endpoint'}, 'server': endpoint['address'], 'port': endpoint['port'],
            'backup_id': selected.get('backup_id', 'guest-'+str(guest['identity']['vmid']))}
        require(len('/datastore/' + destination['datastore'] + '/' + destination['namespace']
                    + '/' + destination['backup_id']) <= 128, 'component.backup-namespace-path')
        managed = backup_identity.binding(destination, {'node': context['node'], **guest['identity']},
            value['name'], context['paths']['state_root'])
        guest['backup']['job'] = {
            'recovery_public_key': copy.deepcopy(recovery),
            'destination': {**destination, 'auth_id': managed['auth_id']},
            'schedule': copy.deepcopy(value['schedule']), 'limits': copy.deepcopy(limits),
            'secrets': managed['secrets'],
            'staging': {'path': volume['path'], 'size_bytes': volume['size_gib']*1024**3},
            'transport': {'device': 'eth'+str(guest['interfaces'][interface]['slot']),
                'address': guest['interface_addresses'][interface]},
            'capture': {'pause': [key for key in capture['pause'] if resolver.apps[key]['guest'] == guest_id],
                'database_lock': [key for key in capture['database_lock'] if resolver.apps[key]['guest'] == guest_id],
                'influx_tokens': {key: secret(ref) for key, ref in capture['influx_tokens'].items()
                    if resolver.apps[key]['guest'] == guest_id}}}
        live = {key: copy.deepcopy(row) for key, row in capture.get('database_live', {}).items()
                if resolver.apps[key]['guest'] == guest_id}
        if live:
            guest['backup']['job']['capture']['database_live'] = live
        if 'file_views' in capture:
            guest['backup']['job']['capture']['file_views'] = capture['file_views']
        guest['backup']['job']['group'] = {'name': value['name'],
            'member': guest['backup']['job']['destination']['backup_id']}
        try:
            backup_policy.validate(guest['backup']['job'])
        except ValueError:
            raise ComponentError('component.backup-job-binding') from None
        for app in guest['backup'].get('applications', {}).values():
            for relation in app['databases']:
                target = relation['target']
                require('app' in target and target['app'] in resolver.apps
                        and resolver.apps[target['app']]['adapter'] == relation['type']
                        and resolver.apps[target['app']]['guest'] in enrolled,
                        'component.backup-database-producer')
        try:
            backup_capture.normalize(guest['backup'])
            backup_capture.recipes(guest['backup'])
        except ValueError:
            raise ComponentError('component.backup-capture-binding') from None
    members = {}
    for guest_id, guest in enrolled.items():
        context = resolver.site['contexts'][guest['context']]
        api = resolver.endpoint(context['api_endpoint'])
        owner = guest['identity']
        backup_id = guest['backup']['job']['destination']['backup_id']
        require(backup_id not in members, 'component.backup-member-identity')
        members[backup_id] = {'state_root': context['paths']['state_root'], 'node': context['node'],
            'vmid': owner['vmid'], 'api_address': api['address'], 'api_port': api['port'],
            'hostname': owner['hostname']}
    group = {'name': value['name'], 'members': members}
    if capture.get('file_views') == 'zfs':
        group['dependencies'] = {}
        for guest_id, guest in enrolled.items():
            member = guest['backup']['job']['group']['member']
            required = {enrolled[resolver.apps[relation['target']['app']]['guest']]['backup']['job']['group']['member']
                for app in guest['backup']['applications'].values() for relation in app['databases']}
            group['dependencies'][member] = sorted(required - {member})
        pairs = {}
        for app_id, app in resolver.apps.items():
            if app['guest'] not in enrolled or app['adapter'] not in ('bitwarden','authentik'):
                continue
            record = enrolled[app['guest']]['backup']['applications'][app_id]
            method, database_type = {'bitwarden':('bitwarden-attachments','mariadb'),
                                     'authentik':('authentik-files','postgresql')}[app['adapter']]
            require(record.get('live_capture', {}).get('database_files') == method,
                    'component.backup-capture-binding')
            relations = [row for row in record['databases'] if row['type'] == database_type]
            require(len(relations) == 1, 'component.backup-database-producer')
            target = relations[0]['target']['app']
            database = app['settings']['settings']['database_name'] if app['adapter'] == 'bitwarden' else app['settings']['database']['name']
            pairs[app_id] = {'method':method, 'database':database,
                'consumer':enrolled[app['guest']]['backup']['job']['group']['member'],
                'producer':enrolled[resolver.apps[target]['guest']]['backup']['job']['group']['member'],
                'producer_app':target}
        if pairs:
            group['file_pairs'] = pairs
    backup_group.configuration(group)
    return {'schema': 'homelab-pbs-schedule-v2', 'group': group,
        'schedule': copy.deepcopy(value['schedule']), 'limits': copy.deepcopy(value['limits']),
        'coverage': {guest['backup']['job']['group']['member']: digest(encoded(guest['backup']))
                     for guest in enrolled.values()}}
