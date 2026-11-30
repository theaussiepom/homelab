"""Finite profile-selected live file capture contracts; no authored commands."""
from pathlib import PurePosixPath
import re

from private_io import require
from backup_policy import exact


def relative(value):
    """Select one literal path inside its declared recovery storage role."""
    require(isinstance(value, str) and 0 < len(value) <= 1024
            and not value.startswith('/') and str(PurePosixPath(value)) == value
            and not {'.', '..'} & set(value.split('/'))
            and not any(ord(char) < 32 for char in value),
            'Live capture paths must be literal descendants of declared storage')
    return value


def selection(value, storage):
    """Validate a role reference without opening the selected application data."""
    exact(value, ('storage', 'path'))
    require(isinstance(value['storage'], str) and value['storage'] in storage
            and storage[value['storage']]['kind'] == 'directory',
            'Select a declared directory storage role')
    relative(value['path'])
    return value


def profile(value, storage, adapter):
    """Keep the app capture methods closed and explicit in reusable profiles."""
    require(isinstance(value, dict), 'Declare one finite live capture method')
    method = value.get('method')
    require(method in ('files', 'sqlite', 'sqlcipher', 'leveldb', 'mosquitto'),
            'Select a supported live file capture method')
    fields = ('method',) if method in ('files', 'mosquitto') else ('method', 'databases')
    if method == 'sqlcipher':
        fields += ('key_file',)
    exact(value, fields, ('excluded_paths', 'database_files'))
    if 'database_files' in value:
        require(adapter in ('bitwarden', 'authentik') and method == 'files'
                and value['database_files'] == {'bitwarden':'bitwarden-attachments','authentik':'authentik-files'}[adapter]
                and storage.get('data', {}).get('kind') == 'directory',
                'Pair application files with their declared native database export')
        require(adapter != 'authentik' or storage.get('media', {}).get('kind') == 'directory',
                'Include Authentik local media storage')
    require(adapter not in ('bitwarden','authentik') or 'database_files' in value,
            'Live database-backed files require captured database references')
    require(method != 'mosquitto' or adapter == 'mqtt',
            'The persistence signal belongs only to the Mosquitto adapter')
    require(method != 'sqlcipher' or adapter == 'pegaprox',
            'Encrypted SQLite requires the qualified PegaProx key convention')
    require(method != 'leveldb' or adapter == 'scrypted',
            'LevelDB capture requires the qualified Scrypted format')
    paths = []
    if 'databases' in value:
        rows = value['databases']
        require(isinstance(rows, list) and 0 < len(rows) <= 32,
                'Declare the finite database files or directories')
        for row in rows:
            exact(row, ('storage','path'), ('when',))
            selection({key:row[key] for key in ('storage','path')}, storage)
            require('when' not in row or row['when'] == 'local-recorder' and adapter == 'homeassistant',
                    'Only Home Assistant recorder storage follows its declared database binding')
            paths.append((row['storage'], row['path']))
        require(len(paths) == len(set(paths)), 'Do not capture a database twice')
    if method == 'sqlcipher':
        key = value['key_file']
        require(key == 'pegaprox-db-key', 'Reference the separately managed application runtime key leaf')
    excluded = value.get('excluded_paths', [])
    require(isinstance(excluded, list) and len(excluded) <= 64,
            'Bound the explicit transient and rebuildable path exclusions')
    seen = set()
    for row in excluded:
        exact(row, ('storage', 'path', 'reason'))
        selection({key: row[key] for key in ('storage', 'path')}, storage)
        pair = (row['storage'], row['path'])
        require(row['reason'] in ('transient', 'rebuildable') and pair not in seen,
                'Classify each excluded path once')
        require(not any(role == pair[0] and (path == pair[1] or path.startswith(pair[1]+'/'))
                        for role, path in paths),
                'An excluded path cannot contain a required database')
        seen.add(pair)
    return value


def paths(app):
    """Resolve only included roles, preserving the owned runtime key binding."""
    value = profile(app['live_capture'], app['storage'], app['adapter'])
    selected = [*value.get('databases', []), *value.get('excluded_paths', [])]
    require(all(app['storage'][row['storage']]['include']
                and app['storage'][row['storage']]['capture'] != 'database-export'
                for row in selected), 'Live file capture cannot traverse excluded or native database storage')
    if value['method'] == 'sqlcipher':
        keys = [item for item in app['runtime_files'] if PurePosixPath(item).name == value['key_file']]
        require(len(keys) == 1 and re.fullmatch(r'/opt/homelab-app/runtime/(?:[a-z0-9_-]+/)*pegaprox-db-key',keys[0]),
                'Pair the cipher database with its included managed runtime key')
    def resolved(row):
        root = PurePosixPath(app['storage'][row['storage']]['path'])
        require(root.is_absolute() and str(root) != '/', 'Bind an explicit application storage root')
        return str(root/row['path'])
    databases = []; excluded = [resolved(row) for row in value.get('excluded_paths', [])]
    for row in value.get('databases', []):
        original = resolved(row)
        if row.get('when') == 'local-recorder' and any(item['type'] == 'mariadb' for item in app['databases']):
            excluded.extend(original+suffix for suffix in ('','-wal','-shm','-journal'))
        else:
            databases.append(original)
    return {'method': value['method'],
            'databases': databases, 'exclude': excluded,
            **({'key_file': keys[0]} if 'key_file' in value else {})}
