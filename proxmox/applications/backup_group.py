"""Closed recovery-group metadata and bounded worker barrier messages."""
import copy
import datetime
import json
import re
import os
import select
import time
import sys
from pathlib import PurePosixPath
import ipaddress

from private_io import digest, encoded

LIMIT = 1024*1024
STAGES = [('prepared', 'pause'), ('paused', 'capture'), ('captured', 'resume'),
          ('resumed', 'upload'), ('uploaded', 'finish')]


def require(condition, reason):
    """Attach a code-owned reason, without changing the original exception type."""
    if not condition:
        error = ValueError(reason)
        error.backup_reason = reason
        raise error


def failure(error, stage):
    """Expose only explicit diagnostic fields, never exception arguments or output."""
    return {'error_type': type(error).__name__, 'stage': getattr(error, 'backup_stage', stage),
            'reason': getattr(error, 'backup_reason', 'See the protected backup evidence')}


def latest_failure(path, generation, error, stage, **details):
    """Replace the rolling diagnostic while keeping each attempt's custody record."""
    from cleanup_files import replace
    diagnostic = {'generation': generation, **failure(error, stage), **details}
    try:
        replace(path, diagnostic)
    except (OSError, ValueError):
        print(json.dumps({**diagnostic, 'latest_failure_write': 'failed'}), file=sys.stderr)


def identifier(value):
    """Recognise a stable literal backup or group identifier."""
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', value)


def inventory_digest(value):
    """Hash the complete deployed coverage without changing its semantic fields."""
    selected = copy.deepcopy(value)
    return digest(encoded(selected))


def member(value):
    """Validate the local participant identity without embedding peer configuration."""
    require(isinstance(value, dict) and set(value) == {'name', 'member'}
            and identifier(value['name']) and identifier(value['member']), 'Bind the stable backup group member')
    return value


def configuration(value):
    """Validate the finite physical membership allowlist before custody admission."""
    require(isinstance(value, dict) and {'name', 'members'} <= set(value) <= {'name', 'members', 'dependencies', 'file_pairs'}
            and identifier(value['name']) and isinstance(value['members'], dict)
            and 0 < len(value['members']) <= 64, 'Bind the closed backup group')
    scopes = set()
    for name, row in value['members'].items():
        require(identifier(name) and isinstance(row, dict) and set(row) == {
            'state_root', 'node', 'vmid', 'hostname', 'api_address', 'api_port'},
            'Preserve the finite configured backup membership')
        require(isinstance(row['state_root'], str) and row['state_root'].startswith('/') and str(PurePosixPath(row['state_root'])) == row['state_root']
                and '..' not in PurePosixPath(row['state_root']).parts and row['state_root'] != '/'
                and not any(ord(char) < 32 for char in row['state_root'])
                and isinstance(row['node'], str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}', row['node'])
                and type(row['vmid']) is int and 100 <= row['vmid'] <= 999999999
                and isinstance(row['api_address'], str) and str(ipaddress.IPv4Address(row['api_address'])) == row['api_address']
                and type(row['api_port']) is int and 1 <= row['api_port'] <= 65535
                and isinstance(row['hostname'], str) and identifier(row['hostname']),
                'Preserve backup member identities and immutable inventory pins')
        scope = (row['state_root'], row['vmid'])
        require(scope not in scopes, 'Backup members cannot share a custody directory')
        scopes.add(scope)
    if 'dependencies' in value:
        graph = value['dependencies']
        require(isinstance(graph, dict) and set(graph) == set(value['members']),
                'Bind every live recovery dependency')
        for name, rows in graph.items():
            require(isinstance(rows, list) and all(isinstance(item, str) for item in rows)
                    and rows == sorted(set(rows)) and set(rows) <= set(graph) and name not in rows,
                    'Use unique declared database members as recovery dependencies')
        remaining = set(graph); done = set()
        while remaining:
            ready = {name for name in remaining if set(graph[name]) <= done}
            require(ready, 'Recovery database dependencies must be acyclic')
            done.update(ready); remaining.difference_update(ready)
    if 'file_pairs' in value:
        require('dependencies' in value and isinstance(value['file_pairs'], dict)
                and 0 < len(value['file_pairs']) <= 64, 'Bind finite application/database file pairs')
        for app, row in value['file_pairs'].items():
            require(identifier(app) and isinstance(row, dict) and set(row) == {
                'method','database','consumer','producer','producer_app'}
                and row['method'] in ('bitwarden-attachments','authentik-files')
                and isinstance(row['database'], str) and re.fullmatch('[A-Za-z0-9_]{1,64}', row['database'])
                and identifier(row['producer_app']) and row['consumer'] in value['members']
                and row['producer'] in value['members']
                and row['producer'] != row['consumer']
                and row['producer'] in value['dependencies'][row['consumer']]
                and all(value['members'][row['producer']][field] == value['members'][row['consumer']][field]
                        for field in ('node','api_address','api_port')),
                'Derive each file pair from its actual owning database dependency')
    return value


def required_members(group, member):
    """Return this member and its transitive declared database dependencies."""
    configuration(group)
    require('dependencies' in group and member in group['members'],
            'Use a declared live recovery member')
    selected = {member}; pending = [member]
    while pending:
        for name in group['dependencies'][pending.pop()]:
            if name not in selected:
                selected.add(name); pending.append(name)
    return selected


def message(stream, timeout=None):
    """Read one byte-bounded JSON frame with duplicate checks and an optional lease."""
    if timeout is None:
        raw = stream.readline(LIMIT+1)
    else:
        end = time.monotonic()+timeout; raw = b''
        while b'\n' not in raw:
            remaining = end-time.monotonic()
            require(remaining > 0 and select.select([stream], [], [], remaining)[0],
                    'The backup coordinator lease expired')
            chunk = os.read(stream.fileno(), min(65536, LIMIT+1-len(raw)))
            require(chunk, 'The backup coordinator disconnected')
            raw += chunk
            require(len(raw) <= LIMIT, 'The backup protocol message exceeds its bound')
        require(raw.count(b'\n') == 1, 'Do not pipeline backup protocol commands')
    require(raw and len(raw) <= LIMIT and raw.endswith(b'\n'), 'Use bounded complete backup protocol messages')
    def unique(pairs):
        """Reject duplicate JSON fields before interpreting a protocol message."""
        result = dict(pairs)
        require(len(result) == len(pairs), 'Duplicate backup protocol fields refuse')
        return result
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    require(isinstance(value, dict), 'Use a named backup protocol message')
    return value


def send(stream, value):
    """Write one complete bounded protocol command or metadata frame."""
    raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()+b'\n'
    require(len(raw) <= LIMIT, 'The backup protocol message exceeds its bound')
    stream.write(raw); stream.flush()


def recovery_set(group, generation, stamp, captures, destinations):
    """Bind every completed member digest to its exact destination and snapshot."""
    configuration(group)
    require(isinstance(generation, str) and re.fullmatch('[0-9a-f]{32}', generation)
            and type(stamp) is int and stamp > 0 and set(captures) == set(group['members'])
            and set(destinations) == set(group['members']),
            'Require every member of the coordinated capture window')
    members = {}
    for name, row in group['members'].items():
        sha = captures[name]
        require(isinstance(sha, str) and re.fullmatch('[0-9a-f]{64}', sha), 'Bind completed native capture manifests')
        time = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        target = destinations[name]
        require(isinstance(target, dict) and set(target) == {'server', 'port', 'datastore', 'namespace'},
                'Bind each independently protected PBS destination')
        require(isinstance(target['server'], str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', target['server'])
                and type(target['port']) is int and 1 <= target['port'] <= 65535
                and isinstance(target['datastore'], str) and re.fullmatch(r'[A-Za-z0-9_-]+', target['datastore'])
                and isinstance(target['namespace'], str) and len(target['namespace']) <= 257
                and re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){1,6}', target['namespace']),
                'Use literal independently verified recovery destinations')
        members[name] = {**target, 'snapshot': 'host/'+name+'/'+time, 'data_manifest_sha256': sha}
    return {'schema': 'homelab-pbs-recovery-set-v1', 'name': group['name'],
        'generation': generation, 'backup_time': stamp, 'members': members,
        'coordinated_window': True, 'distributed_database_transaction': False}


def live_set(group, member, generation, stamp, captures, destinations):
    """A guest's archive binds only itself and successful required database exports.

    This records ordering and locations, not a cross-guest atomic transaction or
    proof of application-level relationships. Those checks belong to the capture.
    """
    selected = required_members(group, member)
    require(set(captures) == selected and set(destinations) == selected,
            'Require this member and every accepted database dependency')
    subset = {'name': group['name'], 'members': {name: group['members'][name] for name in sorted(selected)}}
    result = recovery_set(subset, generation, stamp, captures, destinations)
    return {**result, 'schema': 'homelab-pbs-recovery-set-v2', 'member': member,
            'dependencies': {name: group['dependencies'][name] for name in sorted(selected)},
            **({'file_pairs': {app: row for app, row in group['file_pairs'].items()
                              if row['consumer'] in selected}} if 'file_pairs' in group else {}),
            'coordinated_window': False, 'database_dependencies_captured_first': True}


def received_set(group, generation, stamp, value, *, member=None):
    """Re-derive and compare the complete recovery set, refusing foreign fields."""
    require(isinstance(value, dict) and isinstance(value.get('members'), dict), 'Use the complete recovery set')
    require(all(isinstance(row, dict) for row in value['members'].values()), 'Use named recovery members')
    captures = {key: row.get('data_manifest_sha256') for key, row in value['members'].items()}
    destinations = {key: {field: row.get(field) for field in ('server', 'port', 'datastore', 'namespace')}
                    for key, row in value['members'].items()}
    expected = (live_set(group, member, generation, stamp, captures, destinations)
                if 'dependencies' in group else recovery_set(group, generation, stamp, captures, destinations))
    require(value == expected, 'Refuse a partial, foreign or rewritten recovery set')
    return value
