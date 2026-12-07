"""Bounded guest-owned recovery; a peer failure cannot abort unrelated guests."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
import re
import time
import subprocess
import threading

import backup_group
import backup_snapshot_host
import backup_view_client
from backup_group import require
from private_io import decode_json, digest, encoded, private_directory, private_writer, regular, sha, sync, write_new


def budget(group, admitted):
    """Bound a work-conserving two-worker DAG, including its serial critical path.

    Each member retains three existing timed phases plus pause/settlement
    allowances. Half total work plus half the longest dependency chain bounds
    this schedule; a single-member maximum would truncate later batches.
    """
    backup_group.configuration(group)
    require(set(admitted) == set(group['members']), 'Budget the complete admitted live group')
    weights = {name:3*cfg['app']['backup']['job']['limits']['timeout_seconds']
        +180*len(cfg['app']['backup']['job']['capture']['pause'])+300 for name,(cfg,_) in admitted.items()}
    longest = {}; remaining = set(weights)
    while remaining:
        ready = {name for name in remaining if set(group['dependencies'][name]) <= set(longest)}
        require(ready, 'The live budget graph cannot advance')
        for name in ready:
            longest[name] = weights[name]+max((longest[parent] for parent in group['dependencies'][name]),default=0)
        remaining.difference_update(ready)
    return (sum(weights.values())+max(longest.values())+1)//2


def destination(cfg):
    """Bind the same namespace used by the installed worker."""
    job = cfg['app']['backup']['job']; row = job['destination']
    return {**{field: row[field] for field in ('server', 'port', 'datastore')},
            'namespace': row['namespace']+'/'+job['group']['member']}


def quarantine_receipt(group, name, generation, evidence, hold, settlement):
    """Bind a terminal worker report to the exact failed window and released host views."""
    require(isinstance(settlement, dict) and set(settlement) == {'readback_sha256', 'settled_sha256', 'pending_sha256'},
            'Use the complete terminal readback settlement report')
    attempts = settlement['readback_sha256']
    require(isinstance(attempts, list) and len(attempts) == 2
            and all(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) for value in attempts)
            and attempts[0] != attempts[1], 'Bind the two distinct readback attempt records')
    expected = {'schema': 'homelab-backup-settled-v1', 'generation': generation, 'services_resumed': True,
                'staging_cleanup': 'complete', 'backup_success': False}
    require(settlement['settled_sha256'] == digest(encoded(expected))
            and settlement['pending_sha256'] == digest(encoded({'generation': generation})),
            'Bind resumed services, settled staging and the exact pending generation')
    view = regular(evidence/'file-view-released.json', private=True)
    require(decode_json(view) == {'schema': backup_snapshot_host.SCHEMA,
            'generation': generation, 'status': 'released'}, 'Require acknowledged release of the failed host file views')
    recovery = regular(evidence/'recovery-set.json', private=True)
    recovered = decode_json(recovery)
    require(recovered['name'] == group['name'] and recovered['generation'] == generation
            and recovered['member'] == name, 'Bind the exact failed archive recovery set')
    return {'schema': 'homelab-backup-quarantine-v1', 'group': group['name'], 'member': name,
            'generation': generation, 'guest': group['members'][name], 'settlement': settlement,
            'backup_hold_sha256': digest(hold), 'file_views_released_sha256': digest(view),
            'recovery_set_sha256': digest(recovery), 'automatic_replay': False}


def quarantined(group, name, attempts):
    """Accept only a prior settled readback quarantine, with its original hold intact."""
    from custody_records import read_existing
    row = group['members'][name]
    path = Path(row['state_root'])/str(row['vmid'])/'BACKUP-HOLD.json'
    if not path.exists() and not path.is_symlink():
        return None
    hold = read_existing(path)
    marker = decode_json(hold)
    generation = marker.get('generation') if isinstance(marker, dict) else None
    require(isinstance(generation, str) and re.fullmatch('[0-9a-f]{32}', generation),
            'Preserve unresolved or pending custody')
    local = Path(row['state_root'])/'backup-groups'
    operation = (local if marker.get('operation') == str(local/generation) else attempts)/generation
    evidence = operation/name
    require(marker == {'schema': 'homelab-backup-window-v1', 'generation': generation,
                        'operation': str(operation), 'member': name}, 'Preserve unresolved or pending custody')
    proof = evidence/'quarantine.json'
    if not proof.exists() and not proof.is_symlink():
        return None
    for directory in (operation.parent, operation, evidence):
        private_directory(directory)
    raw = read_existing(proof)
    value = decode_json(raw)
    require(value == quarantine_receipt(group, name, generation, evidence, hold, value.get('settlement')),
            'Preserve a foreign or changed backup quarantine')
    return hold, value


def member(name, cfg, group, generation, stamp, operation, dependencies, destinations,
           holds, deadline, lease_seconds, launch, view_lease, cancel):
    """Run and close one member's entire capture, readback and cleanup sequence."""
    import backup_controller as controller
    work = Path(group['members'][name]['state_root'])/str(group['members'][name]['vmid'])
    evidence = operation/name; private_directory(evidence, create=True)
    peer = None; stage = 'launch-worker'; hold = None
    try:
        with private_writer(evidence/'worker.log', exclusive=True) as log:
            peer = launch(controller.command(cfg), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                          env={'PATH': '/usr/bin:/bin', 'HOME': str(evidence)}, start_new_session=True, bufsize=0)
            exchange = controller.Exchange({name: peer}, generation, deadline, cancel=cancel)
            def send(action, **extra):
                exchange.transfer({name: {'action': action, 'generation': generation, **extra}})
            def receive(expected):
                nonlocal stage
                stage = expected
                return exchange.transfer(stage=expected)[name]
            send('begin', backup_time=stamp, group=group,
                 inventory_sha256=backup_group.inventory_digest(cfg['app']['backup']),
                 lease_seconds=lease_seconds, controls=controller.controls(cfg),
                 file_pairs={app: index for result in dependencies.values()
                             for app, index in result.get('file_pairs', {}).items()
                             if group.get('file_pairs', {}).get(app, {}).get('consumer') == name})
            receive('prepared')
            hold = encoded({'schema': 'homelab-backup-window-v1', 'generation': generation,
                            'operation': str(operation), 'member': name})
            write_new(work/'BACKUP-HOLD.json', hold); holds[work] = hold
            send('pause'); receive('paused')
            with view_lease(cfg, generation, evidence) as views:
                try:
                    send('capture', views=views)
                    captured_row = receive('captured')
                    captured = captured_row['data_manifest_sha256']
                    import backup_file_pairs
                    file_pairs = backup_file_pairs.validate_produced(group, name, captured_row['file_pairs'])
                except BaseException:
                    # EOF cancels native export/copy work and runs the worker's
                    # resume/cleanup finally blocks while its views still exist.
                    # Never unmount a view underneath a live reader on shutdown.
                    stopped = peer; peer = None
                    controller.reap({name: stopped}, success=False, deadline=time.monotonic()+180)
                    raise
            send('resume'); receive('resumed')
            captures = {**{key: row['data_manifest_sha256'] for key, row in dependencies.items()}, name: captured}
            required = backup_group.required_members(group, name)
            recovery = backup_group.live_set(group, name, generation, stamp, captures,
                                             {key: destinations[key] for key in required})
            write_new(evidence/'recovery-set.json', encoded(recovery))
            send('upload', group=recovery)
            uploaded = receive('uploaded')
            if uploaded['stage'] == 'readback-failed':
                finished = peer; peer = None
                controller.reap({name: finished}, success=True, deadline=deadline)
                require(not cancel.is_set() and regular(work/'BACKUP-HOLD.json', private=True) == hold,
                        'Keep the original hold until worker settlement is certain')
                record = quarantine_receipt(group, name, generation, evidence, hold, uploaded['settlement'])
                write_new(evidence/'quarantine.json', encoded(record))
                return {'status': 'quarantined', 'member': name, 'generation': generation,
                        'failed_generation': generation, 'window_opened': True, 'automatic_replay': False}
            require(uploaded['data_manifest_sha256'] == captured,
                    'The accepted readback must match this guest capture')
            send('finish'); stage = 'complete'
            finished = peer; peer = None
            controller.reap({name: finished}, success=True, deadline=deadline)
        require(regular(work/'BACKUP-HOLD.json', private=True) == hold, 'Preserve a foreign backup hold')
        write_new(evidence/'closed.json', hold)
        (work/'BACKUP-HOLD.json').unlink(); sync(work)
        result = {'status': 'passed', 'member': name, 'generation': generation,
                  'data_manifest_sha256': captured, 'recovery_set_sha256': sha(evidence/'recovery-set.json'),
                  'file_pairs': file_pairs,
                  'restore_verified': False}
        write_new(evidence/'complete.json', encoded(result))
        return result
    except BaseException as error:
        if peer is not None:
            controller.reap({name: peer}, success=False, deadline=time.monotonic()+180)
        result = {'status': 'failed', 'member': name, 'generation': generation,
                  'window_opened': hold is not None, 'automatic_replay': False,
                  **backup_group.failure(error, stage)}
        write_new(evidence/'failed.json', encoded(result))
        # Return an ordinary peer failure so unrelated work can finish. Process
        # cancellation remains a cancellation, never a successful aggregate.
        if not isinstance(error, Exception):
            raise
        return result


def run(group, admitted, generation, stamp, operation, holds, deadline, lease_seconds,
        *, launch=subprocess.Popen, view_lease=backup_view_client.lease, execute=member, quarantine=None):
    """At most two guests do expensive work; database dependents start after success."""
    backup_group.configuration(group)
    require('dependencies' in group and set(admitted) == set(group['members']),
            'Use complete live recovery membership')
    destinations = {name: destination(cfg) for name, (cfg, _) in admitted.items()}
    results = {}
    for name, record in (quarantine or {}).items():
        result = {'status': 'quarantined', 'member': name, 'generation': generation,
                  'failed_generation': record['generation'], 'window_opened': False, 'automatic_replay': False}
        write_new(operation/(name+'-quarantined.json'), encoded(result))
        results[name] = result
    pending = set(admitted)-set(results); running = {}; cancel = threading.Event()
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix='backup-member') as workers:
        try:
            while pending or running:
                before = len(pending)
                for name in sorted(pending):
                    required = set(group['dependencies'][name])
                    failed = sorted(key for key in required if key in results and results[key]['status'] != 'passed')
                    if failed:
                        result = {'status': 'dependency_failed', 'member': name, 'generation': generation,
                                  'dependencies': failed, 'window_opened': False, 'automatic_replay': False}
                        write_new(operation/(name+'-dependency-failed.json'), encoded(result))
                        results[name] = result; pending.remove(name)
                    elif required <= set(results) and len(running) < 2:
                        dependencies = backup_group.required_members(group, name)-{name}
                        captures = {key: results[key] for key in dependencies}
                        future = workers.submit(execute, name, admitted[name][0], group, generation, stamp,
                            operation, captures, destinations, holds, deadline, lease_seconds, launch, view_lease, cancel)
                        running[future] = name; pending.remove(name)
                if running:
                    remaining = deadline-time.monotonic()
                    require(remaining > 0, 'The live group exhausted its declared execution budget')
                    done, _ = wait(running, timeout=min(remaining,.25), return_when=FIRST_COMPLETED)
                    for future in done:
                        results[running.pop(future)] = future.result()
                else:
                    require(not pending or len(pending) < before, 'The live recovery dependency graph cannot advance')
        except BaseException:
            cancel.set()
            raise
    write_new(operation/'recovery-set.json', encoded({'schema': 'homelab-pbs-recovery-results-v1',
        'generation': generation, 'backup_time': stamp, 'group': group, 'results': results,
        'distributed_database_transaction': False, 'coordinated_window': False}))
    require(all(row['status'] == 'passed' for row in results.values()),
            'Some guests failed; completed guest backups and their closures remain accepted')
    write_new(operation/'complete.json', encoded({'status': 'passed', 'generation': generation,
        'recovery_set_sha256': sha(operation/'recovery-set.json'), 'restore_verified': False}))
