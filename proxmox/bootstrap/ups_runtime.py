"""NUT's two fixed hooks: expiry requests local FSD; shutdown cleans backups.

No daemon, custom unit, guest stop loop, UPS driver command or NAS power action.
"""
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

import host_ups
import ups_backup_cleanup

STATE = Path('/var/lib/homelab-ups')
RUNTIME = Path('/run/homelab-ups')


def execute(argv, *, timeout):
    """Run only callers' fixed argv with no inherited credential/environment input."""
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    except subprocess.TimeoutExpired:
        raise TimeoutError('UPS hook command exceeded its allowance') from None
    host_ups.require(len(result.stdout)+len(result.stderr) <= 1048576, 'Bound UPS hook command output')
    return result


def status(value, run=execute):
    """Read only the declared UPS status; never authenticate to a different server."""
    result = run(['/usr/bin/upsc', host_ups.ups(value), 'ups.status'], timeout=8)
    host_ups.require(result.returncode == 0, 'The declared UPS status is unavailable')
    tokens = result.stdout.decode('ascii').strip().split()
    host_ups.require(tokens and len(tokens) <= 32 and all(token.isalpha() and token.isupper() for token in tokens))
    return set(tokens)


def timer(value, run=execute):
    """Cancel stale expiry if mains returned; commit through packaged upsmon only."""
    host_ups.validate(value)
    host_ups.require(value['enabled'], 'The declared UPS client is disabled')
    flags = status(value, run)
    if 'OB' not in flags or 'OL' in flags:
        return {'status': 'cancelled', 'reason': 'not-on-battery'}
    # With only a secondary MONITOR, NUT 2.8.1 forces this local client down;
    # it does not send SET FSD to the primary. Its root parent runs SHUTDOWNCMD.
    result = run(['/usr/sbin/upsmon', '-c', 'fsd'], timeout=8)
    host_ups.require(result.returncode == 0, 'The packaged monitor did not accept local shutdown')
    return {'status': 'local-shutdown-requested'}


def directory(path):
    """Use existing root-owned ancestors; never follow a competing directory link."""
    for parent in reversed([path, *path.parents]):
        info = parent.lstat()
        host_ups.require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)


def write(path, value):
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())


def receipt(path,value):
    """A full evidence disk must not defeat the selected power-failure policy."""
    try:
        write(path,value);return True
    except OSError:
        return False


def shutdown(value, run=execute, cleanup=ups_backup_cleanup.cleanup):
    """Keep cleanup before ordinary host shutdown, with an explicit failure policy."""
    host_ups.validate(value)
    host_ups.require(os.geteuid() == 0 and socket.gethostname() == value['node'] and value['enabled'])
    directory(STATE)
    RUNTIME.mkdir(mode=0o700, exist_ok=True); directory(RUNTIME)
    fd = os.open(RUNTIME/'lock', os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        committed = RUNTIME/'committed.json'
        if committed.exists() or committed.is_symlink():
            return {'status': 'already-committed', 'automatic_retry': False}
        event = str(time.time_ns())+'-'+str(os.getpid())
        write(committed, {'event': event, 'automatic_retry': False})
        recorded=receipt(STATE/(event+'-started.json'), {'event': event, 'cleanup_failure': value['cleanup_failure']})
        try:
            proof = cleanup(value, run)
            host_ups.require(proof in (
                {'settled': True, 'gate_closed': True, 'failed_evidence_preserved': True},
                {'settled': False, 'gate_closed': True, 'failed_evidence_preserved': True}))
        except Exception as error:
            proof = {'settled': False, 'gate_closed': None, 'error_type': type(error).__name__,
                     'failed_evidence_preserved': True}
        recorded=receipt(STATE/(event+'-cleanup.json'), proof) and recorded
        if not proof['settled'] and value['cleanup_failure'] == 'hold-shutdown':
            return {'status': 'held', 'cleanup': proof, 'automatic_retry': False,'receipts_saved':recorded}
        result = run(['/usr/sbin/shutdown', '-h', 'now'], timeout=10)
        answer = {'status': 'shutdown-requested' if result.returncode == 0 else 'shutdown-command-failed',
                  'cleanup': proof, 'automatic_retry': False}
        answer['receipts_saved']=recorded
        answer['receipts_saved']=receipt(STATE/(event+'-result.json'), answer) and recorded
        return answer


def configuration():
    path = Path(host_ups.CONFIG); directory(path.parent)
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        host_ups.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                         and not info.st_mode & 0o022 and info.st_size <= 65536)
        value = json.loads(stream.read(65537))
    return host_ups.validate(value)


def main():
    """No arbitrary command or target is accepted from upssched/environment."""
    try:
        host_ups.require(sys.argv[1:] in (['on-battery'], ['shutdown'], ['check']))
        value = configuration()
        action = sys.argv[1]
        if action == 'on-battery': result = timer(value)
        elif action == 'shutdown': result = shutdown(value)
        else: result = {'status': 'reachable', 'ups_status': sorted(status(value))}
        print(json.dumps(result))
        return 0 if result['status'] not in ('held', 'shutdown-command-failed') else 1
    except Exception as error:
        print(json.dumps({'status': 'unconfirmed', 'error_type': type(error).__name__, 'automatic_retry': False}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
