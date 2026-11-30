"""Lease selected file views through the dedicated, forced-command host key."""
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
from urllib.parse import urlsplit

import backup_files
import backup_group
import backup_snapshot_host
from private_io import encoded, private_writer, regular, write_new
from backup_group import require


def command(cfg):
    """Use only completed deployment inputs and pinned SSH trust, with no shell."""
    key = cfg['paths']['host_backup_key']; trust = cfg['paths']['host_backup_known_hosts']
    regular(key, private=True, limit=8192); regular(trust, limit=1024**2)
    address = urlsplit(cfg['site']['api_endpoint']).hostname
    import ipaddress
    require(str(ipaddress.IPv4Address(address)) == address, 'Bind the admitted host address')
    return ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'UserKnownHostsFile='+trust, '-o', 'ControlMaster=no', '-o', 'VerifyHostKeyDNS=no',
        '-o', 'UpdateHostKeys=no', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=10',
        '-o', 'ServerAliveCountMax=3', '-i', key, 'root@'+address, 'views']


@contextmanager
def lease(cfg, generation, operation, *, launch=subprocess.Popen):
    """Release only this connection's views; failed or uncertain cleanup stays failed."""
    inventory = cfg['app']['backup']; schema = backup_snapshot_host.SCHEMA
    request = {'schema': schema, 'vmid': cfg['guest']['vmid'], 'generation': generation,
               'inventory_sha256': backup_group.inventory_digest(inventory)}
    backup_snapshot_host.request(request)
    write_new(operation/'file-view-request.json', encoded(request))
    with private_writer(operation/'file-view.log', exclusive=True) as log:
        peer = launch(command(cfg), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                      env={'PATH': '/usr/bin:/bin', 'HOME': str(operation)}, start_new_session=True, bufsize=0)
        try:
            backup_group.send(peer.stdin, request)
            response = backup_group.message(peer.stdout, timeout=90)
            require(set(response) == {'schema', 'generation', 'views'} and response['schema'] == schema
                    and response['generation'] == generation, 'Bind the host file-view response')
            views = backup_files.bind(response['views'], generation)
            write_new(operation/'file-view-ready.json', encoded(response))
            try:
                yield views
            finally:
                backup_group.send(peer.stdin, {'action': 'release', 'generation': generation})
                response = backup_group.message(peer.stdout, timeout=90)
                require(response == {'schema': schema, 'generation': generation, 'status': 'released'},
                        'The host did not confirm owned file-view cleanup')
                peer.stdin.close()
                require(peer.wait(timeout=30) == 0, 'The file-view helper did not exit successfully')
                write_new(operation/'file-view-released.json', encoded(response))
        except BaseException as error:
            write_new(operation/'file-view-failed.json', encoded(backup_group.failure(error, 'file-view')))
            raise
        finally:
            if not peer.stdin.closed:
                peer.stdin.close()
            try:
                peer.wait(timeout=90)
            except subprocess.TimeoutExpired:
                os.killpg(peer.pid, signal.SIGTERM)
                try:
                    peer.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(peer.pid, signal.SIGKILL); peer.wait()
            finally:
                peer.stdout.close()
