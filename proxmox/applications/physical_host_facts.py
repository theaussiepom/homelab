"""Read-only bootstrap facts. Executed over pinned SSH before native mutation."""
import json
import os
from pathlib import Path
import platform
import stat
import subprocess


def command(argv):
    result = subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    if result.stderr or len(result.stdout) > 32768:
        raise ValueError('Unqualified bootstrap facts')
    return result.stdout.decode()


def private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        value = os.fstat(fd)
        if (not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or value.st_nlink != 1
                or stat.S_IMODE(value.st_mode) != 0o600 or value.st_size > 16384):
            raise ValueError('Unqualified bootstrap marker')
        return json.loads(os.read(fd, 16385))
    finally:
        os.close(fd)


def facts():
    status = json.loads(command(['cloud-init', 'status', '--format', 'json']))
    root = json.loads(command(['findmnt', '--json', '--target', '/', '--output', 'SOURCE,FSTYPE,UUID']))['filesystems']
    if len(root) != 1:
        raise ValueError('Unqualified root filesystem')
    root = root[0]
    devices = json.loads(command(['lsblk', '--json', '--inverse', '--output',
        'NAME,TYPE,TRAN,ROTA,RO', root['source']]))['blockdevices']
    flat = []
    def collect(rows):
        for row in rows:
            flat.append(row)
            collect(row.get('children', []))
    collect(devices)
    disks = [row for row in flat if row['type'] == 'disk']
    release = dict(row.split('=', 1) for row in Path('/etc/os-release').read_text().splitlines() if '=' in row)
    return {'cloud_init_done': status.get('status') == 'done' and not status.get('errors')
            and not status.get('recoverable_errors'),
        'architecture': platform.machine(), 'board': Path('/proc/device-tree/model').read_text().rstrip('\0\n'),
        'release': release.get('VERSION_ID', '').strip('"'), 'hostname': platform.node(),
        'ethernet_mac': Path('/sys/class/net/eth0/address').read_text().strip(),
        'ssd_root': len(disks) == 1 and disks[0]['tran'] in ('usb', 'nvme')
            and not disks[0]['rota'] and not disks[0]['ro'] and not disks[0]['name'].startswith('mmc'),
        'root_filesystem': root['fstype'], 'root_uuid': root['uuid'],
        'machine_id': Path('/etc/machine-id').read_text().strip(),
        'host_public_key': Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().strip(),
        'bootstrap': private_json('/etc/homelab/physical-bootstrap.json')}


if __name__ == '__main__':
    print(json.dumps(facts(), sort_keys=True))
