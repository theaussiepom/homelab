"""Finite OTBR validation: preserved state and passive attached-role readiness.

No initialization, dataset replacement, commissioning, reset or radio writes.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import stat
import subprocess

from private_io import require


def settings(value):
    require(isinstance(value, dict) and set(value) == {'baudrate', 'flow_control', 'log_level',
        'serial_device', 'infrastructure_interface', 'thread_interface', 'rest_address', 'rest_port'},
        'Use closed OTBR settings')
    require(type(value['baudrate']) is int and value['baudrate'] in (115200, 230400, 460800, 921600, 1000000)
            and type(value['flow_control']) is bool and type(value['log_level']) is int
            and 0 <= value['log_level'] <= 7, 'Use supported OTBR radio parameters')
    require(isinstance(value['serial_device'], str) and re.fullmatch(
        '/dev/serial/by-id/[A-Za-z0-9_.:-]+', value['serial_device']), 'Bind the exact radio device')
    require(isinstance(value['infrastructure_interface'], str) and
            re.fullmatch(r'eth0\.[1-9][0-9]{0,3}', value['infrastructure_interface'])
            and int(value['infrastructure_interface'].split('.')[1]) <= 4094
            and value['thread_interface'] == 'wpan0', 'Bind the declared Thread interfaces')
    address = ipaddress.IPv4Address(value['rest_address'])
    require(str(address) == value['rest_address'] and not (address.is_unspecified or address.is_multicast
            or address.is_loopback or address.is_link_local) and value['rest_port'] == 8081,
            'Bind only the declared OTBR REST listener')
    return dict(value)


def state_ready(path):
    """Do not let an absent bind mount silently create a new Thread network."""
    path = Path(path)
    require(path.is_absolute() and str(path).startswith('/srv/homelab/')
            and '..' not in path.parts, 'Use the declared local Thread state')
    cursor = Path('/')
    for part in (*path.parts[1:], 'thread'):
        cursor /= part
        info = cursor.lstat()
        require(stat.S_ISDIR(info.st_mode), 'Preserve the real Thread state directory')
    entries = list(cursor.iterdir())
    require(0 < len(entries) <= 128, 'Restore the captured Thread state before starting OTBR')
    require(any(entry.lstat().st_size > 0 for entry in entries)
            and all(stat.S_ISREG(entry.lstat().st_mode) and entry.lstat().st_nlink == 1 for entry in entries),
            'Preserve only the selected regular Thread settings files')
    return {'state_present': True, 'contents_read': False}


def attached(raw):
    require(isinstance(raw, bytes) and len(raw) <= 1024, 'Bound the OTBR role response')
    lines = raw.decode('ascii').strip().splitlines()
    require(len(lines) == 2 and lines[0] in ('router', 'leader', 'child') and lines[1] == 'Done',
            'OTBR must report an attached Thread role')
    return {'healthy': True, 'role': lines[0], 'commissioning_requested': False}


def health(compose, service, *, runner=subprocess.run):
    require(isinstance(compose, str) and re.fullmatch('/opt/homelab-app/compose-[a-z0-9_-]+\\.ya?ml', compose)
            and isinstance(service, str) and re.fullmatch('[a-z0-9][a-z0-9_-]{0,127}', service),
            'Use the exact owned OTBR service')
    result = runner(['docker', 'compose', '-f', compose, 'exec', '-T', service, 'ot-ctl', 'state'],
                    check=True, capture_output=True, timeout=15)
    return attached(result.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('preflight', 'health'))
    parser.add_argument('--data')
    parser.add_argument('--compose')
    parser.add_argument('--service')
    args = parser.parse_args(argv)
    print(json.dumps(state_ready(args.data) if args.mode == 'preflight'
                     else health(args.compose, args.service)))


if __name__ == '__main__':
    main()
