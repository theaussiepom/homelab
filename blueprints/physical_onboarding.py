"""Build first-boot inputs from a resolved physical-host declaration.

The compiler never flashes a disk, fetches code, reads private inputs or contacts
a host. The separate Mac operator supplies public access material and an exact
OS selection before writing media. Applications remain ordinary CD's job.
"""
import copy
import datetime
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

import yaml

from component_sources import closed, identifier, require

SCHEMA = 'homelab-physical-onboarding-v1'
OS_CATALOGUE = 'https://downloads.raspberrypi.com/os_list_imagingutility_v4.json'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def configuration(value):
    """Closed, non-secret output of the site compiler; never another inventory."""
    closed(value, ('schema', 'target', 'hostname', 'board', 'architecture',
                   'ethernet_mac', 'management', 'user', 'timezone', 'source'))
    require(value['schema'] == SCHEMA and isinstance(value['target'], str)
            and re.fullmatch(r'[a-z][a-z0-9-]{0,62}', value['target'])
            and isinstance(value['hostname'], str)
            and re.fullmatch(r'[a-z][a-z0-9-]{0,62}', value['hostname']),
            'component.physical-onboarding-identity')
    require(value['board'] == 'raspberry-pi-4' and value['architecture'] == 'aarch64',
            'component.physical-onboarding-platform')
    require(isinstance(value['ethernet_mac'], str) and re.fullmatch(
        r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', value['ethernet_mac'])
        and not int(value['ethernet_mac'][:2], 16) & 1,
        'component.physical-onboarding-mac')
    require(identifier(value['user']) and value['user'] != 'root', 'component.physical-onboarding-user')
    from component_types import timezone
    timezone(value['timezone'])
    source = closed(value['source'], ('framework', 'stack', 'site'))
    require(all(isinstance(v, str) and re.fullmatch('[0-9a-f]{40}', v) for v in source.values()),
            'component.physical-onboarding-source')
    network = closed(value['management'], ('parent', 'interface', 'vlan', 'address', 'gateway', 'dns'))
    require(network['parent'] == 'eth0' and type(network['vlan']) is int
            and 1 <= network['vlan'] <= 4094
            and network['interface'] == 'eth0.' + str(network['vlan']),
            'component.physical-onboarding-tagged-network')
    try:
        address = ipaddress.IPv4Interface(network['address'])
        gateway = ipaddress.IPv4Address(network['gateway'])
        require(str(address) == network['address'] and str(gateway) == network['gateway']
                and address.ip not in (address.network.network_address, address.network.broadcast_address)
                and gateway in address.network
                and gateway not in (address.ip, address.network.network_address, address.network.broadcast_address),
                'component.physical-onboarding-network')
        require(isinstance(network['dns'], list) and 1 <= len(network['dns']) <= 3
                and len(network['dns']) == len(set(network['dns']))
                and all(str(ipaddress.IPv4Address(item)) == item for item in network['dns']),
                'component.physical-onboarding-dns')
    except (ValueError, TypeError):
        require(False, 'component.physical-onboarding-network')
    return copy.deepcopy(value)


def image(value):
    """Bind what will be flashed, not an unchecked moving download redirect."""
    closed(value, ('name', 'url', 'sha256', 'size', 'extract_sha256', 'extract_size',
                  'release_date', 'init_format'))
    require(value['name'] == 'Raspberry Pi OS Lite (64-bit)'
            and value['init_format'] == 'cloudinit-rpi', 'component.physical-onboarding-image-format')
    require(isinstance(value['url'], str), 'component.physical-onboarding-image-url')
    uri = urlsplit(value['url'])
    require(uri.scheme == 'https' and uri.hostname == 'downloads.raspberrypi.com'
            and uri.netloc == 'downloads.raspberrypi.com' and not uri.query
            and not uri.fragment and uri.path.startswith('/raspios_lite_arm64/images/')
            and re.fullmatch(r'\d{4}-\d{2}-\d{2}-raspios-trixie-arm64-lite\.img\.xz',
                             uri.path.rsplit('/', 1)[-1]) and '..' not in uri.path,
            'component.physical-onboarding-image-url')
    require(all(isinstance(value[key], str) and re.fullmatch('[0-9a-f]{64}', value[key])
                for key in ('sha256', 'extract_sha256'))
            and type(value['size']) is int and 0 < value['size'] <= 16 * 1024**3
            and type(value['extract_size']) is int and value['size'] < value['extract_size'] <= 64 * 1024**3
            and isinstance(value['release_date'], str)
            and re.fullmatch(r'\d{4}-\d{2}-\d{2}', value['release_date']),
            'component.physical-onboarding-image-identity')
    try:
        datetime.date.fromisoformat(value['release_date'])
    except ValueError:
        require(False, 'component.physical-onboarding-image-identity')
    return copy.deepcopy(value)


def catalogue_entry(catalogue):
    """Select the official Lite arm64 entry without guessing a dated image URL."""
    require(isinstance(catalogue, dict) and isinstance(catalogue.get('os_list'), list),
            'component.physical-onboarding-catalogue')
    pending, matches, visited = catalogue['os_list'][:], [], 0
    while pending:
        row = pending.pop(0)
        visited += 1
        require(visited <= 4096 and isinstance(row, dict), 'component.physical-onboarding-catalogue')
        if isinstance(row.get('subitems'), list):
            pending.extend(row['subitems'])
        if row.get('name') == 'Raspberry Pi OS Lite (64-bit)' and 'url' in row:
            require('pi4-64bit' in row.get('devices', []), 'component.physical-onboarding-image-platform')
            matches.append(copy.deepcopy(row))
    require(len(matches) == 1, 'component.physical-onboarding-image-selection')
    return matches[0]


def select_image(catalogue, checksum):
    """The official sidecar binds compressed bytes; catalogue binds extraction."""
    row = catalogue_entry(catalogue)
    require(isinstance(checksum, str) and len(checksum) <= 4096,
            'component.physical-onboarding-image-checksum')
    fields = checksum.strip().split()
    require(len(fields) == 2 and fields[1].removeprefix('*') == row['url'].rsplit('/', 1)[-1],
            'component.physical-onboarding-image-checksum')
    return image({'name': row['name'], 'url': row['url'], 'sha256': fields[0],
        'size': row.get('image_download_size'), 'extract_sha256': row.get('extract_sha256'),
        'extract_size': row.get('extract_size'), 'release_date': row.get('release_date'),
        'init_format': row.get('init_format')})


def network_config(settings):
    selected = configuration(settings)
    network = selected['management']
    # Match the declared hardware rather than renaming an arbitrary NIC. The
    # untagged parent has neither DHCP nor a link-local address/fallback route.
    return {'network': {'version': 2, 'renderer': 'NetworkManager', 'ethernets': {
        'eth0': {'match': {'macaddress': selected['ethernet_mac']}, 'set-name': 'eth0',
                 'renderer': 'NetworkManager', 'dhcp4': False, 'dhcp6': False,
                 'accept-ra': False, 'link-local': [], 'networkmanager': {'passthrough': {
                     'ipv4.method': 'disabled', 'ipv6.method': 'disabled'}}}},
        'vlans': {network['interface']: {'id': network['vlan'], 'link': network['parent'],
            'renderer': 'NetworkManager', 'dhcp4': False, 'dhcp6': False,
            'accept-ra': False, 'link-local': [],
            'networkmanager': {'passthrough': {'ipv6.method': 'disabled'}},
            'addresses': [network['address']],
            'routes': [{'to': '0.0.0.0/0', 'via': network['gateway']}],
            'nameservers': {'addresses': network['dns']}}}}}


def user_data(settings, access_public_key, host_private_key, host_public_key, *, selected_image):
    """Private seed content: only this Pi's host key, never the fleet access key."""
    selected, os_image = configuration(settings), image(selected_image)
    from component_ssh import identity
    identity(access_public_key)
    identity(host_public_key)
    require(isinstance(host_private_key, str) and len(host_private_key) < 8192
            and host_private_key.startswith('-----BEGIN OPENSSH PRIVATE KEY-----\n')
            and host_private_key.endswith('-----END OPENSSH PRIVATE KEY-----\n'),
            'component.physical-onboarding-host-key')
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try:
        private = serialization.load_ssh_private_key(host_private_key.encode(), password=None)
        require(isinstance(private, Ed25519PrivateKey), 'component.physical-onboarding-host-key')
        public = private.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                  serialization.PublicFormat.OpenSSH).decode()
    except (ValueError, TypeError):
        require(False, 'component.physical-onboarding-host-key')
    require(public == ' '.join(host_public_key.split()[:2])
            and public != ' '.join(access_public_key.split()[:2]), 'component.physical-onboarding-host-key')
    marker = {'schema': 'homelab-physical-bootstrap-v1', 'configuration': selected,
              'configuration_sha256': digest(selected), 'os_image': os_image,
              'access_public_key': access_public_key, 'host_public_key': host_public_key}
    return {'hostname': selected['hostname'], 'manage_etc_hosts': True,
        'timezone': selected['timezone'], 'disable_root': True, 'ssh_pwauth': False,
        'enable_ssh': True, 'ssh_deletekeys': True,
        'ssh_keys': {'ed25519_private': host_private_key, 'ed25519_public': host_public_key},
        'users': [{'name': selected['user'], 'shell': '/bin/bash', 'lock_passwd': True,
                   'sudo': ['ALL=(ALL) NOPASSWD:ALL'], 'ssh_authorized_keys': [access_public_key]}],
        'packages': ['python3', 'python3-apt', 'ca-certificates'],
        'write_files': [{'path': '/etc/homelab/physical-bootstrap.json', 'owner': 'root:root',
                         'permissions': '0600', 'content': json.dumps(marker, sort_keys=True) + '\n'}]}


def render(settings, access_public_key, host_private_key, host_public_key, *, selected_image):
    selected = configuration(settings)
    # Imager writes these two supported customization files. The stock image's
    # NoCloud meta-data is sufficient for a fresh disk; do not claim to install
    # a third file that its CLI cannot inject.
    return {'user-data': '#cloud-config\n' + yaml.safe_dump(user_data(selected, access_public_key,
                host_private_key, host_public_key, selected_image=selected_image), sort_keys=False),
            'network-config': yaml.safe_dump(network_config(selected), sort_keys=False)}
