"""Physical-host admission beneath the existing ordinary deployment custody.

The flasher owns initial OS installation. This receiver never provisions disks,
creates SSH trust, adopts an old machine, or substitutes a Proxmox resource.
"""
import ipaddress
import json
from pathlib import Path
import re
import subprocess

import component_target as target
from private_io import digest, encoded, read_json, regular, require, write_new

SCHEMA = 'homelab-physical-state-v1'
PLATFORM = {'board': 'raspberry-pi-4', 'architecture': 'aarch64',
            'os': 'raspberry-pi-os', 'release': '13'}


def validate(cfg):
    from component_guest import identifier, path, phases
    require(isinstance(cfg, dict) and set(cfg) == {'schema', 'host', 'paths', 'deployment', 'app'}
            and cfg['schema'] == target.HOST_SCHEMA, 'Use the closed physical host packet')
    host = cfg['host']
    require(isinstance(host, dict) and set(host) == {'host_id', 'hostname', 'ethernet_mac',
        'platform', 'ssh_user', 'cpu', 'memory_mib', 'interfaces', 'dns_servers',
        'timezone', 'root_paths', 'rules'}, 'Use only declared physical host fields')
    require(re.fullmatch('[a-z][a-z0-9-]{0,62}', host['host_id']) and re.fullmatch('[a-z][a-z0-9-]{0,62}', host['hostname'])
            and identifier(host['ssh_user']) and host['ssh_user'] != 'root'
            and host['platform'] == PLATFORM
            and re.fullmatch('(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', host['ethernet_mac'])
            and not int(host['ethernet_mac'][:2], 16) & 1
            and type(host['cpu']) is int and 1 <= host['cpu'] <= 4
            and type(host['memory_mib']) is int and 512 <= host['memory_mib'] <= 8192,
            'Bind the supported Raspberry Pi hardware and nonroot receiver')
    require(isinstance(host['interfaces'], list) and 1 <= len(host['interfaces']) <= 16,
            'Bind the declared tagged interfaces')
    names, addresses, management = set(), set(), []
    for nic in host['interfaces']:
        require(isinstance(nic, dict) and set(nic) in ({'name', 'mac', 'ipv4', 'parent', 'vlan', 'ipv6_mode'},
                {'name', 'mac', 'ipv4', 'parent', 'vlan', 'ipv6_mode', 'gateway'})
                and nic['parent'] == 'eth0' and type(nic['vlan']) is int and 1 <= nic['vlan'] <= 4094
                and nic['name'] == 'eth0.' + str(nic['vlan']) and nic['name'] not in names
                and nic['mac'] == host['ethernet_mac'] and nic['ipv6_mode'] in ('disabled', 'link-local', 'auto'),
                'Use unique tagged interfaces on the bound Ethernet adapter')
        address = ipaddress.IPv4Interface(nic['ipv4'])
        require(str(address) == nic['ipv4'] and address.ip not in addresses
                and address.ip not in (address.network.network_address, address.network.broadcast_address),
                'Use canonical unique physical host addresses')
        names.add(nic['name']); addresses.add(address.ip)
        if 'gateway' in nic:
            gateway = ipaddress.IPv4Address(nic['gateway'])
            require(gateway in address.network and gateway not in (address.ip,
                    address.network.network_address, address.network.broadcast_address)
                    and nic['ipv6_mode'] == 'disabled', 'Bind the management default route')
            management.append(nic)
    app = cfg['app']
    require(isinstance(app, dict) and {'host_id', 'hostname', 'memory_mib', 'address', 'mac',
        'packages', 'repositories', 'required_paths', 'service_health_checks', 'health_checks'} <= set(app)
        <= {'host_id', 'hostname', 'memory_mib', 'address', 'mac', 'packages', 'repositories',
            'required_paths', 'service_health_checks', 'health_checks', 'monitoring'},
        'Use only declared physical application fields')
    require(len(management) == 1 and app['address'] == management[0]['ipv4'].split('/')[0]
            and app['mac'] == host['ethernet_mac'] and app['hostname'] == host['hostname']
            and app['host_id'] == host['host_id'] and 'vmid' not in app
            and app['memory_mib'] == host['memory_mib'], 'Bind the physical control endpoint')
    require(isinstance(host['dns_servers'], list) and 1 <= len(host['dns_servers']) <= 3
            and len(set(host['dns_servers'])) == len(host['dns_servers']), 'Declare physical DNS servers')
    for address in host['dns_servers']:
        require(str(ipaddress.IPv4Address(address)) == address, 'Use canonical DNS addresses')
    require(isinstance(host['root_paths'], dict) and host['root_paths'], 'Declare local SSD state roots')
    for row in host['root_paths'].values():
        require(isinstance(row, dict) and set(row) == {'path'} and
                str(path(row['path'])).startswith('/srv/homelab/'), 'Keep state under declared local roots')
    deployment = cfg['deployment']
    require(isinstance(deployment, dict) and set(deployment) == {'contract', 'capabilities',
        'input_identity', 'input_directory', 'runtime_file', 'lifecycle', 'applications', 'payload_phases', 'phases'}
        and re.fullmatch('[0-9a-f]{64}', deployment['input_identity'])
        and deployment['lifecycle'] in ('fresh', 'retained')
        and deployment['capabilities'] in (['linux'], ['linux', 'docker']), 'Use the shared physical deployment phases')
    require(set(cfg['paths']) == {'state_root', 'known_hosts', 'private_key', 'bootstrap_receipt'},
            'Physical deployment has no PVE API or CA credential')
    for value in cfg['paths'].values():
        path(value)
    directory = path(deployment['input_directory'])
    require(path(deployment['runtime_file']) == directory/'component-runtime.json', 'Bind the physical runtime input')
    require(isinstance(app['packages'], list) and all(isinstance(value, str) and re.fullmatch(
        '[a-z0-9][a-z0-9+.-]*=[0-9][A-Za-z0-9.+:~\\-]*', value) for value in app['packages']),
        'Use exact physical host package versions')
    phases(cfg)
    require(all(row['adapter'] in ('otbr', 'unbound') for row in deployment['applications'].values()),
            'Use a supported physical application adapter')
    return host['host_id']


def identity(value, member):
    require(isinstance(value, dict) and set(value) == {'schema', 'member', 'bootstrap_sha256',
        'machine_id', 'root_uuid', 'host_public_key'} and value['schema'] == SCHEMA
        and value['member'] == member and re.fullmatch('[0-9a-f]{64}', value['bootstrap_sha256'])
        and re.fullmatch('[0-9a-f]{32}', value['machine_id'])
        and re.fullmatch('[A-Za-z0-9-]{8,64}', value['root_uuid'])
        and re.fullmatch('ssh-ed25519 [A-Za-z0-9+/]{68}=?', value['host_public_key']),
        'Preserve the exact commissioned physical machine and SSD identity')
    return value


def backend(work, member):
    raw = regular(Path(work)/'physical-state.json', private=True)
    return digest(raw), identity(json.loads(raw), member)


def ssh(cfg):
    validate(cfg)
    regular(Path(cfg['paths']['private_key']), private=True)
    regular(Path(cfg['paths']['known_hosts']))
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'VerifyHostKeyDNS=no',
        '-o', 'UpdateHostKeys=no', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectionAttempts=1',
        '-o', 'ConnectTimeout=10', '-o', 'UserKnownHostsFile=' + cfg['paths']['known_hosts'],
        '-i', cfg['paths']['private_key'], cfg['host']['ssh_user'] + '@' + cfg['app']['address']]


def observe(cfg):
    """One bounded read through pre-pinned SSH, with no credential/config output."""
    source = Path(__file__).with_name('physical_host_facts.py').read_bytes()
    response = subprocess.run([*ssh(cfg), 'sudo -n /usr/bin/python3 -I -B -'], input=source,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False)
    require(response.returncode == 0 and not response.stderr and len(response.stdout) <= 32768,
            'Physical bootstrap admission did not return bounded successful facts')
    return qualify(cfg, json.loads(response.stdout))


def qualify(cfg, facts):
    validate(cfg)
    host = cfg['host']; marker = facts['bootstrap']; settings = marker['configuration']
    require(read_json(Path(cfg['paths']['bootstrap_receipt'])) == marker,
            'Require the exact public bootstrap receipt produced with the flash seed')
    require(facts['cloud_init_done'] is True and facts['architecture'] == 'aarch64'
            and facts['board'].startswith('Raspberry Pi 4 Model B') and facts['release'] == '13'
            and facts['hostname'] == host['hostname'] and facts['ethernet_mac'] == host['ethernet_mac']
            and facts['ssd_root'] is True and facts['root_filesystem'] == 'ext4',
            'Require a completed fresh Pi bootstrap on the selected SSD')
    require(marker['schema'] == 'homelab-physical-bootstrap-v1'
            and marker['configuration_sha256'] == digest(json.dumps(settings, sort_keys=True, separators=(',', ':')).encode())
            and settings['target'] == host['host_id'] and settings['hostname'] == host['hostname']
            and settings['board'] == host['platform']['board']
            and settings['architecture'] == host['platform']['architecture']
            and settings['ethernet_mac'] == host['ethernet_mac'] and settings['user'] == host['ssh_user'],
            'Do not adopt an uncommissioned or different physical machine')
    management = next(nic for nic in host['interfaces'] if 'gateway' in nic)
    require(settings['management'] == {'parent': 'eth0', 'interface': management['name'],
        'vlan': management['vlan'], 'address': management['ipv4'], 'gateway': management['gateway'],
        'dns': host['dns_servers']}, 'Preserve the commissioned management network')
    public = marker['host_public_key'].strip().split()
    require(len(public) in (2, 3) and facts['host_public_key'].strip().split()[:2] == public[:2],
            'Preserve the uniquely seeded SSH host identity')
    trust = regular(Path(cfg['paths']['known_hosts'])).decode().splitlines()
    require(any(row.split()[:3] == [cfg['app']['address'], *public[:2]] for row in trust),
            'Require the flasher-pinned host key at the declared address')
    return identity({'schema': SCHEMA, 'member': target.member(cfg), 'bootstrap_sha256': digest(encoded(marker)),
        'machine_id': facts['machine_id'], 'root_uuid': facts['root_uuid'],
        'host_public_key': ' '.join(public[:2])}, target.member(cfg))


def infrastructure(cfg, work):
    """Register verified bootstrap identity; Ansible owns subsequent configuration."""
    selected = observe(cfg)
    path = Path(work)/'physical-state.json'
    created = not (path.exists() or path.is_symlink())
    if created:
        write_new(path, encoded(selected))
    else:
        require(backend(work, target.member(cfg))[1] == selected, 'The commissioned physical machine changed')
    return {'created': created, 'changed': created, 'state_sha256': digest(regular(path, private=True))}
