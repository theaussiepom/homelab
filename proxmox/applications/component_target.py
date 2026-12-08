"""Backend identity at the shared deployment/custody boundary.

Proxmox retains its VMID, node and OpenTofu state. A physical host has a stable
host ID and a separately validated bootstrap identity, never a synthetic VMID.
"""
import re
from pathlib import Path

from private_io import require

HOST_SCHEMA = 'homelab-component-host-v1'
GUEST_SCHEMA = 'homelab-component-guest-v1'
SCHEMAS = (GUEST_SCHEMA, HOST_SCHEMA)


def physical(cfg):
    return cfg.get('schema') == HOST_SCHEMA


def target(cfg):
    return cfg['host'] if physical(cfg) else cfg['guest']


def field(cfg):
    return 'host_id' if physical(cfg) else 'vmid'


def key(cfg):
    return target(cfg)[field(cfg)]


def identifier(value):
    """Validate one discriminated receipt identity without relaxing VMID rules."""
    fields = {'host_id', 'vmid'} & set(value)
    require(len(fields) == 1, 'Bind exactly one physical or virtual target')
    selected = next(iter(fields))
    item = value[selected]
    require((type(item) is int and item > 0) if selected == 'vmid' else
            (isinstance(item, str) and re.fullmatch('[a-z][a-z0-9-]{0,62}', item)),
            'Use a stable target identity')
    return selected, item


def binding(cfg):
    return {field(cfg): key(cfg)}


def member(cfg):
    if physical(cfg):
        return {'host_id': key(cfg), 'hostname': target(cfg)['hostname'],
                'ethernet_mac': target(cfg)['ethernet_mac']}
    return {'vmid': key(cfg), 'node': cfg['site']['node']}


def state_path(work, value):
    return Path(work) / ('physical-state.json' if 'host_id' in value else 'terraform.tfstate')


def same_owner(previous, current):
    if physical(previous) != physical(current):
        return False
    return (member(previous) == member(current) and
            target(previous)['hostname'] == target(current)['hostname'] and
            (physical(current) or previous['site'] == current['site']))
