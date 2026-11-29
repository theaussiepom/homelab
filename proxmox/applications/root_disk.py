"""Grow the exact owned ZFS root volume before provider reconciliation."""

import re
from urllib.parse import quote

from backup_staging import backend_guest, resize_task, storage
from plan_policy import refresh_values
from private_io import encoded, private_directory, require, write_new


def grow(cfg, work, operation, old_size, target_size, api_get, resize):
    guest = cfg['guest']
    node, vmid, datastore = cfg['site']['node'], guest['vmid'], guest['storage_id']
    attrs = backend_guest(work)
    disks = attrs.get('disk')
    require(attrs.get('vm_id') == vmid and attrs.get('node_name') == node
            and isinstance(disks, list) and len(disks) == 1 and isinstance(disks[0], dict),
            'Bind exactly one root disk in the owned guest backend')
    disk = disks[0]
    volume = disk.get('path_in_datastore')
    require(disk.get('datastore_id') == datastore and type(disk.get('size')) is int
            and disk['size'] == old_size and target_size > old_size and isinstance(volume, str)
            and re.fullmatch(re.escape(datastore) + rf':subvol-{vmid}-[A-Za-z0-9_-]+', volume),
            'Grow only the owned root subvolume on the declared datastore')
    storage(api_get('/storage?type=zfspool'), datastore)
    config_path = f'/nodes/{quote(node, safe="")}/lxc/{vmid}/config?current=1'
    before = api_get(config_path)
    require(isinstance(before, dict) and isinstance(before.get('rootfs'), str)
            and isinstance(before.get('digest'), str) and re.fullmatch(r'[0-9a-f]{40}', before['digest'])
            and before.get('protection') in (1, True) and not before.get('lock'),
            'Read the unlocked protected native guest configuration and digest')
    source, *options = before['rootfs'].split(',')
    size = f'size={old_size}G'
    require(source == volume and [part for part in options if part.startswith('size=')] == [size]
            and volume not in [value.split(',')[0] for key, value in before.items()
                               if re.fullmatch(r'mp[0-9]+', key) and isinstance(value, str)],
            'Preserve root volume identity and current capacity')
    request = {'disk': 'rootfs', 'size': f'{target_size}G', 'digest': before['digest']}
    evidence = operation / 'root-growth'
    private_directory(evidence, create=True)
    write_new(evidence/'request.json', encoded({'volume': volume, 'previous_size': old_size, 'request': request}))
    resize_task(node, vmid, evidence, api_get, resize, request, label='Root disk')
    after = api_get(config_path)
    expected_root = ','.join([source, *(f'size={target_size}G' if part == size else part for part in options)])
    require(isinstance(after, dict) and after == dict(before, rootfs=expected_root, digest=after.get('digest')),
            'Verify that only the native root size changed')
    return tuple(refresh_values({'disk': rows})['disk'] for rows in (disks, [dict(disk, size=target_size)]))
