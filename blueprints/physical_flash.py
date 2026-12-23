"""Mac onboarding operator: verified media plus embedded standard cloud-init.

Preparation never accesses a block device. Writing is a distinct explicit
operation against one freshly qualified external whole disk. There is no SSH,
GitHub, radio, application or production deployment action in this module.
"""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import physical_onboarding as onboarding
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'proxmox/applications'))
from private_io import (encoded, private_directory, private_writer, read_json,
                        regular, require, sha, write_new)

IMAGER = Path('/Applications/Raspberry Pi Imager.app/Contents/MacOS/rpi-imager')
SCHEMA = 'homelab-physical-flash-bundle-v1'
CHUNK = 1024 * 1024


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                        serialization.PublicFormat.OpenSSH).decode()


def private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption())


def access_key(path):
    """Create once or verify the selected fleet key; never replace or rotate it."""
    path = Path(path).absolute()
    private_directory(path.parent)
    if not path.exists() and not path.is_symlink():
        key = Ed25519PrivateKey.generate()
        write_new(path, private(key))
    else:
        key = serialization.load_ssh_private_key(regular(path, private=True), password=None)
        require(isinstance(key, Ed25519PrivateKey), 'Use the selected Ed25519 fleet access key')
    value = public(key)
    pubpath = path.with_name(path.name + '.pub')
    if pubpath.exists() or pubpath.is_symlink():
        require(regular(pubpath).decode().strip() == value, 'Preserve the matching fleet public key')
    else:
        write_new(pubpath, (value + '\n').encode())
    return value


def fetch(url, maximum, *, opener=urllib.request.urlopen):
    """Only public Raspberry Pi metadata; TLS and final origin stay qualified."""
    require(url.startswith('https://downloads.raspberrypi.com/') and '..' not in url,
            'Use the official Raspberry Pi download origin')
    with opener(url, timeout=60) as response:
        require(response.geturl() == url, 'Preserve the exact selected download URL')
        raw = response.read(maximum + 1)
    require(len(raw) <= maximum, 'Bound public OS metadata')
    return raw


def latest_image(*, opener=urllib.request.urlopen):
    catalogue = json.loads(fetch(onboarding.OS_CATALOGUE, 4 * CHUNK, opener=opener))
    row = onboarding.catalogue_entry(catalogue)
    checksum = fetch(row['url'] + '.sha256', 4096, opener=opener).decode('ascii')
    return onboarding.select_image(catalogue, checksum)


def materialize_image(selected, directory, *, opener=urllib.request.urlopen):
    """Verify compressed AND extracted bytes before any disk write is possible."""
    selected = onboarding.image(selected)
    archive, image = directory / 'os.img.xz', directory / 'os.img'
    compressed, total = hashlib.sha256(), 0
    with opener(selected['url'], timeout=60) as response, private_writer(archive, exclusive=True) as output:
        require(response.geturl() == selected['url'], 'Preserve the selected OS download URL')
        for chunk in iter(lambda: response.read(CHUNK), b''):
            total += len(chunk)
            require(total <= selected['size'], 'OS download exceeds the selected size')
            compressed.update(chunk)
            output.write(chunk)
    require(total == selected['size'] and compressed.hexdigest() == selected['sha256'],
            'Compressed OS image does not match its official checksum')
    extracted, total = hashlib.sha256(), 0
    with lzma.open(archive, 'rb') as source, private_writer(image, exclusive=True) as output:
        for chunk in iter(lambda: source.read(CHUNK), b''):
            total += len(chunk)
            require(total <= selected['extract_size'], 'OS extraction exceeds the selected size')
            extracted.update(chunk)
            output.write(chunk)
    require(total == selected['extract_size'] and extracted.hexdigest() == selected['extract_sha256'],
            'Extracted OS image does not match the official catalogue')
    return image


def prepare(settings, directory, fleet_key, *, opener=urllib.request.urlopen):
    """One fresh bundle; failed preparations stay separate and cannot be flashed."""
    settings = onboarding.configuration(settings)
    selected = latest_image(opener=opener)
    directory = Path(directory).absolute()
    private_directory(directory, create=True)
    access = access_key(fleet_key)
    host = Ed25519PrivateKey.generate()
    host_public = public(host)
    require(host_public != access, 'Keep per-host identity separate from fleet access')
    files = onboarding.render(settings, access, private(host).decode(), host_public,
                              selected_image=selected)
    for name, value in files.items():
        write_new(directory / name, value.encode())
    import yaml
    marker = json.loads(yaml.safe_load(files['user-data'])['write_files'][0]['content'])
    write_new(directory / 'bootstrap.json', encoded(marker))
    # Trust is pinned while creating the seed, never learned from first SSH.
    known_hosts = settings['management']['address'].split('/')[0] + ' ' + host_public + '\n'
    write_new(directory / 'known_hosts', known_hosts.encode())
    materialize_image(selected, directory, opener=opener)
    manifest = {'schema': SCHEMA, 'configuration': settings, 'image': selected,
        'access_public_key': access, 'host_public_key': host_public,
        'files': {name: sha(directory / name) for name in (*files, 'bootstrap.json', 'known_hosts', 'os.img', 'os.img.xz')}}
    write_new(directory / 'manifest.json', encoded(manifest))
    return manifest


def disk_identity(info, device, minimum):
    """Diskutil metadata, never a guessed partition, internal disk or APFS store."""
    require(isinstance(device, str) and re.fullmatch(r'/dev/disk[1-9][0-9]*', device),
            'Select one external whole disk explicitly')
    require(isinstance(info, dict) and info.get('DeviceNode') == device
            and info.get('Whole') is True and info.get('Internal') is False
            and info.get('Writable') is True and info.get('VirtualOrPhysical') == 'Physical'
            and info.get('BusProtocol') == 'USB' and type(info.get('TotalSize')) is int
            and minimum <= info['TotalSize'] <= 16 * 1024**4,
            'Require a writable external USB whole disk with sufficient capacity')
    require(not info.get('APFSContainerReference') and not info.get('APFSPhysicalStores'),
            'Do not write an APFS container or physical store')
    require(info.get('DeviceIdentifier') == device.removeprefix('/dev/')
            and isinstance(info.get('MediaName'), str) and 0 < len(info['MediaName']) <= 256,
            'Require complete external disk identity metadata')
    return {key: info[key] for key in ('DeviceNode', 'DeviceIdentifier', 'MediaName',
                                      'TotalSize', 'BusProtocol')}


def seed_bytes(directory, manifest):
    """Hashes are custody, not an authorization to inject a different script."""
    import yaml
    user = yaml.safe_load(regular(directory/'user-data', private=True))
    require(isinstance(user, dict) and isinstance(user.get('ssh_keys'), dict)
            and isinstance(user['ssh_keys'].get('ed25519_private'), str), 'Require the supported cloud-init seed')
    expected = onboarding.render(manifest['configuration'], manifest['access_public_key'],
        user['ssh_keys']['ed25519_private'], manifest['host_public_key'], selected_image=manifest['image'])
    require(all(regular(directory/name, private=True) == value.encode() for name, value in expected.items()),
            'Use only the reviewed first-boot configuration')
    marker = json.loads(user['write_files'][0]['content'])
    require(read_json(directory/'bootstrap.json', private=True) == marker
            and regular(directory/'known_hosts', private=True).decode() ==
            manifest['configuration']['management']['address'].split('/')[0] + ' ' + manifest['host_public_key'] + '\n',
            'Keep bootstrap and SSH trust bound to the seed')


def external_tree(value, device):
    """Refuse an external system/APFS disk even when its whole-disk info omits it."""
    require(isinstance(value, dict) and isinstance(value.get('AllDisksAndPartitions'), list),
            'Require the selected complete disk hierarchy')
    roots = value['AllDisksAndPartitions']
    require(len(roots) == 1 and roots[0].get('DeviceIdentifier') == device.removeprefix('/dev/'),
            'Inspect exactly the selected whole disk')
    pending, seen = roots[:], 0
    while pending:
        row = pending.pop()
        seen += 1
        require(isinstance(row, dict) and seen <= 128, 'Bound the disk hierarchy')
        require('APFS' not in str(row.get('Content', '')).upper()
                and not row.get('APFSVolumes') and not row.get('APFSPhysicalStores')
                and row.get('MountPoint') not in ('/', '/System/Volumes/Data', '/System/Volumes/Preboot'),
                'Do not erase an APFS or mounted system disk')
        partitions = row.get('Partitions', [])
        require(isinstance(partitions, list), 'Use the diskutil partition hierarchy')
        pending.extend(partitions)
    return value


def write_bundle(directory, device, confirmation, *, runner=subprocess.run, imager=IMAGER):
    """The sole media mutation: one verified Imager call, no automatic retry."""
    require(sys.platform == 'darwin', 'The MVP flash operator supports macOS')
    directory = Path(directory).absolute()
    private_directory(directory)
    manifest = read_json(directory / 'manifest.json', private=True)
    require(set(manifest) == {'schema', 'configuration', 'image', 'access_public_key',
                              'host_public_key', 'files'} and manifest['schema'] == SCHEMA,
            'Use a completed onboarding bundle')
    onboarding.configuration(manifest['configuration'])
    selected = onboarding.image(manifest['image'])
    require(set(manifest['files']) == {'user-data', 'network-config', 'bootstrap.json', 'known_hosts', 'os.img', 'os.img.xz'}
            and all(sha(directory / name) == digest for name, digest in manifest['files'].items())
            and manifest['files']['os.img'] == selected['extract_sha256']
            and manifest['files']['os.img.xz'] == selected['sha256'], 'Preserve every prepared byte')
    seed_bytes(directory, manifest)
    require(confirmation == device, 'Confirm the exact disk that will be erased')
    require(imager.is_file() and not imager.is_symlink(), 'Use the installed Raspberry Pi Imager')
    def current():
        result = runner(['/usr/sbin/diskutil', 'info', '-plist', device], check=True,
                        capture_output=True, timeout=15)
        identity = disk_identity(plistlib.loads(result.stdout), device, selected['extract_size'])
        tree = runner(['/usr/sbin/diskutil', 'list', '-plist', device], check=True,
                      capture_output=True, timeout=15)
        identity['partitions'] = external_tree(plistlib.loads(tree.stdout), device)
        return identity
    admitted = current()
    # Claim before mutation: a failed/unknown write always requires a new bundle.
    write_new(directory / 'write-started.json', encoded({'disk': admitted,
        'manifest_sha256': sha(directory / 'manifest.json')}))
    require(current() == admitted, 'External disk identity changed before writing')
    result = runner([str(imager), '--cli', '--sha256', selected['extract_sha256'],
        '--cloudinit-userdata', str(directory / 'user-data'),
        '--cloudinit-networkconfig', str(directory / 'network-config'),
        str(directory / 'os.img'), device], check=False)
    receipt = {'exit_code': result.returncode, 'disk': admitted,
               'readback_verification_enabled': True, 'boot_verified': False}
    write_new(directory / 'write-result.json', encoded(receipt))
    require(result.returncode == 0, 'Imager did not complete; preserve this write attempt')
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    prepare_args = modes.add_parser('prepare')
    prepare_args.add_argument('--settings', type=Path, required=True)
    prepare_args.add_argument('--bundle', type=Path, required=True)
    prepare_args.add_argument('--fleet-key', type=Path, required=True)
    write_args = modes.add_parser('write')
    write_args.add_argument('--bundle', type=Path, required=True)
    write_args.add_argument('--device', required=True)
    write_args.add_argument('--confirm-erase-device', required=True)
    args = parser.parse_args(argv)
    if args.mode == 'prepare':
        value = prepare(read_json(args.settings), args.bundle, args.fleet_key)
        print(json.dumps({'status': 'prepared', 'target': value['configuration']['target'],
                          'image_release': value['image']['release_date'], 'media_written': False}))
    else:
        print(json.dumps(write_bundle(args.bundle, args.device, args.confirm_erase_device)))


if __name__ == '__main__':
    main()
