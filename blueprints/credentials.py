"""Bind existing GitHub Secrets to the selected private runner paths.

No key generation or rotation. Files that already exist must match exactly.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "proxmox/applications"))
import private_io as files
import component_guest
import component_target as target


def physical_inputs(cfg, environment):
    """Bind the flasher's public receipt through the protected host environment."""
    import physical_onboarding as onboarding
    from component_ssh import identity
    raw = environment.get('PHYSICAL_BOOTSTRAP_JSON', '')
    files.require(isinstance(raw, str) and 0 < len(raw.encode()) <= 16384,
                  'Supply the bounded public physical bootstrap receipt')
    marker = json.loads(raw)
    files.require(isinstance(marker, dict) and set(marker) == {'schema', 'configuration',
        'configuration_sha256', 'os_image', 'access_public_key', 'host_public_key'}
        and marker['schema'] == 'homelab-physical-bootstrap-v1', 'Use the closed public bootstrap receipt')
    selected = onboarding.configuration(marker['configuration'])
    onboarding.image(marker['os_image'])
    identity(marker['access_public_key']); identity(marker['host_public_key'])
    host = cfg['host']
    nic = next(row for row in host['interfaces'] if 'gateway' in row)
    files.require(marker['configuration_sha256'] == onboarding.digest(selected)
        and selected['target'] == host['host_id'] and selected['hostname'] == host['hostname']
        and selected['ethernet_mac'] == host['ethernet_mac'] and selected['user'] == host['ssh_user']
        and selected['board'] == host['platform']['board']
        and selected['architecture'] == host['platform']['architecture']
        and selected['management'] == {'parent': 'eth0', 'interface': nic['name'], 'vlan': nic['vlan'],
            'address': nic['ipv4'], 'gateway': nic['gateway'], 'dns': host['dns_servers']},
        'Bind the exact physical bootstrap and management identity')
    public = ' '.join(marker['access_public_key'].split()[:2])
    host_key = ' '.join(marker['host_public_key'].split()[:2])
    files.require(public != host_key, 'Keep the fleet access and unique host keys separate')
    return [public], [(Path(cfg['paths']['bootstrap_receipt']), json.dumps(marker, sort_keys=True)),
                     (Path(cfg['paths']['known_hosts']), cfg['app']['address']+' '+host_key)]


def public_key(key, parent):
    files.require(key.startswith("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        and key.endswith("\n-----END OPENSSH PRIVATE KEY-----") and "\r" not in key and len(key) <= 8192,
        'Supply a bounded unencrypted OpenSSH key')
    with tempfile.TemporaryDirectory(prefix='homelab-key-check-', dir=parent) as directory:
        path = Path(directory)/'key'
        files.write_new(path,(key+'\n').encode())
        result = subprocess.run(['ssh-keygen','-y','-P','','-f',str(path)],capture_output=True,text=True,timeout=10)
        public = ' '.join(result.stdout.split()[:2])
        files.require(result.returncode == 0 and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+',public),
                      'Require the retained Ed25519 key identity')
        return public


def bind(packet, environment=os.environ):
    files.require(
        environment.get("GITHUB_REF") == "refs/heads/main"
        and environment.get("GITHUB_EVENT_NAME") == "push",
        "Only reviewed main pushes bind deployment Secrets",
    )
    value = json.loads(files.regular(packet))
    cfg, _ = component_guest.packet(value, Path('/var/lib/homelab-inputs/ordinary'))
    token = environment.get("PROXMOX_APP_TOKEN", "").strip()
    key = environment.get("APPLICATION_SSH_KEY", "").rstrip("\n")
    selected = []
    if target.physical(cfg):
        files.require(not token, 'Do not supply a PVE token to a physical host')
        public_keys, selected = physical_inputs(cfg, environment)
    else:
        files.require(re.fullmatch(r"[A-Za-z0-9@!._-]+=[A-Za-z0-9-]+", token) and len(token) <= 512,
                      'Supply the existing PVE application token')
        public_keys = cfg['ssh_public_keys']
    files.require(
        isinstance(public_keys, list)
        and public_keys
        and all(
            isinstance(public, str)
            and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", public)
            for public in public_keys
        ),
        "Supply the approved deployment public keys",
    )
    files.require(public_key(key, packet.parent) in public_keys,
                  "The retained private key must match an approved guest public key")
    if not target.physical(cfg):
        selected.append((Path(cfg['paths']['api_token']), token))
    selected.append((Path(cfg['paths']['private_key']), key))
    if 'recording_mount' in target.target(cfg) and environment.get('PHASE') == 'infrastructure':
        nfs_key = environment.get('PROXMOX_NFS_SSH_KEY', '').rstrip('\n')
        files.require(public_key(nfs_key, packet.parent) not in public_keys,
                      'Use the separate restricted NFS key, never the application key')
        selected.append((Path(cfg['paths']['host_nfs_key']), nfs_key))
    files.require(
        len({path for path, _ in selected}) == len(selected),
        "Use distinct credential paths",
    )
    missing = []
    for path, expected in selected:
        if target.physical(cfg):
            pending, parent = [], path.parent
            while not parent.exists() and not parent.is_symlink():
                pending.append(parent)
                files.require(len(pending) <= 16, 'Bound physical credential directories')
                parent = parent.parent
            files.private_directory(parent)
            for directory in reversed(pending):
                try:
                    files.private_directory(directory, create=True)
                except FileExistsError:
                    files.private_directory(directory)
        else:
            files.private_directory(path.parent)
        if path.exists() or path.is_symlink():
            files.require(
                files.regular(path, private=True).decode().rstrip("\n") == expected,
                "Existing credential differs; never rotate implicitly",
            )
        else:
            missing.append((path, expected))
    for path, expected in missing:
        files.write_new(path, (expected + "\n").encode())
    return {"credentials_bound": True, "files_created": len(missing)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(bind(args.packet)))
    except Exception:
        raise SystemExit(
            "Credential binding held; review existing Secrets and private paths."
        ) from None
