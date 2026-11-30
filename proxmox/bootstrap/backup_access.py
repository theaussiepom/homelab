"""Bootstrap the restricted ZFS file-view identity, never an application capture."""
import argparse
import hashlib
import json
from pathlib import Path

from bootstrap import ROOT
import nfs_access

FILES = ('backup_capture.py', 'backup_group.py', 'backup_live.py', 'backup_mariadb.py', 'backup_policy.py',
         'backup_snapshot.py', 'backup_snapshot_host.py', 'private_io.py')
HOST = '/usr/local/lib/homelab-backup-file-views'


def bundle(out):
    """Freeze only the host helper's public dependency closure and inline verifier.

    This host bundle has its own identity: an unrelated guest framework update
    does not replace privileged host code or require another root bootstrap.
    """
    source = ROOT/'proxmox/applications'
    target = out/'host-bundle'/'applications'
    target.mkdir(parents=True, mode=0o700)
    digest = hashlib.sha256()
    for name in sorted(FILES):
        raw = (source/name).read_bytes()
        (target/name).write_bytes(raw); (target/name).chmod(0o444)
        digest.update(('applications/'+name).encode())
        digest.update(hashlib.sha256(raw).digest())
    identity = digest.hexdigest()
    destination = HOST+'/'+identity+'/applications'
    # The verifier itself is embedded in the root-owned launcher, and runs
    # before importing any candidate code. -I/-B prevent external Python input
    # and cache writes; the fixed closure contains no third-party dependency.
    verifier = (source/'backup_source.py').read_text().split("if __name__ == '__main__':")[0]
    launcher = verifier + '\n' + '\n'.join([
        'import json',
        'sys.dont_write_bytecode = True',
        'if os.geteuid() != 0 or sys.argv[1:] or os.environ.get("SSH_ORIGINAL_COMMAND") not in ("version", "views"):',
        '    raise SystemExit("Use only the restricted backup file-view capability")',
        f'verify({destination!r}, {identity!r}, owner=0)',
        'if os.environ["SSH_ORIGINAL_COMMAND"] == "version":',
        f'    print(json.dumps({{"schema":"homelab-backup-file-view-v1","source_hash":{identity!r},"changed":False}}))',
        'else:',
        f'    sys.path.insert(0, {destination!r})',
        '    import backup_snapshot_host',
        '    backup_snapshot_host.main()',
        '',
    ])
    (out/'host-backup-launcher.py').write_text(launcher)
    return {'backup_evidence':'/evidence', 'backup_source_hash':identity,
            'backup_source':'/evidence/host-bundle/applications',
            'backup_destination':destination,
            'backup_files':list(sorted(FILES)),
            'backup_launcher_source':'/evidence/host-backup-launcher.py',
            'backup_verifier':verifier}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repository', 'host', 'runner'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--environment', action='append', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = nfs_access.setup(args.repository, args.environment, args.host, args.runner,
                                  args.out.resolve(), capability='backup')
        print(json.dumps(result))
        return 0
    except Exception:
        print('Backup capability bootstrap held; inspect its private attempt without replaying')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
