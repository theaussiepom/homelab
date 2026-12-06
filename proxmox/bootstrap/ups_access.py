"""First installation of the bounded UPS configuration capability and NUT client."""
import argparse
import hashlib
import json
from pathlib import Path

from bootstrap import ROOT
import nfs_access

FILES=('host_ups.py','ups_runtime.py','ups_backup_cleanup.py','ups_configure.py')
HOST='/usr/local/lib/homelab-ups'


def bundle(out):
    source=ROOT/'proxmox/bootstrap';target=out/'host-bundle'/'applications'
    target.mkdir(parents=True,mode=0o700)
    digest=hashlib.sha256()
    for name in sorted(FILES):
        raw=(source/name).read_bytes();(target/name).write_bytes(raw);(target/name).chmod(0o444)
        digest.update(('applications/'+name).encode());digest.update(hashlib.sha256(raw).digest())
    identity=digest.hexdigest();destination=HOST+'/'+identity+'/applications'
    verifier=(ROOT/'proxmox/applications/backup_source.py').read_text().split("if __name__ == '__main__':")[0]
    shared=verifier+'\nsys.dont_write_bytecode = True\n'+f'verify({destination!r}, {identity!r}, owner=0)\n'
    management=shared+'\n'.join([
        'import json',
        'if os.geteuid()!=0 or sys.argv[1:] or os.environ.get("SSH_ORIGINAL_COMMAND") not in ("version","plan","apply"):',
        '    raise SystemExit("Use only the restricted UPS configuration capability")',
        'if os.environ["SSH_ORIGINAL_COMMAND"]=="version":',
        f'    print(json.dumps({{"schema":"homelab-ups-capability-v1","source_hash":{identity!r},"changed":False}}))',
        'else:',f'    sys.path.insert(0,{destination!r})','    import ups_configure',
        '    raise SystemExit(ups_configure.main())',''])
    runtime='#!/usr/bin/python3 -I\n'+shared+'\n'.join([
        f'sys.path.insert(0,{destination!r})','import ups_runtime','raise SystemExit(ups_runtime.main())',''])
    (out/'host-ups-launcher.py').write_text(management)
    (out/'host-ups-runtime').write_text(runtime)
    return {'ups_evidence':'/evidence','ups_source_hash':identity,'ups_source':'/evidence/host-bundle/applications',
        'ups_destination':destination,'ups_files':list(sorted(FILES)),
        'ups_launcher_source':'/evidence/host-ups-launcher.py','ups_runtime_source':'/evidence/host-ups-runtime',
        'ups_verifier':verifier}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('repository','host','runner','node'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--environment',action='append',required=True)
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    try:
        result=nfs_access.setup(args.repository,args.environment,args.host,args.runner,args.out.resolve(),
                                capability='ups',node=args.node)
        print(json.dumps(result));return 0
    except Exception:
        print('UPS bootstrap held; preserve its private attempt without replaying');return 1


if __name__=='__main__':raise SystemExit(main())
