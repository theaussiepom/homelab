"""Protected Ansible's client for the fixed, already installed UPS capability."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

import bootstrap_ssh
import host_ups
import ups_access
from bootstrap import ROOT
import authored_config


def identity():
    result=hashlib.sha256()
    for name in sorted(ups_access.FILES):
        raw=(ROOT/'proxmox/bootstrap'/name).read_bytes()
        result.update(('applications/'+name).encode());result.update(hashlib.sha256(raw).digest())
    return result.hexdigest()


def transport(value,key,known):
    """Validate the exact key and trust files before constructing any SSH call."""
    options={'host_key_checking':True,'ssh_executable':'/usr/bin/ssh','ssh_extra_args':'',
        'sftp_extra_args':'','scp_extra_args':'','ssh_common_args':'','private_key_file':str(key),
        'inline_key_absent':True,'password_absent':True,
        'ssh_args':'-F /dev/null -o StrictHostKeyChecking=yes -o ControlMaster=no -o BatchMode=yes '
        '-o IdentitiesOnly=yes -o GlobalKnownHostsFile=/dev/null -o VerifyHostKeyDNS=no '
        '-o UpdateHostKeys=no -o UserKnownHostsFile='+str(known)}
    bootstrap_ssh.trust({'address':value['host_address'],'hostname':value['node']},options)
    return ['/usr/bin/ssh',*shlex.split(options['ssh_args']),'-T','-i',str(key),
        '-o','ClearAllForwardings=yes','-o','ConnectTimeout=10','-o','ConnectionAttempts=1',
        '-o','ServerAliveInterval=10','-o','ServerAliveCountMax=2','root@'+value['host_address']]


def call(argv,action,payload,run):
    result=run([*argv,action],input=(json.dumps(payload)+'\n').encode(),capture_output=True,
        timeout=180,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    host_ups.require(result.returncode==0 and len(result.stdout)<=65536,
                     'UPS configuration contact failed; preserve the attempt without retry')
    return json.loads(result.stdout)


def deploy(value,password,key,known,run=subprocess.run):
    host_ups.validate(value);host_ups.render(value,password)
    argv=transport(value,key,known)
    version=call(argv,'version',{},run)
    host_ups.require(version=={'schema':'homelab-ups-capability-v1','source_hash':identity(),'changed':False},
                     'Install the selected public UPS helper through operator bootstrap first')
    request={'configuration':value,'password':password}
    selected=call(argv,'plan',request,run)
    host_ups.closed(selected,('plan_sha256','changed'))
    host_ups.require(type(selected['changed']) is bool and type(selected['plan_sha256']) is str
                     and re.fullmatch('[0-9a-f]{64}',selected['plan_sha256']))
    # One apply, including unchanged-state health verification. Never replay an
    # uncertain response: the host keeps its attempt and configuration preimages.
    result=call(argv,'apply',{**request,'plan_sha256':selected['plan_sha256']},run)
    fields=('plan_sha256','changed','status','monitor_enabled','preimages_preserved') if selected['changed'] else ('plan_sha256','changed','status')
    host_ups.closed(result,fields)
    host_ups.require(result['plan_sha256']==selected['plan_sha256'] and result['changed'] is selected['changed']
        and result['status']==('applied' if selected['changed'] else 'unchanged'))
    if selected['changed']:
        host_ups.require(result['monitor_enabled'] is value['enabled'] and result['preimages_preserved'] is True)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    for name in ('key','known-hosts'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    try:
        value=host_ups.validate(authored_config.read(args.config))
        if args.check:
            print(json.dumps({'status':'valid','schema':host_ups.SCHEMA}));return 0
        host_ups.require(args.key is not None and args.known_hosts is not None)
        password=os.environ.pop('HOMELAB_UPS_PASSWORD')
        print(json.dumps(deploy(value,password,args.key,args.known_hosts)));return 0
    except Exception as error:
        print(json.dumps({'status':'held','error_type':type(error).__name__,'automatic_retry':False}));return 1


if __name__=='__main__':raise SystemExit(main())
