"""Host lease custody and identity failures with fake PVE and real private records."""
from contextlib import ExitStack, contextmanager
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_snapshot_host as subject


class HostProtocolTests(unittest.TestCase):
    def test_owning_namespace_restored_after_readonly_check_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=os.open(temporary,os.O_RDONLY|os.O_DIRECTORY)
            try:
                actual_open=os.open
                def opened(path,*args,**kwargs):
                    if path=='/proc/self/ns/mnt':return os.dup(root)
                    return actual_open(path,*args,**kwargs)
                for readonly in (True,False):
                    with patch.object(subject.os,'open',side_effect=opened), \
                         patch.object(subject.os,'setns',create=True) as switch, \
                         patch.object(subject,'directory',side_effect=lambda *a:os.dup(root)), \
                         patch.object(subject.os,'fstatvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY if readonly else 0)):
                        if readonly:subject.prepare_views(root,77,[{'view':'/.zfs/snapshot/owned'}])
                        else:
                            with self.assertRaisesRegex(ValueError,'read-only'):
                                subject.prepare_views(root,77,[{'view':'/.zfs/snapshot/owned'}])
                        self.assertEqual(switch.call_args_list[0].args,(77,0))
                        self.assertEqual(switch.call_count,2)
                        with self.assertRaises(OSError):os.fstat(switch.call_args_list[-1].args[0])
            finally:os.close(root)

    def test_serve_releases_on_success_bad_release_and_disconnect_but_never_replays(self):
        generation='a'*32
        request={'schema':subject.SCHEMA,'vmid':123,'generation':generation,'inventory_sha256':'b'*64}
        for failure in (None,{'action':'different'},ValueError('peer disconnected')):
            with tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);root.chmod(0o700);events=[]
                @contextmanager
                def views(*args):
                    events.append('created')
                    try:yield [{'path':'/','view':'/.zfs/snapshot/owned','dataset':'rpool/data/subvol-123-disk-0','guid':'17'}]
                    finally:events.append('released')
                messages=[request,{'action':'release','generation':generation} if failure is None else failure]
                def receive(*a,**k):
                    value=messages.pop(0)
                    if isinstance(value,Exception):raise value
                    return value
                check=Mock();out=io.BytesIO()
                with patch.object(subject,'ROOT',root),patch.object(subject.os,'geteuid',return_value=0), \
                     patch.object(subject.backup_group,'message',side_effect=receive), \
                     patch.object(subject,'open_guest',return_value=(1,2,{'job':{'limits':{'timeout_seconds':30}}},[],check)), \
                     patch.object(subject.backup_snapshot,'views',side_effect=views),patch.object(subject,'prepare_views'):
                    if failure is None:subject.serve(io.BytesIO(),out)
                    else:
                        with self.assertRaises(ValueError):subject.serve(io.BytesIO(),out)
                    self.assertEqual(events,['created','released']);check.assert_called_once()
                    messages.append(request)
                    with self.assertRaises(FileExistsError):subject.serve(io.BytesIO(),io.BytesIO())
                receipts=sorted((root/'123'/generation).glob('*.json'))
                self.assertEqual(len(receipts),2)
                terminal=json.loads(receipts[-1].read_text())
                self.assertEqual(terminal['status'],'released' if failure is None else 'failed')
                if failure is not None:self.assertFalse(terminal['automatic_retry'])

    def test_guest_enrollment_and_running_mount_identity_are_rechecked(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);proc=directory/'proc/1234';(proc/'ns').mkdir(parents=True)
            (proc/'ns/mnt').touch();(proc/'root').mkdir();(proc/'uid_map').write_text('0 100000 65536\n')
            config={'unprivileged':1,'protection':1,'hostname':'fixture','rootfs':'local-zfs:subvol-123-disk-0'}
            inventory={'schema':'homelab-pbs-coverage-v1','owner':{'node':'fixture-node','vmid':123,'hostname':'fixture'},
                       'job':{'capture':{'file_views':'zfs'}}}
            value={'vmid':123,'inventory_sha256':subject.backup_group.inventory_digest(inventory)}
            switched=False
            def execute(argv):
                if argv[0]=='/usr/bin/lxc-info':return '9999\n' if switched else '1234\n'
                return json.dumps(config)
            actual_path=Path
            with patch.object(subject,'Path',side_effect=lambda p: directory/'proc' if p=='/proc' else actual_path(p)), \
                 patch.object(subject.socket,'gethostname',return_value='fixture-node'), \
                 patch.object(subject,'read_coverage',return_value=inventory), \
                 patch.object(subject.backup_policy,'validate'), \
                 patch.object(subject,'mounts',return_value=[]), \
                 patch.object(subject.backup_snapshot,'select',return_value=[]):
                with ExitStack() as opened:
                    root,namespace,_,_,unchanged=subject.open_guest(value,opened,execute)
                    unchanged();switched=True
                    with self.assertRaisesRegex(ValueError,'identity or mounts changed'):unchanged()
                with self.assertRaises(OSError):os.fstat(root)
                with self.assertRaises(OSError):os.fstat(namespace)
                switched=False;config['protection']=0
                with ExitStack() as opened,self.assertRaisesRegex(ValueError,'protected running'):
                    subject.open_guest(value,opened,execute)


if __name__=='__main__':unittest.main()
