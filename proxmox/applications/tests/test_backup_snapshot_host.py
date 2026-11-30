"""Host file-view transport validation without contacting a host or mounting data."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_snapshot_host as subject


class HostViewTests(unittest.TestCase):
    def test_request_cannot_supply_commands_paths_datasets_or_old_operations(self):
        good={'schema':subject.SCHEMA,'vmid':123,'generation':'a'*32,'inventory_sha256':'b'*64}
        self.assertEqual(subject.request(good),good)
        for fields in ({'vmid':True},{'vmid':99},{'schema':'foreign'},
                       {'generation':'../old'},{'inventory_sha256':'wrong'},
                       {'command':'shell'},{'dataset':'pool/foreign'}):
            with self.subTest(fields=fields),self.assertRaises(ValueError):subject.request({**good,**fields})

    def test_mounts_are_bound_to_actual_current_guest_subvolumes(self):
        cfg={'rootfs':'local-zfs:subvol-123-disk-0,size=8G',
             'mp0':'local-zfs:subvol-123-disk-1,mp=/srv/data',
             'mp1':'/mnt/recordings,mp=/recordings,backup=0','hostname':'example'}
        calls=[]
        def execute(argv):
            calls.append(argv)
            if argv[0]=='/usr/sbin/pvesm':return '/rpool/data/'+argv[-1].split(':')[1]+'\n'
            host=argv[argv.index('--target')+1]
            return json.dumps({'filesystems':[{'target':host,'source':host.lstrip('/'),
                'fstype':'zfs','fsroot':'/'}]})
        self.assertEqual(subject.mounts(cfg,123,execute),[
            {'path':'/','dataset':'rpool/data/subvol-123-disk-0'},
            {'path':'/srv/data','dataset':'rpool/data/subvol-123-disk-1'},
            {'path':'/recordings','dataset':None}])
        self.assertEqual(len(calls),4)
        for raw in ('local-zfs:subvol-999-disk-0,size=8G','local-zfs:../foreign',
                    'local-zfs:subvol-123-disk-0,mp=/a,mp=/b',123):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                subject.mounts({'rootfs':raw},123,execute)
        with self.assertRaises(ValueError):subject.mounts({'mp0':'/mnt/foo'},123,execute)

    def test_unexpected_mount_alias_or_non_zfs_is_never_presented_as_zfs(self):
        cfg={'rootfs':'local-zfs:subvol-123-disk-0,size=8G'}
        def execute(argv):
            return '/rootfs' if argv[0]=='/usr/sbin/pvesm' else json.dumps({'filesystems':[
                {'target':'/rootfs','source':'/dev/test','fstype':'ext4','fsroot':'/'}]})
        self.assertEqual(subject.mounts(cfg,123,execute),[{'path':'/','dataset':None}])
        for fs in ([],[{'target':'/foreign','fsroot':'/'}],[{'target':'/rootfs','fsroot':'/nested'}]):
            with self.subTest(fs=fs),self.assertRaises(ValueError):
                subject.mounts(cfg,123,Mock(side_effect=['/rootfs',json.dumps({'filesystems':fs})]))

    def test_coverage_reads_only_owned_regular_inventory_and_refuses_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);parent=root/'etc/homelab-backup';parent.mkdir(parents=True,mode=0o700)
            selected=parent/'coverage.json';selected.write_text('{"example":true}');selected.chmod(0o600)
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try:
                self.assertEqual(subject.read_coverage(fd,os.getuid()),{'example':True})
                with self.assertRaises(ValueError):subject.read_coverage(fd,os.getuid()+1)
                selected.chmod(0o644)
                with self.assertRaises(ValueError):subject.read_coverage(fd,os.getuid())
                selected.chmod(0o600);other=parent/'other';os.link(selected,other)
                with self.assertRaises(ValueError):subject.read_coverage(fd,os.getuid())
                other.unlink();selected.unlink();selected.symlink_to('/etc/passwd')
                with self.assertRaises(OSError):subject.read_coverage(fd,os.getuid())
                for path in ('','../etc','/etc','etc//other','etc/./other'):
                    with self.subTest(path=path),self.assertRaises(ValueError):subject.directory(fd,path)
            finally:os.close(fd)

    def test_host_command_never_uses_a_shell_and_refuses_failed_or_oversized_output(self):
        self.assertEqual(subject.command([sys.executable,'-c','print("literal $HOME")']),'literal $HOME\n')
        for program in ('raise SystemExit(1)', 'print("x"*1100000)', 'import time;time.sleep(1)'):
            with self.subTest(program=program),self.assertRaises(ValueError):
                subject.command([sys.executable,'-c',program],timeout=.1)

    def test_split_device_maps_are_allowed_but_host_root_and_overlaps_refuse(self):
        self.assertEqual(subject.root_uid('0 100000 65536\n'),100000)
        self.assertEqual(subject.root_uid('0 100000 20\n20 20 1\n21 100021 65515\n'),100000)
        for raw in ('', '0 0 65536', '0 100000 0', '1 100000 65535', '0 100000 20\n0 200000 10',
                    '0 100000 20\n10 200000 30', '0 100000 20\n20 100010 20',
                    '0 4294967295 10', '0 100000 -1', '0 100000 20 unknown'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):subject.root_uid(raw)


if __name__=='__main__':unittest.main()
