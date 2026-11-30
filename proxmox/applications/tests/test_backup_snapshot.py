"""File-view ownership, raw-database exclusion and exact cleanup boundaries."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_snapshot as subject
from test_backup_capture import operational


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.inventory=operational()
        self.inventory['job']['staging']={'path':'/stage'}
        self.mounts=[{'path':'/','dataset':'pool/subvol-100-disk-0'},
            {'path':'/srv/example','dataset':'pool/subvol-100-disk-1'},
            {'path':'/srv/example/database','dataset':'pool/subvol-100-disk-2'},
            {'path':'/stage','dataset':'pool/subvol-100-disk-3'}]
        self.generation='a'*32

    def test_selects_file_datasets_without_database_or_staging(self):
        selected=subject.select(self.inventory,self.mounts)
        self.assertEqual(selected,self.mounts[:2])
        self.mounts.append({'path':'/recordings','dataset':None})
        self.assertEqual(subject.select(self.inventory,self.mounts),selected)

    def test_shared_database_staging_or_foreign_filesystems_refuse(self):
        for mounts in (self.mounts[:2],self.mounts[:3],self.mounts[:1]+self.mounts[2:]):
            with self.subTest(mounts=mounts),self.assertRaises(ValueError):
                subject.select(self.inventory,mounts)
        for i in (0,1):
            mounts=copy.deepcopy(self.mounts);mounts[i]['dataset']=None
            with self.assertRaises(ValueError):subject.select(self.inventory,mounts)

    def test_mount_aliases_unsafe_paths_unknown_fields_and_multiple_pools_refuse(self):
        for change in (lambda m:m.append(m[0]),lambda m:m[1].update(path='/'),
                       lambda m:m[1].update(dataset=m[0]['dataset']),
                       lambda m:m[1].update(dataset='other/fs'),
                       lambda m:m[1].update(path='/srv/../example'),
                       lambda m:m[0].update(path='/missing-root'),
                       lambda m:m[1].update(extra='unsafe')):
            mounts=copy.deepcopy(self.mounts);change(mounts)
            with self.subTest(change=change),self.assertRaises(ValueError):subject.select(self.inventory,mounts)
        for value in ('pool/fs@snap','-r','pool/../else','pool/fs%range','pool/fs,other','pool/fs\n'):
            with self.subTest(dataset=value),self.assertRaises(ValueError):subject.dataset(value)

    def runner(self, *, exists=False, changed=False, create_error=False, destroy_error=False):
        mounts=self.mounts[:2];names=subject.names(mounts,self.generation)
        calls=[];get_count=0
        def execute(argv):
            nonlocal get_count
            calls.append(argv)
            action=argv[1]
            if action=='list':return names[0]+'\n' if exists else ''
            if action=='snapshot':
                if create_error:raise RuntimeError('create failed')
                return ''
            if action=='get':
                get_count+=1
                return ''.join(name+'\tguid\t'+str(i+(100 if changed and get_count>1 else 0))+'\n'
                    +name+'\t'+subject.PROPERTY+'\t'+self.generation+'\n' for i,name in enumerate(names))
            if action=='destroy':
                if destroy_error:raise RuntimeError('cleanup failed')
                return ''
            raise AssertionError(action)
        return execute,calls,names

    def test_success_releases_only_created_exact_snapshots(self):
        execute,calls,names=self.runner();record=Mock()
        with subject.views(self.mounts[:2],self.generation,execute,record) as views:
            self.assertEqual(views[0]['view'],'/.zfs/snapshot/homelab-backup-'+self.generation)
            self.assertFalse(any(c[1]=='destroy' for c in calls))
        self.assertEqual([c for c in calls if c[1]=='destroy'],
                         [['/usr/sbin/zfs','destroy',name] for name in names])
        self.assertEqual(sum(c[1]=='snapshot' for c in calls),1)
        self.assertNotIn('-r',sum(calls,[]));self.assertNotIn('-R',sum(calls,[]))
        self.assertEqual([c.args[0] for c in record.call_args_list],['requested','created','released','released'])

    def test_capture_failure_cleans_owned_views_without_replaying_capture(self):
        execute,calls,_=self.runner()
        with self.assertRaisesRegex(RuntimeError,'capture failed'):
            with subject.views(self.mounts[:2],self.generation,execute,Mock()):
                raise RuntimeError('capture failed')
        self.assertEqual(sum(c[1]=='destroy' for c in calls),2)

    def test_collision_failed_create_and_changed_guid_never_destroy(self):
        for options in ({'exists':True},{'create_error':True},{'changed':True}):
            execute,calls,_=self.runner(**options)
            with self.subTest(options=options),self.assertRaises((ValueError,RuntimeError)):
                with subject.views(self.mounts[:2],self.generation,execute,Mock()):pass
            self.assertFalse(any(c[1]=='destroy' for c in calls))
            self.assertLessEqual(sum(c[1]=='snapshot' for c in calls),1)

    def test_cleanup_failure_is_not_reported_as_success_or_retried(self):
        execute,calls,_=self.runner(destroy_error=True)
        with self.assertRaisesRegex(RuntimeError,'cleanup failed'):
            with subject.views(self.mounts[:2],self.generation,execute,Mock()):pass
        self.assertEqual(sum(c[1]=='destroy' for c in calls),1)

    def test_unbound_post_create_identity_is_preserved_without_destroy(self):
        for response in ('unparseable', '', 'pool/foreign@generation\tguid\t7\npool/foreign@generation\t'+subject.PROPERTY+'\t'+'b'*32+'\n'):
            execute,calls,_=self.runner()
            def uncertain(argv):
                if argv[1]=='get':
                    calls.append(argv);return response
                return execute(argv)
            with self.subTest(response=response),self.assertRaises(ValueError):
                with subject.views(self.mounts[:2],self.generation,uncertain,Mock()):pass
            self.assertEqual(sum(c[1]=='snapshot' for c in calls),1)
            self.assertFalse(any(c[1]=='destroy' for c in calls))


if __name__=='__main__':unittest.main()
