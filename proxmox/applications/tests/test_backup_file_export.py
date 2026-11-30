"""Private-copy exports preserve input custody and settle only owned helpers."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_file_export as subject
from private_io import encoded,write_new
from test_backup_capture import operational


class FileExportTests(unittest.TestCase):
    def setUp(self):
        mask=os.umask(0o077);self.addCleanup(os.umask,mask)
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve();self.operation=self.root/'operation';self.operation.mkdir(mode=0o700)
        self.generation='a'*32;self.calls=[]

    def test_private_copy_and_recursive_budget_never_follow_links(self):
        source=self.root/'source';source.mkdir(mode=0o700)
        (source/'binary').write_bytes(b'\x00\xffabc')
        target=self.root/'target'
        self.assertEqual(subject.copy_tree(source,target,{'max_files':2,'max_bytes':5},time.monotonic()+5),5)
        self.assertEqual((target/'binary').read_bytes(),b'\x00\xffabc')
        self.assertEqual((target/'binary').stat().st_mode & 0o777,0o600)
        for limit in ({'max_files':1,'max_bytes':5},{'max_files':2,'max_bytes':4}):
            destination=self.root/str(limit['max_files'])
            with self.subTest(limit=limit),self.assertRaises(ValueError):
                subject.copy_tree(source,destination,limit,time.monotonic()+5)
        (source/'outside').symlink_to(self.root/'target/binary')
        with self.assertRaises(ValueError):
            subject.copy_tree(source,self.root/'linked',{'max_files':4,'max_bytes':100},time.monotonic()+5)
        with self.assertRaises(ValueError):
            subject.copy_file(source/'binary',self.root/'late',5,time.monotonic()-1)
        self.assertEqual((source/'binary').read_bytes(),b'\x00\xffabc')

    def engine(self, *, image='sha256:'+'b'*64, foreign=False, remaining=True):
        def execute(argv,output=None,cleanup=False):
            self.calls.append((argv,cleanup))
            if output is None:return
            if output.name=='container-id':data=('c'*64+'\n').encode()
            elif output.name=='image.json':data=encoded({'id':'c'*64,'image':image,
                'reference':'example/image@sha256:'+'b'*64,'running':True,
                'project':'foreign' if foreign else 'owned','service':'app'})
            elif output.name=='container-remaining':data=(('c'*64+'\n') if remaining else '').encode()
            elif output.name=='container-cleanup.json':data=encoded({'id':'c'*64,'image':image,
                'name':'/homelab-backup-copy-'+self.generation+'-0',
                'owner':'foreign' if foreign else self.generation})
            else:raise AssertionError(argv)
            write_new(output,data)
        return SimpleNamespace(run=execute)

    def test_only_running_owned_image_is_selected(self):
        producer={'type':'compose','project':'owned','services':['app'],'file':'/opt/homelab-app/compose.yml'}
        self.assertEqual(subject.image(producer,self.operation,self.engine()),'sha256:'+'b'*64)
        for field in ('image','foreign'):
            target=self.root/field;target.mkdir(mode=0o700)
            with self.subTest(field=field),self.assertRaises(ValueError):
                subject.image(producer,target,self.engine(**({field:'unbound'} if field=='image' else {field:True})))
        with self.assertRaises(ValueError):subject.image({**producer,'services':['a','b']},self.root,self.engine())

    def test_owned_helper_is_removed_after_client_failure_and_has_only_private_mounts(self):
        target=self.operation/'0';target.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError,'copy failed'):
            with subject.isolated(target,self.generation,'sha256:'+'b'*64,self.engine()) as (argv,image):
                self.assertIn('none',argv);self.assertIn('--read-only',argv)
                mounts=[argv[n+1] for n,word in enumerate(argv) if word=='--mount']
                self.assertEqual(len(mounts),2)
                self.assertIn('src='+str(target)+',dst=/recovery',mounts[0])
                self.assertTrue(mounts[1].endswith(',dst=/source,readonly'))
                write_new(target/'container.cid',('c'*64).encode())
                raise RuntimeError('copy failed')
        self.assertEqual(self.calls[-1],(['docker','container','rm','--force','c'*64],True))

    def test_foreign_helper_never_removed_and_already_settled_helper_needs_no_removal(self):
        target=self.operation/'0';target.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError,'exact disposable'):
            with subject.isolated(target,self.generation,'sha256:'+'b'*64,self.engine(foreign=True)):
                write_new(target/'container.cid',('c'*64).encode())
        self.assertFalse(any(row[0][:3]==['docker','container','rm'] for row in self.calls))
        for name in ('container.cid','container-remaining','container-cleanup.json'):(target/name).unlink()
        self.calls.clear()
        with subject.isolated(target,self.generation,'sha256:'+'b'*64,self.engine(remaining=False)):
            write_new(target/'container.cid',('c'*64).encode())
        self.assertEqual(len(self.calls),1)

    def test_real_sqlite_export_keeps_original_and_removes_only_its_scratch(self):
        source=self.root/'original.db'
        with closing(sqlite3.connect(source)) as db:
            db.execute('CREATE TABLE sample(value)');db.execute('INSERT INTO sample VALUES (?)',('kept',));db.commit()
        original=source.read_bytes();value=operational();value['job']['limits']={'max_bytes':1048576,'max_files':100,'timeout_seconds':30};app=value['applications']['app']
        app['live_capture']={'method':'sqlite','databases':[{'storage':'state','path':'data.db'}]}
        marker=self.operation/'receipt.json';marker.write_text('preserve')
        with patch.object(subject.backup_files,'locate',return_value=source):
            with subject.prepare(value,[],self.operation,self.generation,self.engine()) as result:
                self.assertEqual(result['exports'][0]['integrity_check'],'ok')
                self.assertEqual(result['exclude'],['/srv/example/state/data.db'+s for s in ('','-wal','-shm','-journal')])
                with closing(sqlite3.connect(self.operation/'live-copies/0/export.db')) as restored:
                    self.assertEqual(restored.execute('SELECT * FROM sample').fetchall(),[('kept',)])
        self.assertFalse((self.operation/'live-copies').exists())
        self.assertEqual(marker.read_text(),'preserve');self.assertEqual(source.read_bytes(),original)

    def test_failed_export_still_removes_its_private_copy(self):
        source=self.root/'corrupt.db';source.write_bytes(b'bad SQLite bytes')
        value=operational();value['job']['limits']={'max_bytes':1048576,'max_files':100,'timeout_seconds':30};value['applications']['app']['live_capture']={
            'method':'sqlite','databases':[{'storage':'state','path':'data.db'}]}
        with patch.object(subject.backup_files,'locate',return_value=source),self.assertRaises(ValueError):
            with subject.prepare(value,[],self.operation,self.generation,self.engine()):pass
        self.assertFalse((self.operation/'live-copies').exists());self.assertTrue(source.exists())

    def test_native_copy_helpers_receive_only_private_copies_and_fail_closed(self):
        for method in ('leveldb','sqlcipher'):
            for fail in (False,True):
                with self.subTest(method=method,fail=fail):
                    operation=self.root/(method+str(fail));operation.mkdir(mode=0o700)
                    source=self.root/(method+str(fail)+'-source')
                    if method=='leveldb':
                        source.mkdir();(source/'CURRENT').write_bytes(b'MANIFEST-1\n')
                    else:source.write_bytes(b'encrypted source bytes')
                    key=self.root/(method+str(fail)+'-key');key.write_bytes(b'private key')
                    value=operational();value['job']['limits']={'max_bytes':1048576,'max_files':100,'timeout_seconds':30}
                    value['applications']['app']['live_capture']={'method':method}
                    plan={'method':method,'databases':['/data/store'],'key_file':'/runtime/key'}
                    def execute(argv,**kwargs):
                        self.assertEqual(argv[:2],['docker','run'])
                        target=operation/'live-copies/0'
                        self.assertTrue((target/('source' if method=='leveldb' else 'source.db')).exists())
                        if method=='sqlcipher':self.assertEqual((target/'key').read_bytes(),key.read_bytes())
                        if fail:raise RuntimeError('helper failed before container creation')
                        exported=target/('export' if method=='leveldb' else 'export.db')
                        if method=='leveldb':exported.mkdir()
                        else:exported.write_bytes(b'verified encrypted export')
                        write_new(target/'result.json',encoded({'method':method,'integrity_check':'ok'}))
                    with patch.object(subject.backup_live,'paths',return_value=plan), \
                         patch.object(subject.backup_files,'locate',side_effect=lambda _,p:key if p=='/runtime/key' else source), \
                         patch.object(subject,'image',return_value='sha256:'+'b'*64):
                        def prepare():
                            with subject.prepare(value,[],operation,self.generation,SimpleNamespace(run=execute)) as result:
                                self.assertTrue(result['exports'][0]['disposable_container_settled'])
                                self.assertEqual(result['exports'][0]['path'],'/data/store')
                                self.assertEqual(result['replacements'][0][-1],'export' if method=='leveldb' else 'export.db')
                        if fail:
                            with self.assertRaisesRegex(RuntimeError,'helper failed'):prepare()
                        else:prepare()
                    self.assertFalse((operation/'live-copies').exists())
                    self.assertTrue(source.exists());self.assertEqual(key.read_bytes(),b'private key')


if __name__=='__main__':unittest.main()
