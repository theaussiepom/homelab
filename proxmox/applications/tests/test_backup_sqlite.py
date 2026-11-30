"""Real private-copy SQLite recovery, including captured WAL and failure bounds."""
import os
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_sqlite as subject


class SQLiteCaptureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='sqlite-capture-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.copy = self.root/'captured.db'
        self.output = self.root/'export.db'

    def run_export(self, **options):
        return subject.export_copy(self.root,self.copy,self.output,
            **{'timeout_seconds':30,'max_bytes':1024**2,**options})

    def database(self):
        with closing(sqlite3.connect(self.copy)) as db:
            db.execute('CREATE TABLE values_kept (id INTEGER PRIMARY KEY, data BLOB)')
            db.execute('INSERT INTO values_kept VALUES (1, ?)', (b'\x00\xff\x01',))
            db.commit()

    def test_captured_wal_is_recovered_without_later_live_writes(self):
        live = self.root/'live.db'
        db=sqlite3.connect(live);self.addCleanup(db.close)
        db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA wal_autocheckpoint=0')
        db.execute('CREATE TABLE events (id INTEGER PRIMARY KEY)');db.commit()
        db.execute('INSERT INTO events VALUES (1)');db.commit()
        shutil.copyfile(live,self.copy)
        shutil.copyfile(str(live)+'-wal',str(self.copy)+'-wal')
        # This models the already stable snapshot. Later app writes must not
        # appear in the export and the exporter must never open that app DB.
        db.execute('INSERT INTO events VALUES (2)');db.commit()
        receipt=self.run_export()
        self.assertEqual(receipt['integrity_check'],'ok')
        with closing(sqlite3.connect(self.output)) as restored:
            self.assertEqual(restored.execute('SELECT * FROM events').fetchall(),[(1,)])
        self.assertEqual(db.execute('SELECT * FROM events').fetchall(),[(1,),(2,)])
        self.assertFalse(Path(str(self.output)+'-wal').exists())

    def test_blob_and_schema_survive_and_original_copy_is_preserved(self):
        self.database();before=self.copy.read_bytes();self.run_export()
        self.assertEqual(self.copy.read_bytes(),before)
        with closing(sqlite3.connect(self.output)) as restored:
            self.assertEqual(restored.execute('SELECT data FROM values_kept').fetchone()[0],b'\x00\xff\x01')
        self.assertEqual(self.output.stat().st_mode & 0o777,0o600)

    def test_ciphertext_corruption_and_existing_outputs_refuse(self):
        for content in (b'ciphertext',b'SQLite format 3\x00'+b'broken'*100):
            self.copy.write_bytes(content)
            with self.assertRaises((ValueError,sqlite3.DatabaseError)):self.run_export()
            if self.output.exists():self.output.unlink()
        self.database_reset()
        self.output.write_bytes(b'prior')
        with self.assertRaises(ValueError):self.run_export()
        self.assertEqual(self.output.read_bytes(),b'prior')

    def database_reset(self):
        self.copy.unlink(missing_ok=True);self.database()

    def test_capacity_and_deadline_refuse(self):
        self.database()
        with self.assertRaisesRegex(ValueError,'byte budget'):self.run_export(max_bytes=4096)
        self.output.unlink()
        clock=iter([0,31]).__next__
        with self.assertRaisesRegex(ValueError,'duration budget'):self.run_export(clock=clock)

    def test_foreign_symlink_and_hardlinked_inputs_refuse(self):
        self.database()
        for suffix in ('-wal','-shm','-journal'):
            path=Path(str(self.copy)+suffix);path.symlink_to(self.copy)
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):self.run_export()
            path.unlink()
        linked=self.root/'linked';os.link(self.copy,linked)
        with self.assertRaises(ValueError):self.run_export()
        linked.unlink()
        with self.assertRaises(ValueError):subject.local_file(self.root,self.root.parent/'elsewhere')
        with self.assertRaises(ValueError):subject.local_file(self.root,self.root)

    def test_nested_copy_checks_every_parent(self):
        parent=self.root/'nested';parent.mkdir(mode=0o700)
        nested=parent/'database';nested.write_bytes(b'private')
        self.assertEqual(subject.local_file(self.root,nested),nested)
        parent.chmod(0o777)
        with self.assertRaises(ValueError):subject.local_file(self.root,nested)

    def test_cipher_driver_scalar_and_integrity_contract(self):
        # Driver protocol unit. The separate native SQLCipher fixture proves the
        # encrypted WAL/database behavior with the actual PegaProx connector.
        for page_size,cipher_ok in [('4096',True),('4096',False),('invalid',True),(True,True)]:
            self.copy.write_bytes(b'opaque cipher header and pages')
            self.output.unlink(missing_ok=True)
            class Connection:
                def __init__(self,source):self.source=source
                def close(self):pass
                def commit(self):pass
                def set_progress_handler(self,callback,count):callback()
                def execute(self,query):
                    scalar={'PRAGMA page_size':(page_size,),'PRAGMA page_count':(1,),
                            'PRAGMA journal_mode=DELETE':('delete',)}.get(query)
                    rows=[('ok',)] if query=='PRAGMA integrity_check' else ([] if cipher_ok else [('bad MAC',)])
                    return SimpleNamespace(fetchone=lambda:scalar,fetchall=lambda:rows)
                def backup(origin,target,**kwargs):
                    self.output.write_bytes(b'opaque encrypted result')
                    kwargs['progress'](sqlite3.SQLITE_DONE,0,1)
            def connect(path,**kwargs):return Connection('mode=rw' in path)
            with self.subTest(page_size=page_size,cipher_ok=cipher_ok):
                if page_size=='4096' and cipher_ok:
                    self.assertEqual(self.run_export(connect=connect,cipher=True)['method'],'sqlcipher-backup-api')
                else:
                    with self.assertRaises(ValueError):self.run_export(connect=connect,cipher=True)


if __name__=='__main__':unittest.main()
