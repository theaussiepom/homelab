"""Native SQLCipher/WAL proof with the version-bound upstream PegaProx connector."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backup_sqlite import export_copy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    assert not args.out.exists()
    sys.path.insert(0, str(args.upstream))
    os.umask(0o077)
    report = {'production_contact': False, 'checks': {}, 'upstream': {}}
    for name in ('dbcrypto.py', 'keystore.py'):
        report['upstream'][name] = hashlib.sha256((args.upstream/'pegaprox/core'/name).read_bytes()).hexdigest()
    try:
        with tempfile.TemporaryDirectory(prefix='cipher-copy-fixture-') as temporary:
            root = Path(temporary).resolve()
            key = root/'key'
            # Synthetic key, unrelated to any installed application or recovery material.
            key.write_bytes(b'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=')
            os.environ['PEGAPROX_KEY_FILE'] = str(key)
            os.environ['PEGAPROX_CIPHER_MEMORY_SECURITY'] = 'off'
            from pegaprox.core import dbcrypto
            import sqlcipher3
            assert dbcrypto.BACKEND == 'sqlcipher'
            report['sqlite_version'] = sqlcipher3.sqlite_version
            with closing(dbcrypto.connect(str(root/'live.db'))) as live:
                report['cipher_version'] = live.execute('PRAGMA cipher_version').fetchone()[0]
                live.execute('PRAGMA journal_mode=WAL')
                live.execute('PRAGMA wal_autocheckpoint=0')
                live.execute('CREATE TABLE state (id INTEGER PRIMARY KEY, value BLOB)')
                live.execute('INSERT INTO state VALUES (1, ?)', (b'\x00\xff\x80',))
                live.commit()
                source = root/'source.db'
                shutil.copyfile(root/'live.db', source)
                shutil.copyfile(root/'live.db-wal', root/'source.db-wal')
                live.execute('INSERT INTO state VALUES (2, ?)', (b'later',))
                live.commit()
                receipt = export_copy(root, source, root/'export.db', timeout_seconds=10,
                    max_bytes=1024**2, connect=dbcrypto.connect, cipher=True, version=report['cipher_version'])
                with closing(dbcrypto.connect(str(root/'export.db'))) as restored:
                    assert restored.execute('SELECT * FROM state').fetchall() == [(1, b'\x00\xff\x80')]
                    assert restored.execute('PRAGMA cipher_integrity_check').fetchall() == []
                assert live.execute('SELECT COUNT(*) FROM state').fetchone() == (2,)
                assert not (root/'export.db-wal').exists()
                assert (root/'export.db').read_bytes()[:16] != b'SQLite format 3\x00'
                report['checks']['encrypted_wal_copy_independent_of_later_writes'] = receipt
            with closing(sqlcipher3.connect(str(root/'export.db'))) as wrong:
                wrong.execute('PRAGMA key="wrong-invented-key"')
                try:
                    wrong.execute('SELECT COUNT(*) FROM state').fetchone()
                except sqlcipher3.DatabaseError:
                    report['checks']['wrong_key_refused'] = True
                else:
                    raise AssertionError('Wrong key unexpectedly read the encrypted export')
            try:
                export_copy(root, source, root/'too-small.db', timeout_seconds=10,
                    max_bytes=4096, connect=dbcrypto.connect, cipher=True)
            except ValueError:
                report['checks']['size_budget_refused'] = True
            else:
                raise AssertionError('Oversized encrypted export unexpectedly passed')
            damaged = root/'damaged.db'
            damaged.write_bytes(b'not a database at all'*100)
            try:
                export_copy(root, damaged, root/'damaged-export.db', timeout_seconds=10,
                    max_bytes=1024**2, connect=dbcrypto.connect, cipher=True)
            except (RuntimeError, sqlcipher3.DatabaseError):
                report['checks']['corrupt_input_refused'] = True
            else:
                raise AssertionError('Corrupted encrypted input unexpectedly passed')
            report['passed'] = True
    except BaseException as error:
        report.update(passed=False, error_type=type(error).__name__, error=str(error))
    args.out.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))
    return 0 if report.get('passed') else 1


if __name__ == '__main__':
    raise SystemExit(main())
