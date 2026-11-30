"""Export SQLite from a private stable file-view copy, never a live app database.

The file-view producer must copy the database and any journal/WAL together.
Opening that disposable copy permits SQLite to recover its journal without
writing to the application or requiring its exclusive connection to unlock.
Encrypted formats require their separately qualified native exporter.
"""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
import time

from backup_group import require
from private_io import private_directory


def local_file(root, path, *, absent=False):
    """Bind regular private-copy files beneath an existing operation directory."""
    root, path = Path(root), Path(path)
    private_directory(root)
    require(root.is_absolute() and path.is_absolute() and path != root
            and path.is_relative_to(root) and path == path.resolve(strict=False),
            'SQLite recovery operates only on its private file-view copy')
    parent = path.parent
    while parent != root:
        private_directory(parent)
        parent = parent.parent
    if absent:
        require(not path.exists() and not path.is_symlink(), 'Preserve an existing SQLite export')
    else:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid(),
                'Use a regular SQLite file from the owned file-view copy')
    return path


def export_copy(root, source, destination, *, timeout_seconds, max_bytes, clock=time.monotonic,
                connect=sqlite3.connect, cipher=False, version=sqlite3.sqlite_version):
    """Merge a captured SQLite journal through the backup API with finite budgets."""
    require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 86400
            and type(max_bytes) is int and 4096 <= max_bytes <= 2**50,
            'Bound SQLite export time and size')
    source = local_file(root, source)
    destination = local_file(root, destination, absent=True)
    require(source != destination, 'Keep the captured SQLite copy until export passes')
    for suffix in ('-wal', '-shm', '-journal'):
        companion = source.with_name(source.name+suffix)
        if companion.exists() or companion.is_symlink():
            local_file(root, companion)
    with source.open('rb') as stream:
        header = stream.read(16)
        require(type(cipher) is bool and len(header) == 16
                and (header == b'SQLite format 3\x00') != cipher,
                'Use the explicitly qualified SQLite format and connector')
    deadline = clock()+timeout_seconds
    def bounded():
        require(clock() < deadline, 'The SQLite export exceeded its duration budget')
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    # Never immutable=1: that would ignore a captured WAL. This is a disposable
    # stable copy, so journal recovery and shared-memory creation are permitted.
    with closing(connect(source.as_uri()+'?mode=rw', uri=True, timeout=0)) as origin, \
            closing(connect(str(destination), timeout=0)) as target:
        origin.execute('PRAGMA trusted_schema=OFF')
        target.execute('PRAGMA trusted_schema=OFF')
        target.execute('PRAGMA journal_mode=DELETE')
        origin.set_progress_handler(lambda: int(clock() >= deadline), 1000)
        target.set_progress_handler(lambda: int(clock() >= deadline), 1000)
        page_size = origin.execute('PRAGMA page_size').fetchone()[0]
        # SQLCipher exposes page_size as decimal text; SQLite uses an integer.
        # Normalize only this documented scalar, retaining a finite real page size.
        if isinstance(page_size, str) and page_size.isascii() and page_size.isdecimal():
            page_size = int(page_size)
        page_count = origin.execute('PRAGMA page_count').fetchone()[0]
        require(type(page_size) is int and 512 <= page_size <= 65536
                and page_size & (page_size-1) == 0
                and type(page_count) is int and page_count >= 0,
                'Read valid bounded SQLite page geometry')
        require(page_size*page_count <= max_bytes, 'The SQLite export exceeds its byte budget')
        def progress(status, remaining, total):
            bounded()
            require(status in (sqlite3.SQLITE_OK, sqlite3.SQLITE_DONE)
                    and total*page_size <= max_bytes,
                    'The stable SQLite copy is locked or exceeds its byte budget')
        origin.backup(target, pages=128, progress=progress, sleep=0)
        bounded()
        # backup() copies the source journal-mode setting too. Finish the
        # disposable destination as one database file before it is archived.
        require(target.execute('PRAGMA journal_mode=DELETE').fetchone() == ('delete',),
                'Seal the SQLite export without a separate WAL')
        require(target.execute('PRAGMA integrity_check').fetchall() == [('ok',)],
                'The exported SQLite database failed its integrity check')
        if cipher:
            require(origin.execute('PRAGMA cipher_integrity_check').fetchall() == []
                    and target.execute('PRAGMA cipher_integrity_check').fetchall() == [],
                    'The encrypted SQLite copy failed its cipher integrity check')
        target.commit()
    bounded()
    require(destination.stat().st_size <= max_bytes, 'The SQLite export exceeds its byte budget')
    with destination.open('rb') as stream:
        require((stream.read(16) == b'SQLite format 3\x00') != cipher,
                'Preserve the selected database encryption format')
        os.fsync(stream.fileno())
    return {'method':'sqlcipher-backup-api' if cipher else 'sqlite-backup-api', 'sqlite_version':version,
            'bytes':destination.stat().st_size, 'integrity_check':'ok',
            'source':'private-stable-file-view-copy'}
