"""Linux/GNU-tar integration: literal exclusions must not hide required siblings."""
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_capture
import backup_files
import backup_file_export


def main():
    version = subprocess.check_output(['tar', '--version'], text=True, timeout=10)
    assert 'GNU tar' in version, 'This native fixture requires GNU tar, as on the Debian guest'
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve(); selected = root/'source'; selected.mkdir()
        excluded = selected/'omit[1]'; excluded.mkdir(); (excluded/'private').write_text('excluded fixture')
        wildcard = selected/'omit1'; wildcard.mkdir(); (wildcard/'required').write_text('retain this sibling')
        nested = selected/'nested'/str(excluded).lstrip('/')
        nested.mkdir(parents=True); (nested/'required').write_text('retain the same component sequence elsewhere')
        output = root/'recovery.tar'
        value = {'include': [{'path': str(selected)}], 'exclude': [str(excluded)]}
        subprocess.run(backup_capture.archive(value, output), check=True, timeout=20, capture_output=True)
        with tarfile.open(output) as archive:
            names = archive.getnames()
            assert str(wildcard/'required').lstrip('/') in names
            assert str(nested/'required').lstrip('/') in names
            assert not any(name == str(excluded).lstrip('/') or name.startswith(str(excluded).lstrip('/')+'/') for name in names)
            assert archive.getmember(str(wildcard/'required').lstrip('/')).uid == os.getuid()
        # Two synthetic immutable input trees exercise the actual GNU tar
        # transforms. This tests archive layout, not native ZFS visibility.
        system=root/'system-view';data=root/'data-view'
        (system/'etc/example').mkdir(parents=True)
        (system/'etc/example/settings').write_text('configuration')
        (data/'app/cache').mkdir(parents=True)
        (data/'app/cache/omitted').write_text('cache')
        original=data/'app/state.db';original.write_text('old bytes');original.chmod(0o640)
        (data/'app/state.db-wal').write_text('old journal')
        (data/'app/required').write_text('required')
        (data/'app/relative-link').symlink_to('required')
        (data/'app/absolute-link').symlink_to('/srv/data/app/required')
        os.link(data/'app/required',data/'app/hard-link')
        views=[{'path':'/','view':str(system)}, {'path':'/srv/data','view':str(data)}]
        selected={'include':[{'path':'/etc/example'},{'path':'/srv/data/app'}],
                  'exclude':['/srv/data/app/cache','/srv/data/app/state.db','/srv/data/app/state.db-wal']}
        combined=root/'views.tar'
        for argv in backup_files.commands(selected,views,combined):
            subprocess.run(argv,check=True,timeout=20,capture_output=True)
        exported=root/'export.db';exported.write_text('verified native export')
        argv=backup_file_export.replacement(exported,'/srv/data/app/state.db',original.stat())
        subprocess.run([str(combined) if part=='{archive}' else part for part in argv],check=True,timeout=20,capture_output=True)
        with tarfile.open(combined) as archive:
            assert archive.extractfile('etc/example/settings').read()==b'configuration'
            assert archive.extractfile('srv/data/app/state.db').read()==b'verified native export'
            assert archive.getmember('srv/data/app/state.db').mode==0o640
            names=archive.getnames()
            assert 'srv/data/app/state.db-wal' not in names
            assert not any(name.startswith('srv/data/app/cache') for name in names)
            assert archive.getmember('srv/data/app/relative-link').linkname=='required'
            assert archive.getmember('srv/data/app/absolute-link').linkname=='/srv/data/app/required'
            hard=[archive.getmember(name) for name in ('srv/data/app/required','srv/data/app/hard-link')]
            assert sum(row.islnk() for row in hard)==1
            assert next(row for row in hard if row.islnk()).linkname in ('srv/data/app/required','srv/data/app/hard-link')
            assert all(not name.startswith(str(root).lstrip('/')) for name in names)
    print('GNU tar PASS: literal exclusions, selected-view layout, native replacement, numeric ownership, hard links and unchanged symlink targets.')


if __name__ == '__main__': main()
