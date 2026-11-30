"""Archive selected paths from owned read-only views, retaining guest paths."""
import os
from pathlib import Path, PurePosixPath
import stat

import backup_snapshot
from private_io import require


def bind(views, generation):
    """Accept only this operation's canonical owning-guest snapshot roots."""
    require(isinstance(views, list) and 0 < len(views) <= 258,
            'Bind the finite selected file views')
    backup_snapshot.names(views, generation)
    mounts = set()
    for row in views:
        require(isinstance(row, dict) and set(row) == {'path', 'view', 'dataset', 'guid'},
                'Bind complete read-only file-view identities')
        mount = backup_snapshot.path(row['path'])
        require(mount not in mounts and row['view'] == str(mount/'.zfs/snapshot'/('homelab-backup-'+generation))
                and isinstance(row['guid'], str) and row['guid'].isdigit(),
                'Reject foreign file views and duplicate mount paths')
        mounts.add(mount)
    return views


def owning(views, selected):
    """Resolve a recovery path to the longest declared owning mount."""
    selected = backup_snapshot.path(selected)
    candidates = [row for row in views if selected.is_relative_to(PurePosixPath(row['path']))]
    require(candidates, 'A required recovery path has no read-only file view')
    return max(candidates, key=lambda row: len(PurePosixPath(row['path']).parts))


def locate(views, selected):
    """Translate a guest path without following a symbolic-link ancestor."""
    row = owning(views, selected)
    relative = PurePosixPath(selected).relative_to(row['path'])
    result = Path(row['view'])/relative
    require(relative.parts, 'Select files beneath a dataset, never the dataset root')
    for parent in [Path(row['view']), *reversed(list(result.parents)[:len(relative.parts)-1])]:
        require(stat.S_ISDIR(parent.lstat().st_mode), 'File capture cannot traverse a symlink ancestor')
    require(os.statvfs(row['view']).f_flag & os.ST_RDONLY, 'Use an actually read-only file view')
    return result


def prefix(value):
    """Escape a literal guest path for the replacement half of GNU tar's transform."""
    return value.replace('\\', '\\\\').replace('&', '\\&').replace('|', '\\|')


def commands(selected, views, target):
    """Build one archive from selected mounts, preserving absolute recovery names.

    Names in the archive remain relative to guest /. Transform hard-link names
    as well, but never rewrite a symbolic link's target (GNU tar's S flag).
    A parent mount cannot traverse nested mounts; each selected view is explicit.
    """
    groups = {}
    for row in selected['include']:
        view = owning(views, row['path'])
        relative = PurePosixPath(row['path']).relative_to(view['path'])
        require(relative.parts, 'Select declared recovery paths beneath their dataset')
        groups.setdefault(view['path'], (view, []))[1].append(relative.as_posix())
    require(groups, 'Refuse an empty selected file archive')
    result = []
    for mount, (view, paths) in sorted(groups.items()):
        name_prefix = mount.lstrip('/')
        transform = 's|^|'+prefix(name_prefix+'/')+'|S' if name_prefix else 's|^||S'
        argv = ['tar', '--append' if result else '--create', '--file', str(target),
                '--acls', '--xattrs', '--numeric-owner', '--sparse', '--one-file-system',
                '--directory', view['view'], '--transform', transform, '--anchored', '--no-wildcards']
        for excluded in selected['exclude']:
            path = backup_snapshot.path(excluded)
            if path.is_relative_to(PurePosixPath(mount)):
                argv.append('--exclude='+path.relative_to(mount).as_posix())
        result.append(argv+['--', *paths])
    return result
