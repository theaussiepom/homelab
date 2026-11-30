"""Select only enrolled file datasets and own one short-lived ZFS snapshot set.

This module has no command-line entry point or arbitrary dataset operation.
The host transport must supply verified current PVE volume/mount identities and
the installed guest coverage before invoking it. Native databases and backup
staging can never be included in these selected file views.
"""
from contextlib import contextmanager
from pathlib import PurePosixPath
import re

import backup_capture
from backup_group import require

PROPERTY = 'org.homelab:backup'


def path(value):
    """Use literal canonical absolute paths, including the filesystem root."""
    require(isinstance(value,str) and value.startswith('/') and not value.startswith('//')
            and str(PurePosixPath(value)) == value and '..' not in PurePosixPath(value).parts
            and not any(ord(char)<32 for char in value), 'Use canonical file-view paths')
    return PurePosixPath(value)


def dataset(value):
    """Accept one filesystem dataset, never snapshots, wildcards or options."""
    require(isinstance(value,str) and len(value)<=256
            and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.:-]*)+',value)
            and not {'.','..'} & set(value.split('/')), 'Select an exact filesystem dataset')
    return value


def select(inventory, mounts):
    """Resolve coverage against verified owning mounts; exclude raw database volumes."""
    require(isinstance(mounts,list) and 0<len(mounts)<=258,
            'Bind the finite current guest mount inventory')
    targets=set(); sources=set()
    for row in mounts:
        require(isinstance(row,dict) and set(row)=={'path','dataset'},
                'Bind only verified guest paths and ZFS datasets')
        target=path(row['path']); source=row['dataset']
        if source is not None:
            dataset(source)
        require(target not in targets and (source is None or source not in sources),
                'Refuse duplicate or aliased file datasets')
        targets.add(target)
        if source is not None:
            sources.add(source)
    require(PurePosixPath('/') in targets, 'Bind the guest root filesystem')
    require(all(path(row['path']) in targets for row in inventory['managed_volumes'].values()),
            'Every declared managed volume must retain its own verified mount')
    def owning(selected):
        selected=path(selected)
        candidates=[row for row in mounts if selected.is_relative_to(path(row['path']))]
        return max(candidates,key=lambda row:len(path(row['path']).parts))
    normalized=backup_capture.normalize(inventory)
    chosen={owning(row['path'])['dataset'] for row in normalized['include']}
    require(None not in chosen, 'Every selected recovery path requires a verified ZFS file view')
    excluded={owning(inventory['job']['staging']['path'])['dataset']}
    for app in inventory['applications'].values():
        excluded.update(owning(row['path'])['dataset'] for row in app['storage'].values()
                        if row.get('capture')=='database-export')
    require(not chosen & excluded, 'File snapshots cannot include native database or staging datasets')
    # A declared nested mount needs its own selected view. In particular an
    # external recording store must never be silently traversed through root.
    selected=[row for row in mounts if row['dataset'] in chosen]
    require(selected and len({row['dataset'].split('/')[0] for row in selected})==1,
            'Create the selected file views atomically within one ZFS pool')
    return sorted(selected,key=lambda row:row['path'])


def names(mounts,generation):
    """Name only this operation's snapshots, with no recursive operation."""
    require(isinstance(generation,str) and re.fullmatch('[0-9a-f]{32}',generation),
            'Bind a fresh file-view operation identity')
    require(isinstance(mounts,list) and 0<len(mounts)<=258,
            'Bind the selected file views')
    result=[dataset(row['dataset'])+'@homelab-backup-'+generation for row in mounts]
    require(len(result)==len(set(result)), 'Refuse duplicate file-view snapshots')
    return result


def observed(raw):
    """Decode only the two selected snapshot properties returned by zfs get."""
    require(isinstance(raw,str) and len(raw)<=131072, 'Bound the file-view property response')
    result={}
    for line in raw.splitlines():
        fields=line.split('\t')
        require(len(fields)==3 and fields[1] in ('guid',PROPERTY), 'Read complete file-view identities')
        name,key,value=fields
        require(key not in result.setdefault(name,{}), 'Refuse duplicate file-view identities')
        result[name][key]=value
    require(all(set(row)=={'guid',PROPERTY} and row['guid'].isdigit()
                for row in result.values()), 'Read both file-view ownership properties')
    return result


@contextmanager
def views(mounts,generation,execute,record):
    """Create once, then release only snapshots whose GUID and owner still match.

    execute is the bounded trusted host command runner. record writes compact
    operation evidence. A collision or failed mutation is not automatically
    replayed. Cleanup errors remain failures, including after a successful copy.
    """
    selected=names(mounts,generation)
    existing=execute(['/usr/sbin/zfs','list','-H','-o','name','-t','snapshot','-d','1',
                      *[row['dataset'] for row in mounts]])
    require(isinstance(existing,str) and len(existing)<=1048576
            and not set(existing.splitlines()) & set(selected), 'Preserve existing file-view snapshots')
    record('requested',{'snapshots':selected,'generation':generation})
    # OpenZFS creates a multiple-filesystem snapshot atomically within a pool.
    # Do not attempt a second create if the command fails or transport is lost.
    execute(['/usr/sbin/zfs','snapshot','-o',PROPERTY+'='+generation,*selected])
    identities=None
    try:
        identities=observed(execute(['/usr/sbin/zfs','get','-H','-p','-o','name,property,value',
                                    'guid,'+PROPERTY,*selected]))
        require(set(identities)==set(selected)
                and all(row[PROPERTY]==generation for row in identities.values()),
                'Bind each created file view to this operation')
        record('created',{'snapshots':identities})
        yield [{'path':row['path'],'view':str(path(row['path'])/'.zfs/snapshot'/('homelab-backup-'+generation)),
                'dataset':row['dataset'],'guid':identities[name]['guid']}
               for row,name in zip(mounts,selected)]
    finally:
        # Without a verified post-create identity, preserve the uncertain
        # result for explicit recovery instead of guessing what can be deleted.
        if identities is not None and set(identities)==set(selected) \
                and all(row[PROPERTY]==generation for row in identities.values()):
            current=observed(execute(['/usr/sbin/zfs','get','-H','-p','-o','name,property,value',
                                     'guid,'+PROPERTY,*selected]))
            require(current==identities,'Preserve a changed file-view snapshot')
            for name in selected:
                execute(['/usr/sbin/zfs','destroy',name])
                record('released',{'snapshot':name,'identity':identities[name]})
