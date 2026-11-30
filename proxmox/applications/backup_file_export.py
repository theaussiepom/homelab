"""Private native exports from stable views, with bounded disposable containers."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import time

import backup_capture
import backup_files
import backup_live
import backup_sqlite
import cleanup_files
from private_io import encoded, private_directory, read_json, regular, require, write_new


def copy_file(source, target, remaining, deadline):
    """Copy one immutable-view regular file; never follow a database/key symlink."""
    info = source.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= remaining,
            'Bound the regular database or key copy before reading it')
    before = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as origin, target.open('xb') as dest:
        require(os.fstat(origin.fileno()) == info, 'The selected copy changed before opening')
        copied = 0
        while block := origin.read(1048576):
            copied += len(block)
            require(copied <= info.st_size and time.monotonic() < deadline,
                    'The private copy exceeded its file or duration budget')
            dest.write(block)
        dest.flush(); os.fsync(dest.fileno())
    target.chmod(0o600)
    after = source.lstat()
    require(copied == info.st_size and before == (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
            'The selected file-view copy changed or was truncated')
    return copied


def copy_tree(source, target, limits, deadline):
    """LevelDB copies contain only bounded real directories and regular files."""
    pending = [(source, target)]; entries = total = 0
    while pending:
        origin, dest = pending.pop(); info = origin.lstat(); entries += 1
        require(entries <= limits['max_files'] and time.monotonic() < deadline,
                'Bound the database directory copy')
        if stat.S_ISDIR(info.st_mode):
            private_directory(dest, create=True)
            for child in origin.iterdir():
                require(entries+len(pending)+1 <= limits['max_files'], 'Bound database entries before queuing')
                pending.append((child, dest/child.name))
        else:
            total += copy_file(origin, dest, limits['max_bytes']-total, deadline)
    return total


def image(producer, operation, engine):
    """Bind the installed app's immutable image without starting its server."""
    require(producer['type'] == 'compose' and len(producer['services']) == 1,
            'The native copy method requires one owned Compose service')
    engine.run(backup_capture.compose(producer, 'container'), output=operation/'container-id')
    identity = regular(operation/'container-id').decode().strip()
    require(re.fullmatch('[0-9a-f]{64}', identity), 'Bind exactly one installed application container')
    template = '{"id":{{json .Id}},"image":{{json .Image}},"reference":{{json .Config.Image}},"running":{{json .State.Running}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}}}'
    engine.run(['docker','inspect','--type','container','--format',template,identity], output=operation/'image.json')
    selected = read_json(operation/'image.json', private=True)
    require(selected['id'] == identity and selected['running'] is True
            and selected['project'] == producer['project'] and selected['service'] == producer['services'][0]
            and re.fullmatch('sha256:[0-9a-f]{64}', selected['image'])
            and isinstance(selected['reference'], str) and 0 < len(selected['reference']) <= 1024,
            'Use the running owned app\'s immutable local image ID for the private export')
    return selected['image']


@contextmanager
def isolated(operation, generation, selected_image, engine):
    """A copy helper receives only disposable data and read-only public source."""
    name = 'homelab-backup-copy-'+generation+'-'+operation.name
    require(re.fullmatch(r'homelab-backup-copy-[0-9a-f]{32}-[0-9]+', name),
            'Bind the operation-owned disposable container name')
    source = Path(__file__).resolve().parent
    argv = ['docker','run','--rm','--name',name,'--cidfile',str(operation/'container.cid'),
            '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--user','0:0','--pids-limit','64','--memory','512m','--cpus','1',
            '--label','org.homelab.backup='+generation,
            '--mount','type=bind,src='+str(operation)+',dst=/recovery',
            '--mount','type=bind,src='+str(source)+',dst=/source,readonly',
            '--tmpfs','/tmp:rw,nosuid,nodev,size=64m,mode=1777',
            '--env','HOMELAB_BACKUP_DISPOSABLE_COPY=yes',
            '--env','PEGAPROX_KEY_FILE=/recovery/key',
            '--env','PEGAPROX_CIPHER_MEMORY_SECURITY=off']
    try:
        yield argv, selected_image
    finally:
        # A timed-out attached docker client is not proof its container exited.
        # Resolve only this exclusive cidfile; never remove by a reusable name.
        cidfile = operation/'container.cid'
        if cidfile.exists() or cidfile.is_symlink():
            cid = regular(cidfile, private=True, modes=(0o600,0o644)).decode().strip()
            require(re.fullmatch('[0-9a-f]{64}', cid), 'Preserve an unexpected copy-container identity')
            engine.run(['docker','container','ls','--all','--quiet','--no-trunc','--filter','id='+cid],
                       output=operation/'container-remaining', cleanup=True)
            remaining = regular(operation/'container-remaining').decode().splitlines()
            require(remaining in ([], [cid]), 'Preserve a foreign disposable-container result')
            if remaining:
                template = '{"id":{{json .Id}},"image":{{json .Image}},"name":{{json .Name}},"owner":{{json (index .Config.Labels "org.homelab.backup")}}}'
                engine.run(['docker','inspect','--type','container','--format',template,cid],
                           output=operation/'container-cleanup.json', cleanup=True)
                require(read_json(operation/'container-cleanup.json', private=True) == {
                    'id':cid, 'image':selected_image, 'name':'/'+name, 'owner':generation},
                    'Remove only the exact disposable container created by this operation')
                engine.run(['docker','container','rm','--force',cid], cleanup=True)


def replacement(target, original, info, directory=False):
    """Append the verified native result at its original guest recovery path."""
    transform = 's|^'+re.escape(target.name)+'|'+backup_files.prefix(original.lstrip('/'))+'|S'
    return ['tar','--append','--file','{archive}','--directory',str(target.parent),
            '--owner',str(info.st_uid),'--group',str(info.st_gid),
            '--mode','u+rwX,go-rwx' if directory else format(stat.S_IMODE(info.st_mode),'04o'),
            '--transform',transform,'--',target.name]


@contextmanager
def prepare(value, views, operation, generation, engine):
    """Keep private native copies only until the selected archive is completed."""
    scratch = operation/'live-copies'; private_directory(scratch, create=True)
    replacements = []; excludes = []; receipts = []; total = count = 0
    limits = value['job']['limits']; deadline = time.monotonic()+limits['timeout_seconds']
    try:
        for app_id, app in value['applications'].items():
            if 'live_capture' not in app:
                continue
            plan = backup_live.paths(app)
            for original in plan['databases']:
                target = scratch/str(count); count += 1; private_directory(target, create=True)
                source = backup_files.locate(views, original); info = source.lstat()
                directory = plan['method'] == 'leveldb'
                if directory:
                    total += copy_tree(source, target/'source', {**limits,'max_bytes':limits['max_bytes']-total}, deadline)
                    excludes.append(original)
                else:
                    for suffix in ('','-wal','-shm','-journal'):
                        item = source.with_name(source.name+suffix)
                        if suffix == '' or item.exists() or item.is_symlink():
                            total += copy_file(item,target/('source.db'+suffix),limits['max_bytes']-total,deadline)
                        excludes.append(original+suffix)
                params = {key:limits[key] for key in ('timeout_seconds','max_bytes')}
                if plan['method'] == 'sqlite':
                    result = backup_sqlite.export_copy(target,target/'source.db',target/'export.db',**params)
                else:
                    if plan['method'] == 'sqlcipher':
                        copy_file(backup_files.locate(views,plan['key_file']),target/'key',4096,deadline)
                    selected_image = image(app['producer'],target,engine)
                    write_new(target/'request.json',encoded(params))
                    with isolated(target,generation,selected_image,engine) as (argv,selected_image):
                        entry = ['python3', '/source/backup_sqlcipher.py'] if plan['method']=='sqlcipher' else ['node','/source/backup-leveldb.js']
                        engine.run([*argv,'--entrypoint',entry[0],selected_image,*entry[1:]])
                    result = read_json(target/'result.json',private=True)
                    result['image'] = selected_image
                    result['disposable_container_settled'] = True
                result.update(app=app_id,path=original)
                receipts.append(result)
                exported = target/('export' if directory else 'export.db')
                replacements.append(replacement(exported,original,info,directory))
        yield {'replacements':replacements,'exclude':excludes,'exports':receipts}
    finally:
        bound = min(1000000, 3*limits['max_files']+1024)
        cleanup_files.remove(operation,cleanup_files.inventory(operation,'live-copies',limit=bound),limit=bound)
