"""Ask the owned broker to persist without stopping it, before the file view."""
import datetime
import os
from pathlib import Path
import re
import stat
import time

import backup_file_export
from private_io import encoded, private_directory, read_json, require, write_new


def settings(app):
    """Resolve only the standard adapter's local persistent store, with no includes."""
    require(app['adapter'] == 'mqtt' and app['storage']['config']['include']
            and app['storage']['data']['include'], 'Include broker configuration and persisted state')
    config = Path(app['storage']['config']['path'])/'mosquitto.conf'
    before = config.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= 65536
            and all(stat.S_ISDIR(parent.lstat().st_mode) for parent in config.parents),
            'Read only the bounded owning broker configuration')
    fd = os.open(config, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(65537)
    after = config.lstat()
    require((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            and len(raw) == before.st_size,
            'The broker configuration changed before its persistence request')
    selected = {}
    for raw_line in raw.decode('utf-8').splitlines():
        fields = raw_line.strip().split()
        if not fields or fields[0].startswith('#'):
            continue
        require(fields[0] != 'include_dir', 'Qualify composed broker configuration before live persistence')
        if fields[0] in ('persistence', 'persistence_location', 'persistence_file'):
            require(len(fields) == 2 and fields[0] not in selected,
                    'Use one unambiguous broker persistence setting')
            selected[fields[0]] = fields[1]
    filename = selected.get('persistence_file', 'mosquitto.db')
    require(selected.get('persistence') == 'true'
            and selected.get('persistence_location') in ('/mosquitto/data', '/mosquitto/data/')
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', filename),
            'Use the adapter-owned persistent broker store')
    data = Path(app['storage']['data']['path'])
    require(all(stat.S_ISDIR(parent.lstat().st_mode) for parent in [data, *data.parents]),
            'The broker persistence directory cannot be a link')
    return data/filename


def observe(path):
    """Record only the atomically replaced persistence file's identity and size."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            'Preserve an unexpected broker persistence file')
    return {'device': info.st_dev, 'inode': info.st_ino, 'bytes': info.st_size,
            'mtime_ns': info.st_mtime_ns}


def flush(app, operation, engine, *, clock=time.monotonic, sleep=time.sleep):
    """Send one SIGUSR1 and require its completed atomic file replacement."""
    path = settings(app); before = observe(path)
    backup_file_export.image(app['producer'], operation, engine)
    container = read_json(operation/'image.json', private=True)
    engine.run(['docker', 'inspect', '--type', 'container', '--format',
                '{"command":{{json .Config.Cmd}},"mounts":{{json .Mounts}},"started":{{json .State.StartedAt}}}',
                container['id']], output=operation/'broker-binding.json')
    binding = read_json(operation/'broker-binding.json', private=True)
    require(binding['command'] == ['/usr/sbin/mosquitto', '-c', '/mosquitto/config/mosquitto.conf'],
            'Signal only the installed Mosquitto broker command')
    for role in ('config', 'data'):
        target = '/mosquitto/'+role
        mounts = [row for row in binding['mounts'] if row['Destination'] == target
                  or row['Destination'].startswith(target+'/')]
        require(len(mounts) == 1 and mounts[0]['Destination'] == target
                and mounts[0]['Type'] == 'bind' and mounts[0]['Source'] == app['storage'][role]['path'],
                'Bind the actual broker configuration and persistence mount')
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    engine.run(['docker', 'kill', '--signal=USR1', container['id']])
    deadline = min(engine.deadline, clock()+30)
    while True:
        require(clock() < deadline, 'The broker did not confirm a fresh persistence file; no signal retry')
        after = observe(path)
        if after is not None and after['bytes'] > 0 and (before is None
                or (after['device'], after['inode']) != (before['device'], before['inode'])):
            break
        sleep(.2)
    engine.run(['docker', 'inspect', '--type', 'container', '--format',
                '{"id":{{json .Id}},"image":{{json .Image}},"running":{{json .State.Running}},"started":{{json .State.StartedAt}}}',
                container['id']], output=operation/'still-running.json')
    require(read_json(operation/'still-running.json', private=True) == {
        'id': container['id'], 'image': container['image'], 'running': True, 'started': binding['started']},
        'The same broker must remain running after its persistence request')
    result = {'method': 'mosquitto-SIGUSR1', 'path': str(path), 'requested_utc': started,
              'observed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'before': before, 'after': after, 'container': container['id'], 'service_stopped': False}
    write_new(operation/'persisted.json', encoded(result))
    return result


def prepare(value, operation, engine):
    """Only explicitly selected brokers receive the supported persistence signal."""
    result = []
    for name, app in value['applications'].items():
        if app.get('live_capture', {}).get('method') == 'mosquitto':
            target = operation/('broker-flush-'+name); private_directory(target, create=True)
            result.append(flush(app, target, engine))
    return result
