"""Bounded live InnoDB export; no application stop or global read-lock fallback."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import time

from private_io import encoded, private_directory, private_writer, regular, require, write_new

CLIENT = ['mariadb', '--no-defaults', '--protocol=socket', '--user=root',
          '--batch', '--raw', '--skip-column-names', '--unbuffered']
DUMP = ['mariadb-dump', '--no-defaults', '--protocol=socket', '--user=root',
        '--skip-lock-tables', '--skip-add-locks', '--hex-blob']
SYSTEM = "('mysql','information_schema','performance_schema','sys')"
INVENTORY = (
    "SELECT JSON_OBJECT('kind','server','version',VERSION(),'datadir',@@datadir,"
    "'charset',@@character_set_server,'collation',@@collation_server);"
    "SELECT JSON_OBJECT('kind','schema','name',SCHEMA_NAME) FROM information_schema.SCHEMATA "
    f"WHERE SCHEMA_NAME NOT IN {SYSTEM} ORDER BY SCHEMA_NAME LIMIT 1025;"
    "SELECT JSON_OBJECT('kind','table','schema',TABLE_SCHEMA,'name',TABLE_NAME,"
    "'engine',ENGINE,'type',TABLE_TYPE) FROM information_schema.TABLES "
    f"WHERE TABLE_SCHEMA NOT IN {SYSTEM} ORDER BY TABLE_SCHEMA,TABLE_NAME LIMIT 10001;"
    "SELECT JSON_OBJECT('kind','plugin','name',PLUGIN_NAME,'status',PLUGIN_STATUS,"
    "'library',PLUGIN_LIBRARY) FROM information_schema.PLUGINS ORDER BY PLUGIN_NAME LIMIT 1025;"
)


def schemas(value):
    """Required schemas are minimum coverage; additional application schemas join it."""
    require(isinstance(value, list) and 1 <= len(value) <= 1024
            and all(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_]{1,64}', name)
                    and name.lower() not in ('mysql', 'information_schema', 'performance_schema', 'sys')
                    for name in value) and len(set(value)) == len(value),
            'Select distinct literal non-system MariaDB schemas')
    return value


def capacity(datadir):
    """Leave room for undo growth while the consistent snapshot is open."""
    usage = shutil.disk_usage(datadir)
    require(usage.free >= max(256*1024**2, usage.total//10),
            'MariaDB live export requires 10 percent database-volume free space, at least 256 MiB')


def stop(process):
    """Settle only our child; all children also inherit the worker's process group."""
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill(); process.wait()


@contextmanager
def ddl_guard():
    """Block DDL and nontransactional system writes, never InnoDB commits."""
    process = subprocess.Popen(CLIENT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    try:
        process.stdin.write(b"SET SESSION lock_wait_timeout=5; BACKUP STAGE START; "
                            b"BACKUP STAGE BLOCK_DDL; SELECT 'homelab-ddl-ready';\n")
        process.stdin.flush()
        deadline = time.monotonic()+15
        result = b''
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while b'\n' not in result:
                remaining = deadline-time.monotonic()
                require(remaining > 0 and selector.select(max(0, remaining)),
                        'MariaDB DDL guard acquisition timed out')
                chunk = os.read(process.stdout.fileno(), 128)
                require(chunk and len(result)+len(chunk) <= 128, 'MariaDB DDL guard did not acknowledge')
                result += chunk
        require(result == b'homelab-ddl-ready\n' and process.poll() is None,
                'MariaDB DDL guard refused acquisition')
        yield process
    finally:
        process.stdin.close()
        stop(process)
        process.stdout.close()


def command(argv, output, guard, datadir, deadline):
    """Check the guard, deadline and volume headroom throughout each exporter."""
    with private_writer(output, exclusive=True, readable=True) as stream:
        process = subprocess.Popen(argv, stdout=stream)
        try:
            while True:
                require(guard.poll() is None, 'MariaDB DDL guard was lost during export')
                capacity(datadir)
                remaining = deadline-time.monotonic()
                require(remaining > 0, 'MariaDB live export timed out')
                try:
                    code = process.wait(timeout=min(1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
            require(guard.poll() is None, 'MariaDB DDL guard was lost during export')
            require(code == 0 and stream.tell() > 0, 'MariaDB native exporter failed or returned no data')
            if argv[0] == DUMP[0]:
                stream.seek(max(0, stream.tell()-256))
                require(b'-- Dump completed on ' in stream.read(), 'MariaDB dump is missing its completion footer')
        finally:
            stop(process)


def inventory(raw, expected, datadir):
    """Validate finite engine/schema coverage while native DDL exclusion is held."""
    rows = [json.loads(line) for line in raw.splitlines()]
    require(rows and rows[0].get('kind') == 'server'
            and Path(rows[0]['datadir']).resolve() == datadir.resolve(),
            'Bind the declared MariaDB data directory')
    found = [row['name'] for row in rows if row.get('kind') == 'schema']
    schemas(found)
    require(set(expected) <= set(found), 'A required MariaDB application schema is missing')
    tables = [row for row in rows if row.get('kind') == 'table']
    plugins = [row for row in rows if row.get('kind') == 'plugin']
    require(len(tables) <= 10000 and len(plugins) <= 1024
            and all(row['schema'] in found and
                    (row['type'] == 'VIEW' or row['type'] == 'BASE TABLE' and row['engine'] == 'InnoDB')
                    for row in tables), 'Live MariaDB capture supports only InnoDB application tables and views')
    return {'schema': 'homelab-mariadb-live-export-v1', 'server': rows[0],
            'schemas': found, 'tables': tables, 'plugins': plugins,
            'application_consistency': 'single-transaction',
            'metadata_consistency': 'backup-stage-block-ddl', 'restore_verified': False}


def plugins_sql(plugins):
    """Use documented native SQL; 12.3.3 dump emits invalid conditional plugin SQL."""
    statements = ['-- Dynamic plugins; restore compatible libraries before accounts.']
    for row in plugins:
        if row['library'] is None:
            continue
        require(row['status'] == 'ACTIVE' and re.fullmatch(r'[A-Za-z0-9_]{1,64}', row['name'])
                and re.fullmatch(r'[A-Za-z0-9_]{1,128}\.so', row['library']),
                'Preserve unsupported MariaDB plugin identity or state')
        statements.append(f"INSTALL PLUGIN IF NOT EXISTS `{row['name']}` SONAME '{row['library']}';")
    return ('\n'.join(statements)+'\n').encode()


def export(target, expected, datadir, timeout):
    """Produce independently sealed application SQL, system SQL and format metadata."""
    os.umask(0o077); private_directory(target); schemas(expected)
    require(datadir.is_absolute() and datadir.is_dir() and type(timeout) is int and 60 <= timeout <= 86400,
            'Bind the database volume and bounded export duration')
    capacity(datadir)
    deadline = time.monotonic()+timeout
    with ddl_guard() as guard:
        query = target/'inventory.jsonl'
        command([*CLIENT, '--execute', INVENTORY], query, guard, datadir, deadline)
        metadata = inventory(regular(query, private=True, limit=16*1024**2), expected, datadir)
        metadata['export_started_ns'] = time.time_ns()
        command([*DUMP, '--single-transaction', '--quick', '--complete-insert', '--routines', '--events', '--triggers',
                 '--databases', *metadata['schemas']], target/'applications.sql', guard, datadir, deadline)
        write_new(target/'plugins.sql', plugins_sql(metadata['plugins']))
        command([*DUMP, '--replace', '--system=users,udfs,servers,timezones'], target/'system.sql', guard, datadir, deadline)
        write_new(target/'metadata.json', encoded(metadata))
    query.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--datadir', type=Path, required=True)
    parser.add_argument('--schema', action='append', required=True)
    parser.add_argument('--timeout', type=int, required=True)
    args = parser.parse_args()
    export(args.target, args.schema, args.datadir, args.timeout)


if __name__ == '__main__': main()
