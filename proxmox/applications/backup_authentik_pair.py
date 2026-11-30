"""Pair Authentik local files with references in the actual pg_dumpall bytes.

The finite FileField projection follows Authentik 2026.8. Static/image assets
and external URLs remain references, not claimed locally backed-up content.
"""
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time

from private_io import encoded, require

SCHEMA = 'homelab-authentik-file-references-v1'
FIELDS = {
    'authentik_core_application': ('media', ('meta_icon',)),
    'authentik_core_source': ('media', ('icon',)),
    'authentik_flows_flow': ('media', ('background',)),
    'authentik_brands_brand': ('media', ('branding_logo', 'branding_favicon', 'branding_default_flow_background')),
    'authentik_reports_dataexport': ('reports', ('file',)),
}
REQUIRED = set(FIELDS)-{'authentik_reports_dataexport'}
IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
MAX_REFERENCES = 4096


def cell(value):
    """Decode COPY text escapes without interpreting SQL or Python code."""
    if value == r'\N':
        return None
    result = []; index = 0
    escapes = {'b':'\b', 'f':'\f', 'n':'\n', 'r':'\r', 't':'\t', 'v':'\v', '\\':'\\'}
    while index < len(value):
        char = value[index]; index += 1
        if char == '\\':
            require(index < len(value), 'Refuse a truncated COPY escape')
            char = value[index]; index += 1
            if char in '01234567':
                digits = char
                while index < len(value) and len(digits) < 3 and value[index] in '01234567':
                    digits += value[index]; index += 1
                char = chr(int(digits, 8))
            elif char == 'x':
                digits = ''
                while index < len(value) and len(digits) < 2 and value[index] in '0123456789abcdefABCDEF':
                    digits += value[index]; index += 1
                require(digits, 'Refuse a malformed hexadecimal COPY escape')
                char = chr(int(digits, 16))
            else:
                char = escapes.get(char, char)
        result.append(char)
    return ''.join(result)


def paths(name, usage, namespace):
    """Map the default local backend to included data/media storage only."""
    if not name:
        return [], 'empty'
    if usage == 'media' and name.startswith('/static'):
        return [], 'static'
    if usage == 'media' and name.startswith(('http:', 'https://', 'fa://')):
        return [], 'external'
    expanded = [name.replace('%(theme)s', theme) for theme in ('light', 'dark')] if '%(theme)s' in name else [name]
    result = []
    for item in expanded:
        require(len(item) <= 1024 and re.fullmatch(r'[A-Za-z0-9_./-]+', item)
                and not item.startswith(('/', '.')) and str(PurePosixPath(item)) == item
                and '..' not in item.split('/') and all(len(part) <= 255 for part in item.split('/')),
                'Refuse an unqualified local Authentik file reference')
        result.append({'storage':'media' if usage == 'media' else 'data',
                       'path':(namespace+'/' if usage == 'media' else 'reports/'+namespace+'/')+item})
    return result, 'local'


def extract(source, database, started_ns, *, max_bytes, deadline):
    """Read COPY records from the selected database, never query a newer DB view."""
    require(re.fullmatch('[A-Za-z0-9_]{1,64}', database) and type(started_ns) is int and started_ns > 0,
            'Bind the selected database and the pre-export clock')
    fd = os.open(source, os.O_RDONLY|os.O_NOFOLLOW)
    current = None; copy = None; seen = {}; references = {}; counts = {'static':0,'external':0}
    with os.fdopen(fd, encoding='utf-8', newline='') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= max_bytes,
                'Bound the completed PostgreSQL export')
        while True:
            line = stream.readline(64*1024*1024+1)
            if not line:
                break
            require(len(line) <= 64*1024*1024 and line.endswith('\n') and time.monotonic() < deadline,
                    'Refuse a truncated, oversized or expired PostgreSQL export')
            line = line[:-1]
            if copy is not None:
                if line == r'\.':
                    copy = None; continue
                namespace, table, columns = copy
                if current != database or table not in FIELDS:
                    continue
                row = line.split('\t')
                require(len(row) == len(columns), 'Bind every COPY column before reading file references')
                usage, fields = FIELDS[table]
                if usage == 'reports':
                    require(row[columns.index('completed')] == 't' or not cell(row[columns.index('file')]),
                            'A report file is still being generated')
                for field in fields:
                    selected, kind = paths(cell(row[columns.index(field)]), usage, namespace)
                    if kind in counts: counts[kind] += 1
                    for item in selected:
                        references[(item['storage'], item['path'])] = item
                        require(len(references) <= MAX_REFERENCES, 'Bound Authentik file references')
                continue
            if line.startswith('\\connect '):
                match = re.fullmatch(r'''\\connect(?: -reuse-previous=on)? (?:"dbname='([A-Za-z0-9_]+)'"|"?([A-Za-z0-9_]+)"?)''', line)
                require(match, 'Refuse an unqualified pg_dumpall database switch')
                current = match[1] or match[2]
            elif line.startswith('COPY '):
                match = re.fullmatch(r'COPY ("?'+IDENT+r'"?)\.("?'+IDENT+r'"?) \(([^)]+)\) FROM stdin;', line)
                require(match, 'Use the native qualified COPY table format')
                namespace, table = (match[i].strip('"') for i in (1,2))
                columns = [name.strip('"') for name in match[3].split(', ')]
                require(len(columns) == len(set(columns)) and all(re.fullmatch(IDENT,name) for name in columns),
                        'Refuse duplicate or unqualified COPY columns')
                copy = namespace, table, columns
                if current == database and table in FIELDS:
                    required = set(FIELDS[table][1]) | ({'completed'} if table == 'authentik_reports_dataexport' else set())
                    require(required <= set(columns) and table not in seen.setdefault(namespace,set()),
                            'Require the complete, unique Authentik file fields')
                    seen[namespace].add(table)
        after = os.fstat(stream.fileno())
        require(copy is None and seen and all(REQUIRED <= tables for tables in seen.values())
                and (before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                == (after.st_size,after.st_mtime_ns,after.st_ctime_ns),
                'The captured Authentik database is incomplete or changed')
    value = {'schema':SCHEMA,'database':database,'export_started_ns':started_ns,
             'references':[references[key] for key in sorted(references)], 'not_local':counts}
    validate(value)
    return value


def validate(value):
    require(isinstance(value,dict) and set(value) == {'schema','database','export_started_ns','references','not_local'}
            and value['schema'] == SCHEMA and isinstance(value['database'],str)
            and re.fullmatch('[A-Za-z0-9_]{1,64}',value['database'])
            and type(value['export_started_ns']) is int and value['export_started_ns'] > 0
            and isinstance(value['references'],list) and len(value['references']) <= MAX_REFERENCES
            and isinstance(value['not_local'],dict) and set(value['not_local']) == {'static','external'}
            and all(type(n) is int and 0 <= n <= 1000000 for n in value['not_local'].values()),
            'Bind the captured Authentik file index')
    seen = set()
    for row in value['references']:
        require(isinstance(row,dict) and set(row) == {'storage','path'} and row['storage'] in ('media','data')
                and isinstance(row['path'],str) and len(row['path']) <= 1200
                and re.fullmatch(r'[A-Za-z0-9_./-]+',row['path'])
                and not row['path'].startswith('/') and str(PurePosixPath(row['path'])) == row['path']
                and not {'.','..'} & set(row['path'].split('/'))
                and (row['storage'] != 'data' or row['path'].startswith('reports/')),
                'Use literal included local file references')
        key = row['storage'],row['path']; require(key not in seen,'Refuse duplicate file references'); seen.add(key)
    require(len(encoded(value)) <= 512*1024, 'Bound the private Authentik index')
    return value


def verify(value, roots, *, read_only=True):
    """Refuse missing/replaced/modified files since before database export began."""
    validate(value)
    require(time.time_ns() >= value['export_started_ns'], 'The capture clock moved backwards')
    for row in value['references']:
        parts = row['path'].split('/')
        fd = os.open(roots[row['storage']],os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
        try:
            require(not read_only or os.fstatvfs(fd).f_flag & os.ST_RDONLY, 'Require a read-only file view')
            for part in parts[:-1]:
                child = os.open(part,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY,dir_fd=fd)
                os.close(fd); fd=child
            info = os.stat(parts[-1],dir_fd=fd,follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and max(info.st_mtime_ns,info.st_ctime_ns) <= value['export_started_ns'],
                    'An Authentik file changed during or after its database capture')
        finally:
            os.close(fd)
    return {'status':'passed','referenced_local_files':len(value['references']),
            'not_local':value['not_local'], 'external_content_backed_up':False}
