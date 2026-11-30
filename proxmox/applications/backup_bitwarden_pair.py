"""Bind captured Bitwarden attachment references to a later stable file view.

Read references from the actual MariaDB dump, never from a second transaction.
Only the native --complete-insert format is supported. Unknown syntax, in-flight
uploads/shares and file races refuse this application pair, without pausing it.
The reference index contains no encrypted names, keys or authentication data.
"""
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from backup_group import require
from private_io import decode_json, encoded

MAX_LINE = 64*1024**2
MAX_REFERENCES = 4096
SCHEMA = 'homelab-bitwarden-attachments-v1'
INSERT = re.compile(r'INSERT INTO `Cipher` \((`[A-Za-z][A-Za-z0-9_]*`(?:, `[A-Za-z][A-Za-z0-9_]*`)*)\) VALUES ')
ESCAPES = {'0':'\0', 'b':'\b', 'n':'\n', 'r':'\r', 't':'\t', 'Z':'\x1a',
           "'":"'", '"':'"', '\\':'\\'}


def values(text, columns):
    """Decode only literal dump tuples, without evaluating any SQL expression."""
    offset = 0
    while offset < len(text):
        require(text[offset] == '(', 'Use native MariaDB complete INSERT tuples')
        offset += 1; row = []
        for _ in range(columns):
            require(offset < len(text), 'Preserve truncated attachment INSERT data')
            if text[offset] == "'":
                offset += 1; value = []
                while True:
                    require(offset < len(text), 'Preserve unterminated attachment SQL strings')
                    char = text[offset]; offset += 1
                    if char == "'":
                        if offset < len(text) and text[offset] == "'":
                            offset += 1; value.append("'"); continue
                        break
                    if char == '\\':
                        require(offset < len(text) and text[offset] in ESCAPES,
                                'Refuse an unsupported attachment SQL escape')
                        char = ESCAPES[text[offset]]; offset += 1
                    value.append(char)
                row.append(''.join(value))
            else:
                end = offset
                while end < len(text) and text[end] not in ',)': end += 1
                token = text[offset:end]; offset = end
                require(token == 'NULL' or re.fullmatch(r'-?[0-9]+(?:\.[0-9]+)?|0x[0-9a-fA-F]+', token),
                        'Refuse an expression in captured attachment data')
                row.append(None if token == 'NULL' else token)
            expected = ')' if len(row) == columns else ','
            require(offset < len(text) and text[offset] == expected,
                    'Preserve the captured attachment column count')
            offset += 1
        yield row
        require(offset < len(text), 'Require a complete native INSERT terminator')
        if text[offset:] == ';\n': return
        require(text[offset] == ',', 'Refuse trailing attachment INSERT data')
        offset += 1
        if text[offset:offset+1] == '\n': offset += 1
    raise ValueError('A complete native attachment INSERT is required')


def attachment_rows(cipher, raw):
    """Project only stable IDs and validated byte sizes from captured metadata."""
    require(isinstance(cipher, str) and str(uuid.UUID(cipher)) == cipher,
            'Bind the captured canonical Cipher GUID')
    if raw is None or raw == '': return []
    data = decode_json(raw.encode())
    require(isinstance(data, dict) and len(data) <= MAX_REFERENCES,
            'Bound the captured attachment mapping')
    result = []
    for key, metadata in sorted(data.items()):
        require(re.fullmatch('[a-z0-9]{32}', key) and isinstance(metadata, dict),
                'Use the native local attachment ID and metadata')
        require(metadata.get('Validated', True) is True and metadata.get('TempMetadata') is None
                and metadata.get('ContainerName', 'attachments') == 'attachments',
                'Preserve incomplete uploads, pending shares or external attachment storage')
        size = metadata.get('Size')
        require(type(size) in (int, str) and re.fullmatch('[0-9]+', str(size))
                and 0 < int(size) <= 2**50,
                'Bind the captured validated attachment byte count')
        result.append({'path':cipher+'/'+key, 'size':int(size)})
    return result


def extract(path, schema, started_ns, *, max_bytes, deadline):
    """Stream one completed native dump; unrelated large tables are not retained."""
    require(isinstance(schema, str) and re.fullmatch('[A-Za-z0-9_]{1,64}', schema)
            and type(started_ns) is int and started_ns > 0
            and type(max_bytes) is int and max_bytes > 0,
            'Bind the selected database export and capture-start clock')
    current = None; created = False; result = {}; total = 0
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= max_bytes,
                'Read only the completed bounded native database export')
        while True:
            require(time.monotonic() < deadline, 'Attachment reference extraction exceeded its deadline')
            raw = stream.readline(MAX_LINE+1)
            if not raw: break
            total += len(raw)
            require(len(raw) <= MAX_LINE and raw.endswith(b'\n') and total <= max_bytes,
                    'Preserve oversized or truncated native dump rows')
            if raw.startswith(b'USE '):
                match = re.fullmatch(rb'USE `([A-Za-z0-9_]{1,64})`;\n', raw)
                require(match is not None, 'Refuse an unknown native database selector')
                current = match[1].decode()
            if current != schema: continue
            if raw == b'CREATE TABLE `Cipher` (\n': created = True
            if not raw.startswith(b'INSERT INTO `Cipher`'): continue
            # Native extended INSERTs put subsequent tuples on separate lines.
            parts = [raw]; statement_bytes = len(raw)
            while parts[-1].endswith(b'),\n'):
                require(time.monotonic() < deadline, 'Attachment reference extraction exceeded its deadline')
                part = stream.readline(MAX_LINE+1)
                total += len(part); statement_bytes += len(part)
                require(part.startswith(b'(') and part.endswith(b'\n')
                        and statement_bytes <= MAX_LINE and total <= max_bytes,
                        'Preserve oversized or truncated native dump rows')
                parts.append(part)
            raw = b''.join(parts)
            text = raw.decode('utf-8'); match = INSERT.match(text)
            require(created and match is not None, 'Require the captured Cipher table and complete INSERT columns')
            columns = re.findall('`([^`]+)`', match[1])
            require(len(columns) == len(set(columns)) and {'Id','Attachments'} <= set(columns),
                    'Bind the captured Cipher identity and attachment fields')
            for row in values(text[match.end():], len(columns)):
                for item in attachment_rows(row[columns.index('Id')], row[columns.index('Attachments')]):
                    require(item['path'] not in result and len(result) < MAX_REFERENCES,
                            'Refuse duplicate or excessive captured attachment references')
                    result[item['path']] = item
        after = os.fstat(stream.fileno())
        require(created and (before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                == (after.st_size,after.st_mtime_ns,after.st_ctime_ns),
                'The captured attachment database is missing or changed')
    value = {'schema':SCHEMA, 'database':schema, 'export_started_ns':started_ns,
             'references':[result[key] for key in sorted(result)]}
    require(len(encoded(value)) <= 512*1024, 'Bound private attachment metadata in the existing protocol')
    return value


def validate(value):
    """Validate the finite private projection before trusting a peer's metadata."""
    require(isinstance(value, dict) and set(value) == {'schema','database','export_started_ns','references'}
            and value['schema'] == SCHEMA and isinstance(value['database'], str)
            and re.fullmatch('[A-Za-z0-9_]{1,64}', value['database'])
            and type(value['export_started_ns']) is int and value['export_started_ns'] > 0
            and isinstance(value['references'], list) and len(value['references']) <= MAX_REFERENCES,
            'Bind the complete captured attachment reference index')
    seen = set()
    for row in value['references']:
        require(isinstance(row, dict) and set(row) == {'path','size'} and isinstance(row['path'], str)
                and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/[a-z0-9]{32}',row['path'])
                and type(row['size']) is int and 0 < row['size'] <= 2**50 and row['path'] not in seen,
                'Preserve literal unique attachment identities and sizes')
        seen.add(row['path'])
    return value


def verify(value, directory, *, read_only=True):
    """Require every referenced file, unchanged since before the native dump.

    Post-dump new unreferenced files are harmless. Deletion, replacement and an
    in-place write after export began fail this pair. No application pause,
    content decryption or distributed atomicity claim is made.
    """
    validate(value); directory = Path(directory)
    require(time.time_ns() >= value['export_started_ns'], 'The capture clock moved backwards')
    if not value['references']:
        return {'referenced_attachments':0, 'status':'passed', 'contents_decrypted':False}
    root = os.open(directory, os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
    try:
        require(not read_only or os.fstatvfs(root).f_flag & os.ST_RDONLY,
                'Verify attachment references only against the stable read-only view')
        for row in value['references']:
            cipher, attachment = row['path'].split('/')
            parent = os.open(cipher, os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY, dir_fd=root)
            try:
                info = os.stat(attachment, dir_fd=parent, follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == row['size']
                        and max(info.st_mtime_ns, info.st_ctime_ns) <= value['export_started_ns'],
                        'A referenced attachment is missing, partial or changed during the database capture')
            finally:
                os.close(parent)
    finally:
        os.close(root)
    return {'referenced_attachments':len(value['references']), 'status':'passed', 'contents_decrypted':False}
