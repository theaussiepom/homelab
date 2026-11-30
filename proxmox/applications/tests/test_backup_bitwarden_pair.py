"""Captured reference parsing and actual file add/delete/replace race refusals."""
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import backup_bitwarden_pair as subject

CIPHER = 'd678e3df-4ffd-4119-bbb5-668bc527192a'
ATTACHMENT = 'a'*32


def sql(value):
    if value is None: return 'NULL'
    escapes = {'\\':'\\\\', "'":"\\'", '\n':'\\n', '\r':'\\r', '\0':'\\0', '\t':'\\t', '\x1a':'\\Z', '\b':'\\b'}
    return "'"+''.join(escapes.get(char, char) for char in value)+"'"


class BitwardenPairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); (self.root/CIPHER).mkdir()
        self.file = self.root/CIPHER/ATTACHMENT; self.file.write_bytes(b'opaque-encrypted-payload')
        self.started = time.time_ns()
        self.metadata = {ATTACHMENT:{'Size':str(self.file.stat().st_size), 'Validated':True,
                                    'Key':'PRIVATE', 'FileName':'PRIVATE'}}
        self.dump = self.root/'applications.sql'

    def write_dump(self, metadata=None, *, suffix='', prefix='', header=None):
        raw = json.dumps(self.metadata if metadata is None else metadata)
        self.dump.write_text('USE `vault`;\nCREATE TABLE `Cipher` (\n'+prefix+
            (header or 'INSERT INTO `Cipher` (`Id`, `Attachments`, `Data`) VALUES ')+
            '('+sql(CIPHER)+','+sql(raw)+','+sql("private text \\ quote ' newline\n unicode \u00e9 \0\b\r\t\x1a")+');\n'+suffix)

    def extract(self):
        return subject.extract(self.dump, 'vault', self.started, max_bytes=1024**2, deadline=time.monotonic()+5)

    def test_native_literal_escapes_nulls_numbers_binary_and_multiple_tuples(self):
        raw = "a\0b\bc\nd\re\tf\x1ag'\"\\é"
        text = '('+sql(raw)+',NULL,0xABCDEF,-42,1.5),(\'it\'\'s\',NULL,0x00,0,0);\n'
        self.assertEqual(list(subject.values(text,5)), [[raw,None,'0xABCDEF','-42','1.5'],["it's",None,'0x00','0','0']])
        self.assertEqual(list(subject.values(text.replace('),(', '),\n('),5)), list(subject.values(text,5)))
        for text in ('', '(1)', '(1);', '(1);\nextra', '(1),', '(1),\n', '(1),\n\n(2);\n',
                     '(1),\n--comment\n(2);\n', "('partial);\n", "('bad\\x');\n", '(func());\n', '(1,2);\n'):
            with self.subTest(text=text), self.assertRaises(ValueError): list(subject.values(text,1))

    def test_native_multiline_insert_preserves_references_and_bounds_the_whole_statement(self):
        self.write_dump(); first = self.dump.read_text()[:-2]+',\n'
        second = "('e678e3df-4ffd-4119-bbb5-668bc527192a',NULL,'second tuple');\n"
        good = first+second; self.dump.write_text(good)
        self.assertEqual(self.extract()['references'], [{'path':CIPHER+'/'+ATTACHMENT,'size':self.file.stat().st_size}])
        for tail in ('', second[:-1], 'USE `other`;\n', second.replace(');', '),\n')):
            self.dump.write_text(first+tail)
            with self.subTest(tail=tail), self.assertRaises(ValueError): self.extract()
        self.dump.write_text(good)
        with patch.object(subject,'MAX_LINE',max(map(len,good.encode().splitlines(keepends=True)))), self.assertRaises(ValueError):
            self.extract()
        with self.assertRaises(ValueError):
            subject.extract(self.dump,'vault',self.started,max_bytes=len(good.encode())-1,deadline=time.monotonic()+5)
        with patch.object(subject.time,'monotonic',side_effect=[0,0,0,5]), self.assertRaises(ValueError):
            subject.extract(self.dump,'vault',self.started,max_bytes=1024**2,deadline=5)

    def test_references_are_from_dump_and_omit_private_names_keys_and_unrelated_schemas(self):
        self.write_dump(suffix='USE `other`;\nINSERT INTO `Cipher` VALUES (UNSUPPORTED);\n')
        value = self.extract()
        self.assertEqual(value['references'], [{'path':CIPHER+'/'+ATTACHMENT,'size':self.file.stat().st_size}])
        self.assertNotIn('PRIVATE',json.dumps(value)); self.assertEqual(value['export_started_ns'], self.started)
        self.assertEqual(subject.verify(value,self.root,read_only=False)['referenced_attachments'],1)
        with self.assertRaises(ValueError): subject.verify(value,self.root)  # real writable fixture is rejected

    def test_new_unreferenced_file_is_harmless_but_delete_replace_and_write_refuse(self):
        self.write_dump(); value = self.extract()
        (self.root/CIPHER/('b'*32)).write_bytes(b'later upload not in captured database')
        self.assertEqual(subject.verify(value,self.root,read_only=False)['status'],'passed')
        self.file.unlink()
        with self.assertRaises(FileNotFoundError): subject.verify(value,self.root,read_only=False)
        self.file.write_bytes(b'opaque-encrypted-payload')
        with self.assertRaises(ValueError): subject.verify(value,self.root,read_only=False)
        value['export_started_ns'] = time.time_ns()
        self.assertEqual(subject.verify(value,self.root,read_only=False)['status'],'passed')
        self.file.write_bytes(b'OPAQUE-ENCRYPTED-PAYLOAD')  # same size, different bytes/ctime
        with self.assertRaises(ValueError): subject.verify(value,self.root,read_only=False)

    def test_incomplete_upload_share_external_container_and_invalid_sizes_refuse(self):
        for update in ({'Validated':False},{'Validated':1},{'TempMetadata':{}},
                       {'ContainerName':'foreign'},{'Size':0},{'Size':True},{'Size':'-1'},{'Size':str(2**51)}):
            value = copy.deepcopy(self.metadata); value[ATTACHMENT].update(update); self.write_dump(value)
            with self.subTest(update=update), self.assertRaises(ValueError): self.extract()
        for key in ('../outside','UpperCase','a'*33):
            self.write_dump({key:{'Size':1}})
            with self.assertRaises(ValueError): self.extract()

    def test_legacy_defaults_empty_tables_and_null_attachments_are_explicit(self):
        self.assertEqual(subject.attachment_rows(CIPHER,None), [])
        self.assertEqual(subject.attachment_rows(CIPHER,''), [])
        self.assertEqual(subject.attachment_rows(CIPHER,json.dumps({ATTACHMENT:{'Size':1}}))[0]['size'],1)
        self.dump.write_text('USE `vault`;\nCREATE TABLE `Cipher` (\n')
        value = self.extract(); self.assertEqual(value['references'],[])
        self.assertEqual(subject.verify(value,self.root/'absent')['referenced_attachments'],0)

    def test_wrong_table_format_duplicate_reference_schema_and_bounded_input_refuse(self):
        self.write_dump(); good = self.dump.read_text()
        cases = [good.replace('CREATE TABLE `Cipher` (\n',''), good.replace('USE `vault`','USE `elsewhere`'),
                 good.replace('USE `vault`;','USE vault;'), good+good,
                 good.replace('(`Id`, `Attachments`, `Data`) ',''),
                 good.replace('`Data`','`Id`'), good[:-1], good.replace('`Attachments`','`unknown`')]
        for text in cases:
            self.dump.write_text(text)
            with self.subTest(case=cases.index(text)), self.assertRaises(ValueError): self.extract()
        self.dump.write_text(good)
        with patch.object(subject,'MAX_LINE',10), self.assertRaises(ValueError): self.extract()
        with self.assertRaises(ValueError): subject.extract(self.dump,'vault',self.started,max_bytes=10,deadline=time.monotonic()+5)
        with self.assertRaises(ValueError): subject.extract(self.dump,'vault',self.started,max_bytes=1024**2,deadline=0)
        self.dump.unlink(); self.dump.symlink_to(self.file)
        with self.assertRaises(OSError): self.extract()

    def test_protocol_index_rejects_unknown_fields_paths_duplicates_and_clock_regression(self):
        self.write_dump(); good = self.extract()
        changes = [lambda v:v.update(extra=True),lambda v:v.update(schema='other'),
            lambda v:v.update(database='../outside'),lambda v:v.update(export_started_ns=True),
            lambda v:v['references'].append(v['references'][0]),
            lambda v:v['references'][0].update(path='../outside'),
            lambda v:v['references'][0].update(size=True)]
        for change in changes:
            value=copy.deepcopy(good); change(value)
            with self.assertRaises(ValueError): subject.validate(value)
        with patch.object(subject.time,'time_ns',return_value=self.started-1), self.assertRaises(ValueError):
            subject.verify(good,self.root,read_only=False)

    def test_file_size_links_and_symlinked_parents_cannot_pass_pairing(self):
        self.write_dump(); value = self.extract()
        for mode in ('size','link','symlink','parent'):
            with tempfile.TemporaryDirectory() as directory:
                root=Path(directory); parent=root/CIPHER; parent.mkdir()
                selected=parent/ATTACHMENT
                if mode=='size': selected.write_bytes(b'partial')
                if mode=='link': os.link(self.file,selected)
                if mode=='symlink': selected.symlink_to(self.file)
                if mode=='parent': parent.rmdir(); parent.symlink_to(self.file.parent)
                with self.subTest(mode=mode), self.assertRaises((ValueError,OSError)):
                    subject.verify(value,root,read_only=False)
                if mode=='link': selected.unlink()


if __name__=='__main__': unittest.main()
