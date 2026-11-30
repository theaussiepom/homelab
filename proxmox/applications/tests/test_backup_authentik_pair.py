"""Actual file races and native PostgreSQL COPY reference projection."""
import copy
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import backup_authentik_pair as subject


def dump(*, icon='logo.png', report='', completed='t', namespace='public'):
    rows = ['\\connect -reuse-previous=on "dbname=\'identity\'"', 'SET statement_timeout = 0;']
    for table, (_, fields) in subject.FIELDS.items():
        columns = ['id',*fields]
        values = ['1',*[icon if field == 'meta_icon' else '' for field in fields]]
        if table == 'authentik_brands_brand':
            values = ['1','/static/brand.svg','https://example.test/icon.png','fa://icon']
        if table == 'authentik_reports_dataexport':
            columns.append('completed'); values = ['1',report,completed]
        rows += ['COPY '+namespace+'.'+table+' ('+', '.join(columns)+') FROM stdin;', '\t'.join(values), r'\.']
    return '\n'.join(rows)+'\n'


class AuthentikPairTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.media=self.root/'media'; (self.media/'public').mkdir(parents=True)
        self.data=self.root/'data'; (self.data/'reports/public').mkdir(parents=True)
        self.logo=self.media/'public/logo.png'; self.logo.write_bytes(b'logo')
        self.started=time.time_ns(); self.source=self.root/'cluster.sql'; self.source.write_text(dump())

    def extract(self, **kwargs):
        return subject.extract(self.source,'identity',self.started,max_bytes=1024**2,
                               deadline=kwargs.get('deadline',time.monotonic()+5))

    def verify(self, value):
        return subject.verify(value,{'media':self.media,'data':self.data},read_only=False)

    def test_copy_escapes_and_nulls(self):
        self.assertIsNone(subject.cell(r'\N'))
        self.assertEqual(subject.cell(r'a\tb\nc\rd\be\ff\vg\\h\141\x62\q'), 'a\tb\nc\rd\be\ff\vg\\habq')
        for value in ('bad\\',r'\x!'):
            with self.assertRaises(ValueError): subject.cell(value)

    def test_exact_captured_references_and_external_content_limits(self):
        self.source.write_text(dump()+'\\connect postgres\nCOPY public.other (content) FROM stdin;\n'
                               'COPY public.authentik_core_application INVALID;\n\\.\n')
        value=self.extract()
        self.assertEqual(value['references'],[{'storage':'media','path':'public/logo.png'}])
        self.assertEqual(value['not_local'],{'external':2,'static':1})
        self.assertFalse(self.verify(value)['external_content_backed_up'])
        with self.assertRaises(ValueError): subject.verify(value,{'media':self.media})

    def test_add_delete_replace_and_same_size_write(self):
        value=self.extract(); (self.media/'public/new.png').write_bytes(b'new')
        self.assertEqual(self.verify(value)['status'],'passed')
        self.logo.unlink()
        with self.assertRaises(FileNotFoundError): self.verify(value)
        self.logo.write_bytes(b'logo')
        with self.assertRaises(ValueError): self.verify(value)
        self.started=time.time_ns(); value=self.extract(); self.logo.write_bytes(b'edit')
        with self.assertRaises(ValueError): self.verify(value)

    def test_reports_themes_and_tenant_paths(self):
        for name in ('logo-light.png','logo-dark.png'):
            (self.media/'public'/name).write_bytes(b'theme')
        (self.data/'reports/public/data.csv').write_bytes(b'data')
        self.started=time.time_ns(); self.source.write_text(dump(icon='logo-%(theme)s.png',report='data.csv'))
        value=self.extract(); self.assertEqual(self.verify(value)['referenced_local_files'],3)
        self.source.write_text(dump(report='data.csv',completed='f'))
        with self.assertRaises(ValueError): self.extract()
        self.source.write_text(dump(completed='f')); self.extract()
        self.source.write_text(dump()+dump(namespace='tenant'))
        value=self.extract()
        with self.assertRaises(FileNotFoundError): self.verify(value)

    def test_malformed_or_changed_schema_never_becomes_empty_success(self):
        original=dump()
        bad = [original[:-3], original.replace('meta_icon','unqualified'), original.replace('1\tlogo.png','1\tlogo.png\textra'),
               original.replace('COPY public.authentik_core_source','COPY public.unknown'),
               original+original, original.replace('dbname=\'identity\'','dbname=\'foreign\''),
               original.replace('\\connect -reuse-previous=on "dbname=\'identity\'"','\\connect "unsupported-name"'),
               original.replace(' (id, meta_icon)',' (id, id, meta_icon)'),
               original.replace('COPY public.authentik_core_application','COPY invalid table'), '']
        for raw in bad:
            with self.subTest(raw=raw[:90]):
                self.source.write_text(raw)
                with self.assertRaises(ValueError): self.extract()
        self.source.write_text(original)
        with self.assertRaises(ValueError): self.extract(deadline=time.monotonic()-1)
        with patch.object(subject,'MAX_REFERENCES',0), self.assertRaises(ValueError): self.extract()

    def test_paths_index_validation_and_unsafe_files(self):
        for name in ('../secret','/absolute','a//b','a/./b','a/../b','name with spaces','s3://bucket/key','x'*1025):
            self.source.write_text(dump(icon=name))
            with self.subTest(name=name), self.assertRaises(ValueError): self.extract()
        self.source.write_text(dump()); value=self.extract()
        for update in ({'schema':'foreign'}, {'database':'../wrong'}, {'export_started_ns':True},
                       {'references':[{'storage':'other','path':'public/logo.png'}]},
                       {'references':[{'storage':'data','path':'public/logo.png'}]},
                       {'references':value['references']*2}, {'not_local':{'static':-1,'external':0}}):
            with self.subTest(update=update), self.assertRaises(ValueError): subject.validate({**value,**update})
        with patch.object(subject.time,'time_ns',return_value=0), self.assertRaises(ValueError): self.verify(value)
        self.logo.unlink(); self.logo.symlink_to(self.source)
        with self.assertRaises(ValueError): self.verify(value)
        self.logo.unlink(); os.link(self.source,self.logo)
        with self.assertRaises(ValueError): self.verify(value)
        self.logo.unlink(); (self.media/'public').rmdir(); (self.media/'public').symlink_to(self.data)
        with self.assertRaises(OSError): self.verify(value)


if __name__ == '__main__': unittest.main()
