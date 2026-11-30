"""Database/file index handoff, exact ownership and archive correspondence."""
import copy
import json
from pathlib import Path
import time
import unittest
from unittest.mock import patch

import backup_file_pairs as subject
import backup_group
import test_backup_controller as fixture_controller
from private_io import encoded, write_new
from test_backup_bitwarden_pair import CIPHER, ATTACHMENT, sql
from test_backup_authentik_pair import dump


class FilePairsTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture_controller.ControllerTests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.group=copy.deepcopy(self.fixture.group)
        self.group.update(dependencies={'one':['two'],'two':[]}, file_pairs={'vault':{
            'method':'bitwarden-attachments','database':'vault','consumer':'one','producer':'two','producer_app':'mariadb'}})
        self.payload=self.fixture.tmp/'payload'; self.payload.mkdir(mode=0o700)
        (self.payload/'mariadb').mkdir(mode=0o700)
        self.attachments=self.fixture.tmp/'attachments'; (self.attachments/CIPHER).mkdir(parents=True,mode=0o700)
        (self.attachments/CIPHER/ATTACHMENT).write_bytes(b'test')
        self.started=time.time_ns()
        metadata={'schema':'homelab-mariadb-live-export-v1','schemas':['vault'],'export_started_ns':self.started}
        write_new(self.payload/'mariadb/metadata.json',encoded(metadata))
        raw=json.dumps({ATTACHMENT:{'Size':'4','Validated':True}})
        write_new(self.payload/'mariadb/applications.sql', ('USE `vault`;\nCREATE TABLE `Cipher` (\n'
            'INSERT INTO `Cipher` (`Id`, `Attachments`) VALUES ('+sql(CIPHER)+','+sql(raw)+');\n').encode())
        self.producer={'applications':{'mariadb':{'adapter':'mariadb'}},'job':{'group':{'member':'two'},
            'capture':{'database_live':{'mariadb':{'schemas':['vault']}}},'limits':{'max_bytes':1024**2}}}
        self.consumer={'job':{'group':{'member':'one'}},'applications':{'vault':{'adapter':'bitwarden',
            'live_capture':{'database_files':'bitwarden-attachments'},'storage':{'data':{'path':'/srv/vault','include':True}}}}}

    def produce(self):
        return subject.produce(self.producer,self.group,self.payload,time.monotonic()+5)

    def test_index_is_sealed_with_database_and_verified_against_the_selected_file_view(self):
        value=self.produce()
        self.assertEqual(json.loads((self.payload/'database-file-references.json').read_text()),value)
        self.assertEqual(subject.received(self.group,'one',value),value)
        actual=subject.backup_bitwarden_pair.verify
        with patch.object(subject.backup_files,'locate',return_value=self.attachments) as locate, \
                patch.object(subject.backup_bitwarden_pair,'verify',side_effect=lambda value,path:actual(value,path,read_only=False)):
            result=subject.verify(self.consumer,self.group,[],value)
        locate.assert_called_once_with([], '/srv/vault/attachments')
        self.assertEqual(result['vault']['referenced_attachments'],1)
        self.assertFalse(result['vault']['distributed_transaction'])
        self.assertFalse(result['vault']['contents_decrypted'])

    def test_foreign_missing_and_unbound_reference_indexes_refuse(self):
        index=self.produce()
        for bad in ({}, {'foreign':index['vault']}, {'vault':{**index['vault'],'database':'elsewhere'}}):
            with self.subTest(bad=list(bad)), self.assertRaises(ValueError): subject.received(self.group,'one',bad)
            with self.assertRaises(ValueError): subject.validate_produced(self.group,'two',bad)
        with self.assertRaises(ValueError): subject.validate_produced(self.group,'one',index)
        with self.assertRaises(ValueError): subject.received(self.group,'two',index)
        self.assertEqual(subject.validate_produced(self.group,'one',{}),{})
        self.assertEqual(subject.received(self.group,'two',{}),{})

    def test_same_guest_pair_refuses_because_its_file_view_precedes_its_database_export(self):
        self.group['file_pairs']['vault']['consumer']='two'
        self.group['dependencies']['one']=[]
        with self.assertRaises(ValueError): backup_group.configuration(self.group)
        self.group['file_pairs']['vault']['consumer']='one'; self.group['dependencies']['one']=['two']
        self.group['members']['two']['node']='another-node'
        with self.assertRaises(ValueError): backup_group.configuration(self.group)

    def test_only_actual_live_producer_and_matching_native_metadata_are_admitted(self):
        self.producer['applications']['mariadb']['adapter']='postgresql'
        with self.assertRaises(ValueError): self.produce()
        self.producer['applications']['mariadb']['adapter']='mariadb'
        self.producer['job']['capture']['database_live']={}
        with self.assertRaises(ValueError): self.produce()

    def test_malformed_pair_graph_and_foreign_consumer_cannot_authorize_a_file_read(self):
        for update in ({'producer':'foreign'}, {'method':'shell'}, {'database':'../foreign'}, {'producer_app':''}):
            value=copy.deepcopy(self.group); value['file_pairs']['vault'].update(update)
            with self.assertRaises(ValueError): backup_group.configuration(value)
        value=copy.deepcopy(self.group); value['dependencies']['one']=[]
        with self.assertRaises(ValueError): backup_group.configuration(value)
        index=self.produce(); self.consumer['applications']['vault']['adapter']='unrelated'
        with patch.object(subject.backup_files,'locate') as locate, self.assertRaises(ValueError):
            subject.verify(self.consumer,self.group,[],index)
        locate.assert_not_called()

    def test_authentik_native_export_projection_and_owned_media_binding(self):
        self.group['file_pairs']={'identity':{'method':'authentik-files','database':'identity',
            'consumer':'one','producer':'two','producer_app':'postgres'}}
        self.producer['applications']={'postgres':{'adapter':'postgresql'}}
        folder=self.payload/'postgres'; folder.mkdir(mode=0o700)
        write_new(folder/'export-clock.json',encoded({'export_started_ns':self.started}))
        write_new(folder/'cluster.sql',dump(icon='').encode())
        index=self.produce(); self.assertEqual(index['identity']['references'],[])
        self.consumer['applications']={'identity':{'adapter':'authentik',
            'live_capture':{'database_files':'authentik-files'},'storage':{
                'data':{'path':'/srv/identity','include':True},'media':{'path':'/srv/media','include':True}}}}
        with patch.object(subject.backup_files,'locate',return_value=self.attachments):
            self.assertEqual(subject.verify(self.consumer,self.group,[],index)['identity']['status'],'passed')
        self.producer['applications']['postgres']['adapter']='other'
        with self.assertRaises(ValueError): self.produce()

    def test_runtime_settings_reject_other_databases_and_nonlocal_or_indirect_stores(self):
        subject.runtime_settings('bitwarden',['BW_DB_DATABASE=vault'],'vault')
        subject.runtime_settings('authentik',['AUTHENTIK_POSTGRESQL__NAME=identity',
            'AUTHENTIK_STORAGE__BACKEND=file','AUTHENTIK_STORAGE__FILE__PATH=/data'],'identity')
        for adapter,base,bad in (
            ('bitwarden',['BW_DB_DATABASE=vault'],'GLOBALSETTINGS__ATTACHMENT__BASEDIRECTORY=/other'),
            ('bitwarden',['BW_DB_DATABASE=vault'],'globalSettings__attachment__connectionString=external'),
            ('bitwarden',['BW_DB_DATABASE=vault'],'globalSettings__attachment__baseDirectory_FILE=/secret'),
            ('bitwarden',['BW_DB_DATABASE=vault'],'globalSettings:attachment:baseDirectory=/other'),
            ('bitwarden',['BW_DB_DATABASE=vault'],'bw_db_database=vault'),
            ('authentik',['AUTHENTIK_POSTGRESQL__NAME=identity'],'AUTHENTIK_STORAGE__BACKEND=s3'),
            ('authentik',['AUTHENTIK_POSTGRESQL__NAME=identity'],'AUTHENTIK_STORAGE__MEDIA__FILE__PATH=/media'),
            ('authentik',['AUTHENTIK_POSTGRESQL__NAME=identity'],'AUTHENTIK_STORAGE__BACKEND__FILE=/private'),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                subject.runtime_settings(adapter,base+[bad],'vault' if adapter=='bitwarden' else 'identity')
        for environment in ([], ['missing-equals'], ['BW_DB_DATABASE=elsewhere']):
            with self.assertRaises(ValueError): subject.runtime_settings('bitwarden',environment,'vault')

    def test_runtime_inspection_has_exact_container_mounts_and_removes_private_env_scratch(self):
        record=self.consumer['applications']['vault']
        record['producer']={'type':'compose','file':'/opt/homelab-app/vault.yml',
                            'project':'vault','services':['vault']}
        cid='a'*64; operation=self.fixture.tmp/'runtime'; operation.mkdir(mode=0o700)
        actual={'id':cid,'running':True,'project':'vault','service':'vault',
            'environment':['BW_DB_DATABASE=vault','PRIVATE_SECRET=never-returned'],
            'mounts':[{'Destination':'/etc/bitwarden','Source':'/srv/vault','Type':'bind'}]}
        class Engine:
            def run(self,argv,output):
                write_new(output,(cid+'\n').encode() if argv[1]=='compose' else encoded(actual))
        subject.runtime(self.consumer,self.group,operation,Engine())
        self.assertEqual(list(operation.glob('*runtime*.json')),[])
        (operation/'vault-pair-containers').unlink()
        class FailedInspect:
            def run(self,argv,output):
                if argv[1]=='compose':write_new(output,(cid+'\n').encode())
                else:raise RuntimeError('inspect transport failed before output')
        with self.assertRaisesRegex(RuntimeError,'inspect transport'):
            subject.runtime(self.consumer,self.group,operation,FailedInspect())
        self.assertEqual(list(operation.glob('*runtime*.json')),[])
        for key,value in [('running',False),('mounts',[{'Destination':'/etc/bitwarden','Source':'/foreign','Type':'bind'}]),
                          ('mounts',actual['mounts']+[{'Destination':'/etc/bitwarden/attachments','Source':'/foreign'}])]:
            (operation/'vault-pair-containers').unlink()
            prior=actual[key]; actual[key]=value
            with self.assertRaises(ValueError): subject.runtime(self.consumer,self.group,operation,Engine())
            self.assertEqual(list(operation.glob('*runtime*.json')),[]); actual[key]=prior


if __name__=='__main__': unittest.main()
