"""Private helper entry points reject unbound inputs and preserve key ownership."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_sqlcipher
import backup_sqlite
import backup_snapshot_host
from private_io import encoded,write_new


class CopyEntrypointTests(unittest.TestCase):
    def setUp(self):
        mask=os.umask(0o077);self.addCleanup(os.umask,mask)
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve();self.root.chmod(0o700)

    def cipher(self, *, backend='sqlcipher', mutate=False, request=None, main=False):
        root=self.root;key=root/'key';key.write_bytes(b'existing private key');key.chmod(0o600)
        (root/'request.json').write_bytes(encoded(request or {'timeout_seconds':30,'max_bytes':4096}))
        connector=object();calls=[]
        def export(*args,**kwargs):
            calls.append((args,kwargs))
            self.assertIs(kwargs['connect'],connector);self.assertTrue(kwargs['cipher'])
            if mutate:key.write_bytes(b'replaced')
            return {'integrity_check':'ok'}
        modules={'pegaprox':SimpleNamespace(),'pegaprox.core':SimpleNamespace(
            dbcrypto=SimpleNamespace(BACKEND=backend,connect=connector))}
        real_path=Path
        saved_path=sys.path[:]
        self.addCleanup(lambda:sys.path.__setitem__(slice(None),saved_path))
        with patch.dict(sys.modules,modules),patch.dict(os.environ,{
            'HOMELAB_BACKUP_DISPOSABLE_COPY':'yes','PEGAPROX_KEY_FILE':str(key)}), \
            patch.object(backup_sqlcipher.sys,'argv',['copy']),patch('logging.disable'), \
            patch('pathlib.Path',side_effect=lambda p:root if p=='/recovery' else real_path(p)), \
            patch.object(backup_sqlcipher,'Path',side_effect=lambda p:root if p=='/recovery' else real_path(p)), \
            patch.object(backup_sqlcipher,'export_copy',side_effect=export), \
            patch.object(backup_sqlite,'export_copy',side_effect=export):
            if main:runpy.run_module('backup_sqlcipher',run_name='__main__')
            else:backup_sqlcipher.run()
        return calls

    def test_cipher_wrapper_binds_existing_key_parameters_and_result(self):
        calls=self.cipher(main=True)
        self.assertEqual(len(calls),1)
        self.assertEqual(calls[0][0],(self.root,self.root/'source.db',self.root/'export.db'))
        self.assertEqual(json.loads((self.root/'result.json').read_text()),{'integrity_check':'ok'})
        self.assertEqual((self.root/'key').read_bytes(),b'existing private key')

    def test_cipher_wrapper_refuses_backend_key_change_and_unknown_parameters(self):
        for options in ({'backend':'sqlite'},{'mutate':True},{'request':{'timeout_seconds':30,'max_bytes':4096,'extra':True}}):
            with self.subTest(options=options),self.assertRaises(ValueError):self.cipher(**options)
            self.assertFalse((self.root/'result.json').exists())
        with patch.object(sys,'argv',['copy','unexpected']),self.assertRaises(ValueError):backup_sqlcipher.run()
        with patch.dict(os.environ,{'HOMELAB_BACKUP_DISPOSABLE_COPY':'no'}), \
             patch.object(sys,'argv',['copy']),self.assertRaisesRegex(SystemExit,'Isolated cipher export failed'):
            runpy.run_module('backup_sqlcipher',run_name='__main__')

    def test_host_main_installs_interrupt_handlers_and_uses_only_views_command(self):
        handlers={};stdin=SimpleNamespace(buffer=io.BytesIO());stdout=SimpleNamespace(buffer=io.BytesIO())
        with patch.dict(os.environ,{'SSH_ORIGINAL_COMMAND':'views'}),patch.object(sys,'argv',['host']), \
             patch.object(sys,'stdin',stdin),patch.object(sys,'stdout',stdout), \
             patch.object(backup_snapshot_host.signal,'signal',side_effect=lambda s,h:handlers.update({s:h})), \
             patch.object(backup_snapshot_host,'serve') as serve:
            backup_snapshot_host.main();serve.assert_called_once_with(stdin.buffer,stdout.buffer)
            self.assertEqual(len(handlers),3)
            with self.assertRaises(InterruptedError):next(iter(handlers.values()))(15,None)
        with patch.object(sys,'argv',['host','untrusted']),self.assertRaisesRegex(SystemExit,'File-view operation refused'):
            runpy.run_module('backup_snapshot_host',run_name='__main__')

    def test_missing_directory_releases_intermediate_descriptor(self):
        root=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,root)
        real_dup=os.dup;opened=[]
        def duplicate(fd):
            result=real_dup(fd);opened.append(result);return result
        with patch.object(backup_snapshot_host.os,'dup',side_effect=duplicate),self.assertRaises(FileNotFoundError):
            backup_snapshot_host.directory(root,'missing/child')
        for fd in opened:
            with self.assertRaises(OSError):os.fstat(fd)


if __name__=='__main__':unittest.main()
