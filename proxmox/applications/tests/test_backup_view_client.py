"""Real pipe handshakes and failure cleanup without SSH or any host snapshot."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_view_client as subject


class ViewClientTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.key = self.root/'key'; self.key.write_bytes(b'invented test key'); self.key.chmod(0o600)
        self.trust = self.root/'trust'; self.trust.write_bytes(b'invented pinned host'); self.trust.chmod(0o600)
        self.cfg = {'paths': {'host_backup_key':str(self.key), 'host_backup_known_hosts':str(self.trust)},
                    'site': {'api_endpoint':'https://192.0.2.1:8006'}, 'guest': {'vmid':123},
                    'app': {'backup': {'invented':'coverage'}}}
        self.generation = 'a'*32; self.peers = []

    def launch(self, program):
        def create(argv, **kwargs):
            self.assertEqual(argv[0], 'ssh')
            peer = subprocess.Popen([sys.executable, '-c', program], **kwargs)
            self.peers.append(peer)
            return peer
        return create

    def program(self, mode='normal'):
        return '''import json,sys
request=json.loads(sys.stdin.readline()); mode='''+repr(mode)+'''
g=request['generation']; schema=request['schema']
response={'schema':schema,'generation':g,'views':[{'path':'/','view':'/.zfs/snapshot/homelab-backup-'+g,
 'dataset':'rpool/data/subvol-123-disk-0','guid':'17'}]}
if mode=='wrong':response['generation']='b'*32
if mode=='partial':sys.stdout.write('{"schema":');sys.stdout.flush();sys.exit(0)
print(json.dumps(response),flush=True)
release=sys.stdin.readline()
if mode=='wrong':sys.exit(0)
assert json.loads(release)=={'action':'release','generation':g}
if mode=='missing':sys.exit(0)
print(json.dumps({'schema':schema,'generation':g,'status':'wrong' if mode=='bad-release' else 'released'}),flush=True)
sys.exit(3 if mode=='exit-error' else 0)
'''

    def test_binding_release_and_exact_host_command(self):
        argv = subject.command(self.cfg)
        self.assertEqual(argv[-2:], ['root@192.0.2.1','views'])
        self.assertIn('StrictHostKeyChecking=yes', argv)
        with subject.lease(self.cfg,self.generation,self.root,launch=self.launch(self.program())) as views:
            self.assertEqual(views[0]['guid'],'17')
        self.assertTrue((self.root/'file-view-released.json').is_file())
        self.assertEqual(self.peers[0].returncode,0)
        self.assertTrue(self.peers[0].stdin.closed and self.peers[0].stdout.closed)

    def test_capture_failure_still_releases_the_owned_views(self):
        with self.assertRaisesRegex(RuntimeError,'capture failed'):
            with subject.lease(self.cfg,self.generation,self.root,launch=self.launch(self.program())):
                raise RuntimeError('capture failed')
        self.assertTrue((self.root/'file-view-released.json').exists())
        self.assertTrue((self.root/'file-view-failed.json').exists())
        self.assertEqual(self.peers[0].returncode,0)

    def test_wrong_identity_partial_eof_and_missing_release_do_not_pass(self):
        for mode in ('wrong','partial','missing','bad-release','exit-error'):
            root = self.root/mode; root.mkdir(mode=0o700)
            with self.subTest(mode=mode), self.assertRaises((ValueError,BrokenPipeError)):
                with subject.lease(self.cfg,self.generation,root,launch=self.launch(self.program(mode))):
                    pass
            self.assertTrue((root/'file-view-failed.json').exists())
            self.assertFalse((root/'file-view-released.json').exists())
            self.assertIsNotNone(self.peers[-1].poll())

    def test_foreign_host_and_key_permissions_refuse_before_launch(self):
        self.cfg['site']['api_endpoint']='https://untrusted.invalid:8006'
        with self.assertRaises(ValueError):subject.command(self.cfg)
        self.cfg['site']['api_endpoint']='https://192.0.2.1:8006'
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):subject.command(self.cfg)

    def test_timeout_cleanup_signals_only_the_owned_process_group(self):
        class Pipe:
            closed=False
            def close(self):self.closed=True
        class Peer:
            pid=12345
            stdin=Pipe();stdout=Pipe()
            def __init__(self):self.waits=0
            def wait(self, timeout=None):
                self.waits+=1
                if self.waits<3:raise subprocess.TimeoutExpired('synthetic peer',timeout)
                return -9
        peer=Peer()
        with patch.object(subject.backup_group,'send'), \
             patch.object(subject.backup_group,'message',side_effect=ValueError('handshake failed')), \
             patch.object(subject.os,'killpg') as kill:
            with self.assertRaisesRegex(ValueError,'handshake failed'):
                with subject.lease(self.cfg,self.generation,self.root,launch=lambda *a,**k:peer):pass
        self.assertEqual([call.args for call in kill.call_args_list],
                         [(12345,subject.signal.SIGTERM),(12345,subject.signal.SIGKILL)])
        self.assertTrue(peer.stdin.closed and peer.stdout.closed)


if __name__=='__main__':unittest.main()
