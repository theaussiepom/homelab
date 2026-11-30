"""Restricted file-view bootstrap source, retained identity and secret boundary."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_access as subject
import nfs_access
import yaml


class BackupAccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_bundle_contains_only_public_host_dependencies_and_verifies_before_import(self):
        value = subject.bundle(self.root)
        directory = self.root/'host-bundle/applications'
        self.assertEqual(sorted(p.name for p in directory.iterdir()), sorted(subject.FILES))
        digest = hashlib.sha256()
        for path in sorted(directory.iterdir()):
            compile(path.read_text(), str(path), 'exec')
            digest.update(('applications/'+path.name).encode())
            digest.update(hashlib.sha256(path.read_bytes()).digest())
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(value['backup_source_hash'], digest.hexdigest())
        launcher = (self.root/'host-backup-launcher.py').read_text()
        compile(launcher, 'launcher', 'exec')
        self.assertLess(launcher.index('verify('+repr(value['backup_destination'])),
                        launcher.index('import backup_snapshot_host'))
        self.assertIn('owner=0', launcher)
        self.assertNotIn('nfs_host_helper', launcher)
        for env in ({}, {'SSH_ORIGINAL_COMMAND':'anything'}, {'SSH_ORIGINAL_COMMAND':'views'}):
            # Wrong actor/command is rejected before source or namespace access.
            with patch.dict(os.environ, env, clear=True), patch.object(os, 'geteuid', return_value=501), \
                    patch.object(sys, 'argv', ['launcher']), self.assertRaises(SystemExit):
                exec(compile(launcher, 'launcher', 'exec'), {'__name__':'__main__'})

    def test_frozen_bundle_validates_live_policy_without_checkout_imports(self):
        subject.bundle(self.root)
        directory = self.root/'host-bundle/applications'
        public = 'synthetic public recovery fixture'
        job = {
            'destination': {'server':'192.0.2.50', 'port':8007, 'datastore':'recovery',
                'namespace':'applications', 'fingerprint':':'.join(['ab']*32),
                'auth_id':'example@pbs!backup', 'backup_id':'guest-123'},
            'schedule': {'calendar':'daily', 'jitter_seconds':0, 'enabled':False},
            'limits': {'max_bytes':1048576, 'max_files':100, 'timeout_seconds':60},
            'secrets': {name:{'type':'file', 'path':'/controller/'+name}
                for name in ('password','encryption_key')},
            'capture': {'pause':[], 'database_lock':[], 'influx_tokens':{}, 'file_views':'zfs'},
            'staging': {'path':'/srv/backup-stage', 'size_bytes':4194304},
            'transport': {'device':'eth1', 'address':'192.0.2.10'},
            'group': {'name':'example', 'member':'guest-123'},
            'recovery_public_key': {'pem':public, 'sha256':hashlib.sha256(public.encode()).hexdigest(),
                'fingerprint':'a'*64},
        }
        program = '''import json, sys
sys.path.insert(0, sys.argv[1])
import backup_snapshot_host
job = json.load(sys.stdin)
backup_snapshot_host.backup_policy.validate(job)
job['capture']['database_live'] = {'mariadb': {'schemas': ['example']}}
backup_snapshot_host.backup_policy.validate(job)
job['capture']['database_live']['mariadb']['schemas'] = ['mysql']
try:
    backup_snapshot_host.backup_policy.validate(job)
except ValueError:
    pass
else:
    raise AssertionError('Bundled policy accepted a system schema')
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', program, str(directory)],
            input=json.dumps(job), text=True, capture_output=True, cwd=self.root, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_shared_transport_selects_only_backup_play_and_backup_secret(self):
        key = self.root/'operator'; key.write_text('not-read-by-fixture')
        known = self.root/'known'; known.touch()
        raw = b'-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only\n'
        calls = []
        def execute(argv, **kwargs):
            calls.append(argv)
            if argv[0] == 'docker':
                private = next(a[:-len(':/secret-transport')] for a in argv if a.endswith(':/secret-transport'))
                target = Path(private)/'key'; target.write_bytes(raw); target.chmod(0o600)
                extra = json.loads(argv[-1])
                self.assertEqual(extra['backup_secret_transport'], '/secret-transport')
                self.assertIn('/src/proxmox/bootstrap/ansible/host-backup.yml', argv)
                self.assertNotIn('nfs_host_helper.py', str(argv))
            else:
                self.assertEqual(argv[:4], ['gh','secret','set','PROXMOX_BACKUP_SSH_KEY'])
                self.assertEqual(kwargs['input'], raw)
                self.assertNotIn(raw.decode(), str(argv))
            return subprocess.CompletedProcess(argv, 0)
        with patch.dict(os.environ, HOMELAB_SSH_KEY=str(key), HOMELAB_KNOWN_HOSTS=str(known)), \
                patch.object(nfs_access.cd_access, 'environment'), \
                patch.object(nfs_access.cd_access, 'github', return_value={'name':'PROXMOX_BACKUP_SSH_KEY'}), \
                patch.object(nfs_access.subprocess, 'run', side_effect=execute):
            result = nfs_access.setup('example/site', ['backup'], '198.18.25.1', '198.18.25.10',
                                      self.root/'attempt', capability='backup')
        self.assertEqual(len(calls), 2)
        self.assertFalse(result['key_rotated']); self.assertFalse(result['guest_mounts_changed'])
        with self.assertRaises(nfs_access.Refused):
            nfs_access.setup('example/site', ['backup'], '198.18.25.1', '198.18.25.10',
                             self.root/'invalid', capability='arbitrary-play')

    def test_play_pins_root_source_before_authorization_and_probes_without_capture(self):
        plays = yaml.safe_load((subject.ROOT/'proxmox/bootstrap/ansible/host-backup.yml').read_text())
        tasks = [t for p in plays for t in p['tasks']]
        install = next(i for i,t in enumerate(tasks) if t['name']=='Verify the entire installed bundle before authorizing it')
        authorize = next(i for i,t in enumerate(tasks) if 'ansible.builtin.lineinfile' in t)
        self.assertLess(install, authorize)
        line = plays[1]['vars']['backup_line']
        self.assertIn('restrict,from=', line); self.assertIn('python3 -I -B', line)
        commands = [t['ansible.builtin.command']['argv'] for t in tasks if 'ansible.builtin.command' in t]
        probe = next(a for a in commands if a[0]=='ssh')
        self.assertEqual(probe[-1], 'version')
        self.assertFalse(any('views' in a or 'zfs' in a for a in commands))
        for argv in commands:
            if argv[0]=='/usr/bin/python3':
                self.assertIn('owner=0', argv[4]); compile(argv[4].replace('{{ backup_verifier }}',''), 'verifier', 'exec')
        self.assertTrue(all(t['ansible.builtin.copy']['force'] is False for t in tasks if 'ansible.builtin.copy' in t))

    def test_cli_keeps_secrets_out_of_failure_and_requires_explicit_arguments(self):
        argv = ['backup-access','--repository','example/site','--host','198.18.25.1',
                '--runner','198.18.25.10','--environment','backup','--out',str(self.root/'attempt')]
        for fail in (False, True):
            with patch.object(sys,'argv',argv), patch.object(nfs_access,'setup',
                    side_effect=ValueError('PRIVATE') if fail else None, return_value={'status':'ready'}) as run, \
                    patch('sys.stdout',new_callable=io.StringIO) as output:
                self.assertEqual(subject.main(), int(fail))
                self.assertNotIn('PRIVATE', output.getvalue())
                self.assertEqual(run.call_args.kwargs, {'capability':'backup'})



    def test_executable_entrypoint_uses_the_same_restricted_setup(self):
        import runpy
        argv=['backup-access','--repository','example/site','--host','198.18.25.1',
              '--runner','198.18.25.10','--environment','backup','--out',str(self.root/'entrypoint')]
        with patch.object(sys,'argv',argv),patch.object(nfs_access,'setup',return_value={'status':'ready'}) as setup, \
                patch('sys.stdout',new_callable=io.StringIO),self.assertRaises(SystemExit) as stopped:
            runpy.run_path(subject.__file__,run_name='__main__')
        self.assertEqual(stopped.exception.code,0)
        self.assertEqual(setup.call_args.kwargs,{'capability':'backup'})

if __name__ == '__main__':
    unittest.main()
