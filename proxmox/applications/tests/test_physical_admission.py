"""Read-only physical admission rejects uncertain hardware and firewall custody."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import physical_firewall_guard as firewall
import physical_host_facts as facts


class PhysicalAdmission(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_firewall_accepts_only_its_exact_include_or_the_unmodified_package_file(self):
        entry = self.root/'nftables.conf'
        entry.write_bytes(firewall.OWNED)
        with patch.object(firewall.subprocess, 'run', side_effect=AssertionError('No package lookup')):
            self.assertEqual(firewall.admit(entry)['owner'], 'homelab')
        with patch('private_io.regular', return_value=firewall.OWNED), patch('sys.stdout', new_callable=io.StringIO) as output:
            runpy.run_path(firewall.__file__, run_name='__main__')
        self.assertEqual(json.loads(output.getvalue()), {'owner': 'homelab', 'changed': False})
        raw = b'#!/usr/sbin/nft -f\nflush ruleset\n'
        entry.write_bytes(raw)
        checksum = hashlib.md5(raw, usedforsecurity=False).hexdigest()
        def runner(argv, **kwargs):
            self.assertEqual(argv, ['dpkg-query', '--show', '--showformat=${Conffiles}', 'nftables'])
            return subprocess.CompletedProcess(argv, 0, ('\n '+firewall.ENTRY+' '+checksum+'\n').encode(), b'')
        self.assertEqual(firewall.admit(entry, runner=runner)['owner'], 'nftables-package')
        entry.write_bytes(raw+b'# local ownership\n')
        with self.assertRaisesRegex(ValueError, 'customized firewall'):
            firewall.admit(entry, runner=runner)
        for response in (b'', (firewall.ENTRY+' '+checksum+' obsolete').encode(),
                         ((firewall.ENTRY+' '+checksum+'\n')*2).encode()):
            with self.subTest(response=response), self.assertRaises(ValueError):
                firewall.admit(entry, runner=lambda *a, **k: SimpleNamespace(stdout=response, stderr=b''))
        for stdout, stderr in ((b'x'*16385, b''), (b'', b'error')):
            with self.assertRaisesRegex(ValueError, 'bounded'):
                firewall.admit(entry, runner=lambda *a, **k: SimpleNamespace(stdout=stdout, stderr=stderr))

    def test_command_limits_and_private_marker_validation(self):
        with patch.object(facts.subprocess, 'run', return_value=SimpleNamespace(stdout=b'{}', stderr=b'')):
            self.assertEqual(facts.command(['example']), '{}')
        for stdout, stderr in ((b'x'*32769, b''), (b'{}', b'warning')):
            with patch.object(facts.subprocess, 'run', return_value=SimpleNamespace(stdout=stdout, stderr=stderr)), self.assertRaises(ValueError):
                facts.command(['example'])
        marker = self.root/'marker.json'; marker.write_text('{"public":true}'); marker.chmod(0o600)
        good = dict(st_mode=stat.S_IFREG|0o600, st_uid=0, st_nlink=1, st_size=15)
        with patch.object(facts.os, 'fstat', return_value=SimpleNamespace(**good)):
            self.assertEqual(facts.private_json(marker), {'public': True})
        for change in ({'st_mode': stat.S_IFIFO|0o600}, {'st_uid': 1000}, {'st_nlink': 2},
                       {'st_mode': stat.S_IFREG|0o644}, {'st_size': 16385}):
            with self.subTest(change=change), patch.object(facts.os, 'fstat', return_value=SimpleNamespace(**(good|change))), self.assertRaises(ValueError):
                facts.private_json(marker)
        link = self.root/'link'; link.symlink_to(marker)
        with self.assertRaises(OSError): facts.private_json(link)

    def test_facts_require_completed_cloud_init_and_an_actual_ssd_root(self):
        status = {'status': 'done', 'errors': [], 'recoverable_errors': {}}
        root = {'filesystems': [{'source': '/dev/sda2', 'fstype': 'ext4', 'uuid': '12345678-abcd'}]}
        disk = {'name': 'sda', 'type': 'disk', 'tran': 'usb', 'rota': False, 'ro': False}
        devices = {'blockdevices': [{'name': 'sda2', 'type': 'part', 'children': [disk]}]}
        def command(argv):
            return json.dumps({'cloud-init': status, 'findmnt': root, 'lsblk': devices}[argv[0]])
        texts = {'/etc/os-release': 'NAME=Raspberry Pi OS\nVERSION_ID="13"\n',
            '/proc/device-tree/model': 'Raspberry Pi 4 Model B Rev 1.5\0',
            '/sys/class/net/eth0/address': '02:00:00:00:00:07\n',
            '/etc/machine-id': 'a'*32+'\n', '/etc/ssh/ssh_host_ed25519_key.pub': 'ssh-ed25519 PUBLIC\n'}
        with (patch.object(facts, 'command', side_effect=command), patch.object(Path, 'read_text', autospec=True,
            side_effect=lambda path: texts[str(path)]), patch.object(facts, 'private_json', return_value={'marker': True}),
            patch.object(facts.platform, 'machine', return_value='aarch64'), patch.object(facts.platform, 'node', return_value='pi-router')):
            observed = facts.facts()
            self.assertTrue(observed['cloud_init_done']); self.assertTrue(observed['ssd_root'])
            self.assertEqual(observed['release'], '13'); self.assertEqual(observed['bootstrap'], {'marker': True})
            with (patch.object(facts.subprocess, 'run', side_effect=lambda argv, **kw:
                    SimpleNamespace(stdout=command(argv).encode(), stderr=b'')),
                patch.object(facts.os, 'open', return_value=99), patch.object(facts.os, 'close'),
                patch.object(facts.os, 'read', return_value=b'{"marker":true}'),
                patch.object(facts.os, 'fstat', return_value=SimpleNamespace(
                    st_mode=stat.S_IFREG|0o600, st_uid=0, st_nlink=1, st_size=15)),
                patch('sys.stdout', new_callable=io.StringIO) as output):
                runpy.run_path(facts.__file__, run_name='__main__')
            self.assertEqual(json.loads(output.getvalue()), observed)
            for key, value in [('status', 'running'), ('errors', ['failed']), ('recoverable_errors', {'stage': ['failed']})]:
                original = status[key]; status[key] = value
                self.assertFalse(facts.facts()['cloud_init_done']); status[key] = original
            for key, value in [('tran', 'mmc'), ('rota', True), ('ro', True), ('name', 'mmcblk0')]:
                original = disk[key]; disk[key] = value
                self.assertFalse(facts.facts()['ssd_root']); disk[key] = original
            devices['blockdevices'] = []
            self.assertFalse(facts.facts()['ssd_root'])
            root['filesystems'] = []
            with self.assertRaises(ValueError): facts.facts()


if __name__ == '__main__':
    unittest.main()
