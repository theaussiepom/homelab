"""Exercise the flash boundary with synthetic media; never open a block device."""
import copy
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import plistlib
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

import physical_flash as flash
from private_io import encoded, read_json, sha, write_new
from test_physical_onboarding import image, settings


class Response(io.BytesIO):
    def __init__(self, value, url):
        super().__init__(value)
        self.url = url

    def geturl(self):
        return self.url


class Flash(unittest.TestCase):
    def test_cli_requires_an_explicit_operation_and_reports_only_public_results(self):
        with patch.object(flash, 'read_json', return_value={'settings': True}), \
             patch.object(flash, 'prepare', return_value={'configuration': {'target': 'pi-router'},
                 'image': {'release_date': '2026-12-05'}}) as prepare, patch('builtins.print') as output:
            flash.main(['prepare', '--settings', '/settings', '--bundle', '/bundle', '--fleet-key', '/key'])
            prepare.assert_called_once_with({'settings': True}, Path('/bundle'), Path('/key'))
            self.assertEqual(json.loads(output.call_args.args[0]), {'status': 'prepared',
                'target': 'pi-router', 'image_release': '2026-12-05', 'media_written': False})
        with patch.object(flash, 'write_bundle', return_value={'exit_code': 0}) as write, patch('builtins.print'):
            flash.main(['write', '--bundle', '/bundle', '--device', '/dev/disk7',
                        '--confirm-erase-device', '/dev/disk7'])
            write.assert_called_once_with(Path('/bundle'), '/dev/disk7', '/dev/disk7')
        with patch.object(flash.sys, 'argv', ['physical_flash.py', '--help']), \
             patch('sys.stdout', new_callable=io.StringIO), self.assertRaises(SystemExit) as caught:
            runpy.run_path(flash.__file__, run_name='__main__')
        self.assertEqual(caught.exception.code, 0)

    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.payload = bytes(range(256)) * 32
        self.compressed = lzma.compress(self.payload)
        self.image = dict(image(), size=len(self.compressed), extract_size=len(self.payload),
            sha256=hashlib.sha256(self.compressed).hexdigest(),
            extract_sha256=hashlib.sha256(self.payload).hexdigest())
        self.bundle = self.root / 'bundle'
        self.key = self.root / 'access'

    def opener(self, url, timeout):
        self.assertEqual(timeout, 60)
        if url == flash.onboarding.OS_CATALOGUE:
            data = encoded({'os_list': [{**self.image, 'devices': ['pi4-64bit'],
                'image_download_size': len(self.compressed)}]})
        elif url == self.image['url'] + '.sha256':
            data = (self.image['sha256'] + '  ' + self.image['url'].rsplit('/',1)[-1] + '\n').encode()
        else:
            self.assertEqual(url, self.image['url'])
            data = self.compressed
        return Response(data, url)

    def prepared(self):
        return flash.prepare(settings(), self.bundle, self.key, opener=self.opener)

    def test_prepare_creates_reusable_access_and_distinct_host_identities(self):
        first = self.prepared()
        self.assertEqual((self.bundle / 'os.img').read_bytes(), self.payload)
        self.assertEqual(first['files']['os.img'], self.image['extract_sha256'])
        self.assertEqual(os.stat(self.key).st_mode & 0o777, 0o600)
        private = self.key.read_bytes()
        other = flash.prepare(settings(), self.root / 'other', self.key, opener=self.opener)
        self.assertEqual(first['access_public_key'], other['access_public_key'])
        self.assertNotEqual(first['host_public_key'], other['host_public_key'])
        self.assertEqual(self.key.read_bytes(), private)
        self.assertNotIn(private, (self.bundle / 'user-data').read_bytes())
        self.assertNotIn('write-started.json', [p.name for p in self.bundle.iterdir()])
        with self.assertRaises(FileExistsError):
            self.prepared()

    def test_existing_access_material_is_not_rotated_or_silently_repaired(self):
        flash.access_key(self.key)
        (self.root / 'access.pub').write_text('other\n')
        original = self.key.read_bytes()
        with self.assertRaises(ValueError):
            flash.access_key(self.key)
        self.assertEqual(self.key.read_bytes(), original)
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            flash.access_key(self.key)
        rsa = generate_private_key(public_exponent=65537, key_size=2048)
        path = self.root / 'rsa'
        write_new(path, flash.private(rsa))
        with self.assertRaises(ValueError):
            flash.access_key(path)

    def test_public_download_origin_size_and_redirect_refusals(self):
        with self.assertRaises(ValueError):
            flash.fetch('https://example.invalid/image', 16)
        with self.assertRaises(ValueError):
            flash.fetch(flash.onboarding.OS_CATALOGUE, 16,
                        opener=lambda *a, **k: Response(b'a', 'https://other.invalid'))
        with self.assertRaises(ValueError):
            flash.fetch(flash.onboarding.OS_CATALOGUE, 16,
                        opener=lambda url, **k: Response(b'a' * 17, url))

    def test_corrupt_download_or_extraction_never_completes_bundle(self):
        for index, changes in enumerate(({'size': len(self.compressed) - 1},
                {'size': len(self.compressed) + 1}, {'sha256': 'a'*64},
                {'extract_size': len(self.payload)-1}, {'extract_size': len(self.payload)+1},
                {'extract_sha256': 'a'*64})):
            directory = self.root / str(index)
            directory.mkdir(mode=0o700)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                flash.materialize_image(dict(self.image, **changes), directory, opener=self.opener)
            self.assertFalse((directory / 'manifest.json').exists())

    def disk(self):
        return {'DeviceNode': '/dev/disk7', 'DeviceIdentifier': 'disk7', 'MediaName': 'Test SSD',
            'Whole': True, 'Internal': False, 'Writable': True, 'VirtualOrPhysical': 'Physical',
            'BusProtocol': 'USB', 'TotalSize': 64 * 1024**3}

    def disk_response(self, argv):
        value = self.disk() if argv[1] == 'info' else {'AllDisksAndPartitions': [
            {'DeviceIdentifier': 'disk7', 'Partitions': [{'Content': 'Linux', 'DeviceIdentifier': 'disk7s1'}]}]}
        return SimpleNamespace(stdout=plistlib.dumps(value))

    def test_disk_admission_rejects_internal_virtual_partition_readonly_small_and_apfs(self):
        for key, value in [('DeviceNode', '/dev/disk8'), ('Whole', False), ('Internal', True),
                ('Writable', False), ('VirtualOrPhysical', 'Virtual'), ('BusProtocol', 'PCI'),
                ('TotalSize', 1), ('APFSContainerReference', 'disk8'),
                ('APFSPhysicalStores', ['disk7s2'])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                flash.disk_identity(dict(self.disk(), **{key: value}), '/dev/disk7', len(self.payload))
        for device in ('/dev/disk0', '/dev/disk7s1', '/dev/rdisk7', '../disk7', ''):
            with self.subTest(device=device), self.assertRaises(ValueError):
                flash.disk_identity(self.disk(), device, len(self.payload))

    def write(self, runner, **kwargs):
        with patch.object(flash.sys, 'platform', 'darwin'):
            return flash.write_bundle(self.bundle, '/dev/disk7', '/dev/disk7',
                runner=runner, imager=self.root / 'imager', **kwargs)

    def test_one_imager_invocation_keeps_verification_and_has_no_system_override(self):
        self.prepared()
        (self.root / 'imager').touch()
        calls = []
        def runner(argv, **kwargs):
            calls.append(argv)
            if argv[0] == '/usr/sbin/diskutil':
                return self.disk_response(argv)
            self.assertTrue((self.bundle / 'write-started.json').exists())
            return SimpleNamespace(returncode=0)
        result = self.write(runner)
        self.assertFalse(result['boot_verified'])
        self.assertEqual(len(calls), 5)
        self.assertIn('--sha256', calls[-1])
        self.assertIn(self.image['extract_sha256'], calls[-1])
        for forbidden in ('--disable-verify', '--enable-writing-system-drives', '--debug', '--first-run-script'):
            self.assertNotIn(forbidden, calls[-1])
        with self.assertRaises(FileExistsError):
            self.write(runner)
        self.assertEqual(len([a for a in calls if a[0] != '/usr/sbin/diskutil']), 1)

    def test_failed_write_and_changed_disk_preserve_attempt_without_retry(self):
        self.prepared()
        (self.root / 'imager').touch()
        def runner(argv, **kwargs):
            if argv[0] == '/usr/sbin/diskutil':
                return self.disk_response(argv)
            return SimpleNamespace(returncode=9)
        with self.assertRaises(ValueError):
            self.write(runner)
        self.assertEqual(read_json(self.bundle / 'write-result.json')['exit_code'], 9)
        self.assertTrue((self.bundle / 'write-started.json').exists())

    def test_changed_seed_or_wrong_confirmation_never_calls_imager(self):
        self.prepared()
        def forbidden(*args, **kwargs):
            self.fail('No command should run')
        with patch.object(flash.sys, 'platform', 'darwin'), self.assertRaises(ValueError):
            flash.write_bundle(self.bundle, '/dev/disk7', '/dev/disk8', runner=forbidden)
        (self.bundle / 'network-config').write_text('modified')
        with self.assertRaises(ValueError):
            self.write(forbidden)

    def test_changed_disk_is_rejected_after_claim_before_imager(self):
        self.prepared(); (self.root/'imager').touch()
        calls = []
        def runner(argv, **kwargs):
            self.assertEqual(argv[0], '/usr/sbin/diskutil')
            calls.append(argv)
            if argv[1] == 'info' and len(calls) > 2:
                return SimpleNamespace(stdout=plistlib.dumps(dict(self.disk(), MediaName='Replacement')))
            return self.disk_response(argv)
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            self.write(runner)
        self.assertTrue((self.bundle/'write-started.json').exists())
        self.assertFalse((self.bundle/'write-result.json').exists())

    def test_rehashed_arbitrary_first_boot_commands_are_still_refused(self):
        import yaml
        manifest = self.prepared(); (self.root/'imager').touch()
        user = yaml.safe_load((self.bundle/'user-data').read_text())
        user['runcmd'] = [['sh', '-c', 'echo unreviewed']]
        (self.bundle/'user-data').write_text('#cloud-config\n'+yaml.safe_dump(user, sort_keys=False))
        manifest['files']['user-data'] = sha(self.bundle/'user-data')
        (self.bundle/'manifest.json').write_bytes(encoded(manifest))
        with self.assertRaisesRegex(ValueError, 'reviewed first-boot'):
            self.write(lambda *a, **k: self.fail('No disk command is allowed'))

    def test_disk_tree_rejects_hidden_apfs_and_system_partitions(self):
        for changes in ({'Content': 'Apple_APFS'}, {'APFSVolumes': ['x']},
            {'APFSPhysicalStores': ['disk7s2']}, {'MountPoint': '/'},
            {'MountPoint': '/System/Volumes/Data'}, {'Partitions': 'bad'}):
            tree = {'AllDisksAndPartitions': [{'DeviceIdentifier': 'disk7', 'Partitions': [changes]}]}
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                flash.external_tree(tree, '/dev/disk7')
        for tree in ({}, {'AllDisksAndPartitions': []},
            {'AllDisksAndPartitions': [{'DeviceIdentifier': 'disk8'}]}):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                flash.external_tree(tree, '/dev/disk7')


if __name__ == '__main__':
    unittest.main()
