"""Cover the cosmetic overlay, independent of live credentials and the database."""
import base64
import json
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bitwarden_web_theme as theme


class WebThemeTests(unittest.TestCase):
    def setUp(self):
        self.image = 'ghcr.io/bitwarden/lite@sha256:' + 'a' * 64
        self.assets = {
                      'icon': base64.b64encode(b'\x89PNG\r\n\x1a\nexample').decode(),
                      'banner': base64.b64encode(b'RIFF1234WEBPexample').decode()}
        self.brand = {'name': 'Example Vault', 'short_name': 'Vault', 'palette': 'plum',
                      **{key: {'asset_id': index, 'sha256': hashlib.sha256(base64.b64decode(value)).hexdigest()}
                         for index, (key,value) in enumerate(self.assets.items(), 1)}}
        shell = '<head><title page-title>Bitwarden Web vault</title><script src="vendor.js"></script></head>'
        labels = {key: {'message': key} for key in ('appLogoLabel', 'bitWebVault',
                 'loginPageEmailEntryScreenTitle', 'newToBitwarden', 'masterPassword')}
        self.vendor = {theme.VENDOR[0]: shell.encode(), theme.VENDOR[1]: json.dumps(labels).encode(),
                       theme.VENDOR[2]: b'{}'}

    def test_image_specific_release_is_repeatable_and_leaves_vendor_scripts_and_other_strings_intact(self):
        with tempfile.TemporaryDirectory() as root, patch.object(theme, 'ROOT', Path(root)), \
                patch.object(theme, 'vendor_files', return_value=self.vendor):
            self.assertTrue(theme.prepare(self.image, self.brand, self.assets))
            self.assertFalse(theme.prepare(self.image, self.brand, self.assets))
            files = theme.directory(self.image, self.brand)
            self.assertIn('<script src="vendor.js"></script>', (files / 'index.html').read_text())
            self.assertEqual(json.loads((files / theme.VENDOR[1]).read_text())['masterPassword'],
                             {'message': 'masterPassword'})
            self.assertNotEqual(files, theme.directory(self.image.replace('a'*64,'b'*64), self.brand))
            self.assertEqual([m['target'] for m in theme.mounts(self.image,self.brand)],
                             ['/app/Web/'+p for p in (*theme.VENDOR, 'web-theme')])
            self.assertTrue(all(m['read_only'] for m in theme.mounts(self.image, self.brand)))
            (files / 'web-theme/vault.css').write_text('unexpected')
            with self.assertRaises(ValueError):
                theme.prepare(self.image, self.brand, self.assets)

    def test_refuses_unsupported_inputs_and_changed_vendor_shell(self):
        for data in ({'name': 'Bad<script>'}, {'palette': 'unknown'}, {'path': '/tmp/user'}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                theme.directory(self.image, self.brand | data)
        with self.assertRaises(ValueError):
            theme.directory('local/image', self.brand)
        with self.assertRaises(ValueError):
            theme.image_bytes('icon', b'<svg>arbitrary</svg>')
        with self.assertRaises(ValueError):
            theme.replacements(self.vendor | {'index.html': b'<head></head>'}, 'Example', 'Vault')

    def test_tar_reader_accepts_regular_expected_members_only(self):
        import io
        import tarfile
        from types import SimpleNamespace
        for entries in (self.vendor, {'other': b'wrong'}):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for name, raw in entries.items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(raw)
                    archive.addfile(entry, io.BytesIO(raw))
            with patch.object(theme.subprocess, 'run', return_value=SimpleNamespace(stdout=stream.getvalue())) as run:
                if entries == self.vendor:
                    self.assertEqual(theme.vendor_files(self.image), entries)
                    self.assertIn('--read-only', run.call_args.args[0])
                    self.assertIn(self.image, run.call_args.args[0])
                else:
                    with self.assertRaises(ValueError):
                        theme.vendor_files(self.image)

    def test_rejects_mismatched_art_bad_webp_and_missing_base_labels(self):
        with self.assertRaises(ValueError):
            theme.image_bytes('banner', b'RIFF1234wrong')
        with self.assertRaises(ValueError):
            theme.replacements(self.vendor | {theme.VENDOR[1]:b'{}'}, 'Example', 'Vault')
        with tempfile.TemporaryDirectory() as root, patch.object(theme, 'ROOT', Path(root)), \
                patch.object(theme, 'vendor_files', return_value=self.vendor), self.assertRaises(ValueError):
            theme.prepare(self.image, self.brand | {'icon':{'sha256':'0'*64}}, self.assets)

    def test_guest_cli_rejects_a_foreign_image_before_reading_or_writing(self):
        import io
        import runpy
        data = {'image': 'example/foreign:latest', 'theme': self.brand, 'assets': self.assets}
        with patch.object(sys, 'stdin', io.StringIO(json.dumps(data))), self.assertRaises(ValueError):
            runpy.run_path(theme.__file__, run_name='__main__')
