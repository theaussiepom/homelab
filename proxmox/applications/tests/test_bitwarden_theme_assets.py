"""Private release retrieval stays in the selected app phase on the runner."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bitwarden_theme_assets as assets


class ReleaseTests(unittest.TestCase):
    def test_selected_art_downloads_verify_twice_and_other_phases_skip(self):
        icon = b'\x89PNG\r\n\x1a\nexample'
        banner = b'RIFF1234WEBPexample'
        theme = {role: {'asset_id': i, 'sha256': hashlib.sha256(raw).hexdigest()}
                 for role, i, raw in [('icon', 1, icon), ('banner', 2, banner)]}
        cfg = {'deployment': {'applications': {'vault': {'id': 'a'}, 'other': {'id': 'b'}}}}
        runtime = {'applications': {'a': {'adapter': 'bitwarden', 'settings': {'web_theme': theme}},
                                    'b': {'adapter': 'other', 'settings': {}}}}
        packet = {'files': {'site.json': json.dumps(cfg), 'component-runtime.json': json.dumps(runtime)}}
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
                'RUNNER_TEMP': folder, 'VAULT_ASSET_TOKEN': 'example', 'GITHUB_REPOSITORY': 'example/site'}), \
                patch.object(assets, 'fetch', side_effect=[icon, banner]) as download:
            for phase in ('preparation', 'other'):
                assets.stage(packet, phase)
            download.assert_not_called()
            assets.stage(packet, 'vault')
            self.assertEqual(assets.material(theme), {'icon': base64.b64encode(icon).decode(),
                                                      'banner': base64.b64encode(banner).decode()})
            assets.cache_file(theme['icon']).write_bytes(b'unexpected')
            with self.assertRaises(ValueError):
                assets.material(theme)
            with self.assertRaises(ValueError):
                assets.cache_file({'sha256': '../arbitrary'})

    def test_token_is_available_only_on_first_request(self):
        response = io.BytesIO(b'example')
        response.url = 'https://release-assets.githubusercontent.com/example'
        with patch.object(assets, 'urlopen', return_value=response) as opened:
            self.assertEqual(assets.fetch('example/site', 12, 'example'), b'example')
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, 'https://api.github.com/repos/example/site/releases/assets/12')
        self.assertEqual(request.unredirected_hdrs['Authorization'], 'Bearer example')
        self.assertNotIn('Authorization', request.headers)
        with self.assertRaises(ValueError):
            assets.fetch('example/site', '../12', '')
        response = io.BytesIO(b'example')
        response.url = 'http://invalid.example'
        with patch.object(assets, 'urlopen', return_value=response), self.assertRaises(ValueError):
            assets.fetch('example/site', 12, 'example')

    def test_unselected_cli_phase_needs_no_download(self):
        import runpy
        with tempfile.TemporaryDirectory() as folder:
            packet = Path(folder) / 'packet.json'
            packet.write_text(json.dumps({'files': {'site.json': json.dumps({'deployment': {'applications': {}}})}}))
            with patch.object(sys, 'argv', ['bitwarden_theme_assets.py', str(packet), 'preparation']):
                runpy.run_path(assets.__file__, run_name='__main__')
