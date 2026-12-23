"""Starting a restored router requires state; health never commissions it."""
import contextlib
import copy
import io
import json
from pathlib import Path
import runpy
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import otbr_runtime as otbr


class ThreadRuntime(unittest.TestCase):
    def test_closed_radio_settings_and_exact_rest_binding(self):
        value = {'baudrate': 460800, 'flow_control': True, 'log_level': 6,
            'serial_device': '/dev/serial/by-id/usb-Example_RCP-if00',
            'infrastructure_interface': 'eth0.50', 'thread_interface': 'wpan0',
            'rest_address': '198.18.25.7', 'rest_port': 8081}
        self.assertEqual(otbr.settings(value), value)
        for field, invalid in [('baudrate', True), ('baudrate', 9600), ('flow_control', 1),
                ('log_level', -1), ('log_level', 8), ('serial_device', '/dev/ttyACM0'),
                ('serial_device', '/dev/serial/by-id/a/../b'), ('infrastructure_interface', 'eth0'),
                ('infrastructure_interface', 'eth0.4095'), ('thread_interface', 'thread0'),
                ('rest_address', '0.0.0.0'), ('rest_address', '127.0.0.1'),
                ('rest_address', '169.254.1.1'), ('rest_address', '224.0.0.1'),
                ('rest_address', '::1'), ('rest_port', 80), ('arbitrary', True)]:
            with self.subTest(field=field, invalid=invalid), self.assertRaises(ValueError):
                otbr.settings(dict(value, **{field: invalid}))
        with self.assertRaises(ValueError): otbr.settings([])

    def test_state_requires_real_ancestors_bounded_regular_files_and_content(self):
        root = Path('/srv/homelab/router/data')
        entries = [root/'thread'/'settings', root/'thread'/'empty']
        def info(path):
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600 if path in entries else stat.S_IFDIR | 0o700,
                st_nlink=1, st_size=0 if path.name == 'empty' else 20)
        with patch.object(Path, 'lstat', autospec=True, side_effect=info), patch.object(Path, 'iterdir', return_value=iter(entries)):
            self.assertEqual(otbr.state_ready(str(root)), {'state_present': True, 'contents_read': False})
        for invalid in ('relative', '/mnt/nas/state', '/srv/homelab/a/../b'):
            with self.assertRaises(ValueError): otbr.state_ready(invalid)
        for selected in ([], entries * 65):
            with patch.object(Path, 'lstat', autospec=True, side_effect=info), patch.object(Path, 'iterdir', return_value=iter(selected)), self.assertRaises(ValueError):
                otbr.state_ready(root)
        for selected, mode, links, size in [(Path('/srv/homelab'), stat.S_IFLNK, 1, 20),
                (entries[0], stat.S_IFIFO, 1, 20), (entries[0], stat.S_IFREG, 2, 20),
                (entries[0], stat.S_IFREG, 1, 0)]:
            def altered(path):
                return SimpleNamespace(st_mode=mode, st_nlink=links, st_size=size) if path == selected else info(path)
            with self.subTest(selected=selected, mode=mode, links=links, size=size), patch.object(Path, 'lstat', autospec=True, side_effect=altered), patch.object(Path, 'iterdir', return_value=iter(entries)), self.assertRaises(ValueError):
                otbr.state_ready(root)

    def test_passive_health_has_one_fixed_command_and_bounded_role(self):
        def runner(argv, **options):
            self.assertEqual(argv, ['docker', 'compose', '-f', '/opt/homelab-app/compose-thread.yml',
                'exec', '-T', 'otbr', 'ot-ctl', 'state'])
            self.assertEqual(options, {'check': True, 'capture_output': True, 'timeout': 15})
            return SimpleNamespace(stdout=b'router\nDone\n')
        self.assertEqual(otbr.health('/opt/homelab-app/compose-thread.yml', 'otbr', runner=runner),
            {'healthy': True, 'role': 'router', 'commissioning_requested': False})
        for role in ('leader', 'child'):
            self.assertTrue(otbr.attached((role+'\nDone\n').encode())['healthy'])
        for raw in (b'detached\nDone\n', b'router\nError\n', b'router\nDone\nextra', b'x'*1025, 'router', b'\xff'):
            with self.subTest(raw=raw), self.assertRaises((ValueError, UnicodeError)): otbr.attached(raw)
        for path, service in [('/tmp/compose.yml', 'otbr'), ('/opt/homelab-app/compose-thread.yml', 'otbr; reset')]:
            with self.assertRaises(ValueError): otbr.health(path, service, runner=runner)
        with patch.object(otbr, 'health', return_value={'healthy': True}), contextlib.redirect_stdout(io.StringIO()) as output:
            otbr.main(['health', '--compose', '/opt/homelab-app/compose-thread.yml', '--service', 'otbr'])
            self.assertTrue(json.loads(output.getvalue())['healthy'])
        with patch.object(otbr, 'state_ready', return_value={'state_present': True}), contextlib.redirect_stdout(io.StringIO()) as output:
            otbr.main(['preflight', '--data', '/srv/homelab/router/data'])
            self.assertTrue(json.loads(output.getvalue())['state_present'])
        with patch.object(sys, 'argv', [otbr.__file__, 'health', '--compose', '/opt/homelab-app/compose-thread.yml', '--service', 'otbr']), patch.object(subprocess, 'run', side_effect=runner), contextlib.redirect_stdout(io.StringIO()) as output:
            runpy.run_path(otbr.__file__, run_name='__main__')
            self.assertEqual(json.loads(output.getvalue())['role'], 'router')
