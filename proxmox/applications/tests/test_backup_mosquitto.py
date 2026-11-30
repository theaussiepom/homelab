"""One supported persistence signal; no stop, retry or stale-file acceptance."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_mosquitto as subject
from private_io import encoded, write_new


class BrokerTests(unittest.TestCase):
    def setUp(self):
        mask = os.umask(0o077); self.addCleanup(os.umask, mask)
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for name in ('config', 'data', 'operation'):
            (self.root/name).mkdir(mode=0o700)
        self.config = self.root/'config/mosquitto.conf'
        self.config.write_text('persistence true\npersistence_location /mosquitto/data/\npassword_file /private/file\n')
        self.app = {'adapter': 'mqtt', 'storage': {role: {'path': str(self.root/role), 'include': True}
                     for role in ('config', 'data')}, 'producer': {'type': 'compose'},
                    'live_capture': {'method': 'mosquitto'}}
        self.db = self.root/'data/mosquitto.db'; self.db.write_bytes(b'old synthetic state')
        self.calls = []; self.replace = True; self.bad_command = False; self.restarted = False
        self.deadline = time.monotonic()+30

    def image(self, producer, operation, engine):
        write_new(operation/'image.json', encoded({'id': 'a'*64, 'image': 'sha256:'+'b'*64}))

    def execute(self, argv, *, output=None):
        self.calls.append(argv)
        if argv[:3] == ['docker', 'kill', '--signal=USR1']:
            if self.replace:
                new = self.db.with_suffix('.new'); new.write_bytes(b'fresh synthetic state')
                os.replace(new, self.db)
        elif output.name == 'broker-binding.json':
            write_new(output, encoded({'command': ['wrong'] if self.bad_command else [
                '/usr/sbin/mosquitto', '-c', '/mosquitto/config/mosquitto.conf'],
                'mounts': [{'Destination': '/mosquitto/'+role, 'Source': str(self.root/role), 'Type': 'bind'}
                           for role in ('config', 'data')], 'started': 'start-one'}))
        elif output.name == 'still-running.json':
            write_new(output, encoded({'id': 'a'*64, 'image': 'sha256:'+'b'*64, 'running': True,
                                     'started': 'start-two' if self.restarted else 'start-one'}))
        else:
            raise AssertionError(argv)

    def flush(self, **kwargs):
        with patch.object(subject.backup_file_export, 'image', side_effect=self.image):
            engine = SimpleNamespace(run=self.execute, deadline=self.deadline)
            return subject.flush(self.app, self.root/'operation', engine, **kwargs)

    def test_fresh_atomic_replacement_is_required_and_broker_remains_running(self):
        self.config.write_text('# Selected broker configuration\n\n'+self.config.read_text())
        with patch.object(subject.backup_file_export,'image',side_effect=self.image):
            result = subject.prepare({'applications':{'mqtt':self.app}},self.root/'operation',
                SimpleNamespace(run=self.execute,deadline=self.deadline))[0]
        self.assertFalse(result['service_stopped'])
        self.assertNotEqual(result['before']['inode'], result['after']['inode'])
        self.assertEqual(sum(argv[:2] == ['docker', 'kill'] for argv in self.calls), 1)
        self.assertFalse(any(word in ('stop', 'start', 'restart') for argv in self.calls for word in argv))

    def test_stale_file_times_out_without_signal_retry(self):
        self.replace = False
        clock = iter([0, 1, 31]); self.deadline = 30
        with self.assertRaisesRegex(ValueError, 'no signal retry'):
            self.flush(clock=lambda: next(clock), sleep=lambda _: None)
        self.assertEqual(sum(argv[:2] == ['docker', 'kill'] for argv in self.calls), 1)

    def test_foreign_command_refuses_before_signal(self):
        self.bad_command = True
        with self.assertRaisesRegex(ValueError, 'installed Mosquitto'):
            self.flush()
        self.assertFalse(any(argv[:2] == ['docker', 'kill'] for argv in self.calls))

    def test_restart_during_flush_does_not_pass_continuity(self):
        self.restarted = True
        with self.assertRaisesRegex(ValueError, 'same broker'):
            self.flush()

    def test_configuration_requires_persistence_own_mount_and_no_includes(self):
        for text in ('persistence false\npersistence_location /mosquitto/data/\n',
                     'persistence true\npersistence_location /elsewhere/\n',
                     'persistence true\npersistence true\n', 'include_dir /private/conf.d\n',
                     'persistence true\npersistence_location /mosquitto/data/\npersistence_file ../other\n'):
            self.config.write_text(text)
            with self.subTest(text=text), self.assertRaises(ValueError):
                subject.settings(self.app)
        self.db.unlink(); self.db.symlink_to(self.config)
        with self.assertRaises(ValueError):
            subject.observe(self.db)
        self.assertIsNone(subject.observe(self.root/'absent'))
        self.assertEqual(subject.prepare({'applications': {'other': {}}}, self.root, self), [])
