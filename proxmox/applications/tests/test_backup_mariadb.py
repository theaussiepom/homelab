"""Finite live-export contracts, private files and child-process failure handling."""
from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_mariadb as subject
from private_io import write_new


def rows(datadir):
    return [{'kind': 'server', 'datadir': str(datadir), 'version': 'synthetic'},
            {'kind': 'schema', 'name': 'one'}, {'kind': 'schema', 'name': 'two'},
            {'kind': 'table', 'schema': 'one', 'name': 'data', 'type': 'BASE TABLE', 'engine': 'InnoDB'},
            {'kind': 'table', 'schema': 'two', 'name': 'view', 'type': 'VIEW', 'engine': None},
            {'kind': 'plugin', 'name': 'parsec', 'library': 'auth_parsec.so', 'status': 'ACTIVE'}]


def raw(value):
    return b'\n'.join(json.dumps(row).encode() for row in value)


class MariaDBTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve(); self.path.chmod(0o700)
        self.guard = Mock(); self.guard.poll.return_value = None

    def test_schema_engine_and_inventory_contract_refuses_missing_and_unsupported_material(self):
        metadata = subject.inventory(raw(rows(self.path)), ['one'], self.path)
        self.assertEqual(metadata['schemas'], ['one', 'two'])
        self.assertFalse(metadata['restore_verified'])
        for bad in ([], None, ['one', 'one'], ['mysql'], ['-option'], ['a.b'], ['a\n'], [1], ['a'*65], ['x']*1025):
            with self.subTest(bad=bad), self.assertRaises(ValueError): subject.schemas(bad)
        for change in (lambda r: r.clear(), lambda r: r[0].update(datadir='/foreign'),
                       lambda r: r[3].update(engine='Aria'), lambda r: r[3].update(schema='foreign'),
                       lambda r: r[3].update(type='SEQUENCE'),
                       lambda r: r.extend([r[3]]*10000), lambda r: r.extend([r[-1]]*1024)):
            data = rows(self.path); change(data)
            with self.assertRaises(ValueError): subject.inventory(raw(data), ['one'], self.path)
        with self.assertRaisesRegex(ValueError, 'missing'):
            subject.inventory(raw(rows(self.path)), ['absent'], self.path)
        with self.assertRaises(json.JSONDecodeError): subject.inventory(b'truncated', ['one'], self.path)

    def test_capacity_checks_database_volume(self):
        for total, free, passed in [(1024**3, 300*1024**2, True), (1024**3, 255*1024**2, False),
                                    (10*1024**3, 900*1024**2, False)]:
            with patch.object(subject.shutil, 'disk_usage', return_value=SimpleNamespace(total=total, free=free)):
                if passed: subject.capacity(self.path)
                else:
                    with self.assertRaises(ValueError): subject.capacity(self.path)

    def test_plugin_restore_sql_uses_exact_safe_native_identifiers(self):
        self.assertEqual(subject.plugins_sql([]).count(b'INSTALL'), 0)
        plugins = [rows(self.path)[-1], {'name':'native','library':None}]
        self.assertIn(b"INSTALL PLUGIN IF NOT EXISTS `parsec` SONAME 'auth_parsec.so';", subject.plugins_sql(plugins))
        for delta in ({'status':'DISABLED'}, {'name':'bad`'}, {'library':'../bad.so'}):
            with self.assertRaises(ValueError): subject.plugins_sql([{**plugins[0], **delta}])

    def test_owned_children_settle_with_escalation_only_after_timeout(self):
        child = Mock(); child.poll.return_value = 0; subject.stop(child); child.terminate.assert_not_called()
        child.poll.return_value = None; subject.stop(child); child.terminate.assert_called_once(); child.kill.assert_not_called()
        child.wait.side_effect = [subprocess.TimeoutExpired('fixture', 5), 0]
        subject.stop(child); child.kill.assert_called_once()

    def test_command_handles_timeout_loss_errors_empty_output_and_capacity_failure_privately(self):
        def process(argv, stdout):
            stdout.write(b'synthetic export'); return child
        child = Mock(); child.poll.return_value = 0; child.wait.side_effect = [subprocess.TimeoutExpired('fixture', 1), 0]
        with patch.object(subject.subprocess, 'Popen', side_effect=process), patch.object(subject, 'capacity'):
            subject.command(['fixture'], self.path/'ok', self.guard, self.path, subject.time.monotonic()+5)
        self.assertEqual((self.path/'ok').stat().st_mode & 0o777, 0o600)
        cases = ['exit', 'empty', 'guard-before', 'guard-after', 'deadline', 'capacity']
        for case in cases:
            child.wait.side_effect = None; child.wait.return_value = 1 if case == 'exit' else 0
            self.guard.poll.side_effect = [None, 1] if case == 'guard-after' else None
            self.guard.poll.return_value = 1 if case == 'guard-before' else None
            launch = (lambda argv, stdout: child) if case == 'empty' else process
            with patch.object(subject.subprocess, 'Popen', side_effect=launch), \
                    patch.object(subject, 'capacity', side_effect=ValueError('space') if case == 'capacity' else None):
                with self.subTest(case=case), self.assertRaises(ValueError):
                    subject.command(['fixture'], self.path/case, self.guard, self.path,
                                    subject.time.monotonic()+(-1 if case == 'deadline' else 5))
        with self.assertRaises(FileExistsError):
            subject.command(['fixture'], self.path/'ok', self.guard, self.path, 1)

    def test_successful_native_command_must_have_a_complete_dump_footer(self):
        child = Mock(); child.poll.return_value = 0; child.wait.return_value = 0
        for content, passed in [(b'partial SQL',False),(b'SQL\n-- Dump completed on 2026-01-01 00:00:00\n',True)]:
            def launch(argv,stdout): stdout.write(content); return child
            with patch.object(subject.subprocess,'Popen',side_effect=launch), patch.object(subject,'capacity'):
                target = self.path/str(passed)
                if passed: subject.command(subject.DUMP,target,self.guard,self.path,subject.time.monotonic()+5)
                else:
                    with self.assertRaisesRegex(ValueError,'footer'):
                        subject.command(subject.DUMP,target,self.guard,self.path,subject.time.monotonic()+5)

    def test_guard_requires_exact_bounded_ack_and_always_closes_owned_session(self):
        for chunks, ready, poll in [([b'homelab-', b'ddl-ready\n'], True, None), ([b'wrong\n'], False, None),
                                    ([b''], False, None), ([b'x'*129], False, None),
                                    ([b'homelab-ddl-ready\n'], False, 1)]:
            process = Mock(); process.poll.return_value = poll
            with patch.object(subject.subprocess, 'Popen', return_value=process), \
                    patch.object(subject.selectors, 'DefaultSelector') as selector, \
                    patch.object(subject.os, 'read', side_effect=chunks), patch.object(subject, 'stop') as stop:
                selector.return_value.__enter__.return_value.select.return_value = [1]
                if ready:
                    with subject.ddl_guard() as guard: self.assertIs(guard, process)
                else:
                    with self.assertRaises(ValueError):
                        with subject.ddl_guard(): self.fail('must refuse')
                stop.assert_called_once_with(process)
                process.stdin.close.assert_called_once(); process.stdout.close.assert_called_once()
                sql = process.stdin.write.call_args.args[0]
                self.assertIn(b'BLOCK_DDL', sql); self.assertNotIn(b'BLOCK_COMMIT', sql)
        for times, selected in [([0, 16], True), ([0, 1], False)]:
            with patch.object(subject.subprocess, 'Popen', return_value=Mock()), \
                    patch.object(subject.selectors, 'DefaultSelector') as selector, \
                    patch.object(subject.time, 'monotonic', side_effect=times), patch.object(subject, 'stop'):
                selector.return_value.__enter__.return_value.select.return_value = selected
                with self.assertRaisesRegex(ValueError, 'timed out'):
                    with subject.ddl_guard(): self.fail('must refuse')

    def test_export_separates_all_application_schemas_from_metadata_and_preserves_failures(self):
        calls = []
        def command(argv, output, guard, datadir, deadline):
            calls.append(argv)
            write_new(output, raw(rows(datadir)) if output.name == 'inventory.jsonl' else b'synthetic SQL')
        @contextmanager
        def guard(): yield self.guard
        with patch.object(subject, 'command', side_effect=command), patch.object(subject, 'ddl_guard', guard), \
                patch.object(subject, 'capacity'):
            mask = os.umask(0o077); self.addCleanup(os.umask, mask)
            subject.export(self.path, ['one'], self.path, 60)
        self.assertEqual(set(p.name for p in self.path.iterdir()), {'applications.sql','plugins.sql','system.sql','metadata.json'})
        self.assertIn('--single-transaction', calls[1]); self.assertIn('--quick', calls[1])
        self.assertEqual(calls[1][-2:], ['one', 'two'])
        self.assertIn('--system=users,udfs,servers,timezones', calls[2])
        self.assertIn('--replace', calls[2]); self.assertNotIn('--replace', calls[1])
        self.assertTrue(all(argv[1] == '--no-defaults' for argv in calls))
        self.assertNotIn('--lock-all-tables', str(calls))
        self.assertNotIn('--all-databases', str(calls))
        with self.assertRaises(ValueError): subject.export(self.path, ['one'], Path('relative'), 60)

    def test_entrypoint_binds_only_declared_arguments(self):
        with patch.object(sys, 'argv', ['helper','--target','/stage','--datadir','/data','--schema','one','--timeout','60']), \
                patch.object(subject, 'export') as export:
            subject.main(); export.assert_called_once_with(Path('/stage'), ['one'], Path('/data'), 60)


if __name__ == '__main__': unittest.main()
