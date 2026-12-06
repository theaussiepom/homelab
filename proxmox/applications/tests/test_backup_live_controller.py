"""Real peer pipes prove local completion and dependency-scoped failure."""
import copy
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_controller
import backup_group
import backup_live_controller as live
from private_io import encoded, write_new
import test_backup_controller as fixture_controller


class LiveControllerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture_controller.ControllerTests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.group = copy.deepcopy(self.fixture.group)
        self.group['dependencies'] = {'one': [], 'two': []}
        self.operation = self.fixture.tmp/'live'; self.operation.mkdir(mode=0o700)
        self.holds = {}; self.closed_views = []

    @contextmanager
    def views(self, cfg, generation, evidence):
        name = cfg['app']['backup']['job']['group']['member']
        try:
            yield []  # This controller test's synthetic peer does not read files.
        finally:
            self.closed_views.append(name)

    def run_group(self, failure='', pairs=None, **kwargs):
        program = fixture_controller.PEER.replace("    raw=json.dumps(value)",
            "    if stage=='captured': value['file_pairs']=json.loads(sys.argv[3])\n    raw=json.dumps(value)")
        def launch(argv, **kw):
            name = argv[-2]
            return subprocess.Popen([sys.executable, '-c', program, name, failure if name == 'two' else '',
                                     json.dumps((pairs or {}).get(name, {}))], **kw)
        with patch.object(backup_controller, 'command', side_effect=lambda cfg:
                          ['peer', cfg['app']['backup']['job']['group']['member'], 'serve']), \
                patch.object(backup_controller, 'controls', return_value={}):
            live.run(self.group, {name: (cfg, 'a'*64) for name, cfg in self.fixture.cfg.items()},
                     'a'*32, 1, self.operation, self.holds, time.monotonic()+10, 10,
                     launch=launch, view_lease=self.views, **kwargs)

    def test_unrelated_guest_closes_when_peer_capture_fails(self):
        with self.assertRaisesRegex(ValueError, 'completed guest backups'):
            self.run_group('captured')
        self.assertTrue((self.operation/'one/complete.json').exists())
        self.assertTrue((self.operation/'two/failed.json').exists())
        self.assertFalse((self.fixture.state/'610/BACKUP-HOLD.json').exists())
        self.assertTrue((self.fixture.state/'611/BACKUP-HOLD.json').exists())
        self.assertEqual(set(self.closed_views), {'one', 'two'})
        recovery = json.loads((self.operation/'one/recovery-set.json').read_text())
        self.assertEqual(set(recovery['members']), {'one'})
        self.assertFalse(recovery['coordinated_window'])

    def test_total_budget_accounts_for_batches_and_serial_dependencies(self):
        admitted={name:(cfg,'a'*64) for name,cfg in self.fixture.cfg.items()}
        weights={name:3*cfg['app']['backup']['job']['limits']['timeout_seconds']
                 +180*len(cfg['app']['backup']['job']['capture']['pause'])+300 for name,cfg in self.fixture.cfg.items()}
        self.assertEqual(live.budget(self.group,admitted),(sum(weights.values())+max(weights.values())+1)//2)
        self.group['dependencies']['one']=['two']
        self.assertEqual(live.budget(self.group,admitted),sum(weights.values()))
        with self.assertRaises(ValueError): live.budget(self.group,{'one':admitted['one']})

    def test_worker_launch_failure_has_no_hold_and_interrupt_is_not_swallowed(self):
        for failure in (OSError('launch refused'),KeyboardInterrupt()):
            name='one' if isinstance(failure,Exception) else 'two'
            with patch.object(backup_controller,'command',return_value=['never-launched']), \
                 patch.object(backup_controller,'reap') as reap:
                def invoke():
                    return live.member(name,self.fixture.cfg[name],self.group,'a'*32,1,self.operation,{},
                        {},self.holds,time.monotonic()+5,5,
                        lambda *a,**k:(_ for _ in ()).throw(failure),self.views,threading.Event())
                if isinstance(failure,Exception):self.assertEqual(invoke()['status'],'failed')
                else:
                    with self.assertRaises(KeyboardInterrupt):invoke()
                reap.assert_not_called()
            receipt=json.loads((self.operation/name/'failed.json').read_text())
            self.assertFalse(receipt['window_opened']);self.assertFalse(receipt['automatic_replay'])
        self.assertFalse(self.holds)

    def test_interruption_cancels_waiting_peers_without_discarding_completed_guests(self):
        cancel_seen=threading.Event()
        def execute(name,*args):
            cancel=args[-1]
            if name=='one':
                time.sleep(.02)
                raise KeyboardInterrupt()
            if cancel.wait(2): cancel_seen.set()
            return {'status':'failed'}
        with self.assertRaises(KeyboardInterrupt): self.run_group(execute=execute)
        self.assertTrue(cancel_seen.is_set())
        self.assertFalse((self.operation/'complete.json').exists())

    def test_failed_capture_settles_reader_before_releasing_its_view(self):
        """A live reader waits for EOF and finishes cleanup before lease exit."""
        peers = []; observations = []; settled = self.fixture.tmp/'reader-settled'
        program = fixture_controller.PEER.replace(
            "    command=json.loads(sys.stdin.readline());assert command['action']==action",
            "    raw=sys.stdin.readline()\n"
            "    if not raw:\n"
            "        open(sys.argv[3], 'x').write('resumed and stopped')\n"
            "        break\n"
            "    command=json.loads(raw);assert command['action']==action")
        def launch(argv, **kwargs):
            peer = subprocess.Popen([sys.executable, '-c', program, 'one', '', str(settled)], **kwargs)
            peers.append(peer)
            return peer
        @contextmanager
        def views(*args):
            try:
                yield []
            finally:
                observations.append((peers[0].poll(), settled.exists()))
        # The real pipe protocol rejects missing capture metadata while the
        # synthetic worker is still waiting for the next command.
        with patch.object(backup_controller, 'command', return_value=['peer']), \
                patch.object(backup_controller, 'controls', return_value={}):
            result = live.member('one', self.fixture.cfg['one'], self.group, 'a'*32, 1,
                self.operation, {}, {}, self.holds, time.monotonic()+10, 10, launch, views, threading.Event())
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(observations, [(0, True)], 'Cannot release a view with its reader alive')
        self.assertEqual(settled.read_text(), 'resumed and stopped')
        self.assertTrue((self.fixture.state/'610/BACKUP-HOLD.json').exists())
        self.assertFalse((self.operation/'one/complete.json').exists())

    def test_successful_dependencies_are_bound_before_start_and_failure_skips_only_dependents(self):
        self.group['dependencies']['one'] = ['two']
        with self.assertRaises(ValueError):
            self.run_group('prepared')
        self.assertFalse((self.operation/'one').exists())
        skipped = json.loads((self.operation/'one-dependency-failed.json').read_text())
        self.assertEqual(skipped['dependencies'], ['two'])
        self.assertFalse(list(self.fixture.state.glob('*/BACKUP-HOLD.json')))

    def test_database_success_is_in_dependent_archive_and_both_close(self):
        self.group['dependencies']['one'] = ['two']
        self.run_group()
        recovery = json.loads((self.operation/'one/recovery-set.json').read_text())
        self.assertEqual(set(recovery['members']), {'one', 'two'})
        self.assertEqual(recovery['dependencies'], {'one': ['two'], 'two': []})
        self.assertFalse(list(self.fixture.state.glob('*/BACKUP-HOLD.json')))
        self.assertTrue((self.operation/'complete.json').exists())
        self.assertEqual(self.closed_views, ['two', 'one'])

    def test_scheduler_limits_expensive_work_and_retains_transitive_failure(self):
        self.fixture.cfg = {name: copy.deepcopy(self.fixture.cfg['one']) for name in ('a', 'b', 'c', 'd', 'e')}
        original = self.group['members']['one']
        self.group['members'] = {name: {**original, 'vmid': 620+i} for i, name in enumerate(self.fixture.cfg)}
        self.group['dependencies'] = {'a': ['b'], 'b': ['c'], 'c': [], 'd': [], 'e': []}
        active = 0; maximum = 0; lock = threading.Lock(); called = []
        def execute(name, *args):
            nonlocal active, maximum
            with lock:
                active += 1; maximum = max(maximum, active); called.append(name)
            time.sleep(.02)
            with lock:
                active -= 1
            return {'status': 'failed' if name == 'c' else 'passed', 'data_manifest_sha256': 'a'*64}
        with self.assertRaises(ValueError):
            self.run_group(execute=execute)
        self.assertEqual(set(called), {'c', 'd', 'e'})
        self.assertEqual(maximum, 2)
        self.assertTrue((self.operation/'a-dependency-failed.json').exists())

    def test_captured_file_references_are_bound_to_successful_producer_and_recovery_metadata(self):
        self.group['dependencies']['one']=['two']
        self.group['file_pairs']={'vault':{'method':'bitwarden-attachments','database':'vault',
            'consumer':'one','producer':'two','producer_app':'mariadb'}}
        index={'schema':'homelab-bitwarden-attachments-v1','database':'vault',
               'export_started_ns':1,'references':[]}
        self.run_group(pairs={'two':{'vault':index}})
        produced=json.loads((self.operation/'two/complete.json').read_text())
        self.assertEqual(produced['file_pairs'],{'vault':index})
        recovery=json.loads((self.operation/'one/recovery-set.json').read_text())
        self.assertEqual(recovery['file_pairs'],self.group['file_pairs'])

    def test_live_metadata_refuses_cycles_missing_dependencies_and_foreign_members(self):
        self.group['dependencies'] = {'one': ['two'], 'two': []}
        captures = {'one': 'a'*64, 'two': 'b'*64}
        destinations = {name: live.destination(cfg) for name, cfg in self.fixture.cfg.items()}
        result = backup_group.live_set(self.group, 'one', 'a'*32, 1, captures, destinations)
        self.assertEqual(backup_group.received_set(self.group, 'a'*32, 1, result, member='one'), result)
        with self.assertRaises(ValueError):
            backup_group.received_set(self.group, 'a'*32, 1, result, member='two')
        with self.assertRaises(ValueError):
            backup_group.live_set(self.group, 'one', 'a'*32, 1, {'one': 'a'*64}, {'one': destinations['one']})
        for graph in ({'one': ['two'], 'two': ['one']}, {'one': []}, {'one': ['one'], 'two': []},
                      {'one': ['two', 'two'], 'two': []}, {'one': ['foreign'], 'two': []}):
            with self.subTest(graph=graph), self.assertRaises(ValueError):
                backup_group.configuration({**self.group, 'dependencies': graph})
