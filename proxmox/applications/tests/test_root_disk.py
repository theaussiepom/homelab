import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import component_recovery
import plan_policy
import root_disk
from test_plan import existing_fixture


VOLUME = 'pool:subvol-6100-disk-0'
DISK = {'size': 8, 'datastore_id': 'pool', 'path_in_datastore': VOLUME}
CFG = {'site': {'node': 'pve-lab'}, 'guest': {'vmid': 6100, 'storage_id': 'pool'}}
ATTRS = {'node_name': 'pve-lab', 'vm_id': 6100, 'disk': [DISK]}
CONFIG = {'rootfs': VOLUME + ',size=8G', 'digest': 'a' * 40, 'protection': 1}
GROWN = dict(CONFIG, rootfs=VOLUME + ',size=12G', digest='b' * 40)
TASK = 'UPID:pve-lab:00000229:00004402:00004255:resize:6100:fixture@pve:'
ZFS = [{'storage': 'pool', 'type': 'zfspool', 'pool': 'rpool/data'}]


class RootDiskTests(unittest.TestCase):
    def test_one_exact_resize_and_verified_drift(self):
        with tempfile.TemporaryDirectory() as path:
            operation = Path(path)
            api = Mock(side_effect=[ZFS, CONFIG, {'status': 'stopped', 'exitstatus': 'OK'}, GROWN])
            resize = Mock(return_value=TASK)
            with patch.object(root_disk, 'backend_guest', return_value=ATTRS):
                drift = root_disk.grow(CFG, operation, operation, 8, 12, api, resize)
            resize.assert_called_once_with('/nodes/pve-lab/lxc/6100/resize',
                                          {'disk': 'rootfs', 'size': '12G', 'digest': 'a' * 40})
            self.assertEqual(drift, ([DISK], [dict(DISK, size=12)]))
            self.assertTrue((operation/'root-growth'/'result.json').is_file())
            with self.assertRaisesRegex(ValueError, 'forward reconciliation'):
                component_recovery.forward_settled(operation, {})

        value = existing_fixture('no-op')
        row = value['resource_changes'][0]
        row['change']['before']['disk'] = copy.deepcopy(drift[1])
        row['change']['after']['disk'] = copy.deepcopy(drift[1])
        value['resource_drift'] = [copy.deepcopy(row)]
        value['resource_drift'][0]['change']['before']['disk'] = copy.deepcopy(drift[0])

        def admit(saved, growth=None):
            plan_policy.check_plan(saved, 'pve-lab', 6100, existing=True, protected_guests=[],
                                   root_growth=growth)

        admit(value, drift)
        with self.assertRaises(ValueError):
            admit(value)
        for other in ({'size': 11}, {'datastore_id': 'foreign'}, {'path_in_datastore': 'foreign'}):
            broken = copy.deepcopy(value)
            broken['resource_drift'][0]['change']['before']['disk'][0].update(other)
            with self.assertRaises(ValueError):
                admit(broken, drift)
        value['resource_changes'][0]['change']['after_unknown'] = {'disk': [{'size': True}]}
        with self.assertRaisesRegex(ValueError, 'exact enlarged root'):
            admit(value, drift)

    def test_wrong_preimages_refuse_and_changed_postimage_is_preserved(self):
        for attrs, before in ((dict(ATTRS, disk=[]), CONFIG),
                              (dict(ATTRS, disk=[dict(DISK, size=12)]), CONFIG),
                              (ATTRS, dict(CONFIG, lock='backup')),
                              (ATTRS, dict(CONFIG, rootfs=VOLUME + ',size=4G')),
                              (ATTRS, dict(CONFIG, mp0=VOLUME + ',mp=/srv/other'))):
            with self.subTest(attrs=attrs, before=before), tempfile.TemporaryDirectory() as path:
                resize = Mock()
                with patch.object(root_disk, 'backend_guest', return_value=attrs):
                    with self.assertRaises(ValueError):
                        root_disk.grow(CFG, Path(path), Path(path), 8, 12, Mock(side_effect=[ZFS, before]), resize)
                resize.assert_not_called()
        with tempfile.TemporaryDirectory() as path:
            operation = Path(path)
            api = Mock(side_effect=[ZFS, CONFIG, {'status': 'stopped', 'exitstatus': 'OK'},
                                    dict(GROWN, protection=0)])
            resize = Mock(return_value=TASK)
            with patch.object(root_disk, 'backend_guest', return_value=ATTRS):
                with self.assertRaisesRegex(ValueError, 'only the native root size'):
                    root_disk.grow(CFG, operation, operation, 8, 12, api, resize)
            self.assertEqual(resize.call_count, 1)
            self.assertTrue((operation/'root-growth'/'request.json').is_file())
