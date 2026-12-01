"""Closed peer selection, unsafe input rejection and real runtime preparation."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'blueprints'), str(ROOT / 'proxmox/applications')]
import windfront
import application_contract
import component_checks
import component_foundations
import component_prepare
import component_runtime
from component_errors import ComponentError
from private_io import encoded, write_new


def descriptor():
    return {'id': 'ui', 'adapter': 'windfront', 'lifecycle': 'fresh', 'guest': 'edge',
        'properties': {'instances': [{'connection': 'first', 'name': 'Floor one'},
                                     {'connection': 'second', 'name': 'Floor two'}]},
        'resolved_connections': {name: {'type': 'http', 'target': {
            'protocol': 'http', 'address': address, 'port': 8099}}
            for name, address in [('first', '198.18.20.11'), ('second', '198.18.30.12')]},
        'settings': {'instances': [{'name': 'Floor one', 'address': '198.18.20.11', 'port': 8099},
                                   {'name': 'Floor two', 'address': '198.18.30.12', 'port': 8099}]},
        'storage_paths': {}, 'identity': {'services': {'windfront': 'ui'},
            'networks': {'default': 'private'}, 'runtime_directory': '/opt/homelab-app/runtime/ui'},
        'project_file': 'compose-ui.yml', 'input_sources': {},
        'containers': {'windfront': {'memory_mib': 96, 'cpu_limit': 0.5, 'pids_limit': 64,
            'no_new_privileges': True}},
        'software_selection': {'images': {'windfront': {
            'image': 'example/windfront:1@sha256:' + 'a' * 64}}},
        'listeners': {'web_listener': {'service': 'windfront', 'namespace': 'app-network',
            'protocol': 'tcp', 'port': 8080, 'bind': 'wildcard',
            'publish': {'port': 8088}, 'publication_address': '198.18.20.70'}},
        'health': {'ready': {'type': 'adapter', 'check': 'readiness'}}}


class WindFrontContractTests(unittest.TestCase):
    def test_connections_derive_exact_finite_peers_and_safe_browser_aliases(self):
        app = descriptor()
        self.assertEqual(windfront.bind(app), app['settings'])
        self.assertEqual(windfront.environment(app['settings']), {
            'Z2M_API_URLS': 'source-0/api,source-1/api',
            'Z2M_API_NAMES': 'Floor one,Floor two', 'USE_PROXY': 'true'})
        config = windfront.files(app['settings'])[0]
        self.assertEqual(set(config), {'path', 'content', 'uid', 'gid', 'mode'})
        self.assertEqual(config['mode'], '0400')
        text = config['content']
        self.assertIn('location = /ws-proxy/source-0/api', text)
        self.assertIn('proxy_pass http://198.18.30.12:8099/api;', text)
        self.assertIn('location /ws-proxy/ { return 404; }', text)
        self.assertNotIn('proxy_pass $', text)
        self.assertIn('proxy_set_header Cookie "";', text)
        self.assertIn('proxy_set_header Authorization "";', text)
        windfront.properties({}, partial=True)
        component_foundations.validate('windfront', app['properties'])
        component_foundations.validate('windfront', {}, partial=True)

    def test_property_failure_matrix(self):
        valid = descriptor()['properties']['instances']
        invalid = [None, {}, {'other': True}, {'instances': None}, {'instances': []},
                   {'instances': valid * 9}, {'instances': [None]},
                   {'instances': [{'connection': 'first'}]}, {'instances': valid * 2}]
        for key, values in [('name', ['', ' padded', 'bad,split', '${BAD}', 'bad"quote', 'bad\nline',
                                       'x' * 65, 1]),
                            ('connection', ['', 'UPPER', '../other', 1, 'x' * 64])]:
            invalid += [{'instances': [dict(valid[0], **{key: value})]} for value in values]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                windfront.properties(value)
        with self.assertRaises(ComponentError):
            component_foundations.validate('windfront', {'instances': []})

    def test_resolved_peer_failure_matrix(self):
        valid = descriptor()['settings']['instances']
        bad = [None, {}, {'instances': None}, {'instances': []}, {'instances': valid * 9},
               {'instances': [None]}, {'instances': [{}]}, {'instances': valid * 2}]
        for key, values in [('address', [None, 'localhost', '127.0.0.1', '0.0.0.0', '224.0.0.1',
                                          '169.254.1.1', '240.0.0.1', '::1', '198.018.1.1']),
                            ('name', ['', ' trailing ', 'x,y', 1]),
                            ('port', [0, 65536, True, '8099'])]:
            bad += [{'instances': [dict(valid[0], **{key: value})]} for value in values]
        bad.append({'instances': [valid[0], dict(valid[0], name='Different')]})
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                windfront.validate(value)
        for field in ('account', 'credential', 'transport'):
            app = descriptor(); app['resolved_connections']['first'][field] = 'forbidden'
            with self.assertRaises(ValueError): windfront.bind(app)
        for field in ('type', 'protocol'):
            app = descriptor()
            target = app['resolved_connections']['first']
            (target if field == 'type' else target['target'])[field] = 'https'
            with self.assertRaises(ValueError): windfront.bind(app)
        app = descriptor(); del app['resolved_connections']['second']
        with self.assertRaises(ValueError): windfront.bind(app)

    def test_rendering_has_no_coordinator_mount_or_generic_proxy_and_bounded_health(self):
        app = descriptor()
        service = component_runtime._windfront(app, {'timezone': 'Etc/UTC'})['windfront']
        self.assertEqual(service['ports'], ['198.18.20.70:8088:8080/tcp'])
        self.assertEqual(len(service['volumes']), 1)
        self.assertEqual(service['volumes'][0]['target'], '/etc/nginx/nginx.conf')
        self.assertTrue(service['volumes'][0]['read_only'])
        self.assertNotIn('devices', service)
        self.assertNotIn('command', service)
        self.assertNotIn('entrypoint', service)
        check = component_checks.checks(app, {}, compose_file='/opt/homelab-app/compose-ui.yml')
        self.assertEqual(len(check), 1)
        self.assertIn('http://127.0.0.1:8080/', check[0]['argv'])
        for key, value in [('storage_paths', {'data': {}}), ('devices', {'coordinator': {}}),
                           ('listeners', {})]:
            changed = copy.deepcopy(app); changed[key] = value
            with self.assertRaises(ValueError): component_runtime._windfront(changed, {'timezone': 'Etc/UTC'})
        for key, value in [('cap_drop', ['ALL']), ('cap_add', ['NET_ADMIN']), ('user', '1000'), ('read_only', True)]:
            changed = copy.deepcopy(app); changed['containers']['windfront'][key] = value
            with self.assertRaises(ValueError): component_runtime._windfront(changed, {'timezone': 'Etc/UTC'})

    def test_real_preparation_seals_only_the_owned_public_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); root.chmod(0o700)
            inputs = root / 'inputs'; inputs.mkdir(mode=0o700)
            app = descriptor()
            app['runtime_files'] = {'app': 'ui', 'directory': app['identity']['runtime_directory'],
                                    'files': sorted(application_contract.runtime_files(app))}
            write_new(inputs / 'component-runtime.json', encoded({'applications': {'ui': app}}))
            write_new(inputs / app['project_file'], encoded({'services': {'ui': {}}}))
            cfg = {'app': {}, 'paths': {'state_root': str(root / 'state')}, 'deployment': {
                'runtime_file': str(inputs / 'component-runtime.json'), 'input_directory': str(inputs),
                'input_identity': 'a' * 64}}
            with patch.object(component_prepare.component_continuity, 'verify'):
                result = component_prepare.prepare(cfg, 'ui', {}, attempt=object())
            rows = json.loads((result.directory / 'runtime-files.json').read_bytes())
            self.assertEqual([row['source'] for row in rows], ['windfront-nginx.conf'])
            self.assertEqual((result.directory / 'windfront-nginx.conf').read_text(), windfront.files(app['settings'])[0]['content'])
