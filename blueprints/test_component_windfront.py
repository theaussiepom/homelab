"""Real WindFront composition, repeat ownership and connection diagnostics."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import component_plan
import component_lower
from component_errors import ComponentError
from test_component_plan import library, site
import component_runtime


def sources():
    spec, source = library(), site()
    spec['app_profiles'] = {'ui': {'adapter': 'windfront', 'display_name': 'Shared Zigbee',
        'interfaces': {'private_interface': {'required': True, 'accepts': ['app-network']},
            'web_interface': {'required': True, 'accepts': ['guest-interface']}},
        'listeners': {'web_listener': {'service': 'windfront', 'namespace': 'app-network',
            'interface': 'private_interface', 'bind': 'wildcard', 'protocol': 'tcp', 'port': 8080,
            'publish': {'scope': 'guest-interface', 'interface': 'web_interface', 'port': 8088}}},
        'endpoints': {'web_endpoint': {'listener': 'web_listener', 'protocol': 'http', 'via': 'web_interface'}},
        'connections': {key: {'type': 'http', 'required': True} for key in ('first', 'second')},
        'software': ['ui'], 'runtime': ['ui'], 'health': {'ready': {'type': 'adapter', 'check': 'readiness'}},
        'backup': {'include': {}, 'exclude': {}, 'live_capture': {'method': 'files'}}}}
    spec['software'] = {'ui': {'images': {'windfront': 'windfront'}}}
    spec['runtime_profiles'] = {'ui': {'containers': {'windfront': {
        'memory_mib': 96, 'cpu_limit': 0.5, 'pids_limit': 64, 'no_new_privileges': True}}}}
    source['apps'] = {'ui': {'profile': 'ui', 'guest': 'resolver', 'lifecycle': 'fresh',
        'interfaces': {'private_interface': {'scope': 'app-network', 'network': 'default'},
                       'web_interface': {'interface': 'backend'}},
        'properties': {'instances': [{'connection': 'first', 'name': 'Floor one'},
                                     {'connection': 'second', 'name': 'Floor two'}]}}}
    source['external_endpoints'].update({key: {'protocol': 'http', 'address': address, 'port': 8099}
        for key, address in [('first', '198.18.20.11'), ('second', '198.18.21.12')]})
    source['connections'] = {key: {'consumer': {'app': 'ui', 'connection': key},
        'target': {'external': key}, 'source_interface': 'web_interface'} for key in ('first', 'second')}
    source['policies'] = {'network': {'zigbee': {'rules': [{'direction': 'out', 'proto': 'tcp',
        'destination': {'endpoint': 'peer'}, 'port': {'endpoint': 'peer'}, 'comment': 'Selected API'}]}}}
    source['guests']['resolver']['network_policy'] = [{'policy': 'zigbee',
        'endpoints': {'peer': {'external': key}}} for key in ('first', 'second')]
    return spec, source


class WindFrontCompositionTests(unittest.TestCase):
    def resolve(self, spec, source):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / 'stack.json').write_text(json.dumps(spec))
            (root / 'images.json').write_text(json.dumps({'windfront': {
                'repository': 'example/windfront', 'tag': '1', 'digest': 'sha256:' + 'a' * 64}}))
            (root / 'site.json').write_text(json.dumps(source))
            return component_plan.resolve(root, root / 'site.json')

    def test_real_compilation_and_ordinary_repeat_keep_ui_separate(self):
        spec, source = sources()
        plan = self.resolve(spec, source)
        app = plan.resolved['apps']['ui']
        self.assertEqual(app['settings']['instances'][0], {
            'name': 'Floor one', 'address': '198.18.20.11', 'port': 8099})
        self.assertEqual(plan.resolved['guest_dependencies']['resolver'], [])
        runtime = component_lower.runtime_config(plan, 'resolver')
        documents = component_runtime.compositions(runtime)
        service = next(iter(next(iter(documents.values()))['services'].values()))
        self.assertEqual(service['environment']['Z2M_API_NAMES'], 'Floor one,Floor two')
        self.assertEqual(service['ports'], ['198.18.21.10:8088:8080/tcp'])
        self.assertNotIn('devices', service)
        self.assertEqual(app['runtime_files']['files'], ['windfront-nginx.conf'])
        source['apps']['ui']['display_name'] = 'New visible title'
        later = self.resolve(spec, source)
        self.assertEqual(later.resolved['apps']['ui']['identity'], app['identity'])
        self.assertEqual(later.resolved['guests'], plan.resolved['guests'])

    def test_missing_and_duplicate_peer_bindings_have_component_diagnostics(self):
        spec, source = sources()
        source['apps']['ui']['properties']['instances'].pop()
        with self.assertRaisesRegex(ComponentError, 'component.connection-target'):
            self.resolve(spec, source)
        spec, source = sources()
        source['connections']['second']['target'] = {'external': 'first'}
        with self.assertRaisesRegex(ComponentError, 'component.connection-target'):
            self.resolve(spec, source)
        spec, source = sources()
        del source['connections']['second']
        with self.assertRaisesRegex(ComponentError, 'component.connection-required'):
            self.resolve(spec, source)

    def test_two_ui_instances_with_different_sockets_have_distinct_ownership(self):
        spec, source = sources()
        spec['app_profiles']['other'] = copy.deepcopy(spec['app_profiles']['ui'])
        spec['app_profiles']['other']['listeners']['web_listener']['publish']['port'] = 8089
        source['apps']['other'] = copy.deepcopy(source['apps']['ui'])
        source['apps']['other']['profile'] = 'other'
        for key in ('first', 'second'):
            source['connections']['other_' + key] = dict(source['connections'][key], consumer={'app': 'other', 'connection': key})
        plan = self.resolve(spec, source)
        documents = component_runtime.compositions(component_lower.runtime_config(plan, 'resolver'))
        self.assertEqual(len(documents), 2)
        identities = [app['runtime_files']['directory'] for app in plan.resolved['apps'].values()]
        self.assertEqual(len(set(identities)), 2)
