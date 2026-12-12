"""Physical placement uses the common graph without invented provider identity."""
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import component_physical as physical
import component_plan
import component_sources
import component_packet
import component_guest
from test_component_plan import library, site


def physical_library():
    result = library()
    result['host_templates'] = {'pi': {'platform': {'board': 'raspberry-pi-4',
        'architecture': 'aarch64', 'os': 'raspberry-pi-os', 'release': '13'},
        'resources': {'cpu_cores': 4, 'memory_mib': 8192, 'os_reserve_mib': 512}}}
    return result


def physical_site():
    result = site()
    result['contexts']['pis'] = {'backend': 'raspberry-pi', 'ssh_user': 'homelab',
        'trust': {'known_hosts_directory': '/example/pi-hosts', 'bootstrap_directory': '/example/bootstrap'},
        'credentials': {'ssh_private_key': 'ssh'},
        'paths': {'state_root': '/example/physical-state'}, 'dns_servers': [{'external': 'dns'}]}
    result['networks'].update({
        'pi_management': {'context': 'pis', 'cidr': '198.18.25.0/24', 'parent': 'eth0',
                          'vlan': 25, 'gateway': '198.18.25.1'},
        'pi_thread': {'context': 'pis', 'cidr': '198.18.50.0/24', 'parent': 'eth0', 'vlan': 50}})
    result['hosts'] = {'pi-router': {'context': 'pis', 'template': 'pi', 'lifecycle': 'fresh',
        'identity': {'hostname': 'pi-router'}, 'ethernet_mac': '02:00:00:00:00:07',
        'interfaces': {'management': {'network': 'pi_management', 'address': '198.18.25.7',
                                      'default_route': True},
                       'thread': {'network': 'pi_thread', 'address': '198.18.50.7', 'ipv6': 'link-local'}},
        'control_interface': 'management', 'root_paths': {'state': {'path': '/srv/homelab/thread'}}}}
    result['apps']['recursive_b'] = {**copy.deepcopy(result['apps']['recursive_a']), 'host': 'pi-router'}
    del result['apps']['recursive_b']['guest']
    return result


def thread_library():
    result = physical_library()
    result['policies'] = {'network': {'management': {'rules': [{'direction': 'in',
        'proto': 'tcp', 'port': '22', 'source': '198.18.25.100/32',
        'interface': 'management', 'comment': 'Declared deployment runner'}]}}}
    result['software'] = {'thread': {'images': {'otbr': 'otbr'}}}
    result['runtime_profiles'] = {'thread': {'containers': {'otbr': {
        'memory_mib': 512, 'cpu_limit': 1, 'pids_limit': 128, 'cap_add': ['NET_ADMIN']}}}}
    result['app_profiles']['thread'] = {'adapter': 'otbr', 'display_name': 'Thread border router',
        'interfaces': {role: {'required': True, 'accepts': ['guest-interface']}
                       for role in ('control_interface', 'infrastructure_interface')},
        'listeners': {'rest_listener': {'service': 'otbr', 'namespace': 'host', 'interface': 'control_interface',
            'bind': 'interface', 'protocol': 'tcp', 'port': 8081}},
        'endpoints': {'rest_endpoint': {'listener': 'rest_listener', 'protocol': 'http', 'via': 'control_interface'}},
        'storage': {'data': {'target': '/data', 'kind': 'directory', 'required': True, 'read_only': False}},
        'devices': {'radio': {'type': 'serial', 'required': True}},
        'properties': {'baudrate': 460800, 'flow_control': True, 'log_level': 6},
        'software': ['thread'], 'runtime': ['thread'],
        'health': {'ready': {'type': 'adapter', 'check': 'readiness'}}}
    return result


def thread_site():
    result = physical_site()
    result['hosts']['pi-router']['interfaces']['thread']['ipv6'] = 'auto'
    result['hosts']['pi-router']['network_policy'] = [{'policy': 'management',
        'interfaces': {'management': 'management'}}]
    del result['apps']['recursive_b']
    result['devices'] = {'radio': {'type': 'serial', 'context': 'pis', 'host': 'pi-router',
        'path': '/dev/serial/by-id/usb-Example_RCP-if00'}}
    result['apps']['thread'] = {'profile': 'thread', 'host': 'pi-router', 'lifecycle': 'fresh',
        'interfaces': {'control_interface': {'interface': 'management'},
                       'infrastructure_interface': {'interface': 'thread'}},
        'storage': {'data': {'root_path': 'state', 'subpath': 'data'}}, 'devices': {'radio': 'radio'}}
    return result


class PhysicalPlan(unittest.TestCase):
    def test_real_physical_admission_does_not_require_a_proxmox_endpoint_or_public_access_key_in_source(self):
        from types import SimpleNamespace
        import component_admission
        resolver = SimpleNamespace(guests={'pi-router': {'physical': {'id': 'pi-router'},
            'context': 'pis', 'provider_interfaces': [{'ipv4': '10.90.25.7/24', 'gateway': '10.90.25.1'}],
            'dns_servers': ['10.90.40.2']}},
            site={'contexts': {'pis': {'backend': 'raspberry-pi'}}, 'exposures': {}}, apps={})
        component_admission.admit(resolver, ['pi-router'])

    def test_optional_physical_values_and_partial_radio_properties_use_shared_types(self):
        value = physical_site(); lib = physical_library()
        lib['monitoring_profiles'] = {'linux': {'type': 'zabbix-agent', 'profiles': ['linux']}}
        lib['host_templates']['pi']['monitoring'] = {'profile': 'linux'}
        host = value['hosts']['pi-router']
        host.update(display_name='Thread router', timezone='Etc/UTC',
            monitoring={'profile': 'linux'}, dns_servers=[{'external': 'dns'}])
        value['contexts']['pis']['timezone'] = 'Etc/UTC'
        plan = self.resolve(value, lib)
        self.assertEqual(plan.resolved['guests']['pi-router']['timezone'], 'Etc/UTC')
        import component_foundations
        component_foundations.validate('otbr', {}, partial=True)
        component_foundations.validate('otbr', {'flow_control': False}, partial=True)
        for invalid in ({'baudrate': True}, {'flow_control': 1}, {'log_level': 8}):
            with self.assertRaises(ValueError): component_foundations.validate('otbr', invalid, partial=True)
        source = thread_site(); source['apps']['thread']['properties'] = {'flow_control': False}
        packet = component_packet.lower_guest(self.resolve(source, thread_library()), 'pi-router')
        compose = json.loads(next(raw for name, raw in packet['files'].items() if name.startswith('compose-')))
        self.assertNotIn('uart-flow-control', next(iter(compose['services'].values()))['environment']['OT_RCP_DEVICE'])

    def test_physical_workflow_has_no_provider_secret_or_pbs_agent(self):
        import component_workflows
        import workflows
        from unittest.mock import patch
        plan = self.resolve(thread_site(), thread_library())
        graph = component_workflows.model(plan)
        self.assertTrue(graph['guests']['pi-router']['physical'])
        self.assertNotIn('pbs-agent', [row['id'] for row in graph['guests']['pi-router']['phases']])
        with TemporaryDirectory() as name:
            root = Path(name); (root/'.github/workflows').mkdir(parents=True)
            (root/'.github/workflows/phase.yml').write_text('jobs:\n  run:\n    uses: example/framework/.github/workflows/guest-phase.yml@'+'1'*40+'\n')
            with patch.object(workflows.compiler, 'resolve_plan', return_value=plan):
                rendered = workflows.models(root, site_source=root/'site.json')
            host = rendered['guest-pi-router.yml']
            self.assertEqual(host['on']['workflow_call']['secrets'], {'APPLICATION_SSH_KEY': {'required': True}})
            for step in host['jobs']['deploy']['steps']:
                self.assertNotIn('PROXMOX_APP_TOKEN', step.get('with', {}))

    def resolve(self, value=None, lib=None, **kwargs):
        with TemporaryDirectory() as name:
            root = Path(name).resolve()
            stack = root / 'stack'; stack.mkdir()
            (stack/'images.json').write_text(json.dumps({'otbr': {
                'repository': 'example/otbr', 'tag': '1', 'digest': 'sha256:'+'a'*64}}))
            (stack / 'stack.json').write_text(json.dumps(physical_library() if lib is None else lib))
            selected = root / 'site.json'
            selected.write_text(json.dumps(physical_site() if value is None else value))
            return component_plan.resolve(stack, selected, **kwargs)

    def test_thread_packet_uses_host_identity_and_pinned_runtime(self):
        plan = self.resolve(thread_site(), thread_library())
        packet = component_packet.lower_guest(plan, 'pi-router')
        cfg, directory = component_guest.packet(packet, component_packet.INPUTS)
        self.assertEqual(packet['schema'], 'homelab-component-host-deployment-v1')
        self.assertEqual(component_guest.validate(cfg), 'pi-router')
        self.assertEqual(set(cfg['paths']), {'private_key', 'known_hosts', 'state_root', 'bootstrap_receipt'})
        self.assertNotIn('guest', cfg)
        self.assertNotIn('site', cfg)
        self.assertNotIn('protected_guests', cfg['deployment'])
        self.assertEqual(cfg['host']['interfaces'][1]['ipv6_mode'], 'auto')
        compose = json.loads(next(raw for name, raw in packet['files'].items() if name.startswith('compose-')))
        service = next(iter(compose['services'].values()))
        self.assertEqual(service['image'], 'example/otbr:1@sha256:'+'a'*64)
        self.assertEqual(service['environment']['OT_INFRA_IF'], 'eth0.50')
        self.assertEqual(service['environment']['OT_REST_LISTEN_ADDR'], '198.18.25.7')
        self.assertFalse(service['volumes'][0]['bind']['create_host_path'])
        self.assertEqual(service['cap_add'], ['NET_ADMIN'])
        self.assertNotIn('privileged', service)
        for change in (lambda v: v['host'].update(vmid=7),
                       lambda v: v['app'].update(vmid=7),
                       lambda v: v['paths'].update(api_token='/example/token'),
                       lambda v: v['host']['interfaces'][1].update(gateway='198.18.50.1')):
            bad = copy.deepcopy(cfg); change(bad)
            with self.assertRaises(ValueError):
                component_guest.validate(bad)

    def test_shared_graph_and_site_derived_onboarding(self):
        plan = self.resolve(disabled=['pi-router'])
        selected = plan.resolved['guests']['pi-router']
        self.assertEqual(selected['identity'], {'host_id': 'pi-router', 'hostname': 'pi-router'})
        self.assertNotIn('vmid', selected['identity'])
        self.assertNotIn('api_endpoint', plan.resolved['contexts']['pis'])
        self.assertEqual(plan.resolved['apps']['recursive_b']['guest'], 'pi-router')
        self.assertEqual(plan.resolved['enabled'], ['resolver'])
        self.assertEqual(selected['provider_interfaces'][1]['name'], 'eth0.50')
        settings = physical.onboarding(plan, 'pi-router',
            {'framework': '1'*40, 'stack': '2'*40, 'site': '3'*40})
        self.assertEqual(settings['management']['interface'], 'eth0.25')
        self.assertEqual(settings['management']['address'], '198.18.25.7/24')
        self.assertEqual(settings['management']['dns'], ['198.18.21.53'])
        self.assertNotIn('thread', settings['management'])

    def test_rejects_physical_pve_mixups_and_duplicate_placement(self):
        changes = [lambda v: v['hosts']['pi-router'].update(context='lab'),
            lambda v: v['guests']['resolver'].update(context='pis'),
            lambda v: v['apps']['recursive_b'].update(guest='resolver'),
            lambda v: v['hosts']['pi-router']['identity'].update(vmid=7),
            lambda v: v['hosts']['pi-router'].update(template_file_id='image'),
            lambda v: v['hosts']['pi-router']['interfaces']['management'].update(default_route=False),
            lambda v: v['hosts']['pi-router']['interfaces']['thread'].update(default_route=True),
            lambda v: v['networks']['pi_management'].update(vlan=None),
            lambda v: v['hosts']['pi-router']['root_paths']['state'].update(host_bind={}),
            lambda v: v['hosts']['pi-router']['root_paths']['state'].update(path='/mnt/nas/state')]
        for change in changes:
            value = physical_site(); change(value)
            with self.subTest(change=changes.index(change)), self.assertRaises(ValueError):
                self.resolve(value)

    def test_duplicate_hardware_or_addresses_cannot_be_commissioned_twice(self):
        value = physical_site()
        value['hosts']['another'] = copy.deepcopy(value['hosts']['pi-router'])
        with self.assertRaisesRegex(ValueError, 'mac-conflict'):
            self.resolve(value)
        value['hosts']['another']['ethernet_mac'] = '02:00:00:00:00:08'
        with self.assertRaisesRegex(ValueError, 'address-conflict'):
            self.resolve(value)

    def test_board_platform_template_is_closed(self):
        value = physical_library()
        value['host_templates']['pi']['platform']['architecture'] = 'x86_64'
        with self.assertRaisesRegex(ValueError, 'platform'):
            self.resolve(lib=value)
        value = physical_library()
        value['host_templates']['pi']['startup'] = {'reboot': True}
        with self.assertRaisesRegex(ValueError, 'fields'):
            self.resolve(lib=value)


if __name__ == '__main__':
    unittest.main()
