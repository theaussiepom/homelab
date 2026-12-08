"""Physical networking preserves management and bounds Thread forwarding."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT/'blueprints'), str(ROOT/'proxmox/applications')]
import component_packet
import physical_network as network
import test_component_physical as fixtures


class PhysicalNetwork(unittest.TestCase):
    def setUp(self):
        plan = fixtures.PhysicalPlan().resolve(fixtures.thread_site(), fixtures.thread_library())
        packet = component_packet.lower_guest(plan, 'pi-router')
        self.cfg = json.loads(packet['files']['site.json'])
        self.runtime = json.loads(packet['files']['component-runtime.json'])

    def test_management_seed_is_not_rewritten_and_thread_has_only_its_two_forwarding_directions(self):
        value = network.render(self.cfg, self.runtime)
        self.assertEqual(len(value['profiles']), 1)
        profile = value['profiles'][0]
        self.assertEqual(profile['interface'], 'eth0.50')
        self.assertIn('[ipv6]\nmethod=auto\nnever-default=true', profile['content'])
        self.assertIn('parent=eth0', profile['content'])
        self.assertNotIn('gateway=', profile['content'])
        self.assertEqual(profile, network.render(self.cfg, self.runtime)['profiles'][0])
        firewall = value['firewall']
        self.assertNotIn('flush ruleset', firewall)
        self.assertIn('flush table inet homelab', firewall)
        self.assertIn('iifname "eth0.25" ip saddr 198.18.25.100/32 meta l4proto tcp tcp dport { 22 } accept', firewall)
        forward = firewall.split('chain forward {')[1]
        self.assertIn('policy drop', forward)
        self.assertNotIn('eth0.25', forward)
        self.assertEqual(forward.count(' accept'), 2)
        self.assertIn('iifname "wpan0" oifname "eth0.50" accept', forward)
        self.assertIn('net/ipv6/conf/eth0.50/accept_ra = 2', value['sysctl'])
        self.assertNotIn('eth0.25', value['sysctl'])
        self.assertEqual({row['path'] for row in network.controls(value)},
            {profile['path'], network.ENTRY, network.FIREWALL, network.SYSCTL})

    def test_missing_or_unscoped_ssh_grant_and_wrong_thread_link_are_refused(self):
        for change in (lambda v: v['host'].update(rules=[]),
            lambda v: v['host']['rules'][0].update(source='0.0.0.0/0'),
            lambda v: v['host']['rules'][0].update(interface='eth0.50'),
            lambda v: v['host']['rules'][0].update(destination='198.18.25.8/32'),
            lambda v: v['host']['rules'][0].update(port='23'),
            lambda v: v['host']['interfaces'][1].update(ipv6_mode='link-local')):
            selected = copy.deepcopy(self.cfg); change(selected)
            with self.subTest(change=change), self.assertRaises(ValueError):
                network.render(selected, self.runtime)
        selected = copy.deepcopy(self.runtime)
        selected['applications']['other'] = copy.deepcopy(next(iter(selected['applications'].values())))
        with self.assertRaises(ValueError): network.render(self.cfg, selected)

    def test_non_thread_host_has_no_routing_or_thread_sysctls(self):
        value = network.render(self.cfg, {'applications': {}})
        self.assertNotIn('wpan0', value['firewall'])
        self.assertEqual(value['sysctl'], '')
        with self.assertRaises(ValueError):
            network.profile(self.cfg['host'], self.cfg['host']['interfaces'][0])

    def test_typed_ipv4_ipv6_protocols_and_ranges_do_not_accept_arbitrary_nft_text(self):
        base = {'direction': 'out', 'proto': 'udp', 'comment': 'DNS', 'interface': 'eth0.25'}
        self.assertEqual(network.rule(dict(base, destination='198.18.40.2/32', port='53'), {'eth0.25'}),
            'oifname "eth0.25" ip daddr 198.18.40.2/32 meta l4proto udp udp dport { 53 } accept')
        self.assertIn('tcp dport { 443,49152-65535 }', network.rule(dict(base, proto='tcp', port='443,49152:65535'), {'eth0.25'}))
        self.assertIn('ip6 daddr ff02::/16 meta l4proto ipv6-icmp icmpv6 type 133',
            network.rule(dict(base, proto='icmpv6', destination='ff02::/16', port='133'), {'eth0.25'}))
        self.assertIn('meta l4proto igmp accept', network.rule(dict(base, proto='igmp'), {'eth0.25'}))
        self.assertEqual(network.rule({'direction': 'out', 'proto': 'udp', 'comment': 'Bounded elsewhere'}, set()),
            'meta l4proto udp accept')
        for changes in ({'interface': 'eth0'}, {'direction': 'forward'}, {'proto': 'all'},
            {'port': '53; drop'}, {'port': '0'}, {'port': '65536'}, {'port': '99:1'},
            {'source': '198.18.25.0/24', 'destination': '::/0'},
            {'proto': 'icmp', 'destination': '::/0'}, {'proto': 'icmpv6', 'destination': '198.18.25.0/24'},
            {'proto': 'icmpv6', 'port': '256'}, {'proto': 'igmp', 'port': '2'}, {'arbitrary': True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                network.rule(dict(base, **changes), {'eth0.25'})


if __name__ == '__main__':
    unittest.main()
