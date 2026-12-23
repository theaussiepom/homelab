"""First-class physical host source contract and common application resolution.

Physical hosts have stable string IDs, hardware identity and local SSD paths.
They do not acquire Proxmox VMIDs, provider disks or API credentials. Resolved
hosts enter the existing application graph at the same placement boundary.
"""
import copy
import ipaddress
import re

from component_sources import closed, identifier, named, require
import component_types as types

BACKEND = 'raspberry-pi'


def context(value):
    closed(value, ('backend', 'trust', 'credentials', 'paths', 'ssh_user', 'dns_servers'),
           ('timezone', 'runtime_dns_servers'))
    require(value['backend'] == BACKEND and identifier(value['ssh_user'])
            and value['ssh_user'] != 'root', 'component.physical-context')
    closed(value['trust'], ('known_hosts_directory', 'bootstrap_directory'))
    types.path(value['trust']['known_hosts_directory'])
    types.path(value['trust']['bootstrap_directory'])
    closed(value['credentials'], ('ssh_private_key',))
    require(identifier(value['credentials']['ssh_private_key']), 'component.physical-context')
    closed(value['paths'], ('state_root',))
    types.path(value['paths']['state_root'])
    for field in ('dns_servers', 'runtime_dns_servers'):
        if field in value:
            require(isinstance(value[field], list) and 0 < len(value[field]) <= 3, 'component.physical-dns')
            for selected in value[field]:
                types.endpoint(selected)
    if 'timezone' in value:
        types.timezone(value['timezone'])


def template(value):
    closed(value, ('platform', 'resources'), ('software', 'runtime', 'monitoring'))
    closed(value['platform'], ('board', 'architecture', 'os', 'release'))
    require(value['platform'] == {'board': 'raspberry-pi-4', 'architecture': 'aarch64',
        'os': 'raspberry-pi-os', 'release': '13'}, 'component.physical-platform')
    resources = closed(value['resources'], ('cpu_cores', 'memory_mib', 'os_reserve_mib'))
    for key, item in resources.items():
        types.integer(item, 256 if key != 'cpu_cores' else 1, 4 if key == 'cpu_cores' else 8192)
    require(resources['os_reserve_mib'] < resources['memory_mib'], 'component.physical-resources')
    for field in ('software', 'runtime'):
        types.strings(value.get(field, []), ids=True)
    if 'monitoring' in value:
        from component_monitoring import reference
        reference(value['monitoring'])


def host(value):
    closed(value, ('context', 'template', 'lifecycle', 'identity', 'ethernet_mac',
                   'interfaces', 'control_interface', 'root_paths'),
           ('display_name', 'software', 'runtime', 'network_policy', 'timezone',
            'monitoring', 'dns_servers'))
    require(all(identifier(value[key]) for key in ('context', 'template', 'control_interface'))
            and value['lifecycle'] in ('fresh', 'retained'), 'component.physical-host')
    closed(value['identity'], ('hostname',))
    require(isinstance(value['identity']['hostname'], str) and
            re.fullmatch('[a-z][a-z0-9-]{0,62}', value['identity']['hostname']), 'component.physical-hostname')
    require(isinstance(value['ethernet_mac'], str) and re.fullmatch(
        '(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', value['ethernet_mac'])
        and not int(value['ethernet_mac'][:2], 16) & 1, 'component.physical-mac')
    interfaces = named(value['interfaces'])
    require(0 < len(interfaces) <= 16 and value['control_interface'] in interfaces, 'component.physical-interfaces')
    for row in interfaces.values():
        closed(row, ('network', 'address'), ('default_route', 'ipv6'))
        require(identifier(row['network']) and type(row.get('default_route', False)) is bool,
                'component.physical-interface')
        types.ip(row['address'])
        # Thread requires IPv6 on its declared infrastructure link; management
        # remains IPv4-only. Neither enables forwarding or a global default here.
        require(row.get('ipv6', 'disabled') in ('disabled', 'link-local', 'auto'), 'component.physical-ipv6')
    require(interfaces[value['control_interface']].get('default_route') is True
            and sum(row.get('default_route', False) for row in interfaces.values()) == 1
            and interfaces[value['control_interface']].get('ipv6', 'disabled') == 'disabled',
            'component.physical-management-route')
    for row in named(value['root_paths']).values():
        closed(row, ('path',))
        types.data_path(row['path'])
        require(row['path'].startswith('/srv/homelab/'), 'component.physical-local-storage')
    types.storage_layout({}, value['root_paths'])
    for field in ('software', 'runtime'):
        types.strings(value.get(field, []), ids=True)
    require(isinstance(value.get('network_policy', []), list), 'component.physical-network-policy')
    for row in value.get('network_policy', []):
        types.policy_binding(row)
    if 'display_name' in value:
        types.text(value['display_name'])
    if 'timezone' in value:
        types.timezone(value['timezone'])
    if 'dns_servers' in value:
        require(isinstance(value['dns_servers'], list) and bool(value['dns_servers']), 'component.physical-dns')
        for selected in value['dns_servers']:
            types.endpoint(selected)
    if 'monitoring' in value:
        from component_monitoring import reference
        reference(value['monitoring'])

def network(value):
    closed(value, ('context', 'cidr', 'parent', 'vlan'), ('gateway',))
    require(identifier(value['context']) and value['parent'] == 'eth0', 'component.physical-network')
    # Share the address/family validator, not the provider's bridge contract.
    types.network({**{k: v for k, v in value.items() if k != 'parent'}, 'bridge': 'eth0'})
    require(type(value['vlan']) is int, 'component.physical-tagged-network')


def resolve(resolver, reserved):
    used_macs, used_addresses = set(), set()
    for name, value in resolver.site.get('hosts', {}).items():
        require(re.fullmatch('[a-z][a-z0-9-]{0,62}', name), 'component.physical-host-id')
        require(name not in resolver.guests and name not in reserved,
                'component.physical-identity-conflict')
        require(value['context'] in resolver.site['contexts']
                and value['template'] in resolver.library['host_templates'], 'component.reference')
        selected_context = resolver.site['contexts'][value['context']]
        require(selected_context['backend'] == BACKEND, 'component.physical-context')
        selected_template = resolver.library['host_templates'][value['template']]
        require(value['ethernet_mac'] not in used_macs, 'component.physical-mac-conflict')
        used_macs.add(value['ethernet_mac'])
        result = copy.deepcopy(value)
        result['physical'] = {'id': name, 'platform': copy.deepcopy(selected_template['platform']),
                              'ssh_user': selected_context['ssh_user']}
        result['resources'] = copy.deepcopy(selected_template['resources'])
        result['identity']['host_id'] = name
        result['display_name'] = value.get('display_name', value['identity']['hostname'])
        result['timezone'] = value.get('timezone', selected_context.get('timezone', 'Etc/UTC'))
        result['security'] = {}
        result['compose_projects'] = {}
        for field in ('software', 'runtime'):
            result[field] = selected_template.get(field, []) + value.get(field, [])
        if 'monitoring' in value or 'monitoring' in selected_template:
            result['monitoring_profile'] = value.get('monitoring', selected_template.get('monitoring'))
        result.pop('monitoring', None)
        result['interfaces'], result['interface_addresses'], result['provider_interfaces'] = {}, {}, []
        vlans = set()
        for slot, (role, row) in enumerate(value['interfaces'].items()):
            require(row['network'] in resolver.site['networks'], 'component.reference')
            net = resolver.site['networks'][row['network']]
            require(net['context'] == value['context'] and 'parent' in net, 'component.physical-network-context')
            subnet, address = ipaddress.IPv4Network(net['cidr']), ipaddress.IPv4Address(row['address'])
            require(address in subnet and address not in (subnet.network_address, subnet.broadcast_address)
                    and row['address'] not in used_addresses and net['vlan'] not in vlans,
                    'component.physical-address-conflict')
            used_addresses.add(row['address']); vlans.add(net['vlan'])
            interface = net['parent'] + '.' + str(net['vlan'])
            common = {'name': interface, 'mac': value['ethernet_mac'],
                'ipv4': row['address'] + '/' + str(subnet.prefixlen),
                'parent': net['parent'], 'vlan': net['vlan'], 'ipv6_mode': row.get('ipv6', 'disabled')}
            if row.get('default_route', False):
                require('gateway' in net and net['gateway'] != row['address'], 'component.physical-gateway')
                common['gateway'] = net['gateway']
            result['provider_interfaces'].append(common)
            result['interfaces'][role] = {'network': row['network'], 'slot': slot,
                'mac': value['ethernet_mac'], 'address': {'mode': 'static', 'value': row['address']},
                'default_route': row.get('default_route', False), 'name': interface}
            result['interface_addresses'][role] = row['address']
        control = value['control_interface']
        result['control'] = {'interface': control, 'address': value['interfaces'][control]['address'],
                             'mac': value['ethernet_mac']}
        resolver.guests[name] = result


def onboarding(plan, host_id, revisions):
    """One site-derived settings file consumed by the Mac flash operator."""
    from physical_onboarding import SCHEMA, configuration
    plan.check()
    require(host_id in plan.site.get('hosts', {}), 'component.reference')
    selected = plan.resolved['guests'][host_id]
    nic = next(row for row in selected['provider_interfaces'] if 'gateway' in row)
    return configuration({'schema': SCHEMA, 'target': host_id,
        'hostname': selected['identity']['hostname'],
        'board': selected['physical']['platform']['board'],
        'architecture': selected['physical']['platform']['architecture'],
        'ethernet_mac': selected['ethernet_mac'], 'user': selected['physical']['ssh_user'],
        'timezone': selected['timezone'], 'source': revisions,
        'management': {'parent': nic['parent'], 'interface': nic['name'], 'vlan': nic['vlan'],
                       'address': nic['ipv4'], 'gateway': nic['gateway'], 'dns': selected['dns_servers']}})
