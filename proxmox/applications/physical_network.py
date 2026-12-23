"""Render owned NetworkManager/nftables controls from a validated host packet.

Management remains the immutable cloud-init seed. Only declared additional
VLANs are activated. The standard NetworkManager, nftables and Docker services
own boot; no additional network daemon or first-boot download is installed.
"""
import ipaddress
import json
import re
import uuid

from private_io import require

FIREWALL = '/etc/nftables.d/homelab.nft'
ENTRY = '/etc/nftables.conf'
SYSCTL = '/etc/sysctl.d/60-homelab-thread.conf'


def rule(value, interfaces):
    require(isinstance(value, dict) and {'direction', 'proto', 'comment'} <= set(value)
        <= {'direction', 'proto', 'comment', 'interface', 'source', 'destination', 'port'}
        and value['direction'] in ('in', 'out') and value['proto'] in ('tcp', 'udp', 'icmp', 'icmpv6', 'igmp')
        and isinstance(value['comment'], str) and len(value['comment']) <= 1024,
        'Use closed physical host firewall grants')
    parts, families = [], set()
    if 'interface' in value:
        require(value['interface'] in interfaces, 'Bind each firewall grant to a declared interface')
        parts += [('iifname' if value['direction'] == 'in' else 'oifname'), json.dumps(value['interface'])]
    for field, token in (('source', 'saddr'), ('destination', 'daddr')):
        if value.get(field) is not None:
            network = ipaddress.ip_network(value[field], strict=False)
            require('%' not in value[field] and not (field == 'source' and value['direction'] == 'in'
                    and network.prefixlen == 0), 'Scope inbound firewall sources')
            families.add(network.version)
            parts += ['ip' if network.version == 4 else 'ip6', token, str(network)]
    proto = value['proto']
    require(len(families) <= 1 and not (proto in ('icmp', 'igmp') and 6 in families)
            and not (proto == 'icmpv6' and 4 in families), 'Preserve firewall address families')
    parts += ['meta', 'l4proto', proto if proto != 'icmpv6' else 'ipv6-icmp']
    port = value.get('port')
    if port is not None:
        if proto in ('icmp', 'icmpv6'):
            require(isinstance(port, str) and re.fullmatch(r'0|[1-9][0-9]{0,2}', port)
                    and int(port) <= 255, 'Select one ICMP message type')
            parts += [proto, 'type', port]
        else:
            require(proto in ('tcp', 'udp') and isinstance(port, str) and re.fullmatch(
                r'[1-9][0-9]{0,4}(?::[1-9][0-9]{0,4})?(?:,[1-9][0-9]{0,4}(?::[1-9][0-9]{0,4})?)*', port),
                'Select declared transport ports')
            require(all(1 <= bounds[0] <= bounds[-1] <= 65535 for bounds in
                (list(map(int, item.split(':'))) for item in port.split(','))), 'Use bounded transport ports')
            parts += [proto, 'dport', '{ ' + port.replace(':', '-') + ' }']
    return ' '.join([*parts, 'accept'])


def profile(host, nic):
    require('gateway' not in nic, 'Do not rewrite bootstrap management networking')
    name = 'homelab-' + nic['name']
    identity = str(uuid.uuid5(uuid.NAMESPACE_DNS, host['host_id'] + ':' + host['ethernet_mac'] + ':' + nic['name']))
    content = (f'[connection]\nid={name}\nuuid={identity}\ntype=vlan\ninterface-name={nic["name"]}\n'
        'autoconnect=true\n\n[vlan]\n' + f'id={nic["vlan"]}\nparent=eth0\n\n'
        '[ipv4]\nmethod=manual\n' + f'address1={nic["ipv4"]}\n'
        'never-default=true\nmay-fail=false\n\n[ipv6]\n' + f'method={nic["ipv6_mode"]}\n'
        'never-default=true\nignore-auto-dns=true\naddr-gen-mode=stable-privacy\n')
    return {'path': '/etc/NetworkManager/system-connections/' + name + '.nmconnection',
            'content': content, 'connection': name, 'interface': nic['name'], 'uuid': identity}


def render(cfg, runtime):
    from physical_host import validate
    validate(cfg)
    host = cfg['host']; interfaces = {row['name'] for row in host['interfaces']}
    management = next(row for row in host['interfaces'] if 'gateway' in row)
    control = ipaddress.ip_interface(management['ipv4']).ip
    require(any(row['direction'] == 'in' and row['proto'] == 'tcp' and row.get('port') == '22'
        and row.get('interface', management['name']) == management['name'] and row.get('source') is not None
        and ipaddress.ip_network(row['source'], strict=False).version == 4
        and ipaddress.ip_network(row['source'], strict=False).prefixlen > 0
        and (row.get('interface') == management['name'] or row.get('destination') == str(control) + '/32')
        and (row.get('destination') is None or control in ipaddress.ip_network(row['destination'], strict=False))
        for row in host['rules']), 'Preserve an explicit scoped management SSH grant')
    threads = [app for app in runtime['applications'].values() if app['adapter'] == 'otbr']
    require(len(threads) <= 1, 'Select one Thread router per physical host')
    granted = {direction: [rule(row, interfaces) for row in host['rules'] if row['direction'] == direction]
               for direction in ('in', 'out')}
    lines = ['add table inet homelab', 'flush table inet homelab', 'table inet homelab {']
    for direction, hook in (('in', 'input'), ('out', 'output')):
        lines += [f'  chain {hook} {{', f'    type filter hook {hook} priority 0; policy drop;',
                  '    ct state invalid drop', '    ct state established,related accept',
                  '    ' + ('iifname' if direction == 'in' else 'oifname') + ' "lo" accept']
        lines += ['    ' + value for value in granted[direction]]
        if threads:
            lines += ['    ' + ('iifname' if direction == 'in' else 'oifname') + ' "wpan0" accept']
        lines += ['  }']
    lines += ['  chain forward {', '    type filter hook forward priority 0; policy drop;']
    sysctl = ''
    if threads:
        infra = threads[0]['settings']['infrastructure_interface']
        require(infra in interfaces and next(row for row in host['interfaces'] if row['name'] == infra)['ipv6_mode'] == 'auto',
                'Thread infrastructure must accept its IPv6 router advertisements')
        # OTBR owns its own forwarding/NAT chains. This outer boundary permits
        # only its Thread/infrastructure pair, never cross-management routing.
        for source, destination in (('wpan0', infra), (infra, 'wpan0')):
            lines += ['    iifname ' + json.dumps(source) + ' oifname ' + json.dumps(destination) + ' accept']
        sysctl = ('net/ipv6/conf/all/forwarding = 1\nnet/ipv4/ip_forward = 1\n'
                  f'net/ipv6/conf/{infra}/accept_ra = 2\nnet/ipv6/conf/{infra}/accept_ra_rt_info_max_plen = 64\n')
    lines += ['  }', '}']
    return {'profiles': [profile(host, nic) for nic in host['interfaces'] if 'gateway' not in nic],
            'firewall': '\n'.join(lines) + '\n', 'entry': 'include "'+FIREWALL+'"\n', 'sysctl': sysctl}


def controls(value):
    """The exact files ordinary CD owns, also used by rollback verification."""
    return [*({'path': row['path'], 'content': row['content'], 'mode': '0600'} for row in value['profiles']),
            {'path': FIREWALL, 'content': value['firewall'], 'mode': '0600'},
            {'path': ENTRY, 'content': value['entry'], 'mode': '0600'},
            {'path': SYSCTL, 'content': value['sysctl'], 'mode': '0644'}]
