"""Standalone WindFront with a closed set of declared Zigbee WebSocket peers."""
import ipaddress
import re

from private_io import require


def properties(value, *, partial=False):
    require(isinstance(value, dict) and set(value) <= {'instances'}
            and (partial or 'instances' in value), 'Declare WindFront instances')
    if 'instances' not in value:
        return
    rows = value['instances']
    require(isinstance(rows, list) and 1 <= len(rows) <= 16, 'Select one to sixteen WindFront instances')
    names, roles = set(), set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {'connection', 'name'},
                'Bind each WindFront label to one declared HTTP connection')
        role, name = row['connection'], row['name']
        require(isinstance(role, str) and re.fullmatch('[a-z][a-z0-9_-]{0,62}', role)
                and isinstance(name, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9 _-]{0,63}', name)
                and name == name.strip() and role not in roles and name not in names,
                'Use unique WindFront connections and plain display names')
        roles.add(role)
        names.add(name)


def bind(app):
    properties(app['properties'])
    rows, connections = app['properties']['instances'], app['resolved_connections']
    require(set(connections) == {row['connection'] for row in rows},
            'Bind exactly the selected WindFront HTTP connections')
    result = []
    for row in rows:
        connection = connections[row['connection']]
        target = connection['target']
        require(connection['type'] == 'http' and target['protocol'] == 'http'
                and not set(connection) & {'account', 'credential', 'transport'},
                'Use declared plain HTTP Zigbee API peers without embedded credentials')
        result.append({'name': row['name'], 'address': target['address'], 'port': target['port']})
    return validate({'instances': result})


def validate(value):
    require(isinstance(value, dict) and set(value) == {'instances'}, 'Use the resolved WindFront peers')
    rows = value['instances']
    require(isinstance(rows, list) and 1 <= len(rows) <= 16, 'Use the bounded WindFront peer list')
    names, peers = set(), set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {'name', 'address', 'port'},
                'Use only resolved WindFront peer fields')
        name, address, port = row['name'], row['address'], row['port']
        require(isinstance(name, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9 _-]{0,63}', name)
                and name == name.strip() and name not in names, 'Use unique plain WindFront display names')
        require(isinstance(address, str), 'Use a literal WindFront IPv4 peer')
        peer = ipaddress.IPv4Address(address)
        require(str(peer) == address and not (peer.is_unspecified or peer.is_loopback
                or peer.is_multicast or peer.is_link_local or peer.is_reserved)
                and type(port) is int and 1 <= port <= 65535 and (address, port) not in peers,
                'Use unique reachable WindFront IPv4 peers and TCP ports')
        names.add(name)
        peers.add((address, port))
    return value


def environment(value):
    rows = validate(value)['instances']
    return {'Z2M_API_URLS': ','.join('source-' + str(i) + '/api' for i in range(len(rows))),
            'Z2M_API_NAMES': ','.join(row['name'] for row in rows), 'USE_PROXY': 'true'}


def files(value):
    rows = validate(value)['instances']
    locations = []
    for index, row in enumerate(rows):
        locations.append('''        location = /ws-proxy/source-%d/api {
            if ($http_upgrade != "websocket") { return 400; }
            proxy_pass http://%s:%d/api;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host %s:%d;
            proxy_set_header Cookie "";
            proxy_set_header Authorization "";
            proxy_read_timeout 86400s;
            proxy_buffering off;
        }
''' % (index, row['address'], row['port'], row['address'], row['port']))
    config = '''worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 256; }
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    server {
        listen 8080;
        server_name _;
        root /usr/share/nginx/html;
        index index.html;
''' + ''.join(locations) + '''        location /ws-proxy/ { return 404; }
        location / { try_files $uri $uri/ /index.html; }
    }
}
'''
    return [{'path': 'windfront-nginx.conf', 'content': config, 'uid': 0, 'gid': 0, 'mode': '0400'}]
