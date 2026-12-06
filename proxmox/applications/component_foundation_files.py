"""Pure finite foundation files from selected raw inputs and resolved metadata.

No authored/private paths, custody records or API endpoints are opened here.
The owning caller verifies discovery custody before supplying the token record.
"""
import copy
import json
import hashlib
import re
from pathlib import Path

import discovery
import foundation
import runtime_secrets
import identity_callbacks
from private_io import require

AUTH_FILES = {'secret_key': 'authentik-secret-key',
              'postgresql_password': 'postgresql-password', 'smtp_password': 'smtp-password'}
AUTH_HEADERS = ['X-authentik-' + name for name in ('username', 'groups', 'entitlements',
    'email', 'name', 'uid', 'jwt', 'meta-jwks', 'meta-outpost', 'meta-provider', 'meta-app', 'meta-version')]
PLAN_FIELDS = {'routes', 'middlewares', 'transports', 'canonical_middlewares'}


def _row(name, content, uid=0):
    return {'path': name, 'content': content, 'uid': uid, 'gid': uid, 'mode': '0400'}


def _scalar(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= 65536,
            'Supply bounded selected scalar bytes')
    try:
        value = raw.decode('utf-8')
    except UnicodeError:
        raise ValueError('Supply UTF-8 selected scalar bytes') from None
    require(value.strip() and not any(char in value for char in '\r\n\x00'),
            'Supply one unchanged selected scalar value')
    return value


def _certificate(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= 65536,
            'Supply the selected bounded public CA bytes')
    try:
        value = raw.decode('utf-8')
    except UnicodeError:
        raise ValueError('Supply UTF-8 public CA bytes') from None
    require('-----BEGIN CERTIFICATE-----' in value and 'PRIVATE KEY' not in value,
            'Supply only the selected public trust certificates')
    return raw


def _backend(target):
    require(isinstance(target, dict) and target.get('protocol') in ('http', 'https')
            and 'address' in target and type(target.get('port')) is int,
            'Bind an already resolved HTTP backend')
    result = target['protocol'] + '://' + target['address'] + ':' + str(target['port'])
    discovery.origin(result)
    return result


def routing(app, plan):
    """Project only this ingress's typed routes through the existing renderer."""
    require(isinstance(plan, dict) and set(plan) == PLAN_FIELDS
            and all(isinstance(value, dict) for value in plan.values()),
            'Supply the exact compiler-owned ingress projections')
    require(isinstance(app.get('id'), str), 'Select the owned ingress identity')
    middleware = {}
    canonical = set()
    for key, row in plan['middlewares'].items():
        discovery.name(key)
        require(isinstance(row, dict), 'Supply a resolved middleware declaration')
        kind = row.get('type')
        if kind == 'default-headers':
            require(set(row) == {'type'}, 'Preserve the fixed header middleware')
            if key != 'security-headers':
                middleware[key] = copy.deepcopy(discovery.DEFAULT_MIDDLEWARES['security-headers'])
        elif kind == 'cloudbeaver-headers':
            from cloudbeaver import HEADERS
            require(set(row) == {'type'}, 'Use the fixed Community identity header policy')
            headers = dict.fromkeys(HEADERS, '')
            headers['X-Team'] = 'user'
            middleware[key] = {'headers': {'customRequestHeaders': headers}}
        elif kind == 'ip-allow-list':
            require(set(row) == {'type', 'ranges'} and isinstance(row['ranges'], list)
                    and bool(row['ranges']), 'Preserve resolved client ranges')
            middleware[key] = {'ipAllowList': {'sourceRange': copy.deepcopy(row['ranges'])}}
        elif kind == 'forward-auth':
            require(set(row) == {'type', 'endpoint', 'target'}, 'Use only resolved forward authentication')
            middleware[key] = {'forwardAuth': {'address': _backend(row['target']) + discovery.AUTHENTIK_AUTH_PATH,
                'trustForwardHeader': True, 'authResponseHeaders': list(AUTH_HEADERS)}}
        elif kind == 'authentik-registration-guard':
            require(set(row) == {'type', 'identity', 'active', 'retired', 'receipts'},
                    'Use the resolved Authentik ownership projection')
            if any(key in route.get('middlewares', []) for route in plan['routes'].values()):
                inventory = {name: row[name] for name in ('active', 'retired', 'receipts')}
                middleware[key] = {'plugin': {'authentik-registrations': {
                    'inventory': json.dumps(inventory, sort_keys=True)}}}
        elif kind == 'cloudflare-source':
            require(set(row) == {'type', 'ranges', 'origin_header'}, 'Use the resolved Cloudflare source policy')
            if any(key in route.get('middlewares', []) for route in plan['routes'].values()):
                middleware[key] = {'plugin': {'cloudflare-source': {
                    'internalCIDRs': copy.deepcopy(row['ranges']), 'originHeader': row['origin_header']}}}
        else:
            require(kind == 'canonical-home-redirect' and set(row) == {'type', 'app'}
                    and key in plan['canonical_middlewares'], 'Preserve the fixed canonical-home redirect')
            canonical.add(key)
            value = plan['canonical_middlewares'][key]
            require(isinstance(value, dict) and set(value) == {'redirectRegex'} and
                    isinstance(value['redirectRegex'], dict) and
                    set(value['redirectRegex']) == {'regex', 'replacement', 'permanent'} and
                    value['redirectRegex']['regex'] == '^https://[^/]+/(.*)' and
                    value['redirectRegex']['permanent'] is False,
                    'Preserve only the compiler-validated temporary canonical-home redirect')
            foundation.origin(value['redirectRegex']['replacement'], 'canonical home')
            middleware[key] = copy.deepcopy(value)
    require(canonical == set(plan['canonical_middlewares']), 'Refuse unused canonical projections')
    routes, callbacks, used_transports = {}, {}, set()
    for key, row in plan['routes'].items():
        discovery.name(key)
        require(isinstance(row, dict) and row.get('type') == 'http' and
                row.get('ingress_target', {}).get('app') == app['id'] and
                isinstance(row.get('hosts'), list) and row['hosts'],
                'Select only this ingress resolved HTTP routes')
        hosts = row['hosts']; selected = {'host': hosts[0], 'middlewares': list(row.get('middlewares', []))}
        require(set(selected['middlewares']) <= set(plan['middlewares']), 'Select defined middleware references')
        if len(hosts) > 1:
            selected['aliases'] = hosts[1:]
        auth = [name for name in selected['middlewares'] if plan['middlewares'][name]['type'] == 'forward-auth']
        require(len(auth) <= 1, 'Select one forward authentication boundary')
        if auth:
            selected['authentik_forward_auth'] = auth[0]
        target = row['target']
        if target.get('internal'):
            require(target['internal'] == 'dashboard' and target.get('app') == app['id'] and auth,
                    'Expose only the authenticated owned dashboard')
            selected['service'] = 'api@internal'
        else:
            selected['url'] = _backend(target)
        if 'transport' in row:
            selected['transport'] = row['transport']; used_transports.add(row['transport'])
        if 'app' not in target or target.get('internal'):
            routes[key] = selected
        elif auth:
            # Ordinary managed routes stay in their guest Notes. Only their
            # unauthenticated outpost callback belongs to the file provider.
            callbacks[key] = discovery.callback_fields(selected)
            callbacks[key]['middlewares'] = [name for name in selected['middlewares']
                                             if plan['middlewares'][name]['type'] != 'cloudbeaver-headers']
    require(used_transports <= set(plan['transports']), 'Select resolved backend trust')
    transports = {key: copy.deepcopy(value) for key, value in plan['transports'].items() if key in used_transports}
    result = {'routes': routes, 'middlewares': middleware, 'transports': transports,
              'authentik_callbacks': callbacks}
    discovery.validate_ingress(result)
    return result


def _private_tls(app, transports, static, dynamic):
    """Render only named, source-bound TLS relays on the selected management IP."""
    relays = app['settings']['private_tls_relays']
    management = foundation.address(app['role_addresses'].get('management_interface'))
    require(management != app['role_addresses']['frontend_interface'],
            'Bind private relays separately from the frontend')
    entrypoints = static['entryPoints']
    for value in entrypoints.values():
        value['asDefault'] = True
    tcp = dynamic['tcp'] = {'routers': {}, 'services': {}, 'middlewares': {}, 'serversTransports': {}}
    selected_transports = {}
    ports = set()
    for key, row in relays.items():
        name = 'private-' + discovery.name(key)
        listener = app['listeners'].get(key, {})
        port = listener.get('port')
        require(listener.get('actual_bind') == management and type(port) is int
                and 1 <= port <= 65535 and port not in ports,
                'Select a distinct declared private relay socket')
        ports.add(port)
        host = discovery.hostname(row['hostname'])
        client = foundation.address(row['client'])
        backend = foundation.address(row['target_address'])
        backend_port = row['target_port']
        require(type(backend_port) is int and 1 <= backend_port <= 65535
                and backend != management and client != management,
                'Select a distinct client and backend for the private TLS relay')
        entrypoints[name] = {'address': f'{management}:{port}'}
        router = tcp['routers'][name] = {
            'rule': f'HostSNI(`{host}`)', 'entryPoints': [name], 'service': name,
            'middlewares': [name], 'tls': {'passthrough': True},
        }
        tcp['middlewares'][name] = {'ipAllowList': {'sourceRange': [f'{client}/32']}}
        server = {'address': f'{backend}:{backend_port}'}
        service = {'servers': [server]}
        tcp['services'][name] = {'loadBalancer': service}
        if 'transport' in row:
            transport = discovery.name(row['transport'])
            trust = transports.get(transport, {})
            require('server_name' in trust and ('ca_file' in trust or 'certificate' in trust),
                    'Require an explicit TLS trust anchor and server name')
            server['tls'] = True
            service['serversTransport'] = transport
            router['tls'] = {'certResolver': 'letsencrypt'}
            tcp['serversTransports'][transport] = {'tls': {
                'serverName': discovery.hostname(trust['server_name']), 'rootCAs': [discovery.ca_path(transport)],
            }}
            selected_transports[transport] = trust
    return selected_transports


def files(app, *, secrets, public_ca=None, route_cas=None, route_plan=None):
    require(isinstance(app, dict) and app.get('adapter') in ('authentik', 'traefik')
            and isinstance(secrets, dict) and isinstance(app.get('input_sources'), dict)
            and set(secrets) == set(app['input_sources']),
            'Supply exactly the selected foundation input roles')
    if app['adapter'] == 'authentik':
        registrations = app.get('settings', {}).get('oidc_blueprints', {})
        client_roles = {spec['secret_role'] for spec in registrations.values()}
        require(client_roles <= set(secrets) and {'secret_key', 'postgresql_password'} <= set(secrets) - client_roles <= set(AUTH_FILES)
                and public_ca is None and route_cas is None and route_plan is None,
                'Supply only this Authentik selected scalar roles')
        for raw in secrets.values():
            _scalar(raw)
        rows = [_row(AUTH_FILES[key], value, 1000) for key, value in secrets.items() if key not in client_roles]
        forward = app.get('settings', {}).get('forward_blueprints', {})
        saml = app.get('settings', {}).get('saml_blueprints', {})
        retained_oidc = app.get('settings', {}).get('retained_oidc_blueprints', {})
        if registrations or forward or saml or retained_oidc:
            manifest = []
            for slug, spec in sorted(registrations.items()):
                raw = secrets[spec['secret_role']]
                require(0 < len(raw) <= 255 and all(33 <= byte <= 126 for byte in raw),
                        'Supply the exact printable OIDC client secret')
                body = spec['blueprint'].encode()
                rows.extend([_row('oidc-' + slug, raw, 1000),
                             _row('homelab-oidc-' + slug + '.yaml', body, 1000)])
                manifest.append({**{key: value for key, value in spec.items()
                                    if key not in ('blueprint', 'secret_source', 'secret_role')},
                                 'sha512': hashlib.sha512(body).hexdigest()})
            for kind, specs in (('forward', forward), ('saml', saml), ('retained_oidc', retained_oidc)):
                for slug, spec in sorted(specs.items()):
                    body = spec['blueprint'].encode()
                    rows.append(_row('homelab-' + kind + '-' + slug + '.yaml', body, 1000))
                    manifest.append({**{key: value for key, value in spec.items() if key != 'blueprint'},
                                     'sha512': hashlib.sha512(body).hexdigest()})
            rows.append({'path': 'identity-blueprints.json', 'content': json.dumps(manifest),
                         'uid': 0, 'gid': 0, 'mode': '0600'})
        callbacks = app.get('settings', {}).get('allowed_callback_additions')
        if callbacks is not None:
            identity_callbacks.validate(callbacks)
            rows.append({'path':'identity-callbacks.json','content':json.dumps(callbacks),
                         'uid':0,'gid':0,'mode':'0600'})
        return rows
    cloudflare = app['settings'].get('cloudflare', False)
    require(set(secrets) == {'cloudflare_dns_token', 'proxmox_token'} |
            ({'cloudflare_origin_token'} if cloudflare else set())
            and isinstance(route_cas, dict), 'Supply only selected provider, DNS and public trust inputs')
    require(app['input_sources']['proxmox_token'].get('type') == 'file',
            'Read the retained provider record through its selected owner')
    settings = app['settings']; provider = settings['provider']; acme = settings['acme']
    require(isinstance(secrets['proxmox_token'], bytes) and 0 < len(secrets['proxmox_token']) <= 65536,
            'Supply the bounded retained provider record')
    token = runtime_secrets.retained_provider_token(secrets['proxmox_token'], provider['token_id'])
    _scalar(secrets['cloudflare_dns_token'])
    route_files = settings.get('route_ca_files', {})
    route_certificates = settings.get('route_ca_certificates', {})
    require(set(route_cas) == set(route_files), 'Supply exactly selected route trust bytes')
    require(isinstance(route_certificates, dict)
            and not set(route_certificates) & set(route_files),
            'Keep selected public certificate and context trust bindings separate')
    selected = {'bind_address': app['role_addresses']['frontend_interface'], 'proxmox_url': provider['url'],
        'proxmox_token_id': provider['token_id'], 'acme_email': acme['email'],
        'acme_dns_resolvers': acme['resolvers'], 'dashboard': app['properties'].get('dashboard', False)}
    foundation.address(selected['bind_address']); foundation.origin(selected['proxmox_url'], 'provider')
    foundation.dns_resolvers(selected['acme_dns_resolvers'])
    shared = routing(app, route_plan)
    if cloudflare:
        selected['cloudflare'] = True
        _scalar(secrets['cloudflare_origin_token'])
        require(16 <= len(secrets['cloudflare_origin_token']) <= 4096, 'Supply the retained bounded origin token')
        gates = [row['plugin']['cloudflare-source'] for row in shared['middlewares'].values()
                 if 'cloudflare-source' in row.get('plugin', {})]
        require(bool(gates), 'Select an explicit Cloudflare source middleware')
    if settings.get('registration_guard'):
        require(any('authentik-registrations' in row.get('plugin', {}) for row in shared['middlewares'].values()),
                'Keep the Authentik write guard bound to its declared route')
        selected['registration_guard'] = True
    static = foundation.ingress_static(selected, token)
    dynamic = discovery.shared(shared)
    if 'fallback_wildcard_domain' in acme:
        zone = discovery.hostname(acme['fallback_wildcard_domain'])
        require(len(zone) <= 251 and not zone.rsplit('.', 1)[-1].isdigit(),
                'Use a DNS domain for the fallback wildcard certificate')
        dynamic['tls']['stores'] = {'default': {'defaultGeneratedCert': {
            'resolver': 'letsencrypt', 'domain': {'main': '*.' + zone},
        }}}
    trust = shared['transports']
    if 'private_tls_relays' in settings:
        trust = {**trust, **_private_tls(app, route_plan['transports'], static, dynamic)}
    expected_ca = {key for key, value in trust.items()
                   if 'ca_file' in value or 'certificate' in value}
    require(expected_ca == set(route_files) | set(route_certificates),
            'Retain exactly the selected route CA mounts')
    rows = [_row('traefik.yml', json.dumps(static, indent=2)+'\n'),
            _row('shared.yml', json.dumps(dynamic, indent=2)+'\n')]
    for key, row in route_files.items():
        discovery.name(key)
        require(isinstance(row, dict) and set(row) == {'source', 'filename'}
                and row['filename'] == 'route-'+key+'.pem'
                and row['source'] == trust[key]['ca_file'],
                'Preserve the selected route trust binding')
        rows.append(_row(row['filename'], _certificate(route_cas[key])))
    for key, row in route_certificates.items():
        discovery.name(key)
        require(isinstance(row, dict) and set(row) == {'certificate', 'filename'}
                and row['filename'] == 'route-'+key+'.pem'
                and row['certificate'] == trust[key].get('certificate'),
                'Preserve the selected public certificate binding')
        rows.append(_row(row['filename'], discovery.certificate(row['certificate']).encode()))
    rows += [_row('pve-ca.pem', _certificate(public_ca)),
             _row('cloudflare-dns-token', secrets['cloudflare_dns_token'])]
    if cloudflare:
        rows.append(_row('cloudflare-origin-token', secrets['cloudflare_origin_token']))
        for leaf, name in (('cloudflare.go', 'cloudflare.go'), ('cloudflare-go.mod', 'go.mod'),
                           ('cloudflare-LICENSE', 'LICENSE'), ('cloudflare-manifest.yml', '.traefik.yml')):
            rows.append(_row(leaf, (Path(__file__).with_name('traefik_cloudflare') / name).read_bytes()))
    if settings.get('registration_guard'):
        for leaf, name in foundation.REGISTRATION_FILES.items():
            rows.append(_row(leaf, (Path(__file__).with_name('traefik_registrations') / name).read_bytes()))
    return rows
