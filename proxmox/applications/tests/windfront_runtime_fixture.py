"""Disposable WindFront/proxy fixture: internal network, no host ports or real peers."""
import argparse
import base64
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import yaml
from jinja2 import Environment

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import component_runtime
import windfront
from test_windfront import descriptor
import component_checks

# linux/amd64 child of the published 2.15.5 index b7faccac4e0d... .
IMAGE = 'ghcr.io/nerivec/zigbee2mqtt-windfront@sha256:d24f026230b0f64b1f11604ea13eb123c8a3e232aaa387752d294a85a1920b5c'


def server():
    class Backend(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def do_GET(self):
            key = self.headers['Sec-WebSocket-Key']
            accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            self.send_response(101)
            self.send_header('Upgrade', 'websocket')
            self.send_header('Connection', 'Upgrade')
            self.send_header('Sec-WebSocket-Accept', accept)
            self.end_headers()
            assert not self.headers.get('Cookie') and not self.headers.get('Authorization')
            data = json.dumps({'source': self.server.server_port, 'path': self.path}).encode()
            assert len(data) < 126
            self.wfile.write(bytes([129, len(data)]) + data)
            self.wfile.flush()
            self.close_connection = True

    for port in (8081, 8082):
        instance = http.server.ThreadingHTTPServer(('0.0.0.0', port), Backend)
        threading.Thread(target=instance.serve_forever, daemon=True).start()
    threading.Event().wait()


def client():
    def get(path, websocket=False):
        connection = http.client.HTTPConnection('ui', 8080, timeout=5)
        headers = {'Cookie': 'synthetic=private', 'Authorization': 'Bearer synthetic-only'}
        if websocket:
            headers.update({'Upgrade': 'websocket', 'Connection': 'Upgrade',
                            'Sec-WebSocket-Key': base64.b64encode(uuid.uuid4().bytes).decode(),
                            'Sec-WebSocket-Version': '13'})
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        if response.status == 101:
            frame = response.fp.read(2)
            assert frame[0] == 129 and frame[1] < 126
            body = response.fp.read(frame[1])
        else:
            body = response.read(100000)
        connection.close()
        return response.status, body

    for _ in range(30):
        try:
            status, body = get('/')
            if status == 200 and b'<html' in body:
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        raise AssertionError('WindFront did not serve its actual UI')
    for index, port in enumerate((8081, 8082)):
        status, body = get('/ws-proxy/source-' + str(index) + '/api?token=synthetic', True)
        assert status == 101 and json.loads(body) == {'source': port, 'path': '/api?token=synthetic'}
        assert get('/ws-proxy/source-' + str(index) + '/api')[0] == 400
    for path in ('/ws-proxy/127.0.0.1:80/api', '/ws-proxy/source-2/api',
                 '/ws-proxy/source-0/api/extra', '/ws-proxy/example.invalid/api'):
        assert get(path, True)[0] == 404, path
    print(json.dumps({'ui': True, 'two_websockets': True, 'query_preserved': True,
                      'session_headers_stripped': True, 'unknown_destinations_denied': True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inside', choices=('server', 'client'))
    parser.add_argument('--tools-image', default='homelab-app-test')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.inside:
        return server() if args.inside == 'server' else client()
    if args.output is None or args.output.exists():
        raise ValueError('Select a new fixture receipt')
    project = 'homelab-windfront-fixture-' + uuid.uuid4().hex[:10]
    created = []
    network_created = False
    receipt = {'image': IMAGE, 'project': project, 'production_contact': False, 'passed': False}

    def docker(*argv):
        return subprocess.check_output(['docker', *argv], stderr=subprocess.STDOUT, timeout=180, text=True).strip()

    with tempfile.TemporaryDirectory(prefix=project) as tmp:
        source = Path(__file__).resolve().parents[3]
        mounts = ['--mount', 'type=bind,src=' + str(source) + ',dst=/fixture,readonly']
        script = '/fixture/proxmox/applications/tests/windfront_runtime_fixture.py'
        try:
            receipt['platform'] = docker('image', 'inspect', '--format', '{{.Os}}/{{.Architecture}}', IMAGE)
            assert receipt['platform'] == 'linux/amd64'
            docker('network', 'create', '--internal', project); network_created = True
            backend = project + '-backend'
            docker('run', '-d', '--name', backend, '--network', project, '--read-only',
                   '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=128m', '--pids-limit=64',
                   *mounts, args.tools_image, 'python3', '-B', script, '--inside', 'server')
            created.append(backend)
            address = docker('inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', backend)
            app = descriptor()
            app['software_selection']['images']['windfront']['image'] = IMAGE
            for row, port in zip(app['settings']['instances'], (8081, 8082)):
                row.update(address=address, port=port)
            service = component_runtime._windfront(app, {'timezone': 'Etc/UTC'})['windfront']
            config = Path(tmp) / 'windfront-nginx.conf'
            config.write_text(windfront.files(app['settings'])[0]['content'])
            ui = project + '-ui'
            environment = [part for key, val in service['environment'].items() for part in ('-e', key + '=' + val)]
            docker('run', '-d', '--platform', 'linux/amd64', '--name', ui, '--network', project, '--network-alias', 'ui',
                   '--security-opt=no-new-privileges', '--memory=' + service['mem_limit'],
                   '--cpus=' + str(service['cpus']), '--pids-limit=' + str(service['pids_limit']),
                   '--mount', 'type=bind,src=' + str(config) + ',dst=/etc/nginx/nginx.conf,readonly',
                   *environment, IMAGE)
            created.append(ui)
            receipt['checks'] = json.loads(docker('exec', backend, 'python3', '-B', script, '--inside', 'client'))
            readiness, = component_checks.checks(app, {}, compose_file='/opt/homelab-app/compose-ui.yml')
            response = docker('exec', ui, *readiness['argv'][7:])
            for filename, register in [('component-reconcile.yml', 'component_health'),
                                       ('component-rollback.yml', 'recovery_health_result')]:
                tasks = yaml.safe_load((Path(__file__).resolve().parents[1]/'ansible'/filename).read_text())[0]['tasks']
                task, = [task for task in tasks if task.get('register') == register]
                failed = Environment(autoescape=True).compile_expression(task['failed_when'])
                assert not failed(item=readiness, **{register: {'rc': 0, 'stdout': response}}), 'Actual UI fails the production readiness condition'
            receipt['generated_readiness_passed'] = True
            assets = docker('exec', ui, 'sh', '-c', 'cat /usr/share/nginx/html/assets/envs*.js')
            assert 'Floor one,Floor two' in assets and 'source-0/api,source-1/api' in assets
            receipt['public_assets_substituted'] = True
            receipt['passed'] = True
        except Exception as error:
            receipt['error_type'] = type(error).__name__
            receipt['error'] = str(error)
            if isinstance(error, subprocess.CalledProcessError):
                receipt['output'] = error.output
        finally:
            receipt['logs'] = {name: docker('logs', '--tail', '40', name) for name in created}
            for name in reversed(created):
                docker('rm', '-f', '-v', name)
            if network_created:
                docker('network', 'rm', project)
            receipt['disposable_removed'] = True
            args.output.write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({key: receipt[key] for key in ('passed', 'disposable_removed')}))
    if not receipt['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
