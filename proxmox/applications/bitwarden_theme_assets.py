"""Fetch selected cosmetic files with the calling job's read-only repository token."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.request import Request, urlopen

from bitwarden_web_theme import image_bytes

LIMIT = 524288


def fetch(repository, asset_id, token):
    if (not re.fullmatch(r'[\w.-]+/[\w.-]+', repository)
            or type(asset_id) is not int or not 0 < asset_id < 2**63):
        raise ValueError('Select a release asset in the calling GitHub repository')
    request = Request(f'https://api.github.com/repos/{repository}/releases/assets/{asset_id}',
                      headers={'Accept': 'application/octet-stream', 'User-Agent': 'homelab-vault-theme'})
    # The release redirect receives its own signed URL. Never forward the job token.
    request.add_unredirected_header('Authorization', 'Bearer ' + token)
    with urlopen(request, timeout=30) as response:
        if not response.url.startswith('https://'):
            raise ValueError('Require an HTTPS release download')
        return response.read(LIMIT + 1)


def checked(raw, role, ref):
    if hashlib.sha256(raw).hexdigest() != ref['sha256']:
        raise ValueError('Release artwork digest differs from the selected site')
    return image_bytes(role, raw)


def cache_file(ref):
    digest = ref['sha256']
    if not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValueError('Select a SHA-256 digest for the release asset')
    return Path(os.environ['RUNNER_TEMP']) / ('vault-art-' + digest)


def stage(packet, phase):
    cfg = json.loads(packet['files']['site.json'])
    selection = cfg['deployment']['applications'].get(phase)
    if selection is None:
        return
    runtime = json.loads(packet['files']['component-runtime.json'])
    app = runtime['applications'][selection['id']]
    if app['adapter'] != 'bitwarden' or 'web_theme' not in app['settings']:
        return
    for role in ('icon', 'banner'):
        ref = app['settings']['web_theme'][role]
        dest = cache_file(ref)
        raw = checked(fetch(os.environ['GITHUB_REPOSITORY'], ref['asset_id'],
                            os.environ['VAULT_ASSET_TOKEN']), role, ref)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as temp:
            temp.write(raw)
        os.replace(temp.name, dest)


def material(theme):
    result = {}
    for role in ('icon', 'banner'):
        ref = theme[role]
        raw = checked(cache_file(ref).read_bytes(), role, ref)
        result[role] = base64.b64encode(raw).decode('ascii')
    return result


if __name__ == '__main__':
    stage(json.loads(Path(sys.argv[1]).read_bytes()), sys.argv[2])
