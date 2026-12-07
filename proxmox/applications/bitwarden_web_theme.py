"""Prepare fixed, read-only web assets from the selected official Lite image."""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path('/opt/homelab-app/web-themes')
VENDOR = ('index.html', 'locales/en/messages.json', 'locales/en_GB/messages.json')
IMAGE = r'ghcr\.io/bitwarden/lite(?::[A-Za-z0-9_.-]+)?@sha256:[0-9a-f]{64}'
NAME = r'[A-Za-z0-9][A-Za-z0-9 -]{0,47}'
CSS = Path(__file__).with_suffix('.css')
SIGNATURES = {'icon': b'\x89PNG\r\n\x1a\n', 'banner': b'RIFF'}


def image_bytes(role, raw):
    if not 12 <= len(raw) <= 524288 or not raw.startswith(SIGNATURES[role]):
        raise ValueError('Select a bounded PNG icon and WebP banner')
    if role == 'banner' and raw[8:12] != b'WEBP':
        raise ValueError('Select a WebP banner')
    return raw


def directory(image, theme):
    if not re.fullmatch(IMAGE, image) or set(theme) != {'name', 'short_name', 'palette', 'icon', 'banner'}:
        raise ValueError('Select the official image and a complete web theme')
    if not all(re.fullmatch(NAME, theme[key]) for key in ('name', 'short_name')) or theme['palette'] != 'plum':
        raise ValueError('Select a display name and the supported plum palette')
    digest = hashlib.sha256()
    for raw in (Path(__file__).read_bytes(), CSS.read_bytes(),
                json.dumps([image, theme], sort_keys=True).encode()):
        digest.update(hashlib.sha256(raw).digest())
    return ROOT / digest.hexdigest()


def mounts(image, theme):
    root = directory(image, theme)
    return [{'type': 'bind', 'source': str(root / item), 'target': '/app/Web/' + item,
             'read_only': True, 'bind': {'create_host_path': False}}
            for item in (*VENDOR, 'web-theme')]


def replacements(files, name, short_name):
    index = files['index.html'].decode()
    if index.count('</head>') != 1 or '<title page-title>Bitwarden Web vault</title>' not in index:
        raise ValueError('Review the new image web shell before applying this theme')
    index = index.replace('</head>', '<link rel="stylesheet" href="web-theme/vault.css"></head>')
    index = index.replace('<title page-title>Bitwarden Web vault', '<title page-title>' + short_name)
    index = index.replace('content="#175DDC"', 'content="#832752"')
    index = re.sub(r'href="images/(?:favicon-\d+x\d+|apple-touch-icon)\.png"', 'href="web-theme/icon.png"', index)
    output = {'index.html': index.encode()}
    labels = {'appLogoLabel': name, 'bitWebVault': short_name,
              'loginPageEmailEntryScreenTitle': 'Log in to ' + short_name, 'newToBitwarden': 'New to ' + short_name + '?'}
    for path in VENDOR[1:]:
        messages = json.loads(files[path])
        if path == VENDOR[1] and not labels.keys() <= messages.keys():
            raise ValueError('Review the English web vault brand labels for this release')
        for key in labels.keys() & messages.keys():
            messages[key]['message'] = labels[key]
        output[path] = json.dumps(messages, ensure_ascii=False).encode()
    return output


def vendor_files(image):
    argv = ['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--entrypoint', '/bin/tar', image,
            '-C', '/app/Web', '-cf', '-', *VENDOR]
    raw = subprocess.run(argv, check=True, stdout=subprocess.PIPE, timeout=600).stdout
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        members = archive.getmembers()
        if ([m.name for m in members] != list(VENDOR)
                or any(not m.isfile() or m.size > 4 * 1024 * 1024 for m in members)):
            raise ValueError('Unexpected files in the selected web vault release')
        return {m.name: archive.extractfile(m).read() for m in members}


def prepare(image, theme, assets):
    root = directory(image, theme)
    generated = replacements(vendor_files(image), theme['name'], theme['short_name'])
    for role, filename in [('icon', 'icon.png'), ('banner', 'banner.webp')]:
        raw = image_bytes(role, base64.b64decode(assets[role], validate=True))
        if hashlib.sha256(raw).hexdigest() != theme[role]['sha256']:
            raise ValueError('Web vault artwork digest differs from the approved selection')
        generated['web-theme/' + filename] = raw
    generated['web-theme/vault.css'] = (':root { --vault-name: "' + theme['name'] + '"; }\n').encode() + CSS.read_bytes()
    if root.exists():
        if any((root / key).read_bytes() != value for key, value in generated.items()):
            raise ValueError('Existing web theme differs from its selected release')
        return False
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        stage = Path(tmp) / 'release'
        for name, raw in generated.items():
            file = stage / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(raw)
            file.chmod(0o644)
        for folder in (stage, *(p for p in stage.rglob('*') if p.is_dir())):
            folder.chmod(0o755)
        stage.rename(root)
    return True


if __name__ == '__main__':
    args = json.load(sys.stdin)
    print(json.dumps({'changed': prepare(args['image'], args['theme'], args['assets'])}))
