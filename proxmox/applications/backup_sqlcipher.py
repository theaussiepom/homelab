"""Use PegaProx's own SQLCipher connector only inside an isolated copy container."""
import hashlib
import logging
import os
from pathlib import Path
import sys

from backup_sqlite import export_copy
from private_io import encoded, read_json, regular, require, write_new


def run():
    """No original app mounts, server boot, key generation or plaintext fallback."""
    require(sys.argv[1:] == [] and os.environ.get('HOMELAB_BACKUP_DISPOSABLE_COPY') == 'yes',
            'Use only the isolated database-copy invocation')
    root = Path('/recovery')
    key = root/'key'
    raw = regular(key, private=True, limit=4096)
    require(raw and os.environ.get('PEGAPROX_KEY_FILE') == str(key),
            'Bind the privately copied runtime key before loading the connector')
    expected = hashlib.sha256(raw).hexdigest()
    del raw
    request = read_json(root/'request.json', private=True)
    require(isinstance(request, dict) and set(request) == {'timeout_seconds','max_bytes'},
            'Use only bounded private copy parameters')
    logging.disable(logging.CRITICAL)
    sys.path.insert(0, '/app')
    from pegaprox.core import dbcrypto
    require(dbcrypto.BACKEND == 'sqlcipher', 'The official image must supply its qualified cipher driver')
    result = export_copy(root, root/'source.db', root/'export.db', connect=dbcrypto.connect,
                         cipher=True, version='PegaProx SQLCipher 4', **request)
    require(hashlib.sha256(regular(key, private=True, limit=4096)).hexdigest() == expected,
            'The copied key must remain unchanged')
    write_new(root/'result.json', encoded(result))


if __name__ == '__main__':
    try:
        run()
    except Exception:
        raise SystemExit('Isolated cipher export failed; preserve the private operation receipt') from None
