"""Admit only the package's untouched nftables entry or our exact include.

This guard never reads rules from another firewall, flushes a ruleset, or
overwrites a locally customized entry point. The package owns its initial file;
ordinary CD subsequently owns exactly the one include below.
"""
import hashlib
from pathlib import Path
import subprocess

from private_io import regular, require

ENTRY = '/etc/nftables.conf'
OWNED = b'include "/etc/nftables.d/homelab.nft"\n'


def admit(path=Path(ENTRY), *, runner=subprocess.run):
    raw = regular(path)
    if raw == OWNED:
        return {'owner': 'homelab', 'changed': False}
    result = runner(['dpkg-query', '--show', '--showformat=${Conffiles}', 'nftables'],
                    check=True, capture_output=True, timeout=10)
    require(not result.stderr and len(result.stdout) <= 16384,
            'Read only bounded package conffile identity')
    rows = [line.split() for line in result.stdout.decode('ascii').splitlines()]
    selected = [row for row in rows if row and row[0] == ENTRY]
    require(len(selected) == 1 and len(selected[0]) == 2
            and hashlib.md5(raw, usedforsecurity=False).hexdigest() == selected[0][1],
            'Preserve a customized firewall entry point; do not take over another firewall')
    return {'owner': 'nftables-package', 'changed': False}


if __name__ == '__main__':
    import json
    print(json.dumps(admit()))
