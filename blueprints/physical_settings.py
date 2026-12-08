"""Export a Pi flash configuration from the exact reviewed F/S/site selection.

This is source compilation only. It does not generate keys, download an image,
read secret files, access block devices or contact a host.
"""
import argparse
from pathlib import Path
import subprocess

import compile as compiler
import component_physical
from private_io import encoded, write_new


def revision(path):
    result = subprocess.run(['git', '-C', str(path), 'status', '--porcelain'],
        check=True, capture_output=True, text=True, timeout=15)
    compiler.require(not result.stdout, 'Export onboarding from clean reviewed source checkouts')
    return subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'],
                                   text=True, timeout=15).strip()


def export(stack, site, target, output):
    framework = Path(__file__).resolve().parents[1]
    revisions = {name: revision(path) for name, path in
                 (('framework', framework), ('stack', stack), ('site', site))}
    selected = compiler.workflow_selection(site/'.github/workflows/deploy.yml', 'deploy.yml')
    upstream = compiler.workflow_selection(stack/'.github/workflows/phase.yml', 'guest-phase.yml')
    compiler.require(selected['revision'] == revisions['stack'] and
        upstream['revision'] == revisions['framework'], 'Use the exact site-selected stack and framework')
    disabled = compiler.workflow_disabled((site/'.github/workflows/deploy.yml').read_text())
    plan = compiler.resolve_plan(stack, compiler.site_path(site), disabled, admit=True)
    settings = component_physical.onboarding(plan, target, revisions)
    write_new(output, encoded(settings))
    return {'configuration_created': True, 'target': target, 'targets_contacted': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stack', type=Path, required=True)
    parser.add_argument('--site', type=Path, required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    import json
    print(json.dumps(export(args.stack.resolve(), args.site.resolve(), args.target, args.output)))


if __name__ == '__main__':
    main()
