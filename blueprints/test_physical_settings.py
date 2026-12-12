"""The operator settings come from one exact clean source selection."""
import json
import io
import runpy
import sys
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import physical_settings as settings
import test_component_physical as fixtures


class PhysicalSettings(unittest.TestCase):
    def test_cli_help_does_not_export_or_contact_a_target(self):
        with patch.object(sys, 'argv', ['physical_settings.py', '--help']), \
             patch('sys.stdout', new_callable=io.StringIO), self.assertRaises(SystemExit) as caught:
            runpy.run_path(settings.__file__, run_name='__main__')
        self.assertEqual(caught.exception.code, 0)

    def test_revision_requires_clean_source(self):
        with (patch.object(settings.subprocess, 'run', return_value=SimpleNamespace(stdout='')),
            patch.object(settings.subprocess, 'check_output', return_value='a'*40+'\n')):
            self.assertEqual(settings.revision(Path('/example')), 'a'*40)
        with (patch.object(settings.subprocess, 'run', return_value=SimpleNamespace(stdout=' M source.py')),
            self.assertRaisesRegex(ValueError, 'clean reviewed')):
            settings.revision(Path('/example'))

    def test_export_resolves_declared_disabled_host_and_refuses_different_pins_or_overwrite(self):
        plan = fixtures.PhysicalPlan().resolve(fixtures.thread_site(), fixtures.thread_library(), disabled=['pi-router'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); stack = root/'stack'; site = root/'site'
            (site/'.github/workflows').mkdir(parents=True); stack.mkdir()
            (site/'.github/workflows/deploy.yml').write_text('reviewed workflow')
            output = root/'onboarding.json'
            revisions = lambda path: 'b'*40 if path == stack else 'c'*40 if path == site else 'a'*40
            selections = [{'revision': 'b'*40}, {'revision': 'a'*40}]
            with (patch.object(settings, 'revision', side_effect=revisions),
                patch.object(settings.compiler, 'workflow_selection', side_effect=lambda *a: selections.pop(0)),
                patch.object(settings.compiler, 'workflow_disabled', return_value=['pi-router']),
                patch.object(settings.compiler, 'site_path', return_value=site/'site.yaml'),
                patch.object(settings.compiler, 'resolve_plan', return_value=plan) as resolve):
                result = settings.export(stack, site, 'pi-router', output)
                self.assertFalse(result['targets_contacted'])
                resolve.assert_called_once_with(stack, site/'site.yaml', ['pi-router'], admit=True)
                self.assertEqual(json.loads(output.read_text())['source'], {'framework': 'a'*40, 'stack': 'b'*40, 'site': 'c'*40})
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                selections.extend([{'revision': 'b'*40}, {'revision': 'a'*40}])
                with self.assertRaises(FileExistsError): settings.export(stack, site, 'pi-router', output)
                selections.extend([{'revision': 'd'*40}, {'revision': 'a'*40}])
                with self.assertRaisesRegex(ValueError, 'exact site-selected'):
                    settings.export(stack, site, 'pi-router', root/'wrong.json')
            with (patch.object(settings, 'export', return_value={'configuration_created': True}) as export,
                patch('builtins.print')):
                settings.main(['--stack', str(stack), '--site', str(site), '--target', 'pi-router', '--output', str(root/'cli.json')])
                export.assert_called_once_with(stack, site, 'pi-router', root/'cli.json')


if __name__ == '__main__':
    unittest.main()
