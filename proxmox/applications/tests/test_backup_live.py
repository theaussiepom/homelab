"""Live methods preserve recovery ownership without granting pause or shell hooks."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_live as subject
import backup_capture
from test_backup_capture import operational


class LiveCaptureTests(unittest.TestCase):
    def app(self, method='sqlite'):
        value = operational()
        app = value['applications']['app']
        app['live_capture'] = {'method': method, 'databases': [{'storage':'state','path':'library.db'}]}
        value['job']['capture'].update(pause=[], file_views='zfs')
        return value, app

    def test_live_state_uses_view_and_can_never_select_a_pause(self):
        value, app = self.app()
        self.assertEqual(subject.paths(app)['databases'], ['/srv/example/state/library.db'])
        self.assertEqual(backup_capture.recipes(value)['pause'], [])
        for change in (lambda v: v['job']['capture'].pop('file_views'),
                       lambda v: v['job']['capture'].update(pause=['app'])):
            other = copy.deepcopy(value); change(other)
            with self.assertRaises(ValueError): backup_capture.recipes(other)
        app.pop('live_capture')
        with self.assertRaises(ValueError): backup_capture.recipes(value)

    def test_only_cloudbeaver_retains_explicit_stop_exception(self):
        value = operational(); value['job']['capture']['file_views'] = 'zfs'
        with self.assertRaises(ValueError): backup_capture.recipes(value)
        value['applications']['app']['adapter'] = 'cloudbeaver'
        self.assertEqual(len(backup_capture.recipes(value)['pause']), 1)

    def test_explicit_exclusions_cannot_hide_required_database_or_other_roles(self):
        value, app = self.app()
        app['live_capture']['excluded_paths'] = [{'storage':'state','path':'old-query-history','reason':'transient'}]
        self.assertIn('/srv/example/state/old-query-history', backup_capture.normalize(value)['exclude'])
        for row in ({'storage':'state','path':'library.db','reason':'transient'},
                    {'storage':'state','path':'x','reason':'ignore'},
                    {'storage':'database','path':'raw','reason':'transient'},
                    {'storage':'state','path':'../outside','reason':'transient'}):
            app['live_capture']['excluded_paths'] = [row]
            with self.subTest(row=row), self.assertRaises(ValueError): subject.paths(app)

    def test_cipher_key_and_engine_are_bound_to_owned_runtime(self):
        _, app = self.app('sqlcipher')
        app['adapter'] = 'pegaprox'
        key = '/opt/homelab-app/runtime/pegaprox-db-key'
        app['live_capture']['key_file'] = 'pegaprox-db-key'
        with self.assertRaises(ValueError): subject.paths(app)
        app['runtime_files'].append(key)
        self.assertEqual(subject.paths(app)['key_file'], key)
        app['runtime_files'][-1] = '/opt/homelab-app/runtime/second-proxy/pegaprox-db-key'
        self.assertEqual(subject.paths(app)['key_file'], app['runtime_files'][-1])
        app['adapter'] = 'music_assistant'
        with self.assertRaises(ValueError): subject.paths(app)

    def test_closed_methods_and_literal_paths(self):
        _, app = self.app()
        for value in (None, {}, {'method':'shell','command':'export'},
                      {'method':'sqlite','databases':[]},
                      {'method':'files','command':'export'},
                      {'method':'leveldb','databases':[{'storage':'state','path':'database'}]},
                      {'method':'mosquitto'}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                subject.profile(value, app['storage'], app['adapter'])
        for path in ('','/absolute','.','x/../y','x//y','x/./y','x\nnext'):
            with self.subTest(path=path), self.assertRaises(ValueError): subject.relative(path)
        self.assertEqual(subject.profile({'method':'files'}, app['storage'], app['adapter']), {'method':'files'})
        self.assertEqual(subject.profile({'method':'mosquitto'}, app['storage'], 'mqtt'), {'method':'mosquitto'})
        app['adapter'] = 'scrypted'; app['live_capture']['method'] = 'leveldb'
        self.assertEqual(subject.paths(app)['method'], 'leveldb')

    def test_recorder_export_follows_the_declared_database_binding(self):
        _, app = self.app()
        app['adapter'] = 'homeassistant'
        app['live_capture']['databases'][0]['when'] = 'local-recorder'
        app['databases'] = []
        self.assertEqual(subject.paths(app)['databases'], ['/srv/example/state/library.db'])
        app['databases'] = [{'type':'mariadb'}]
        result = subject.paths(app)
        self.assertEqual(result['databases'], [])
        self.assertEqual(result['exclude'], ['/srv/example/state/library.db'+suffix
                         for suffix in ('','-wal','-shm','-journal')])
        app['adapter'] = 'music_assistant'
        with self.assertRaises(ValueError): subject.paths(app)
        app['adapter'] = 'homeassistant'
        app['live_capture']['databases'][0]['when'] = 'unknown-binding'
        with self.assertRaises(ValueError): subject.paths(app)

    def test_database_consumers_require_their_qualified_file_pair_and_roles(self):
        storage={name:{'kind':'directory','include':True,'capture':'application-export'}
                 for name in ('data','media')}
        for adapter,method in [('bitwarden','bitwarden-attachments'),('authentik','authentik-files')]:
            value={'method':'files','database_files':method}
            self.assertEqual(subject.profile(value,storage,adapter),value)
            for bad in ({'method':'files'},{'method':'files','database_files':'other'}):
                with self.subTest(adapter=adapter,bad=bad),self.assertRaises(ValueError):
                    subject.profile(bad,storage,adapter)
        with self.assertRaises(ValueError):
            subject.profile({'method':'files','database_files':'authentik-files'},
                            {'data':storage['data']},'authentik')
        with self.assertRaises(ValueError):
            subject.profile({'method':'files','database_files':'bitwarden-attachments'},storage,'other')


if __name__ == '__main__': unittest.main()
