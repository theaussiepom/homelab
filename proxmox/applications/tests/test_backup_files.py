"""Selected-view archive commands preserve restore paths and link targets."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_files as subject


class FileViewArchiveTests(unittest.TestCase):
    def views(self):
        return [{'path':mount,'view':str(Path(mount)/'.zfs/snapshot'/('homelab-backup-'+'a'*32)),
                 'dataset':'pool/guest-disk-'+str(index),'guid':str(index+1)}
                for index,mount in enumerate(('/', '/srv/data'))]

    def test_only_current_views_are_bound(self):
        views = self.views()
        self.assertEqual(subject.bind(views,'a'*32), views)
        for change in (lambda v: v[0].update(view='/foreign'),
                       lambda v: v[0].update(guid='bad'),
                       lambda v: v.append(v[0]),
                       lambda v: v[0].update(extra='field')):
            rows = self.views(); change(rows)
            with self.assertRaises(ValueError): subject.bind(rows,'a'*32)
        with self.assertRaises(ValueError): subject.bind([], 'a'*32)

    def test_archive_reads_only_views_and_preserves_mount_prefixes(self):
        views = self.views()
        selected = {'include':[{'path':'/etc/example'}, {'path':'/srv/data/application'}],
                    'exclude':['/srv/data/application/cache', '/unselected']}
        rows = subject.commands(selected, views, Path('/stage/files.tar'))
        self.assertEqual(len(rows),2)
        self.assertEqual(rows[0][-2:], ['--','etc/example'])
        self.assertEqual(rows[1][-2:], ['--','application'])
        self.assertIn('--create', rows[0]); self.assertIn('--append', rows[1])
        self.assertEqual(rows[1][rows[1].index('--directory')+1], views[1]['view'])
        self.assertEqual(rows[1][rows[1].index('--transform')+1], 's|^|srv/data/|S')
        self.assertIn('--exclude=application/cache', rows[1])
        self.assertNotIn('--exclude=unselected', rows[1])
        self.assertTrue(all('--one-file-system' in row and '--no-wildcards' in row for row in rows))

    def test_missing_view_empty_selection_and_dataset_root_refuse(self):
        with self.assertRaises(ValueError): subject.owning(self.views()[1:], '/etc/example')
        with self.assertRaises(ValueError): subject.commands({'include':[], 'exclude':[]}, self.views(), '/stage/a')
        with self.assertRaises(ValueError): subject.commands({'include':[{'path':'/srv/data'}], 'exclude':[]}, self.views(), '/stage/a')
        self.assertEqual(subject.prefix('a&b|c\\d'), 'a\\&b\\|c\\\\d')


if __name__ == '__main__': unittest.main()
