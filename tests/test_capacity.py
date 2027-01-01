import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'lib'))
import capacity as c


@unittest.skipIf(sys.version_info < (3, 11), 'Ubuntu native Python includes tomllib')
class CapacityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        for obj, name, value in [(c, 'CONFIG', base/'test.toml'), (c, 'DROPIN', base/'test.conf')]:
            p = patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.original = b'listen_port = 443\ntcp_max_connections = 8192\nudp_max_connections = 2048\n'
        c.CONFIG.write_bytes(self.original)
        c.CONFIG.chmod(0o640)
        self.run = self.mock(c.performance, 'run')
        self.mock(c.performance, 'service_info').return_value = (42, None)
        self.timeout = self.mock(c, 'listener_timeout')
        self.timeout.return_value = c.TIMEOUT_MS
        self.restart = call(['systemctl', 'restart', c.performance.SERVICE], timeout=120)

    def mock(self, obj, name):
        p = patch.object(obj, name)
        self.addCleanup(p.stop)
        return p.start()

    def test_apply_reinstall_guard_and_revert(self):
        c.sync(True)
        self.assertIn(self.restart, self.run.call_args_list)
        self.assertTrue(c.status())
        self.assertEqual(c.CONFIG.stat().st_mode & 0o777, 0o640)
        self.run.reset_mock()
        c.sync(True)
        self.run.assert_not_called()
        c.CONFIG.write_bytes(self.original)
        c.sync(True, guard=True)
        self.assertTrue(c.status())
        self.run.assert_not_called()
        c.sync(False)
        self.assertIn(self.restart, self.run.call_args_list)
        self.assertFalse(c.DROPIN.exists())
        self.assertEqual(c.CONFIG.read_bytes(), self.original)

    def test_live_handoff_avoids_restart(self):
        c.configure(True)
        c.sync(True)
        self.assertTrue(c.status())
        self.assertNotIn(self.restart, self.run.call_args_list)

    def test_failed_listener_verification_rolls_back(self):
        self.timeout.return_value = 0
        with self.assertRaises(RuntimeError):
            c.sync(True)
        self.assertFalse(c.DROPIN.exists())
        self.assertEqual(c.CONFIG.read_bytes(), self.original)
        self.assertEqual(self.run.call_args_list.count(self.restart), 1)
        self.run.assert_called_with(['systemctl', 'restart', c.performance.SERVICE], check=False, timeout=120)

    def test_preserve_custom_capacity_and_unowned_unit(self):
        raw = self.original.replace(b'8192', b'65536')
        c.CONFIG.write_bytes(raw)
        with self.assertRaises(ValueError):
            c.configure(True)
        self.assertFalse(c.configure(False))
        self.assertEqual(c.CONFIG.read_bytes(), raw)
        c.DROPIN.write_text('custom')
        with self.assertRaises(ValueError):
            c.sync(False)
        self.assertEqual(c.DROPIN.read_text(), 'custom')

    def test_reject_symlink_and_incompatible_port(self):
        c.CONFIG.write_bytes(self.original.replace(b'443', b'8443'))
        with self.assertRaises(ValueError):
            c.configure(True)
        c.CONFIG.rename(c.CONFIG.with_suffix('.orig'))
        c.CONFIG.symlink_to(c.CONFIG.with_suffix('.orig'))
        with self.assertRaises(ValueError):
            c.configure(True)
