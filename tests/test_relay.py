import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'lib'))
import relay as r


class RelayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for key in ('STATE', 'DROPIN', 'NATIVE'):
            self.replace(key, Path(tmp.name)/key)
        self.values = {r.LIMIT: 262144, r.IDLE: 432000, r.COUNT: 205000}
        r.NATIVE.write_text(r.native_text(262144))
        self.replace('memory_bytes', lambda: 3915*1024**2)
        self.replace('read_value', lambda key: str(self.values[key]))
        self.replace('write', self.values.__setitem__)
        self.replace('preflight', lambda: None)
        self.replace('run', lambda args, **kw: None)

    def replace(self, name, value):
        p = patch.object(r, name, value)
        p.start()
        self.addCleanup(p.stop)

    def test_default_and_reinstall(self):
        r.sync('bootstrap')
        first = r.STATE.read_bytes()
        self.assertEqual(self.values[r.LIMIT], 524288)
        self.assertEqual(self.values[r.IDLE], 900)
        self.assertIn('ExecStartPost=', r.DROPIN.read_text())
        r.sync('bootstrap')
        self.assertEqual(r.STATE.read_bytes(), first)
        r.sync('revert')
        r.sync('bootstrap')
        self.assertFalse(r.DROPIN.exists())
        self.assertEqual(self.values[r.LIMIT], 262144)
        self.assertEqual(self.values[r.IDLE], 432000)

    def test_opt_out_and_manual_activation(self):
        with patch.dict(os.environ, {'HT_SKIP_PERFORMANCE_DEFAULTS': '1'}):
            r.sync('bootstrap')
        r.sync('bootstrap')
        self.assertFalse(r.DROPIN.exists())
        r.sync('apply')
        self.assertTrue(r.DROPIN.exists())

    def test_smaller_limits_and_larger_tables(self):
        original = {r.IDLE: 300, r.LIMIT: 1048576}
        self.assertEqual(r.desired(original, 3915*1024), original)
        self.assertEqual(r.desired({r.IDLE: 432000, r.LIMIT: 131072}, 1024**2)[r.LIMIT], 131072)

    def test_rollback_on_write_error(self):
        def fail(key, value):
            if key == r.IDLE:
                raise RuntimeError('cannot set timeout')
            self.values[key] = value
        self.replace('write', fail)
        with self.assertRaises(RuntimeError):
            r.sync('apply')
        self.assertEqual(self.values[r.LIMIT], 262144)
        self.assertFalse(r.DROPIN.exists())
        self.assertFalse(r.STATE.exists())

    def test_revert_after_native_script_updated_max(self):
        r.sync('apply')
        r.NATIVE.write_text(r.native_text(524288))
        self.values[r.IDLE] = 800
        r.sync('revert')
        self.assertEqual(self.values[r.IDLE], 800)
        self.assertEqual(r.NATIVE.read_text(), r.native_text(262144))

    def test_preserve_foreign_configuration(self):
        r.DROPIN.write_text('custom')
        with self.assertRaises(ValueError):
            r.sync('apply')
        self.assertEqual(r.DROPIN.read_text(), 'custom')

    def test_busy_revert(self):
        r.sync('apply')
        self.values[r.COUNT] = 280000
        with self.assertRaises(ValueError):
            r.sync('revert')
        self.assertTrue(r.DROPIN.exists())
        self.assertEqual(self.values[r.LIMIT], 524288)
