"""Tests for the app password.  Run with:  python -m unittest -v test_applock"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import applock
import identity

PASSWORD = "blue river 42"


class AppLockTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for patch in (mock.patch.object(identity, "DATA_DIR", Path(folder.name) / "data"),
                      mock.patch.object(applock, "ITERATIONS", 1000)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_new_then_on_then_off(self):
        self.assertEqual(applock.state(), "new")
        applock.set_password(PASSWORD)
        self.assertEqual(applock.state(), "on")
        applock.turn_off()
        self.assertEqual(applock.state(), "off")
        self.assertFalse(applock.check(PASSWORD))

    def test_only_the_right_password_opens(self):
        applock.set_password(PASSWORD)
        self.assertTrue(applock.check(PASSWORD))
        for wrong in ("", "blue river 43", PASSWORD.upper()):
            self.assertFalse(applock.check(wrong))

    def test_password_itself_is_not_saved(self):
        applock.set_password(PASSWORD)
        self.assertNotIn(PASSWORD.encode(), applock.path().read_bytes())

    def test_short_password_is_refused(self):
        with self.assertRaises(ValueError):
            applock.set_password("abc")
        self.assertEqual(applock.state(), "new")

    def test_damaged_file_stays_locked(self):
        applock.set_password(PASSWORD)
        applock.path().write_text("not readable", encoding="utf-8")
        self.assertEqual(applock.state(), "on")
        self.assertFalse(applock.check(PASSWORD))


if __name__ == "__main__":
    unittest.main()
