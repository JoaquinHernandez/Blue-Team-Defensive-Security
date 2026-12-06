"""Isolated regression checks for the repository's canary monitor."""
import importlib.util
import logging
import os
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "canary_monitor.py"


class CanaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        old = os.getcwd()
        try:
            os.chdir(cls.work.name)
            spec = importlib.util.spec_from_file_location("canary_monitor", SOURCE)
            cls.monitor = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.monitor)
        finally:
            os.chdir(old)

    def test_deploy_and_preserve_hidden_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "visible").mkdir()
            (root / ".hidden").mkdir()
            paths = self.monitor.deploy_canaries(tmp)
            self.assertEqual(len(paths), 2)
            self.assertEqual((root / self.monitor.CANARY_FILENAME).read_text(encoding="utf-8"),
                             self.monitor.CANARY_CONTENT)
            self.assertFalse((root / ".hidden" / self.monitor.CANARY_FILENAME).exists())

    def test_existing_file_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / self.monitor.CANARY_FILENAME
            target.write_text("existing customer file", encoding="utf-8")
            self.assertEqual(self.monitor.deploy_canaries(tmp), [])
            self.assertEqual(target.read_text(encoding="utf-8"), "existing customer file")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink test")
    def test_existing_symlink_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            target = Path(other) / "protected.txt"
            target.write_text("preserve me", encoding="utf-8")
            (Path(tmp) / self.monitor.CANARY_FILENAME).symlink_to(target)
            self.assertEqual(self.monitor.deploy_canaries(tmp), [])
            self.assertEqual(target.read_text(encoding="utf-8"), "preserve me")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink test")
    def test_symlink_directory_not_traversed(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            (Path(tmp) / "external").symlink_to(other, target_is_directory=True)
            self.monitor.deploy_canaries(tmp)
            self.assertFalse((Path(other) / self.monitor.CANARY_FILENAME).exists())

    def test_tampering_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = str(Path(tmp) / self.monitor.CANARY_FILENAME)
            handler = self.monitor.CanaryHandler([target])
            with self.assertLogs(level=logging.CRITICAL) as logs:
                handler.verify_tampering(target, "MODIFIED")
            self.assertIn("MODIFIED", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
