# SPDX-License-Identifier: Apache-2.0
import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "inventory_installer", Path(__file__).with_name("inventory-installer-contents.py")
)
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


class InstallerInventoryTests(unittest.TestCase):
    def test_tar_inventory_reports_real_paths_and_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "Olympus.app.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                for name in ("Olympus.app/Contents/Resources/LICENSE-APACHE-2.0",
                             "Olympus.app/Contents/Frameworks/libtest.dylib"):
                    entry = tarfile.TarInfo(name)
                    entry.size = 1
                    archive.addfile(entry, io.BytesIO(b"a"))
            expected = {"LICENSE-APACHE-2.0", "NOTICE-Olympus"}
            result = inventory.inventory_installer(path, expected)
            self.assertEqual(result["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(result["notice_files"], ["Olympus.app/Contents/Resources/LICENSE-APACHE-2.0"])
            self.assertEqual(result["native_libraries"], ["Olympus.app/Contents/Frameworks/libtest.dylib"])
            self.assertEqual(result["missing_expected_notice_filenames"], ["NOTICE-Olympus"])
            self.assertTrue(result["review"])

    def test_unreadable_payload_retains_review_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "Olympus.app.tar.gz"
            path.write_bytes(b"not a tar archive")
            result = inventory.inventory_installer(path, {"NOTICE-Olympus"})
            self.assertIn("Payload inspection failed", result["review"][0])


if __name__ == "__main__":
    unittest.main()
