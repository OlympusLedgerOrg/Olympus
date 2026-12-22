# SPDX-License-Identifier: Apache-2.0
import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
            result = inventory.inventory_installer(path, expected, {})
            self.assertEqual(result["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(result["notice_files"], ["Olympus.app/Contents/Resources/LICENSE-APACHE-2.0"])
            self.assertEqual(result["native_libraries"], ["Olympus.app/Contents/Frameworks/libtest.dylib"])
            self.assertEqual(result["missing_expected_notice_filenames"], ["NOTICE-Olympus"])
            self.assertTrue(result["review"])

    def test_unreadable_payload_retains_review_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "Olympus.app.tar.gz"
            path.write_bytes(b"not a tar archive")
            result = inventory.inventory_installer(path, {"NOTICE-Olympus"}, {})
            self.assertIn("Payload inspection failed", result["review"][0])

    def test_same_named_notices_must_match_the_source_contents(self):
        name = "NOTICE-Olympus"
        source = {name: hashlib.sha256(b"notice").hexdigest()}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "Olympus.app.tar.gz"
            for content, altered in ((b"notice", []), (b"changed", [name]), (b"", [name]), (None, [name])):
                with self.subTest(content=content):
                    with tarfile.open(path, "w:gz") as archive:
                        entry = tarfile.TarInfo(f"Olympus.app/Contents/Resources/{name}")
                        if content is None:
                            entry.type, entry.linkname = tarfile.SYMTYPE, "elsewhere"
                        else:
                            entry.size = len(content)
                        archive.addfile(entry, io.BytesIO(content or b""))
                    result = inventory.inventory_installer(path, {name}, source)
                    self.assertEqual(result["altered_notice_filenames"], altered)
                    self.assertEqual(result["missing_expected_notice_filenames"], [])
                    self.assertEqual(bool(result["review"]), bool(altered))
            directory = Path(temporary) / "mounted"
            directory.mkdir()
            (directory / name).write_bytes(b"notice")
            self.assertEqual(inventory.directory_payload(directory), ([name], {name: {source[name]}}))

    def test_unreadable_formats_are_labelled_filename_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "Olympus.rpm"
            path.write_bytes(b"rpm")
            with patch.object(inventory, "command", return_value="/usr/lib/NOTICE-Olympus\n"):
                result = inventory.inventory_installer(path, {"NOTICE-Olympus"}, {})
            self.assertIn("filename only", result["notice_content"])
            self.assertEqual(result["review"], [])

    def test_required_notices_match_the_committed_files(self):
        listing = inventory.command(["git", "ls-files", "LICENSES"], cwd=inventory.ROOT)
        committed = {Path(name).name for name in listing.splitlines()}
        self.assertEqual(inventory.REQUIRED_NOTICES - inventory.GENERATED_NOTICES, committed)

    def test_dpkg_diversion_notices_are_not_packages(self):
        listing = ("diversion by libc6 from: /lib64/ld-linux-x86-64.so.2\n"
                   "diversion by libc6 to: /lib64/ld-linux-x86-64.so.2.usr-is-merged\n"
                   "local diversion from: /usr/lib/libexample.so\n")
        self.assertEqual(inventory.dpkg_owners(listing), [])
        self.assertEqual(
            inventory.dpkg_owners(listing + "libc6:amd64, libc6:i386: /usr/share/doc/libc6\n"),
            ["libc6:amd64", "libc6:i386"],
        )

    def test_linkage_gaps_block_a_complete_inventory(self):
        library = {"path": "/lib/libc.so.6", "packages": ["libc6:amd64"]}
        package = {"package": "libc6:amd64", "copyright_files": [{"path": "copyright", "text": "x"}]}
        complete = {"libraries": [library], "packages": [package]}
        unowned = {"path": "/lib/x.so", "packages": [], "review": "No owning package found"}
        missing = {"linkage": "libx.so => not found", "review": "Unresolved library"}
        failure = inventory.subprocess.SubprocessError("dpkg failed")
        for outcome, blocks in (
            (complete, False), (failure, True), ({"libraries": [], "packages": []}, True),
            ({**complete, "libraries": [library, unowned]}, True),
            ({**complete, "libraries": [library, missing]}, True),
            ({**complete, "packages": [{**package, "copyright_files": []}]}, True),
        ):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "inventory.json"
                installer = Path(temporary) / "bundle/deb/Olympus.deb"
                installer.parent.mkdir(parents=True)
                installer.touch()
                arguments = ["inventory", "--target", "x86_64-unknown-linux-gnu", "--require-complete",
                             "--output", str(output), "--bundle-dir", str(installer.parents[1])]
                with patch("sys.argv", arguments), \
                        patch.object(inventory, "inventory_installer", return_value={"file": "Olympus.deb", "review": []}), \
                        patch.object(inventory, "linux_linkage", side_effect=[outcome]):
                    if blocks:
                        with self.assertRaisesRegex(SystemExit, "incomplete"):
                            inventory.main()
                    else:
                        inventory.main()
                self.assertTrue(output.is_file())


if __name__ == "__main__":
    unittest.main()
