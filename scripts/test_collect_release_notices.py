# SPDX-License-Identifier: Apache-2.0
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "collect_release_notices", Path(__file__).with_name("collect-release-notices.py")
)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class NoticeInventoryTests(unittest.TestCase):
    def test_normal_and_build_edges_exclude_dev_only_dependencies(self):
        packages = [{"id": name, "name": name, "version": "1.0.0", "source": None}
                    for name in ("olympus-desktop", "runtime", "build", "dev")]
        nodes = [{"id": "olympus-desktop", "deps": [
            {"pkg": "runtime", "dep_kinds": [{"kind": None}]},
            {"pkg": "build", "dep_kinds": [{"kind": "build"}]},
            {"pkg": "dev", "dep_kinds": [{"kind": "dev"}]},
        ]}] + [{"id": name, "deps": []} for name in ("runtime", "build", "dev")]
        metadata = {"packages": packages, "resolve": {"nodes": nodes}}
        result = collector.reachable_cargo_packages(metadata, "olympus-desktop")
        self.assertEqual({package["name"] for package in result}, {"olympus-desktop", "runtime", "build"})

    def test_package_notice_search_includes_license_directory_and_nested_notices(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative in ("LICENSE", "LICENSES/MIT.txt", "vendor/foo/COPYING",
                             "src/copying.rs", "node_modules/other/LICENSE"):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(relative, encoding="utf-8")
            self.assertEqual(
                {path.relative_to(root).as_posix() for path in collector.notice_paths(root)},
                {"LICENSE", "LICENSES/MIT.txt", "vendor/foo/COPYING"},
            )

    def test_pinned_notice_rejects_digest_drift_and_unapproved_host(self):
        url = "https://raw.githubusercontent.com/example/example/commit/LICENSE"
        data = b"copyright text"
        source = {"url": url, "sha256": hashlib.sha256(data).hexdigest()}
        self.assertEqual(collector.pinned_notice(source, {url: data}), data)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            collector.pinned_notice(source, {url: b"changed"})
        with self.assertRaisesRegex(ValueError, "Unapproved notice source"):
            collector.pinned_notice({"url": "https://example.org/LICENSE", "sha256": source["sha256"]}, {})

    def test_report_preserves_notice_text_and_marks_missing_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            package = {"ecosystem": "npm", "name": "sample", "version": "1.0.0",
                       "license": "MIT", "source": "https://example.org/source", "review": []}
            missing = {**package, "name": "missing", "review": []}
            frontend = [(package, [("LICENSE", b"copyright text")], None), (missing, [], None)]
            with patch.object(collector, "npm_records", return_value=(frontend, [])), patch.object(collector, "cargo_records", return_value=[]):
                unresolved = collector.collect("test-target", output)
            result = json.loads((output / "THIRD_PARTY_NOTICE_INVENTORY.json").read_text(encoding="utf-8"))
            self.assertEqual(len(result["packages"]), 2)
            self.assertEqual([item["name"] for item in unresolved], ["missing"])
            self.assertIn("copyright text", (output / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
