# SPDX-License-Identifier: Apache-2.0
import hashlib
import importlib.util
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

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

    def test_notice_download_retries_only_transient_failures(self):
        url = "https://raw.githubusercontent.com/example/example/commit/LICENSE"
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = url
        response.read.return_value = b"text"

        def status(code):
            return urllib.error.HTTPError(url, code, "status", {}, None)

        for outcomes, calls, error_code in (
            ([urllib.error.URLError("reset"), status(503), response], 3, None),
            ([status(503)] * 3, 3, 503),
            ([status(404)], 1, 404),
        ):
            with patch.object(collector.urllib.request, "urlopen", side_effect=outcomes) as urlopen, \
                    patch.object(collector.time, "sleep"):
                if error_code:
                    with self.assertRaises(urllib.error.HTTPError) as raised:
                        collector.fetch_notice(url)
                    self.assertEqual(raised.exception.code, error_code)
                else:
                    self.assertEqual(collector.fetch_notice(url), b"text")
                self.assertEqual(urlopen.call_count, calls)

    def test_redirects_and_digest_mismatches_are_not_retried(self):
        url = "https://raw.githubusercontent.com/example/example/commit/LICENSE"
        source = {"url": url, "sha256": hashlib.sha256(b"expected").hexdigest()}
        for final_url, error in ((f"{url}-moved", "Unexpected notice redirect"), (url, "digest mismatch")):
            response = MagicMock()
            response.__enter__.return_value = response
            response.geturl.return_value = final_url
            response.read.return_value = b"changed"
            with patch.object(collector.urllib.request, "urlopen", return_value=response) as urlopen, \
                    patch.object(collector.time, "sleep") as sleep:
                with self.assertRaisesRegex(ValueError, error):
                    collector.pinned_notice(source, {})
            self.assertEqual(urlopen.call_count, 1)
            sleep.assert_not_called()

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

    TARGET = "x86_64-unknown-linux-gnu"

    def record(self, **changes):
        return {"ecosystem": "npm", "name": "sample", "version": "1.0.0", "license": "MPL-2.0",
                "source": "https://example.org/source", "distribution_hashes": [{"alg": "SHA-512", "content": "aa"}],
                "notices": [{"file": "LICENSE", "sha256": "bb"}], "review": ["first", "second"], **changes}

    def signoff(self, record, review="first", **changes):
        return {"target": self.TARGET, "package": collector.package_key(record), "review": review,
                "evidence_sha256": collector.evidence_digest(record), "decision": "Accepted",
                "reviewer": "Reviewer", "date": "2026-01-02", "reference": "REVIEW-1", **changes}

    def load(self, entries, **changes):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "signoffs.json"
            path.write_text(json.dumps({"version": 1, "signoffs": entries, **changes}), encoding="utf-8")
            return collector.load_signoffs(path)

    def test_signoff_clears_only_the_named_item(self):
        record = self.record()
        first = self.signoff(record)
        self.assertEqual(collector.apply_signoffs(self.TARGET, [record], self.load([first])), [])
        self.assertEqual(collector.open_reviews(record), ["second"])
        self.assertEqual(record["review"], ["first", "second"])
        self.assertEqual(record["signed_off"], [{"review": "first", "date": "2026-01-02", "reference": "REVIEW-1"}])
        collector.apply_signoffs(self.TARGET, [record], self.load([first, self.signoff(record, "second")]))
        self.assertEqual(collector.open_reviews(record), [])

    def test_changed_evidence_or_target_reopens_the_item(self):
        signoffs = self.load([self.signoff(self.record())])
        for changes in ({"version": "1.0.1"}, {"license": "MIT"}, {"source": "https://example.org/other"},
                        {"distribution_hashes": [{"alg": "SHA-512", "content": "cc"}]},
                        {"notices": [{"file": "LICENSE", "sha256": "dd"}]}, {"source_sha256": "ee"},
                        {"graphs": ["olympus-desktop"]}, {"bundled_covered_source": "sources.zip/sample"}):
            with self.subTest(changes=changes):
                record = self.record(**changes)
                stale = collector.apply_signoffs(self.TARGET, [record], signoffs)
                self.assertEqual(collector.open_reviews(record), ["first", "second"])
                self.assertEqual(len(stale), 1)
        record = self.record()
        collector.apply_signoffs("aarch64-apple-darwin", [record], signoffs)
        self.assertEqual(collector.open_reviews(record), ["first", "second"])

    def test_malformed_signoffs_are_rejected(self):
        valid = self.signoff(self.record())
        for changes, message in (
            ({"reviewer": " "}, "non-empty"), ({"target": "*"}, "Unknown"),
            ({"evidence_sha256": "abc"}, "Malformed"), ({"date": "20260102"}, "YYYY-MM-DD"),
            ({"review": collector.ARCHIVE_MISMATCH}, "integrity"), ({"extra": "x"}, "exactly"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                self.load([{**valid, **changes}])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.load([valid, valid])
        with self.assertRaisesRegex(ValueError, "version 1"):
            self.load([], version=2)

    def test_committed_signoff_record_is_valid(self):
        collector.load_signoffs(collector.SIGNOFFS)


if __name__ == "__main__":
    unittest.main()
