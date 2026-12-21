# SPDX-License-Identifier: Apache-2.0
import copy
import json
import tempfile
import unittest
from pathlib import Path

from validate_cyclonedx_sboms import validate_python_resolution, validate_sbom


ROOT = {"type": "library", "name": "olympus-manifest", "version": "0.15.0",
        "licenses": [{"license": {"id": "Apache-2.0"}}]}
DEPENDENCY = {"type": "library", "name": "blake3", "version": "1.0.12",
              "licenses": [{"expression": "CC0-1.0 OR Apache-2.0"}]}
BOM = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
       "metadata": {"component": ROOT}, "components": [DEPENDENCY]}
REPORT = {"version": "1", "install": [
    {"metadata": {"name": "olympus-manifest", "version": "0.15.0", "license": "Apache-2.0"},
     "download_info": {"dir_info": {}}},
    {"metadata": {"name": "blake3", "version": "1.0.12", "license": "CC0-1.0 OR Apache-2.0"},
     "download_info": {"archive_info": {"hashes": {"sha256": "a" * 64}}}},
]}


class ValidateCycloneDxTests(unittest.TestCase):
    def test_schema_accepts_valid_document_and_rejects_invalid_type(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = Path(directory) / "sdk.cdx.json"
            filename.write_text(json.dumps(BOM), encoding="utf-8")
            self.assertEqual(validate_sbom(filename), BOM)
            invalid = copy.deepcopy(BOM)
            invalid["components"][0]["version"] = 7
            filename.write_text(json.dumps(invalid), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "schema validation failed"):
                validate_sbom(filename)

    def test_matching_runtime_resolution(self):
        validate_python_resolution(BOM, REPORT)

    def test_python_39_conditional_dependency(self):
        bom = copy.deepcopy(BOM)
        report = copy.deepcopy(REPORT)
        bom["components"].append({
            "type": "library", "name": "typing-extensions", "version": "4.16.0",
            "licenses": [{"license": {"id": "PSF-2.0"}}],
        })
        report["install"].append({
            "metadata": {"name": "typing_extensions", "version": "4.16.0",
                         "license_expression": "PSF-2.0"},
            "download_info": {"archive_info": {"hashes": {"sha256": "b" * 64}}},
        })
        validate_python_resolution(bom, report)

    def test_license_and_hash_gates(self):
        for field, value, pattern in [
            ("license", "GPL-3.0-only", "unresolved license"),
            ("sha256", "", "missing resolved archive SHA-256"),
        ]:
            invalid = copy.deepcopy(REPORT)
            entry = invalid["install"][1]
            if field == "license":
                entry["metadata"][field] = value
            else:
                entry["download_info"]["archive_info"]["hashes"][field] = value
            with self.assertRaisesRegex(ValueError, pattern):
                validate_python_resolution(BOM, invalid)

    def test_inventory_drift_and_missing_license(self):
        invalid = copy.deepcopy(BOM)
        invalid["components"][0]["version"] = "1.0.13"
        with self.assertRaisesRegex(ValueError, "differs from the install report"):
            validate_python_resolution(invalid, REPORT)
        invalid = copy.deepcopy(BOM)
        invalid["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
        with self.assertRaisesRegex(ValueError, "SBOM license differs"):
            validate_python_resolution(invalid, REPORT)
        invalid = copy.deepcopy(BOM)
        del invalid["components"][0]["licenses"]
        with self.assertRaisesRegex(ValueError, "SBOM lacks license"):
            validate_python_resolution(invalid, REPORT)


if __name__ == "__main__":
    unittest.main()
