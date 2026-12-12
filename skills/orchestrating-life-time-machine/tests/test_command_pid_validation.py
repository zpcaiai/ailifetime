from __future__ import annotations

import json
import unittest

from test_trusted_orchestration import FactoryFixture, digest


class CommandPidValidationTests(unittest.TestCase):
    def test_genuine_pid_receipt_is_accepted_without_release_authority(self) -> None:
        fixture = FactoryFixture()
        self.addCleanup(fixture.close)
        self.assertEqual(fixture.gate_result.returncode, 0, fixture.gate_result.stderr)
        self.assertEqual(fixture.run_verifier().returncode, 0)
        certificate_path = fixture.repo / "evidence/pending-certificate.json"
        result = fixture.run_verifier("--issue-certificate", str(certificate_path))
        self.assertEqual(result.returncode, 3)
        certificate = json.loads(certificate_path.read_text())
        self.assertFalse(certificate["productionReleaseApproved"])
        self.assertEqual(certificate["externalCertification"], "NOT_CERTIFIED")

    def test_invalid_pid_is_rejected_after_rehashing_all_references(self) -> None:
        fixture = FactoryFixture()
        self.addCleanup(fixture.close)
        reference = fixture.bundle["command_receipts"][0]
        receipt_path = fixture.repo / reference["path"]
        receipt = json.loads(receipt_path.read_text())
        original_pid = receipt["child_pid"]
        cases = [("missing", None), ("null", None), ("bool", True),
                 ("false", False), ("zero", 0), ("negative", -7),
                 ("string", str(original_pid)), ("float", float(original_pid))]
        for label, value in cases:
            with self.subTest(label=label):
                receipt["child_pid"] = value
                if label == "missing":
                    del receipt["child_pid"]
                receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
                reference["sha256"] = digest(receipt_path)
                fixture.bundle_path.write_text(json.dumps(fixture.bundle, indent=2) + "\n")
                fixture.state["batches"]["B00"]["gate_receipt"]["sha256"] = digest(fixture.bundle_path)
                fixture.state_path.write_text(json.dumps(fixture.state, indent=2) + "\n")
                hashes = {reference["path"]: reference["sha256"],
                          fixture.gate_reference["path"]: digest(fixture.bundle_path)}
                for evidence in fixture.report["evidence"]:
                    if evidence["path"] in hashes:
                        evidence["sha256"] = hashes[evidence["path"]]
                fixture.write_report()
                result = fixture.run_verifier()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("child_pid must be a positive integer", result.stderr)
                self.assertNotIn("hash mismatch", result.stderr)
                self.assertNotIn("hash differs", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
