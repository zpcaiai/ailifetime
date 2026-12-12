from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from test_trusted_orchestration import FactoryFixture


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "skills/orchestrating-life-time-machine/scripts/orchestrate_batches.py"
SPEC = importlib.util.spec_from_file_location("process_receipt_orchestrator", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Cannot load repository orchestrator")
ORCHESTRATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ORCHESTRATOR)


class CommandProcessReceiptTests(unittest.TestCase):
    def assert_execution(self, exit_code: int, sleep: int = 0) -> None:
        with tempfile.TemporaryDirectory(prefix="ltm-command-pid-") as folder:
            result = ORCHESTRATOR.execute_argv(
                [sys.executable, "-c", (
                    "import os,time; print(os.getpid(), flush=True); "
                    f"time.sleep({sleep}); raise SystemExit({exit_code})"
                )],
                cwd=Path(folder), environment=dict(os.environ), timeout_seconds=1,
            )
        self.assertEqual(len(result), 5)
        code, stdout, stderr, timed_out, child_pid = result
        self.assertIs(type(child_pid), int)
        self.assertGreater(child_pid, 0)
        self.assertNotEqual(child_pid, os.getpid())
        self.assertEqual(child_pid, int(stdout.strip()))
        self.assertEqual(stderr, b"")
        self.assertEqual(timed_out, sleep > 0)
        self.assertEqual(code, 124 if sleep else exit_code)
        with self.assertRaises(ProcessLookupError):
            os.kill(child_pid, 0)

    def test_success_pid_matches_actual_child(self) -> None:
        self.assert_execution(0)

    def test_nonzero_pid_matches_actual_child(self) -> None:
        self.assert_execution(7)

    def test_timeout_keeps_reaped_child_identity(self) -> None:
        self.assert_execution(0, sleep=3)

    def test_gate_emits_pid_on_success_and_failure(self) -> None:
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code):
                fixture = FactoryFixture(command_exit=exit_code)
                try:
                    self.assertEqual(fixture.gate_result.returncode, 0 if exit_code == 0 else 1)
                    reference = fixture.bundle["command_receipts"][0]
                    receipt = json.loads((fixture.repo / reference["path"]).read_text())
                    self.assertIs(type(receipt["child_pid"]), int)
                    self.assertGreater(receipt["child_pid"], 0)
                    self.assertEqual(receipt["exit_code"], exit_code)
                    self.assertEqual(receipt["status"], "passed" if exit_code == 0 else "failed")
                finally:
                    fixture.close()

    def test_schema_requires_positive_integer_pid(self) -> None:
        schema = json.loads((ROOT / "skills/certifying-life-time-machine-release/schemas/command-receipt.schema.json").read_text())
        self.assertIn("child_pid", schema["required"])
        self.assertEqual(schema["properties"]["child_pid"], {"type": "integer", "minimum": 1})


if __name__ == "__main__":
    unittest.main(verbosity=2)
