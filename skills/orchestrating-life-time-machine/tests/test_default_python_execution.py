from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest

from test_trusted_orchestration import FactoryFixture


class DefaultPythonFixture(FactoryFixture):
    def run_orchestrator(self, *arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        executable = shutil.which("python3", path=os.defpath)
        if executable is None:
            raise RuntimeError("The fixed verification PATH has no Python 3 executable")
        result = subprocess.run(
            [executable, str(self.orchestrator), "--repo", str(self.repo), *arguments],
            cwd=self.repo, env=dict(os.environ, PATH=os.defpath),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30,
            check=False,
        )
        if "Traceback (most recent call last)" in result.stderr or (check and result.returncode != 0):
            raise AssertionError(result.stderr)
        return result


class DefaultPythonExecutionTests(unittest.TestCase):
    def check_execution(self, command_exit: int = 0, command_sleep: int = 0) -> None:
        fixture = DefaultPythonFixture(command_exit=command_exit, command_sleep=command_sleep, timeout_seconds=1)
        self.addCleanup(fixture.close)
        reference = fixture.bundle["command_receipts"][0]
        receipt = json.loads((fixture.repo / reference["path"]).read_text())
        expected_code = 124 if command_sleep else command_exit
        self.assertEqual(fixture.gate_result.returncode, 0 if expected_code == 0 else 1)
        self.assertEqual(receipt["exit_code"], expected_code)
        self.assertIs(receipt["timed_out"], command_sleep > 0)
        self.assertIs(type(receipt["child_pid"]), int)
        self.assertGreater(receipt["child_pid"], 0)
        self.assertEqual(receipt["status"], "passed" if expected_code == 0 else "failed")
        self.assertTrue(fixture.bundle["temporary_worktree_removed"])

    def test_fixed_path_success(self) -> None:
        self.check_execution()

    def test_fixed_path_nonzero(self) -> None:
        self.check_execution(command_exit=7)

    def test_fixed_path_timeout(self) -> None:
        self.check_execution(command_sleep=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
