"""Exercise native input binding with the installed, unmodified evidence engine.

Only temporary copies of real tracked inputs are changed. These snapshot tests
do not claim to execute generation; the original native acceptance does that.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from record_opposite_self import tracked_input_roots


class ReceiptInputs(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ltm-receipt-inputs-")
        self.addCleanup(self.temporary.cleanup)
        temporary = Path(self.temporary.name).resolve()
        self.root = temporary / "subject"
        self.root.mkdir()
        source = Path(__file__).resolve().parents[2]
        self.samples = [
            "packages/core/package.json", "services/api/package.json",
            "apps/wechat-mini/package.json", "infra/postgres/migrations/001_core.sql",
            "infra/photo-service/001_media.sql", "tools/acceptance/test_opposite_self.py",
        ]
        for name in self.samples:
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, destination)
        coordination = temporary / "coordination"
        coordination.mkdir()
        for name in (self.coordination_cli.name, "ai_progress_narrow_scope.py"):
            shutil.copyfile(self.coordination_cli.parent / name, coordination / name)
        self.cli = coordination / self.coordination_cli.name
        for arguments in (["init", "--quiet"], ["add", "."],
                          ["-c", "user.name=Receipt Input Regression", "-c",
                           "user.email=receipt-inputs@example.invalid", "commit", "--quiet",
                           "-m", "Pin real input copies for source-binding regression"]):
            result = subprocess.run(["git", *arguments], cwd=self.root,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.store = self.engine.EvidenceStore(temporary / "evidence")
        profile = self.store.enroll(
            task="opposite-self-input-binding-regression", owner="codex", worktree=self.root,
            files=["tools/acceptance/test_opposite_self.py"], suite="tools/acceptance",
            pattern="test_opposite_self.py", min_tests=2,
            binding=hashlib.sha256((self.root / self.samples[-1]).read_bytes()).hexdigest(),
            extra_roots=tracked_input_roots(self.root, self.cli),
        )
        self.config = self.store.profile(profile)

    def test_photo_sql_change_changes_snapshot_at_same_revision(self):
        before = self.store.snapshot(self.config)
        migration = self.root / "infra/photo-service/001_media.sql"
        migration.write_bytes(migration.read_bytes() + b"\n-- input-binding mutation\n")
        after = self.store.snapshot(self.config)
        self.assertEqual(before["git_head"], after["git_head"])
        self.assertIsNotNone(after["git_head"])
        self.assertNotEqual(before, after, "actual photo migration edits must invalidate native inputs")
        actual = hashlib.sha256(migration.read_bytes()).hexdigest()
        self.assertEqual(after["extra_files"]["infra-photo-service"]["001_media.sql"], actual)
        print(json.dumps({"probe": "PHOTO_SQL_SAME_REVISION_MUTATION", "head": after["git_head"],
                          "before": before["extra_files"]["infra-photo-service"]["001_media.sql"],
                          "after": actual}), flush=True)

    def test_existing_inputs_remain_bound(self):
        for name in self.samples:
            if name == "infra/photo-service/001_media.sql":
                continue
            with self.subTest(input=name):
                path = self.root / name
                original = path.read_bytes()
                before = self.store.snapshot(self.config)
                try:
                    path.write_bytes(original + b"\n")
                    after = self.store.snapshot(self.config)
                    self.assertEqual(before["git_head"], after["git_head"])
                    self.assertNotEqual(before, after, name)
                finally:
                    path.write_bytes(original)
        path = self.cli
        before = self.store.snapshot(self.config)
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertNotEqual(before, self.store.snapshot(self.config))

    def test_generated_build_output_does_not_change_snapshot(self):
        before = self.store.snapshot(self.config)
        generated = self.root / "packages/core/dist/generated.js"
        generated.parent.mkdir()
        generated.write_text("export const buildRevision = 1;\n")
        self.assertEqual(before, self.store.snapshot(self.config))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--coordination-cli", type=Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("trusted_receipt_input_engine", args.engine.resolve(strict=True))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ReceiptInputs.engine = module
    ReceiptInputs.coordination_cli = args.coordination_cli.resolve(strict=True)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ReceiptInputs))
    raise SystemExit(not result.wasSuccessful())
