"""Real Git fixtures for changed-source selection."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from project_scope import scope


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def commit(root):
    git(root, "add", "-A")
    git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", "Scope fixture")


class ScopeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base, self.head = (Path(tmp.name) / name for name in ("base", "head"))
        git(Path(tmp.name), "init", "-q", str(self.base))
        (self.base / "remove.py").write_text("x = 1\n")
        (self.base / "unchanged.py").write_text("x = 1\n")
        commit(self.base)
        git(Path(tmp.name), "clone", "-q", str(self.base), str(self.head))

    def test_changed_committed_sources_and_deleted_sources(self):
        (self.head / "x odd.jsx").write_text("const x = <div />;\n")
        (self.head / "README.md").write_text("text")
        (self.head / "remove.py").unlink()
        commit(self.head)
        (self.head / "x odd.jsx").write_text("worktree is untrusted")
        sources, removed, other = scope(self.head, self.base)
        self.assertEqual(sources, {"x odd.jsx": "const x = <div />;\n"})
        self.assertEqual(removed, ["remove.py"])
        self.assertEqual(other, ["README.md"])

    def test_symlink_change_is_refused(self):
        (self.head / "new.py").symlink_to("unchanged.py")
        commit(self.head)
        with self.assertRaisesRegex(ValueError, "CHANGED_PATH_MUST_BE_REGULAR"):
            scope(self.head, self.base)

    def test_invalid_utf8_is_refused(self):
        (self.head / "new.py").write_bytes(b"\xff")
        commit(self.head)
        with self.assertRaisesRegex(ValueError, "INVALID_SOURCE"):
            scope(self.head, self.base)


if __name__ == "__main__":
    unittest.main()
