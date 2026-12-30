#!/usr/bin/env python3
"""Cross-shell launcher for tools/spring-film/run-live-full-film.mjs."""
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "run-live-full-film.mjs"
EXTRA_PATHS = [
    str(Path.home() / "bin"),
    "/Users/stephen/.gemini/users/user1/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
]
os.environ["PATH"] = ":".join([*EXTRA_PATHS, os.environ.get("PATH", "")])
node_bin = shutil.which("node")
if not node_bin:
    sys.stderr.write("ERROR: node executable not found\n")
    sys.exit(127)
os.execv(node_bin, [node_bin, str(SCRIPT), *sys.argv[1:]])
