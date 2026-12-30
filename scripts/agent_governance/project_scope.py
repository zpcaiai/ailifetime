"""Read bounded changed source blobs from two committed trees."""
import os
import re
import subprocess
from pathlib import PurePosixPath

SOURCE_SUFFIXES = frozenset({".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
REGULAR = frozenset({b"100644", b"100755"})
MAX_SOURCE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024


def git(root, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *args], timeout=30, env=env,
    )


def tree(root):
    result = {}
    raw = git(root, "ls-tree", "-rz", "--full-tree", "HEAD")
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        info, path = entry.split(b"\t", 1)
        mode, kind, oid = info.split()
        result[path.decode("utf-8")] = mode, kind, oid.decode("ascii")
    return result


def blob(root, entry, ceiling=MAX_SOURCE_BYTES):
    mode, kind, oid = entry
    if mode not in REGULAR or kind != b"blob" or not re.fullmatch("[0-9a-f]{40}", oid):
        raise ValueError("REGULAR_GIT_BLOB_REQUIRED")
    size = int(git(root, "cat-file", "-s", oid))
    if size > ceiling:
        raise ValueError("SOURCE_BLOB_SIZE_LIMIT")
    data = git(root, "cat-file", "blob", oid)
    if len(data) != size:
        raise ValueError("GIT_BLOB_SIZE_MISMATCH")
    return data


def scope(candidate, trusted):
    before, after = tree(trusted), tree(candidate)
    paths = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
    if len(paths) > 2048:
        raise ValueError("CHANGED_PATH_LIMIT")
    sources, removed, non_sources = {}, [], []
    total = 0
    for path in paths:
        old, new = before.get(path), after.get(path)
        if new and (new[0] not in REGULAR or new[1] != b"blob"):
            raise ValueError(f"CHANGED_PATH_MUST_BE_REGULAR:{path!r}")
        suffix = PurePosixPath(path).suffix.lower()
        if suffix not in SOURCE_SUFFIXES:
            non_sources.append(path)
            continue
        if not new:
            removed.append(path)
            continue
        try:
            source = blob(candidate, new, min(MAX_SOURCE_BYTES, MAX_TOTAL_BYTES - total))
            sources[path] = source.decode("utf-8")
        except ValueError as exc:
            raise ValueError(f"INVALID_SOURCE:{path!r}:{exc}") from exc
        total += len(source)
    return sources, removed, non_sources
