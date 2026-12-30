"""Verify candidate Git data against the independently installed project baseline."""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

import human_approval as human
from project_scope import blob, scope, tree

RULE_REFERENCE = b"docs/agent-governance-bootstrap.md"
WORKFLOW = ".github/workflows/agent-governance.yml"
POLICY_DIR = "scripts/agent_governance/"
PROFILE = POLICY_DIR + "project.json"
EVALUATOR = "certification/strict_zero_fake_industrial_evaluator.py"
REQUIRED = {
    WORKFLOW, PROFILE, EVALUATOR, human.ANCHOR, "docs/agent-governance-bootstrap.md",
    POLICY_DIR + "check_governance.py", POLICY_DIR + "human_approval.py",
    POLICY_DIR + "maintenance_ci.py", POLICY_DIR + "project_scope.py",
    POLICY_DIR + "test_project_scope.py", POLICY_DIR + "test_bootstrap.py",
}
JSX_REQUIRED = {POLICY_DIR + "parse_jsx.cjs", POLICY_DIR + "vendor/babel-parser.cjs",
                POLICY_DIR + "vendor/BABEL-LICENSE"}


def read(root, entries, path, limit=1024 * 1024):
    if path not in entries:
        raise ValueError(f"REQUIRED_COMMITTED_FILE_MISSING:{path}")
    return blob(root, entries[path], limit)


def verify_pins(root, entries, pins, required):
    if not required <= pins.keys():
        raise ValueError(f"BASELINE_PINS_MISSING:{sorted(required - pins.keys())}")
    protected_files = {path for path in entries if path.startswith(POLICY_DIR)}
    if not protected_files <= pins.keys():
        raise ValueError(f"UNPINNED_GOVERNANCE_FILES:{sorted(protected_files - pins.keys())}")
    for path, expected in sorted(pins.items()):
        actual = "sha256:" + hashlib.sha256(read(root, entries, path)).hexdigest()
        if actual != expected:
            raise ValueError(f"PROTECTED_BLOB_CHANGED:{path}")


def integrity(candidate, trusted, human_files):
    base, head = tree(trusted), tree(candidate)
    manifest = human.manifest(trusted)
    if manifest != human.parse_json(read(trusted, base, human.MANIFEST, 65536)):
        raise ValueError("TRUSTED_MANIFEST_WORKTREE_DRIFT")
    profile = human.parse_json(read(trusted, base, PROFILE))
    if set(profile) != {"repository", "jsx"} or type(profile["jsx"]) is not bool:
        raise ValueError("INVALID_BASE_PROFILE")
    expected = {"ailifetime": True, "bible3dsphere": False, "bible3dsphereWeb": True}
    slug = profile["repository"]
    if slug not in expected or profile["jsx"] != expected[slug]:
        raise ValueError("UNSUPPORTED_BASE_PROFILE")
    if os.getenv("GITHUB_REPOSITORY", f"zpcaiai/{slug}") != f"zpcaiai/{slug}":
        raise ValueError("PROFILE_REPOSITORY_MISMATCH")
    required = REQUIRED | (JSX_REQUIRED if profile["jsx"] else set())
    verify_pins(trusted, base, manifest["pinned"], required)
    for path in required:
        if human.read_regular(trusted / path, 1024 * 1024) != read(trusted, base, path):
            raise ValueError(f"TRUSTED_WORKTREE_DRIFT:{path}")
    anchor = read(trusted, base, human.ANCHOR)
    identities = [line.split()[0] for line in anchor.decode("ascii").splitlines()
                  if line.strip() and not line.startswith("#")]
    if not identities:
        raise ValueError("INDEPENDENT_TRUST_ANCHOR_REQUIRED")
    human.validate_anchor(anchor, identities[0])
    if any(human_files):
        if not all(human_files):
            raise ValueError("COMPLETE_SIGNED_TRANSITION_REQUIRED")
        context_file, approval, signature = human_files
        context = human.parse_json(human.read_regular(context_file))
        if context["repository"] != f"zpcaiai/{slug}":
            raise ValueError("PROFILE_REPOSITORY_MISMATCH")
        admitted = human.verify(candidate, trusted, context, approval, signature)
        manifest = admitted["manifest"]
        print(json.dumps({k: v for k, v in admitted.items() if k != "manifest"}))
    if human.parse_json(read(candidate, head, human.MANIFEST, 65536)) != manifest:
        raise ValueError("CANDIDATE_MANIFEST_NOT_APPROVED")
    verify_pins(candidate, head, manifest["pinned"], required)
    if RULE_REFERENCE not in read(candidate, head, "AGENTS.md"):
        raise ValueError("PROJECT_RULE_REFERENCE_REQUIRED")
    return profile


def scan(candidate, trusted, profile):
    sources, removed, other = scope(candidate, trusted)
    spec = importlib.util.spec_from_file_location("trusted_zero_fake", trusted / EVALUATOR)
    evaluator = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = evaluator
    spec.loader.exec_module(evaluator)
    with tempfile.TemporaryDirectory(prefix="project-governance-cache-") as tmp:
        engine = evaluator.StrictZeroFakeIndustrialEvaluator
        engine._DISK_CACHE_PATH = Path(tmp) / "cache.json"
        engine = engine()
        for path, contents in sources.items():
            if path.startswith(POLICY_DIR) or path == EVALUATOR:
                continue  # Integrity checks every byte in this protected namespace.
            suffix = PurePosixPath(path).suffix.lower()
            if suffix == ".py":
                compile(contents, path, "exec", dont_inherit=True)
            elif profile["jsx"]:
                result = subprocess.run(
                    ["node", "--max-old-space-size=192", str(trusted / POLICY_DIR / "parse_jsx.cjs"), suffix],
                    input=contents, text=True, capture_output=True, timeout=15, check=False,
                    env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8"},
                )
                if result.returncode:
                    raise ValueError(f"JAVASCRIPT_PARSE_FAILED:{path!r}:{result.stderr[:160].strip()}")
            elif suffix in {".jsx", ".tsx"}:
                raise ValueError(f"JSX_REQUIRES_REVIEWED_PARSER_PROFILE:{path!r}")
            problems = engine.audit_slice_source_strictly(contents, file_path=path)
            if problems:
                raise ValueError(f"ZERO_FAKE:{path!r}:{[item.rule_id for item in problems]}")
    print(json.dumps({"candidateSourcePaths": list(sources), "removedSourcePaths": removed,
                      "nonSourcePaths": other, "protectedSourcesCheckedByIntegrity": True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("integrity", "all"))
    parser.add_argument("--trusted", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--human-context", type=Path)
    parser.add_argument("--human-approval", type=Path)
    parser.add_argument("--human-signature", type=Path)
    args = parser.parse_args()
    candidate, trusted = args.candidate.resolve(strict=True), args.trusted.resolve(strict=True)
    if Path(__file__).resolve().parents[2] != trusted:
        raise ValueError("EXECUTE_CHECKER_FROM_TRUSTED_BASE")
    # Validate the base pins before scanning any candidate blobs.
    profile = integrity(candidate, trusted, (args.human_context, args.human_approval, args.human_signature))
    if args.action == "all":
        scan(candidate, trusted, profile)
    print(json.dumps({"gate": args.action, "passed": True}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, SyntaxError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"GOVERNANCE-FAIL: {exc}")
