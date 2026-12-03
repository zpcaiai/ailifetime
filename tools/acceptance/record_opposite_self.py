"""Use the installed trusted evidence engine's existing native-SQL profile API.

This does not implement, modify, or substitute the engine, its worker or receipt
validation. The coordination claim binds the exact subject scope and generation.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace


def tracked_input_roots(root: Path, cli_path: Path):
    roots = {"coordination": {"root": str(cli_path.parent),
                               "files": [cli_path.name, "ai_progress_narrow_scope.py"]}}
    # Pin tracked native inputs; generated dist/temp files remain outside.
    for folder in ("packages", "services/api", "apps/wechat-mini", "infra/postgres", "infra/photo-service"):
        paths = subprocess.check_output(["git", "ls-files", "-z", "--", folder],
                                        cwd=root, timeout=10).decode().split("\0")
        roots[folder.replace("/", "-")] = {
            "root": str(root / folder),
            "files": [str(Path(path).relative_to(folder)) for path in paths if path],
        }
    return roots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coordination-cli", type=Path, required=True)
    parser.add_argument("--progress-dir", type=Path, required=True)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--agent", required=True)
    args = parser.parse_args()
    cli_path = args.coordination_cli.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("native_acceptance_coordination", cli_path)
    coordination = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(coordination)
    root = Path(__file__).resolve().parents[2]
    progress = args.progress_dir.resolve(strict=True)
    context = SimpleNamespace(task_id=args.task_id, agent=args.agent, worktree=str(root))
    with coordination.progress_lock(progress):
        task = coordination.load_registry(progress)["tasks"].get(args.task_id)
        worktree, files, binding = coordination.completion_context(context, task)
    Store, _, _ = coordination.completion_engine()
    store = Store(progress / "execution-evidence")
    roots = tracked_input_roots(root, cli_path)
    # Existing, validated engine option; default/global/log limits stay intact.
    profile = store.enroll(
        task=args.task_id, owner=coordination.normalize_agent(args.agent), worktree=worktree,
        files=files, suite="tools/acceptance", pattern="test_opposite_self.py",
        min_tests=2, binding=binding, max_fsize_bytes=67_108_864,
        extra_roots=roots,
    )
    receipt = store.run(profile, timeout=300)
    print(json.dumps({"receipt": receipt}, ensure_ascii=False), flush=True)
    if receipt["status"] != "PASS":
        print(Path(receipt["log_path"]).read_text(), flush=True)
        return 2
    verified = store.verify(receipt["run_id"], task=args.task_id,
                            owner=coordination.normalize_agent(args.agent), binding=binding)
    print(json.dumps({"status": verified["status"], "run_id": verified["run_id"],
                      "assurance": verified["assurance"], "certification": verified["certification"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
