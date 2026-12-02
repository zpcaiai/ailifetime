"""Verify actual foreground PostgreSQL cleanup normally and on worker timeout."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from test_opposite_self import OppositeSelfAcceptance


class PostgresCleanup(unittest.TestCase):
    def setUp(self):
        self.subject = OppositeSelfAcceptance("test_native_generation_wardrobe_and_client_contracts")
        self.subject.setUp()

    def assert_absent(self, pid):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        self.fail(f"owned PostgreSQL pid {pid} remains after cleanup")

    def test_normal_foreground_shutdown(self):
        with self.subject.owned_postgres() as database:
            self.assertEqual(os.getpgid(database["pid"]), os.getpgrp())
            self.subject.execute([self.subject.binaries["node"], "--input-type=module", "-e",
                'import {Client} from "pg";import {createHash} from "node:crypto";'
                'const c=new Client({connectionString:process.argv[1]});await c.connect();'
                'const {rows:[row]}=await c.query("SELECT current_database() AS database, pg_backend_pid() AS backend_pid");'
                'console.log(JSON.stringify({sqlRowSha256:createHash("sha256").update(JSON.stringify(row)).digest("hex"),backendPid:row.backend_pid}));await c.end();',
                database["url"]])
        self.assert_absent(database["pid"])

    def test_forced_worker_timeout_reclaims_foreground_database(self):
        spec = importlib.util.spec_from_file_location("trusted_cleanup_engine", self.engine)
        engine = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(engine)
        root = Path(__file__).resolve().parents[2]
        artifacts = root / ".artifacts"
        artifacts.mkdir(exist_ok=True)
        suite = Path(tempfile.mkdtemp(prefix="pg-cleanup-subject-", dir=artifacts))
        marker = suite / "postgres-marker.json"
        adapter = Path(__file__).with_name("test_opposite_self.py")
        test = suite / "test_timeout.py"
        test.write_text(
            'import importlib.util,json,os,time,unittest\nfrom pathlib import Path\n'
            'class TimeoutSubject(unittest.TestCase):\n'
            ' def test_live_owned_postgres(self):\n'
            f'  spec=importlib.util.spec_from_file_location("actual_adapter",{str(adapter)!r})\n'
            '  module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)\n'
            '  subject=module.OppositeSelfAcceptance("test_native_generation_wardrobe_and_client_contracts");subject.setUp()\n'
            '  with subject.owned_postgres() as database:\n'
            '   self.assertEqual(os.getpgid(database["pid"]),os.getpgrp())\n'
            f'   Path({str(marker)!r}).write_text(json.dumps(database))\n'
            '   time.sleep(40)\n'
        )
        store = engine.EvidenceStore(self.evidence / suite.name)
        profile = store.enroll(task="opposite-self-cleanup-negative", owner="codex", worktree=root,
                               files=[str(adapter.relative_to(root)), str(test.relative_to(root))],
                               suite=str(suite.relative_to(root)), pattern="test_timeout.py", min_tests=1,
                               binding=hashlib.sha256(adapter.read_bytes() + test.read_bytes()).hexdigest(),
                               max_fsize_bytes=67_108_864)
        receipt = store.run(profile, timeout=25)
        print(json.dumps({"negativeReceipt": receipt}), flush=True)
        self.assertTrue(marker.exists(), "real PostgreSQL must be ready before the forced timeout")
        database = json.loads(marker.read_text())
        # If a regression leaves this exact owned fixture alive, stop it before
        # reporting failure. Never touch a server without matching its PID/data.
        try:
            self.assert_absent(database["pid"])
        except AssertionError:
            data = Path(database["data"])
            identity = (data / "postmaster.pid").read_text().splitlines()
            self.assertEqual(int(identity[0]), database["pid"])
            self.assertEqual(int(identity[3]), database["port"])
            subprocess.run([self.subject.binaries["pg_ctl"], "-D", str(data), "-m", "fast", "-w", "stop"],
                           env=self.subject.environment, check=True, timeout=30)
            raise
        self.assertEqual(receipt["status"], "FAIL")
        self.assertTrue(receipt["timed_out"])
        self.assertTrue(receipt["cleanup_confirmed"])
        self.assertGreater(receipt["pid"], 0)
        self.assertEqual(database["group"], receipt["pid"])
        self.assertNotEqual(database["pid"], receipt["pid"])
        print(json.dumps({"workerPid": receipt["pid"], "postgresPid": database["pid"],
                          "postgresAbsent": True, "retainedFixture": database["data"]}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    args = parser.parse_args()
    PostgresCleanup.engine = args.engine.resolve(strict=True)
    PostgresCleanup.evidence = args.evidence_dir.resolve()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PostgresCleanup))
    raise SystemExit(not result.wasSuccessful())
