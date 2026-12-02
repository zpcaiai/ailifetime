"""Run real opposite-self SQL/HTTP and WeChat regression, without external services.

PostgreSQL is disposable and owned by this invocation. Image provider boundaries
remain explicitly scoped by the existing domain tests; no visual certification
or production policy activation is claimed by this local suite.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import unittest


class OppositeSelfAcceptance(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.assertGreaterEqual(shutil.disk_usage(self.root).free, 1024 ** 3)
        self.assertLessEqual(os.getloadavg()[0], 64)
        search = os.pathsep.join([
            os.environ.get("PATH", os.defpath), "/opt/homebrew/bin", "/usr/local/bin",
            "/opt/homebrew/opt/postgresql@17/bin", "/usr/local/opt/postgresql@17/bin",
            "/usr/lib/postgresql/17/bin", "/usr/lib/postgresql/18/bin",
        ])
        self.binaries = {name: shutil.which(name, path=search)
                         for name in ("node", "pnpm", "initdb", "pg_ctl")}
        for name, path in self.binaries.items():
            self.assertIsNotNone(path, f"native {name} is required; no simulated fallback")
        self.environment = dict(os.environ, PATH=search, APP_ENV="test", LC_ALL="C")
        # Every run owns its server; shared fixture descriptors are never reused.
        self.environment.pop("LTM_OPPOSITE_TEST_POSTGRES_URL", None)
        self.environment.pop("LTM_PHOTO_TEST_POSTGRES_URL", None)

    def execute(self, arguments, timeout=180):
        process = subprocess.Popen(arguments, cwd=self.root, env=self.environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate()
            self.fail(f"owned native child {process.pid} timed out: {arguments}\n{output}")
        print(f"NATIVE_CHILD pid={process.pid} exit_code={process.returncode} argv={arguments}", flush=True)
        print(output, flush=True)
        self.assertGreater(process.pid, 0)
        self.assertEqual(process.returncode, 0, output)
        return output

    def node_tests(self, patterns):
        files = sorted({str(path.relative_to(self.root))
                        for pattern in patterns for path in self.root.glob(pattern)})
        self.assertTrue(files, "actual Node test subjects are required")
        output = self.execute([self.binaries["node"], "--test", "--test-reporter=tap",
                               "--test-concurrency=2", *files])
        counters = dict(re.findall(r"^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$",
                                   output, re.MULTILINE))
        self.assertGreater(int(counters["tests"]), 0)
        self.assertEqual(int(counters["pass"]), int(counters["tests"]))
        for counter in ("fail", "cancelled", "skipped", "todo"):
            self.assertEqual(int(counters[counter]), 0)

    def test_native_generation_wardrobe_and_client_contracts(self):
        with tempfile.TemporaryDirectory(prefix="ltm-opposite-pg-") as directory:
            data = Path(directory) / "data"
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            self.execute([self.binaries["initdb"], "-D", str(data), "-A", "trust",
                          "-U", "ltm_test", "--no-locale", "-E", "UTF8"])
            try:
                self.execute([self.binaries["pg_ctl"], "-D", str(data), "-l",
                              str(Path(directory) / "postgres.log"), "-o",
                              f"-h 127.0.0.1 -p {port} -c unix_socket_directories='' -c shared_buffers=16MB -c max_connections=12",
                              "-w", "start"])
                identity = (data / "postmaster.pid").read_text().splitlines()
                self.assertGreater(int(identity[0]), 0)
                self.assertEqual(int(identity[3]), port)
                wal_sizes = [p.stat().st_size for p in (data / "pg_wal").iterdir() if p.is_file()]
                self.assertGreater(max(wal_sizes), 1_000_000)
                print(json.dumps({"postgresPid": int(identity[0]), "port": port,
                                  "maxNativeWalBytes": max(wal_sizes)}), flush=True)
                self.environment["LTM_OPPOSITE_TEST_POSTGRES_URL"] = f"postgresql://ltm_test@127.0.0.1:{port}/postgres"
                self.execute([self.binaries["pnpm"], "--filter", "@ltm/api...", "run", "build"])
                self.node_tests([
                    "packages/core/dist/opposite-quality.test.js", "packages/core/dist/quality-traffic.test.js",
                    "packages/capabilities/dist/opposite-self.test.js", "packages/capabilities/dist/wardrobe-quality.test.js",
                    "services/api/test/opposite-*.test.mjs", "services/api/test/wardrobe*.test.mjs",
                    "services/api/test/photo-purchases*.test.mjs", "services/api/test/photo-score-wardrobe-contract.test.mjs",
                    "apps/wechat-mini/tools/opposite-*.test.mjs", "apps/wechat-mini/tools/wardrobe-page.test.mjs",
                    "apps/wechat-mini/tools/photo-purchases.test.mjs",
                ])
            except BaseException:
                log = Path(directory) / "postgres.log"
                if log.exists():
                    print("OWNED_POSTGRES_LOG\n" + log.read_text(), flush=True)
                raise
            finally:
                if (data / "postmaster.pid").exists():
                    self.execute([self.binaries["pg_ctl"], "-D", str(data), "-m", "fast", "-w", "stop"])

    def test_complete_wechat_regression_and_source_gates(self):
        self.execute([self.binaries["pnpm"], "--filter", "@ltm/wechat-mini-core", "run", "build"])
        self.node_tests(["apps/wechat-mini/tools/*.test.mjs"])
        self.execute([self.binaries["node"], "tools/verify-source.mjs"])
        self.execute([self.binaries["node"], "tools/secret-scan.mjs"])
