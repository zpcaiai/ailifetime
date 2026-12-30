"""Run the repository regression against an invocation-owned loopback PostgreSQL."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory, gettempdir

from services.timecapsule.e3_postgres_s3_runtime import Postgres17ClusterManager


ROOT = Path(__file__).resolve().parents[2]
POSTGRES_OUTPUT_KEYS = {"LTM_TEST_POSTGRES_URL", "LTM_TEST_POSTGRES_ADMIN_URL"}


def run() -> int:
    if os.getloadavg()[0] > 64 or min(shutil.disk_usage(path).free for path in (ROOT, gettempdir())) < 512 * 1024**2:
        raise SystemExit("Host resource admission refused before repository PostgreSQL startup")

    with TemporaryDirectory(prefix="ltm-repository-pg-") as directory:
        cluster = Postgres17ClusterManager(Path(directory))
        cluster.superuser = "postgres"
        cluster.database = "ltm_photo_test"
        provisioned_env = Path(directory) / "provisioned.env"
        photo_url = f"postgresql://postgres@127.0.0.1:{cluster.port}/ltm_photo_test?sslmode=disable"
        identity_admin = f"postgresql://postgres@127.0.0.1:{cluster.port}/ltm_identity_test?sslmode=disable"
        identity_url = f"postgresql://ltm_identity_test_runtime@127.0.0.1:{cluster.port}/ltm_identity_test?sslmode=disable"
        environment = dict(
            os.environ,
            APP_ENV="test",
            npm_config_workspace_concurrency="1",
            LTM_PHOTO_TEST_POSTGRES_URL=photo_url,
            LTM_OPPOSITE_TEST_POSTGRES_URL=photo_url,
            LTM_IDENTITY_TEST_POSTGRES_ADMIN_URL=identity_admin,
            LTM_IDENTITY_TEST_POSTGRES_URL=identity_url,
        )
        with cluster.foreground():
            print(f"Disposable PostgreSQL postmaster PID {cluster.postmaster_pid}, process group {os.getpgrp()}", flush=True)
            with cluster.connect(database="postgres") as sql:
                sql.execute(
                    "CREATE ROLE ltm_identity_test_runtime LOGIN NOSUPERUSER NOBYPASSRLS "
                    "NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION"
                )
                sql.execute("CREATE DATABASE ltm_identity_test")

            subprocess.run(
                ["node", "tools/b15-postgres-test-setup.mjs"],
                cwd=ROOT, env=dict(environment, GITHUB_ENV=str(provisioned_env)), check=True,
            )
            bindings = dict(line.split("=", 1) for line in provisioned_env.read_text(encoding="utf-8").splitlines())
            if bindings.keys() != POSTGRES_OUTPUT_KEYS or bindings["LTM_TEST_POSTGRES_ADMIN_URL"] != photo_url:
                raise RuntimeError("CI database provisioning did not return the expected disposable bindings")
            environment.update(bindings)
            environment.pop("GITHUB_ENV", None)

            exit_code = 0
            for command in (
                ["pnpm", "run", "test"],
                ["node", "--test", "--test-concurrency=1", "tools/photo-service-migrate.test.mjs"],
            ):
                child = subprocess.Popen(command, cwd=ROOT, env=environment)
                print(f"Acceptance child PID {child.pid}: {' '.join(command)}", flush=True)
                code = child.wait()
                print(f"Acceptance child exit {code}: {' '.join(command)}", flush=True)
                if not exit_code and code:
                    exit_code = code if code > 0 else 128 - code
        print("Disposable PostgreSQL stopped and reaped", flush=True)
    return exit_code


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(run())
