"""E3 Real Middleware Verification Tests (PostgreSQL 17 + S3 HTTP + Outbox Queue + FORCE RLS)."""

from __future__ import annotations

import os
import socket
import unittest
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

from services.timecapsule.e3_postgres_s3_runtime import (
    E3MiddlewareVerificationSuite,
    Postgres17ClusterManager,
    S3CompatibleHttpServer,
    find_postgres_bin_dir,
)


class TestE3PostgresS3Outbox(unittest.TestCase):
    def test_foreground_postgres_is_reaped_when_the_subject_fails(self) -> None:
        with TemporaryDirectory() as directory:
            cluster = Postgres17ClusterManager(Path(directory) / ("trusted-runner-" * 10) / "pg")
            with self.assertRaisesRegex(RuntimeError, "subject failed"):
                with cluster.foreground():
                    pid = cluster.postmaster_pid
                    self.assertGreater(pid, 0)
                    self.assertEqual(os.getpgid(pid), os.getpgrp())
                    with cluster.connect() as connection:
                        self.assertEqual(connection.execute("SELECT current_database() AS db"), [{"db": cluster.database}])
                    raise RuntimeError("subject failed")
            self.assertFalse((cluster.data_dir / "postmaster.pid").exists())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_foreground_postgres_refuses_an_occupied_loopback_port(self) -> None:
        with TemporaryDirectory() as directory, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            cluster = Postgres17ClusterManager(Path(directory))
            cluster.port = listener.getsockname()[1]
            with self.assertRaisesRegex(RuntimeError, "exited before readiness"):
                with cluster.foreground():
                    self.fail("unowned listener cannot satisfy PostgreSQL readiness")
            self.assertFalse((cluster.data_dir / "postmaster.pid").exists())
            listener.settimeout(2)
            with socket.create_connection(("127.0.0.1", cluster.port), timeout=2) as client:
                with listener.accept()[0] as connection:
                    client.sendall(b"owned-listener")
                    connection.settimeout(2)
                    self.assertEqual(connection.makefile("rb").read(len(b"owned-listener")), b"owned-listener")

    def test_postgres_starts_and_restarts_in_a_long_runner_directory(self) -> None:
        with TemporaryDirectory() as directory:
            cluster = Postgres17ClusterManager(Path(directory) / ("trusted-runner-" * 10) / "pg")
            try:
                try:
                    cluster.init_and_start()
                except CalledProcessError as error:
                    postgres_log = cluster.log_file.read_text() if cluster.log_file.is_file() else ""
                    self.fail(f"PostgreSQL startup exited {error.returncode}: {error.stderr}\n{postgres_log}")

                initial_pid = cluster.postmaster_pid
                self.assertGreater(initial_pid, 0)
                with cluster.connect() as connection:
                    connection.execute("CREATE TABLE durability_probe (value integer PRIMARY KEY)")
                    connection.execute("INSERT INTO durability_probe VALUES (73)")

                restarted_pid = cluster.restart()
                self.assertGreater(restarted_pid, 0)
                self.assertNotEqual(initial_pid, restarted_pid)
                with cluster.connect() as connection:
                    self.assertEqual(connection.execute("SELECT value FROM durability_probe"), [{"value": "73"}])
            finally:
                cluster.stop()

    def test_object_status_methods_close_missing_object_responses(self) -> None:
        errors = []

        def observe_http_error(request, **options):
            try:
                return urlopen(request, **options)
            except HTTPError as error:
                errors.append(error)
                raise

        with TemporaryDirectory() as directory:
            server = S3CompatibleHttpServer(Path(directory))
            server.start()
            try:
                key = "test-image.png"
                url = server.generate_presigned_url("PUT", "test", key)
                self.assertEqual(server.put_object(url, b"test image")["status"], 200)
                self.assertEqual(server.head_object("test", key), 200)
                self.assertEqual(server.delete_object("test", key), 204)

                with patch(
                    "services.timecapsule.e3_postgres_s3_runtime.urllib.request.urlopen",
                    side_effect=observe_http_error,
                ):
                    self.assertEqual(server.head_object("test", key), 404)
                    self.assertEqual(server.delete_object("test", key), 404)

                self.assertEqual(len(errors), 2)
                self.assertTrue(all(error.fp.closed for error in errors))
            finally:
                for error in errors:
                    error.close()
                server.stop()

    def test_e3_real_postgresql_17_force_rls_s3_and_outbox_restart_recovery(self) -> None:
        pg_bin = find_postgres_bin_dir()
        self.assertIsNotNone(pg_bin, "Expected PostgreSQL 17 initdb/pg_ctl binaries on host")

        suite = E3MiddlewareVerificationSuite()
        report = suite.run_verification()

        self.assertEqual(report["status"], "PASS")
        self.assertTrue(str(report["postgres_version"]).startswith("17"))
        self.assertGreater(report["initial_postmaster_pid"], 0)
        self.assertGreater(report["restarted_postmaster_pid"], 0)
        self.assertNotEqual(report["initial_postmaster_pid"], report["restarted_postmaster_pid"])
        self.assertEqual(len(report["backend_pids"]), 2)
        self.assertTrue(report["force_rls_verified"])
        self.assertTrue(report["concurrent_idempotency_20x_verified"])
        self.assertTrue(report["outbox_skip_locked_verified"])
        self.assertEqual(len(report["purged_orphan_keys"]), 1)
        self.assertEqual(report["s3_head_after_deletion"], 404)
        self.assertEqual(len(report["deletion_post_image_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
