"""
Executable verification tests for Slice 4 (P05 & P06):
- A02: Submitting the same Idempotency-Key 100 times produces exactly 1 logical GenerationJob;
       reusing the same Idempotency-Key with a different payload raises 409 IDEMPOTENCY_KEY_CONFLICT.
- A03: AI provider 429 rate-limit backoff, 503 circuit-breaker failover to fallback provider
       without changing user-confirmed price, and network disconnect recovery via idempotent poll.
- A04: PostgreSQL/SQLite commit succeeds while outbox delivery fails -> OutboxScanner delivers
       and processes the job exactly once.
- A07: Revoking consent before job reaches READY aborts publication and transitions job to CANCELLED.
- A13: Global budget cap reached -> blocks new jobs before charging.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import patch

from services.timecapsule.ai_orchestrator import AIProviderRouter, GenerationJobService
from services.timecapsule.catalog_service import CatalogService
from services.timecapsule.db_and_identity import (
    IdentityConsentService,
    SpecContractValidator,
    TimeCapsuleDatabase,
    TimeCapsuleError,
    sha256_hex,
)
from services.timecapsule.deterministic_renderer import DeterministicRenderer
from services.timecapsule.media_vault import MediaVaultService
from services.timecapsule.tests.test_p02_p03_catalog_media import build_test_png


class TestP05AndP06AIAndJobs(unittest.TestCase):
    def setUp(self) -> None:
        self.db = TimeCapsuleDatabase(":memory:")
        self.validator = SpecContractValidator()
        self.identity = IdentityConsentService(self.db, self.validator)
        self.catalog = CatalogService(self.db, self.validator)
        self.vault = MediaVaultService(self.db, self.identity)
        self.renderer = DeterministicRenderer(self.validator)
        self.router = AIProviderRouter(self.db, daily_user_job_limit=10, daily_global_budget_fen=500)
        self.jobs = GenerationJobService(
            self.db,
            self.identity,
            self.catalog,
            self.vault,
            self.renderer,
            self.router,
            self.validator,
        )

        self.user = self.identity.login_or_refresh_session(wechat_code="wx_job_tester_01")
        self.consent = self.identity.record_consent(
            actor_user_id=self.user.user_id,
            subject_id="self_01",
            purpose="portrait_generation",
            policy_revision="2026.11-v1",
            evidence_ref="ev_portrait_job_01",
        )
        png_bytes = build_test_png(32, 32)
        intent = self.vault.create_upload_intent(
            actor_user_id=self.user.user_id,
            declared_media_type="image/png",
            declared_size_bytes=len(png_bytes),
            declared_sha256=sha256_hex(png_bytes),
        )
        self.asset = self.vault.upload_and_sanitize(
            actor_user_id=self.user.user_id,
            asset_id=intent["asset_id"],
            raw_bytes=png_bytes,
        )

    def tearDown(self) -> None:
        self.db.close()

    def _base_render_request(self, idem: str = "idem_key_00001") -> dict:
        return {
            "template_id": "life_0_100",
            "template_version": "1.0.0",
            "style_id": "minimal",
            "fields": {"title": "我的0-100岁时光", "display_name": "小忆"},
            "asset_ids": [self.asset["asset_id"]],
            "export_size": "3:4",
            "idempotency_key": idem,
        }

    def test_a02_100x_duplicate_idempotency_key_creates_single_logical_job(self) -> None:
        first_job, dedup0 = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key="idem_100x_repeat_key",
            consent_id=self.consent["id"],
            render_request=self._base_render_request("idem_100x_repeat_key"),
        )
        self.assertFalse(dedup0)

        for _ in range(99):
            repeated_job, dedup = self.jobs.create_job(
                actor_user_id=self.user.user_id,
                idempotency_key="idem_100x_repeat_key",
                consent_id=self.consent["id"],
                render_request=self._base_render_request("idem_100x_repeat_key"),
            )
            self.assertTrue(dedup)
            self.assertEqual(repeated_job["id"], first_job["id"])

        cnt = self.db.query_one("SELECT COUNT(*) AS c FROM generation_job WHERE user_id = ?", (self.user.user_id,))
        self.assertEqual(int(cnt["c"]), 1)

        # Reusing same idempotency_key with mutated payload raises 409
        mutated = self._base_render_request("idem_100x_repeat_key")
        mutated["style_id"] = "retro"
        with self.assertRaises(TimeCapsuleError) as ctx:
            self.jobs.create_job(
                actor_user_id=self.user.user_id,
                idempotency_key="idem_100x_repeat_key",
                consent_id=self.consent["id"],
                render_request=mutated,
            )
        self.assertEqual(ctx.exception.status_code, 409)

    def test_a03_provider_429_503_failover_and_disconnect_reconciliation(self) -> None:
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key="idem_fault_job_01",
            consent_id=self.consent["id"],
            render_request=self._base_render_request("idem_fault_job_01"),
        )

        # 1. Inject 429 on primary -> retryable error, job remains in RUNNING for retry
        self.router.inject_fault("seedream_cn_primary", "429")
        with self.assertRaises(TimeCapsuleError) as ctx_429:
            self.jobs.process_job_step(job["id"])
        self.assertEqual(ctx_429.exception.code, "PROVIDER_RATE_LIMITED_429")

        # 2. Inject 503 on primary -> circuit opens & fails over to wanxiang_cn_fallback without changing user price
        self.router.inject_fault("seedream_cn_primary", "503")
        completed = self.jobs.process_job_step(job["id"])
        self.assertEqual(completed["status"], "READY")

        exec_row = self.router.poll(f"pjk_{job['id']}")
        self.assertEqual(exec_row["provider_id"], "wanxiang_cn_fallback")
        # User quoted_cost_fen (35 fen) is preserved even though fallback unit cost is 42 fen
        self.assertEqual(exec_row["quoted_cost_fen"], 35)
        self.assertEqual(exec_row["actual_cost_fen"], 42)

        # 3. Disconnect after provider success -> next retry recovers persisted execution without double execution
        self.router.inject_fault("seedream_cn_primary", "disconnect_after_success")
        job2, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key="idem_fault_job_02",
            consent_id=self.consent["id"],
            render_request=self._base_render_request("idem_fault_job_02"),
        )
        with self.assertRaises(TimeCapsuleError) as ctx_disc:
            self.jobs.process_job_step(job2["id"])
        self.assertEqual(ctx_disc.exception.code, "PROVIDER_NETWORK_DISCONNECT")

        recovered = self.jobs.process_job_step(job2["id"])
        self.assertEqual(recovered["status"], "READY")

    def test_a04_outbox_scanner_and_a07_consent_revocation_and_a13_budget_cap(self) -> None:
        # A04: Committing a new job leaves its outbox event pending for the worker
        job_outbox, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key="idem_outbox_01",
            consent_id=self.consent["id"],
            render_request=self._base_render_request("idem_outbox_01"),
        )
        self.assertEqual(job_outbox["status"], "QUEUED")
        scan_report = self.jobs.run_outbox_scanner()
        self.assertIn(job_outbox["id"], scan_report["processed_job_ids"])
        self.assertEqual(self.jobs.get_job(actor_user_id=self.user.user_id, job_id=job_outbox["id"])["status"], "READY")

        # Second outbox scan is a no-op (at-least-once delivery, idempotent consumption)
        scan_report_2 = self.jobs.run_outbox_scanner()
        self.assertEqual(scan_report_2["processed_job_ids"], [])

        # A13: Set global budget cap below current spend + next quote -> blocks before charge
        self.router.daily_global_budget_fen = 40  # Already spent 35 fen above, next quote is 35 fen -> 70 > 40
        with self.assertRaises(TimeCapsuleError) as ctx_budget:
            self.jobs.create_job(
                actor_user_id=self.user.user_id,
                idempotency_key="idem_over_budget_01",
                consent_id=self.consent["id"],
                render_request=self._base_render_request("idem_over_budget_01"),
            )
        self.assertEqual(ctx_budget.exception.code, "GLOBAL_BUDGET_CAP_EXCEEDED")

        # Raise budget cap and verify A07: revoking consent before worker runs cancels job
        self.router.daily_global_budget_fen = 5000
        job_a07, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key="idem_a07_revoke",
            consent_id=self.consent["id"],
            render_request=self._base_render_request("idem_a07_revoke"),
        )
        self.identity.revoke_consent(actor_user_id=self.user.user_id, consent_id=self.consent["id"])
        after_revoke = self.jobs.process_job_step(job_a07["id"])
        self.assertEqual(after_revoke["status"], "CANCELLED")
        self.assertEqual(after_revoke["error_code"], "CONSENT_REVOKED_ABORT")

    def test_generation_scanner_leaves_privacy_events_pending(self) -> None:
        other_user = self.identity.login_or_refresh_session(wechat_code="wx_other_outbox_owner")
        deletion = self.identity.request_deletion(actor_user_id=other_user.user_id)
        self.assertEqual(deletion["state"], "COMPLETED")
        key = "idem_outbox_owner_filter"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=key,
            consent_id=self.consent["id"], render_request=self._base_render_request(key),
        )

        report = self.jobs.run_outbox_scanner()
        self.assertEqual(report["processed_job_ids"], [job["id"]])
        self.assertEqual(report["dispatched_count"], 1)
        pending = self.db.query_all(
            "SELECT event_type FROM transactional_outbox WHERE dispatched_at IS NULL",
        )
        self.assertEqual([row["event_type"] for row in pending], ["PRIVACY_DELETION_COMPLETED"])
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)

    def test_outbox_recovers_disconnect_without_blocking_the_next_job(self) -> None:
        queued_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        recovering, following = [
            self.jobs.create_job(
                actor_user_id=self.user.user_id,
                idempotency_key=key,
                consent_id=self.consent["id"],
                render_request=self._base_render_request(key),
                now=queued_at + timedelta(seconds=index),
            )[0]
            for index, key in enumerate(("idem_outbox_disconnect", "idem_outbox_following"))
        ]
        self.router.inject_fault("seedream_cn_primary", "disconnect_after_success")

        first_scan = self.jobs.run_outbox_scanner()
        self.assertEqual(first_scan["processed_job_ids"], [following["id"]])
        self.assertEqual(self.jobs.get_job(actor_user_id=self.user.user_id, job_id=following["id"])["status"], "READY")
        pending = self.db.query_one("SELECT dispatched_at FROM transactional_outbox WHERE aggregate_id = ?", (recovering["id"],))
        self.assertIsNone(pending["dispatched_at"])
        execution_key = f"pjk_{recovering['id']}"
        execution = self.router.poll(execution_key)
        self.assertEqual(execution["status"], "SUCCEEDED")

        second_scan = self.jobs.run_outbox_scanner()
        self.assertEqual(second_scan["processed_job_ids"], [recovering["id"]])
        self.assertEqual(self.jobs.get_job(actor_user_id=self.user.user_id, job_id=recovering["id"])["status"], "READY")
        self.assertEqual(self.router.poll(execution_key), execution)
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)

    def test_outbox_dispatches_failed_job_after_retry_budget_is_exhausted(self) -> None:
        key = "idem_outbox_rate_limit"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        self.router.inject_fault("seedream_cn_primary", "429")

        for _ in range(self.router.max_attempts_per_job - 1):
            self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)
        final_scan = self.jobs.run_outbox_scanner()
        self.assertEqual(final_scan["processed_job_ids"], [job["id"]])
        self.assertEqual(final_scan["dispatched_count"], 1)
        state = self.jobs.get_job(actor_user_id=self.user.user_id, job_id=job["id"])
        self.assertEqual(state["status"], "FAILED")
        self.assertEqual(state["error_code"], "PROVIDER_RATE_LIMITED_429")
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)

    def test_outbox_resumes_render_after_atomic_publication_rollback(self) -> None:
        key = "idem_outbox_render_resume"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        with self.db.transaction() as conn:
            conn.execute("""
                CREATE TRIGGER simulate_work_write_failure BEFORE INSERT ON work
                BEGIN
                    SELECT RAISE(ABORT, 'work write interrupted');
                END
            """)

        with self.assertRaisesRegex(sqlite3.IntegrityError, "work write interrupted"):
            self.jobs.run_outbox_scanner()
        pending = self.db.query_one("SELECT dispatched_at FROM transactional_outbox WHERE aggregate_id = ?", (job["id"],))
        self.assertIsNone(pending["dispatched_at"])
        before = self.db.query_one("SELECT state, attempt_count, result_asset_id FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(tuple(before), ("RENDERING", 1, None))
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM media_asset")[0], 1)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM storage_object")[0], 1)
        with self.db.transaction() as conn:
            conn.execute("DROP TRIGGER simulate_work_write_failure")

        self.assertEqual(self.jobs.run_outbox_scanner()["processed_job_ids"], [job["id"]])
        after = self.db.query_one("SELECT state, attempt_count, result_asset_id FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(tuple(after)[:2], ("READY", 1))
        work = self.db.query_one("SELECT manifest_json FROM work WHERE job_id = ?", (job["id"],))
        self.assertEqual(json.loads(work["manifest_json"])["preview_asset_id"], after["result_asset_id"])
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM media_asset")[0], 2)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM storage_object")[0], 2)
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)

    def test_outbox_keeps_render_pending_when_work_insert_writes_no_row(self) -> None:
        key = "idem_outbox_no_work_row"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        with self.db.transaction() as conn:
            conn.execute(
                "CREATE TRIGGER simulate_no_work_row BEFORE INSERT ON work BEGIN SELECT RAISE(IGNORE); END"
            )

        with self.assertRaises(TimeCapsuleError) as caught:
            self.jobs.run_outbox_scanner()
        self.assertEqual(caught.exception.code, "WORK_PUBLICATION_FAILED")
        job_query = "SELECT state, attempt_count, result_asset_id FROM generation_job WHERE id = ?"
        self.assertEqual(tuple(self.db.query_one(job_query, (job["id"],))), ("RENDERING", 1, None))
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM storage_object")[0], 1)
        pending = self.db.query_one("SELECT dispatched_at FROM transactional_outbox WHERE aggregate_id = ?", (job["id"],))
        self.assertIsNone(pending["dispatched_at"])

        with self.db.transaction() as conn:
            conn.execute("DROP TRIGGER simulate_no_work_row")
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 1)
        state, attempts, preview_id = self.db.query_one(job_query, (job["id"],))
        self.assertEqual((state, attempts), ("READY", 1))
        work = self.db.query_one("SELECT manifest_json FROM work WHERE job_id = ?", (job["id"],))
        self.assertEqual(json.loads(work["manifest_json"])["preview_asset_id"], preview_id)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM storage_object")[0], 2)

    def test_outbox_reconciles_success_if_the_last_allowed_attempt_disconnects(self) -> None:
        key = "idem_outbox_final_disconnect"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        self.router.inject_fault("seedream_cn_primary", "429")
        for _ in range(self.router.max_attempts_per_job - 1):
            self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)
        self.router.inject_fault("seedream_cn_primary", "disconnect_after_success")

        scan = self.jobs.run_outbox_scanner()
        self.assertEqual(scan["processed_job_ids"], [job["id"]])
        self.assertEqual(scan["dispatched_count"], 1)
        row = self.db.query_one("SELECT state, attempt_count, actual_cost_fen FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(tuple(row), ("READY", self.router.max_attempts_per_job, 35))
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)

    def test_generation_quota_and_budget_reset_at_utc_midnight(self) -> None:
        self.router.daily_user_job_limit = 1
        self.router.daily_global_budget_fen = 35
        first_day = datetime(2026, 1, 1, 23, 59, 59, tzinfo=timezone.utc)
        midnight = first_day + timedelta(seconds=1)

        def queue(key: str, when: datetime) -> dict:
            job, _ = self.jobs.create_job(
                actor_user_id=self.user.user_id,
                idempotency_key=key,
                consent_id=self.consent["id"],
                render_request=self._base_render_request(key),
                now=when,
            )
            return job

        queue("idem_quota_first_day", first_day)
        self.jobs.run_outbox_scanner(now=first_day)
        with self.assertRaises(TimeCapsuleError) as quota:
            queue("idem_daily_quota_block", first_day)
        self.assertEqual(quota.exception.code, "USER_DAILY_QUOTA_EXCEEDED")
        self.assertEqual(queue("idem_quota_next_day", midnight)["status"], "QUEUED")
        self.jobs.run_outbox_scanner(now=midnight)

        self.router.daily_user_job_limit = 10
        with self.assertRaises(TimeCapsuleError) as budget:
            queue("idem_daily_budget_block", midnight)
        self.assertEqual(budget.exception.code, "GLOBAL_BUDGET_CAP_EXCEEDED")

    def test_cancelled_job_keeps_cost_from_disconnected_provider_receipt(self) -> None:
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.router.daily_global_budget_fen = 35
        key = "idem_budget_disconnect_cancel"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=key, consent_id=self.consent["id"],
            render_request=self._base_render_request(key), now=now,
        )
        self.router.inject_fault("seedream_cn_primary", "disconnect_after_success")
        with self.assertRaises(TimeCapsuleError) as failure:
            self.jobs.process_job_step(job["id"], now=now)
        self.assertEqual(failure.exception.code, "PROVIDER_NETWORK_DISCONNECT")
        self.jobs.request_cancel(actor_user_id=self.user.user_id, job_id=job["id"], now=now)
        job_row = self.db.query_one("SELECT state, actual_cost_fen FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(tuple(job_row), ("CANCELLED", 0))
        self.assertEqual(self.router.poll(f"pjk_{job['id']}")["actual_cost_fen"], 35)

        blocked_key = "idem_budget_after_cancelling"
        with self.assertRaises(TimeCapsuleError) as budget:
            self.jobs.create_job(
                actor_user_id=self.user.user_id, idempotency_key=blocked_key, consent_id=self.consent["id"],
                render_request=self._base_render_request(blocked_key), now=now,
            )
        self.assertEqual(budget.exception.code, "GLOBAL_BUDGET_CAP_EXCEEDED")
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM generation_job")[0], 1)

        self.router.daily_global_budget_fen = 70
        ready, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=blocked_key, consent_id=self.consent["id"],
            render_request=self._base_render_request(blocked_key), now=now,
        )
        finished = self.jobs.process_job_step(ready["id"], now=now)
        self.assertEqual(finished["status"], "READY")
        self.router.check_quota_and_budget(user_id=self.user.user_id, required_cost_fen=0, now=now)
        with self.assertRaises(TimeCapsuleError) as full:
            self.router.check_quota_and_budget(user_id=self.user.user_id, required_cost_fen=1, now=now)
        self.assertEqual(full.exception.code, "GLOBAL_BUDGET_CAP_EXCEEDED")

    def _queue_in_parallel(self, keys: tuple[str, str]) -> list[Future[tuple[dict, bool]]]:
        arrived = Barrier(2)
        validate = self.catalog.validate_render_request

        def validate_together(payload: dict) -> dict:
            result = validate(payload)
            arrived.wait(timeout=5)
            return result

        def queue(key: str) -> tuple[dict, bool]:
            return self.jobs.create_job(
                actor_user_id=self.user.user_id,
                idempotency_key=key,
                consent_id=self.consent["id"],
                render_request=self._base_render_request(key),
            )

        with patch.object(self.catalog, "validate_render_request", side_effect=validate_together):
            with ThreadPoolExecutor(max_workers=2) as workers:
                return [workers.submit(queue, key) for key in keys]

    def test_parallel_requests_share_one_job_and_one_quota_slot(self) -> None:
        self.router.daily_user_job_limit = 1
        key = "idem_parallel_generation"
        results = [submission.result() for submission in self._queue_in_parallel((key, key))]
        self.assertCountEqual([deduplicated for _, deduplicated in results], [False, True])
        self.assertEqual(results[0][0]["id"], results[1][0]["id"])
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM generation_job")[0], 1)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM transactional_outbox")[0], 1)

    def test_parallel_distinct_requests_cannot_both_take_the_final_quota_slot(self) -> None:
        self.router.daily_user_job_limit = 1
        submissions = self._queue_in_parallel(("idem_parallel_one", "idem_parallel_two"))
        errors = [error for submission in submissions if (error := submission.exception()) is not None]
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], TimeCapsuleError)
        self.assertEqual(errors[0].code, "USER_DAILY_QUOTA_EXCEEDED")
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM generation_job")[0], 1)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM transactional_outbox")[0], 1)

    def test_parallel_jobs_reserve_budget_and_unused_cancellation_releases_it(self) -> None:
        self.router.daily_global_budget_fen = 35
        keys = ("idem_parallel_budget_one", "idem_parallel_budget_two")
        submissions = self._queue_in_parallel(keys)
        failures = [future.exception() for future in submissions if future.exception() is not None]
        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], TimeCapsuleError)
        self.assertEqual(failures[0].code, "GLOBAL_BUDGET_CAP_EXCEEDED")
        accepted = next(future.result()[0] for future in submissions if future.exception() is None)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM generation_job")[0], 1)
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM ai_provider_execution")[0], 0)
        self.jobs.request_cancel(actor_user_id=self.user.user_id, job_id=accepted["id"])
        blocked_key = next(key for key, future in zip(keys, submissions) if future.exception() is not None)
        replacement, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=blocked_key, consent_id=self.consent["id"],
            render_request=self._base_render_request(blocked_key),
        )
        self.assertEqual(replacement["status"], "QUEUED")

    def test_fallback_cannot_exceed_remaining_global_budget(self) -> None:
        self.router.daily_global_budget_fen = 35
        key = "idem_fallback_over_budget"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=key, consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        self.router.inject_fault("seedream_cn_primary", "503")
        with self.assertRaises(TimeCapsuleError) as blocked:
            self.jobs.process_job_step(job["id"])
        self.assertEqual(blocked.exception.code, "GLOBAL_BUDGET_CAP_EXCEEDED")
        self.assertIsNone(self.router.poll(f"pjk_{job['id']}"))
        state = self.jobs.get_job(actor_user_id=self.user.user_id, job_id=job["id"])
        self.assertEqual(state["status"], "FAILED")

        self.router.daily_global_budget_fen = 42
        next_key = "idem_fallback_budget_available"
        following, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=next_key, consent_id=self.consent["id"],
            render_request=self._base_render_request(next_key),
        )
        self.assertEqual(self.jobs.process_job_step(following["id"])["status"], "READY")
        receipt = self.router.poll(f"pjk_{following['id']}")
        self.assertEqual((receipt["provider_id"], receipt["quoted_cost_fen"], receipt["actual_cost_fen"]),
                         ("wanxiang_cn_fallback", 35, 42))

    def test_parallel_workers_resume_a_single_provider_attempt(self) -> None:
        key = "idem_parallel_worker_resume"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        self.router.inject_fault("seedream_cn_primary", "429")
        with self.assertRaises(TimeCapsuleError) as limited:
            self.jobs.process_job_step(job["id"])
        self.assertEqual(limited.exception.code, "PROVIDER_RATE_LIMITED_429")
        self.router.inject_fault("seedream_cn_primary", None)

        both_workers = Barrier(2)
        get_revision = self.catalog.get_template_revision

        def load_shared_revision(*args, **kwargs):
            template = get_revision(*args, **kwargs)
            both_workers.wait(timeout=5)
            return template

        with patch.object(self.catalog, "get_template_revision", side_effect=load_shared_revision):
            with ThreadPoolExecutor(max_workers=2) as workers:
                results = list(workers.map(self.jobs.process_job_step, (job["id"], job["id"])))
        self.assertEqual([result["status"] for result in results], ["READY", "READY"])
        row = self.db.query_one("SELECT attempt_count, result_asset_id FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(row["attempt_count"], 2)
        self.assertTrue(row["result_asset_id"])
        for table in ("work", "ai_provider_execution"):
            self.assertEqual(self.db.query_one(f"SELECT COUNT(*) FROM {table}")[0], 1)

    def test_repeated_cancel_returns_original_cancelled_job(self) -> None:
        key = "idem_repeat_cancel"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=key, consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        cancelled = self.jobs.request_cancel(actor_user_id=self.user.user_id, job_id=job["id"])
        before = self.db.query_one("SELECT version, updated_at FROM generation_job WHERE id = ?", (job["id"],))
        replay = self.jobs.request_cancel(actor_user_id=self.user.user_id, job_id=job["id"])
        after = self.db.query_one("SELECT version, updated_at FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(cancelled["status"], "CANCELLED")
        self.assertEqual(replay, cancelled)
        self.assertEqual(tuple(after), tuple(before))
        self.assertIsNone(self.router.poll(f"pjk_{job['id']}"))
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 1)

    def test_outbox_finishes_a_saved_cancellation_without_resubmitting(self) -> None:
        key = "idem_saved_cancel"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=key, consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        self.router.inject_fault("seedream_cn_primary", "disconnect_after_success")
        with self.assertRaises(TimeCapsuleError) as disconnected:
            self.jobs.process_job_step(job["id"])
        self.assertEqual(disconnected.exception.code, "PROVIDER_NETWORK_DISCONNECT")
        provider_key = f"pjk_{job['id']}"
        self.assertEqual(self.router.poll(provider_key)["status"], "SUCCEEDED")
        with self.db.transaction() as conn:
            conn.execute("UPDATE generation_job SET state = 'CANCEL_REQUESTED' WHERE id = ?", (job["id"],))

        report = self.jobs.run_outbox_scanner()
        self.assertEqual(report["processed_job_ids"], [job["id"]])
        self.assertEqual(report["dispatched_count"], 1)
        row = self.db.query_one("SELECT state, attempt_count FROM generation_job WHERE id = ?", (job["id"],))
        self.assertEqual(tuple(row), ("CANCELLED", 1))
        self.assertEqual(self.router.poll(provider_key)["status"], "CANCELLED")
        self.assertEqual(self.db.query_one("SELECT COUNT(*) FROM work")[0], 0)
        self.assertEqual(self.jobs.run_outbox_scanner()["dispatched_count"], 0)

    def test_pending_job_with_a_revoked_consent_does_not_submit_to_the_provider(self) -> None:
        key = "idem_worker_revoked_consent"
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
        )
        # Simulate a persisted consent update before its job cleanup has run.
        with self.db.transaction() as conn:
            conn.execute("UPDATE consent_record SET status = 'REVOKED' WHERE id = ?", (self.consent["id"],))

        cancelled = self.jobs.process_job_step(job["id"])
        self.assertEqual(cancelled["status"], "CANCELLED")
        self.assertEqual(cancelled["error_code"], "CONSENT_REVOKED_ABORT")
        self.assertIsNone(self.router.poll(f"pjk_{job['id']}"))

    def test_rendering_without_a_provider_receipt_does_not_start_a_new_attempt(self) -> None:
        key = "idem_worker_render_receipt"
        queued_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        job, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id,
            idempotency_key=key,
            consent_id=self.consent["id"],
            render_request=self._base_render_request(key),
            now=queued_at,
        )
        following_key = "idem_after_missing_receipt"
        following, _ = self.jobs.create_job(
            actor_user_id=self.user.user_id, idempotency_key=following_key,
            consent_id=self.consent["id"], render_request=self._base_render_request(following_key),
            now=queued_at + timedelta(seconds=1),
        )
        # A restored interrupted job may have a missing provider receipt.
        with self.db.transaction() as conn:
            conn.execute("UPDATE generation_job SET state = 'RENDERING' WHERE id = ?", (job["id"],))

        with self.assertRaises(TimeCapsuleError) as missing:
            self.jobs.run_outbox_scanner()
        self.assertEqual(missing.exception.code, "RENDER_PROVIDER_RESULT_MISSING")
        self.assertIsNone(self.router.poll(f"pjk_{job['id']}"))
        pending = self.db.query_one("SELECT dispatched_at FROM transactional_outbox WHERE aggregate_id = ?", (job["id"],))
        self.assertIsNone(pending["dispatched_at"])
        following_state = self.jobs.get_job(actor_user_id=self.user.user_id, job_id=following["id"])
        self.assertEqual(following_state["status"], "READY")
        dispatched = self.db.query_one(
            "SELECT dispatched_at FROM transactional_outbox WHERE aggregate_id = ?", (following["id"],),
        )
        self.assertIsNotNone(dispatched["dispatched_at"])

    def test_outbox_reports_all_independent_failures_and_keeps_events_pending(self) -> None:
        queued_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        restored, write_failure, healthy = [
            self.jobs.create_job(
                actor_user_id=self.user.user_id, idempotency_key=key, consent_id=self.consent["id"],
                render_request=self._base_render_request(key), now=queued_at + timedelta(seconds=index),
            )[0]
            for index, key in enumerate(("idem_outbox_old_state", "idem_outbox_sql_failure", "idem_outbox_healthy"))
        ]
        with self.db.transaction() as conn:
            conn.execute("UPDATE generation_job SET state = 'MODERATION' WHERE id = ?", (restored["id"],))
            conn.execute("""
                CREATE TRIGGER fail_one_outbox_job BEFORE INSERT ON work
                WHEN NEW.job_id = (SELECT id FROM generation_job WHERE idempotency_key = 'idem_outbox_sql_failure')
                BEGIN SELECT RAISE(ABORT, 'fixture outbox publication failed'); END
            """)

        with self.assertRaises(ExceptionGroup) as failures:
            self.jobs.run_outbox_scanner()
        unresolved, failed_write = failures.exception.exceptions
        self.assertIsInstance(unresolved, TimeCapsuleError)
        self.assertEqual(unresolved.code, "OUTBOX_JOB_UNRECONCILED")
        self.assertEqual(unresolved.details["job_id"], restored["id"])
        self.assertIsInstance(failed_write, sqlite3.IntegrityError)
        self.assertEqual(self.jobs.get_job(actor_user_id=self.user.user_id, job_id=healthy["id"])["status"], "READY")
        pending = self.db.query_all("SELECT aggregate_id FROM transactional_outbox WHERE dispatched_at IS NULL")
        self.assertCountEqual([row["aggregate_id"] for row in pending], [restored["id"], write_failure["id"]])

    def test_provider_schema_failure_rolls_back_partially_created_tables(self) -> None:
        with closing(TimeCapsuleDatabase(":memory:")) as db:
            with db.transaction() as conn:
                conn.execute("CREATE TABLE ai_provider_health (provider_id TEXT PRIMARY KEY)")

            with self.assertRaises(sqlite3.OperationalError):
                AIProviderRouter(db)
            self.assertIsNone(db.query_one("SELECT name FROM sqlite_master WHERE name = 'ai_provider_execution'"))

    def test_provider_initialization_does_not_commit_outer_transaction(self) -> None:
        with closing(TimeCapsuleDatabase(":memory:")) as db:
            with self.assertRaisesRegex(RuntimeError, "interrupt initialization"):
                with db.transaction() as conn:
                    conn.execute("CREATE TABLE restart_fixture (id INTEGER PRIMARY KEY)")
                    AIProviderRouter(db)
                    raise RuntimeError("interrupt initialization")
            self.assertEqual(db.query_all(
                "SELECT name FROM sqlite_master WHERE name IN ('restart_fixture', 'ai_provider_execution', 'ai_provider_health')"
            ), [])


if __name__ == "__main__":
    unittest.main()
