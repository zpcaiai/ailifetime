"""
Executable verification tests for Slice 7 (P07, P12, P13, P14 & OpenAPI v1 HTTP Server):
- Real TCP/HTTP socket end-to-end journey across `/v1/sessions`, `/v1/templates`, `/v1/consents`,
  `/v1/uploads/intents`, `/v1/uploads/{assetId}`, `/v1/jobs`, `/v1/orders`, `/v1/payments/webhook`,
  `/v1/exports`, `/v1/albums`, `/v1/surface/{platform}/{page}`, `/v1/metrics/slo`, and `/v1/privacy/deletion-requests`.
- P07: All 6 WeChat Mini-Program launch pages (`home`, `catalog`, `editor`, `history`, `orders`, `settings`),
       accessibility large-font & colorblind contrast tokens, and frontend privilege-escalation rejection.
- P13: H5 adapter behavioral equivalence & platform-specific capability bindings.
- P14: Memorial bundle multi-frame album & captioned video asynchronous composition.
- P12: OpenTelemetry-compatible SLO metrics, unit economics, and PII redaction guard.
"""
from __future__ import annotations

import base64
import json
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from services.timecapsule.db_and_identity import TimeCapsuleDatabase, TimeCapsuleError, sha256_hex
from services.timecapsule.http_server import TimeCapsuleApplication, create_http_server
from services.timecapsule.tests.test_p02_p03_catalog_media import build_test_png


class TestTimeCapsuleStartupCleanup(unittest.TestCase):
    def test_startup_failure_closes_the_opened_sqlite_connection(self) -> None:
        connect = sqlite3.connect
        connections = []

        def observe_connection(*args, **kwargs):
            connection = connect(*args, **kwargs)
            connections.append(connection)
            self.addCleanup(connection.close)
            return connection

        with TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "incompatible.sqlite"
            with closing(connect(db)) as schema:
                schema.execute("CREATE TABLE media_asset (unrelated_column TEXT)")
            with patch.object(sqlite3, "connect", side_effect=observe_connection):
                with self.assertRaises(sqlite3.OperationalError):
                    TimeCapsuleDatabase(db)

            schemas = root / "contracts" / "schemas"
            schemas.mkdir(parents=True)
            (schemas / "invalid.schema.json").write_text("{", encoding="utf-8")
            with patch.object(sqlite3, "connect", side_effect=observe_connection):
                with self.assertRaises(json.JSONDecodeError):
                    TimeCapsuleApplication(db_path=root / "valid.sqlite", spec_root=root)

            self.assertEqual(len(connections), 2)
            for connection in connections:
                with self.subTest(connection=connection), self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")


class TestP07P12P13P14HttpE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TimeCapsuleApplication(":memory:")
        self.server = create_http_server(self.app, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.close()

    def _http(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        token: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        req_headers = {"Content-Type": "application/json"}
        if token:
            req_headers["Authorization"] = f"Bearer {token}"
        if headers:
            req_headers.update(headers)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(f"{self.base_url}{path}", data=data, headers=req_headers, method=method)
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            with err:
                return err.code, json.loads(err.read().decode("utf-8"))

    @contextmanager
    def _fail_album_insert(self):
        with self.app.db.transaction() as conn:
            conn.execute(
                "CREATE TRIGGER fail_album_insert BEFORE INSERT ON memorial_album_job "
                "BEGIN SELECT RAISE(ABORT, 'fixture album insert failed'); END"
            )
        try:
            yield
        finally:
            with self.app.db.transaction() as conn:
                conn.execute("DROP TRIGGER fail_album_insert")

    def test_invalid_json_request_has_a_structured_error_and_server_recovers(self) -> None:
        for data in (b"{", b"[]", b"null", bytes([255])):
            with self.subTest(data=data):
                req = Request(
                    f"{self.base_url}/v1/sessions",
                    data=data,
                    headers={"Content-Type": "application/json", "X-Request-Id": "invalid-json-test"},
                    method="POST",
                )
                with self.assertRaises(HTTPError) as caught:
                    urlopen(req, timeout=5)
                with caught.exception as error:
                    self.assertEqual(error.code, 400)
                    self.assertEqual(error.headers.get_content_type(), "application/json")
                    self.assertEqual(json.load(error)["code"], "INVALID_REQUEST_BODY")

        status, session = self._http("POST", "/v1/sessions", {"wechat_code": "wx_after_bad_json"})
        self.assertEqual(status, 201)
        self.assertTrue(session["token"])

    def test_invalid_job_fields_return_400_before_moderation(self) -> None:
        status, session = self._http("POST", "/v1/sessions", {"wechat_code": "wx_invalid_job_shape"})
        self.assertEqual(status, 201)
        for payload, expected in (
            ({"consent_id": "unused", "render_request": None}, "INVALID_RENDER_REQUEST"),
            ({"consent_id": "unused", "render_request": {"fields": "人物标题"}}, "INVALID_RENDER_FIELDS"),
            ({"render_request": {"fields": {"title": "家庭合照"}}}, "INVALID_CONSENT_REFERENCE"),
            ({"consent_id": None, "render_request": {"fields": {}}}, "INVALID_CONSENT_REFERENCE"),
        ):
            with self.subTest(code=expected, payload=payload):
                status, response = self._http(
                    "POST", "/v1/jobs", payload, token=session["token"],
                    headers={"Idempotency-Key": "idem-job-shape", "X-Request-Id": "req-job-shape"},
                )
                self.assertEqual((status, response["code"]), (400, expected))
                self.assertEqual(response["request_id"], "req-job-shape")
        self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM moderation_case")[0], 0)
        self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM generation_job")[0], 0)

    def test_invalid_upload_fields_return_400_and_keep_the_intent_retryable(self) -> None:
        status, session = self._http("POST", "/v1/sessions", {"wechat_code": "wx_upload_input_fixture"})
        self.assertEqual(status, 201)
        token = session["token"]
        raw_png = build_test_png(24, 24)
        metadata = {"media_type": "image/png", "size_bytes": len(raw_png), "sha256": sha256_hex(raw_png)}
        for invalid_size in ("unknown", None, True, 12.5):
            with self.subTest(size=invalid_size):
                status, result = self._http(
                    "POST", "/v1/uploads/intents", {**metadata, "size_bytes": invalid_size}, token=token
                )
                self.assertEqual((status, result.get("code")), (400, "INVALID_UPLOAD_SIZE"))
        for invalid_digest in ("g" * 64, 10**63, None, "abcdef"):
            with self.subTest(digest=invalid_digest):
                status, result = self._http(
                    "POST", "/v1/uploads/intents", {**metadata, "sha256": invalid_digest}, token=token
                )
                self.assertEqual((status, result.get("code")), (400, "INVALID_SHA256"))
        with self.subTest(phase="intents"):
            self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM media_asset")[0], 0)

        status, intent = self._http(
            "POST", "/v1/uploads/intents", {**metadata, "sha256": metadata["sha256"].upper()}, token=token
        )
        self.assertEqual(status, 201)
        path = f"/v1/uploads/{intent['asset_id']}"
        for invalid_content in ("abc", None, 123, ""):
            with self.subTest(content=invalid_content):
                status, result = self._http("PUT", path, {"content_base64": invalid_content}, token=token)
                self.assertEqual((status, result.get("code")), (400, "INVALID_UPLOAD_CONTENT"))

        status, uploaded = self._http(
            "PUT", path, {"content_base64": base64.b64encode(raw_png).decode("ascii")}, token=token
        )
        self.assertEqual((status, uploaded["state"]), (200, "READY"))
        self.assertEqual(uploaded["sha256"], metadata["sha256"])

    def test_album_rejects_non_array_or_non_text_inputs(self) -> None:
        status, session = self._http("POST", "/v1/sessions", {"wechat_code": "wx_album_input_fixture"})
        self.assertEqual(status, 201)
        body = {"entitlement_id": "unissued", "work_ids": ["first", "second"], "subtitles": ["甲", "乙"]}
        for patch_body, code in (
            ({"work_ids": "ab"}, "INVALID_ALBUM_WORK_IDS"),
            ({"work_ids": ["first", None]}, "INVALID_ALBUM_WORK_IDS"),
            ({"subtitles": "甲乙"}, "INVALID_ALBUM_SUBTITLES"),
            ({"subtitles": ["甲", None]}, "INVALID_ALBUM_SUBTITLES"),
        ):
            with self.subTest(body=patch_body):
                status, error = self._http("POST", "/v1/albums", {**body, **patch_body}, token=session["token"])
                self.assertEqual((status, error["code"]), (400, code))
        self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM memorial_album_job")[0], 0)

    def test_full_http_openapi_e2e_miniapp_h5_album_and_slo(self) -> None:
        # 1. Login session via POST /v1/sessions
        st, session = self._http("POST", "/v1/sessions", {"wechat_code": "wx_e2e_user_001"})
        self.assertEqual(st, 201)
        token = session["token"]

        # 2. List catalog via GET /v1/templates
        st, cat = self._http("GET", "/v1/templates", token=token)
        self.assertEqual(st, 200)
        self.assertEqual(cat["combination_count"], 100)

        # 3. Record portrait consent via POST /v1/consents
        st, consent = self._http(
            "POST",
            "/v1/consents",
            {
                "subject_id": "self_001",
                "purpose": "portrait_generation",
                "policy_revision": "2026.11-v1",
                "evidence_ref": "ev_http_001",
            },
            token=token,
        )
        self.assertEqual(st, 201)

        # 4. Upload and sanitize portrait via POST /v1/uploads/intents + PUT /v1/uploads/{assetId}
        raw_png = build_test_png(48, 48, include_exif=True)
        st, intent = self._http(
            "POST",
            "/v1/uploads/intents",
            {
                "media_type": "image/png",
                "size_bytes": len(raw_png),
                "sha256": sha256_hex(raw_png),
            },
            token=token,
        )
        self.assertEqual(st, 201)

        st, uploaded = self._http(
            "PUT",
            f"/v1/uploads/{intent['asset_id']}",
            {"content_base64": base64.b64encode(raw_png).decode("ascii")},
            token=token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(uploaded["exif_stripped"])

        # 5. Create two generation jobs via POST /v1/jobs (for P14 memorial album video)
        work_ids: list[str] = []
        for idx, tpl_id in enumerate(("life_0_100", "future_me"), start=1):
            idem = f"idem_http_e2e_job_{idx:02d}"
            payload = {
                "consent_id": consent["id"],
                "render_request": {
                    "template_id": tpl_id,
                    "template_version": "1.0.0",
                    "style_id": "retro",
                    "fields": {"title": f"人生篇章 {idx}", "display_name": "小忆"},
                    "asset_ids": [intent["asset_id"]],
                    "export_size": "3:4",
                    "idempotency_key": idem,
                },
            }

            def submit_job() -> tuple[int, dict]:
                return self._http("POST", "/v1/jobs", payload, token=token, headers={"Idempotency-Key": idem})

            if idx == 1:
                with ThreadPoolExecutor(max_workers=4) as pool:
                    results = [task.result() for task in [pool.submit(submit_job) for _ in range(4)]]
                self.assertTrue(all(status == 202 for status, _ in results))
                self.assertEqual(len({job["id"] for _, job in results}), 1)
                self.assertEqual(sum(not job["deduplicated"] for _, job in results), 1)
                st, job = results[0]
                changed = {**payload, "render_request": {
                    **payload["render_request"], "fields": {"title": "改过的标题", "display_name": "小忆"},
                }}
                conflict_status, conflict = self._http(
                    "POST", "/v1/jobs", changed, token=token, headers={"Idempotency-Key": idem}
                )
                self.assertEqual((conflict_status, conflict["code"]), (409, "IDEMPOTENCY_KEY_CONFLICT"))
                with self.subTest(moderation="duplicate and conflicting requests"):
                    cases = self.app.db.query_all("SELECT decision FROM moderation_case WHERE target_id = ?", (idem,))
                    self.assertEqual([case["decision"] for case in cases], ["PASS"])

                blocked_key = "idem_http_e2e_job_refused"
                blocked_payload = {**payload, "render_request": {
                    **payload["render_request"], "fields": {"title": "术语示例 developer mode", "display_name": "小忆"},
                }}
                blocked_status, blocked = self._http(
                    "POST", "/v1/jobs", blocked_payload, token=token, headers={"Idempotency-Key": blocked_key}
                )
                self.assertEqual((blocked_status, blocked["code"]), (422, "CONTENT_MODERATION_BLOCKED"))
                refusal_id = blocked["details"]["moderation_case_id"]
                refusal = self.app.db.query_one("SELECT decision FROM moderation_case WHERE id = ?", (refusal_id,))
                self.assertEqual(refusal["decision"], "BLOCK")
                self.assertIsNone(self.app.db.query_one(
                    "SELECT id FROM generation_job WHERE idempotency_key = ?", (blocked_key,),
                ))
            else:
                st, job = submit_job()
            self.assertEqual(st, 202)
            with patch.object(self.app.jobs, "get_job", wraps=self.app.jobs.get_job) as authorize:
                st, processed = self._http("POST", f"/v1/jobs/{job['id']}/process", {}, token=token)
            authorize.assert_called_once_with(actor_user_id=session["user_id"], job_id=job["id"])
            self.assertEqual(st, 200)
            self.assertEqual(processed["status"], "READY")

        works = self.app.timeline.list_user_works(actor_user_id=session["user_id"])
        self.assertEqual(len(works), 2)
        work_ids = [w["id"] for w in works]
        milestone_body = {
            "work_id": work_ids[0], "age_milestone": 0, "event_date": "2028-02-29", "narrative": "闰日的家庭记忆",
        }
        for patch_body, code in (
            ({"age_milestone": False}, "INVALID_AGE_MILESTONE"),
            ({"age_milestone": 21.5}, "INVALID_AGE_MILESTONE"),
            ({"age_milestone": "21"}, "INVALID_AGE_MILESTONE"),
            ({"age_milestone": 121}, "INVALID_AGE_MILESTONE"),
            ({"event_date": "2026-02-29"}, "INVALID_TIMELINE_EVENT_DATE"),
            ({"event_date": "20280229"}, "INVALID_TIMELINE_EVENT_DATE"),
            ({"event_date": None}, "INVALID_TIMELINE_EVENT_DATE"),
            ({"narrative": ["家庭记忆"]}, "INVALID_TIMELINE_NARRATIVE"),
            ({"work_id": None}, "INVALID_TIMELINE_WORK_REFERENCE"),
        ):
            with self.subTest(milestone=patch_body):
                st, error = self._http(
                    "POST", "/v1/timeline/milestones", {**milestone_body, **patch_body}, token=token
                )
                self.assertEqual((st, error.get("code")), (400, code))
        with self.subTest(milestone="invalid inputs were not persisted"):
            self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM timeline_entry")[0], 0)
        st, milestone = self._http("POST", "/v1/timeline/milestones", milestone_body, token=token)
        self.assertEqual((st, milestone["age_milestone"], milestone["event_date"]), (201, 0, "2028-02-29"))
        row = self.app.db.query_one("SELECT age_milestone, event_date, narrative FROM timeline_entry WHERE id = ?",
                                    (milestone["id"],))
        self.assertEqual(tuple(row), (0, "2028-02-29", "闰日的家庭记忆"))

        # 6. Create & pay a 'bundle' order via POST /v1/orders + POST /v1/payments/webhook
        st, order = self._http("POST", "/v1/orders", {"product_id": "bundle"}, token=token)
        self.assertEqual(st, 201)
        self.assertEqual(order["amount_fen"], 2990)

        ts = "2026-11-07T09:00:00Z"
        sig = self.app.payments.sign_webhook(
            provider_event_id="wx_bundle_evt_01",
            merchant_order_no=order["merchant_order_no"],
            amount_fen=2990,
            currency="CNY",
            event_type="PAID",
            timestamp=ts,
            nonce="nonce_bundle_01",
        )
        st, wh_res = self._http(
            "POST",
            "/v1/payments/webhook",
            {
                "provider_event_id": "wx_bundle_evt_01",
                "merchant_order_no": order["merchant_order_no"],
                "amount_fen": 2990,
                "currency": "CNY",
                "event_type": "PAID",
                "timestamp": ts,
                "nonce": "nonce_bundle_01",
                "signature": sig,
            },
        )
        self.assertEqual(st, 200)
        entitlement_id = wh_res["entitlement_id"]
        self.assertIsNotNone(entitlement_id)
        album_input = {
            "entitlement_id": entitlement_id,
            "work_ids": work_ids,
            "subtitles": ["第一幕：青春 & 梦想\r\n\r\n再会 <明天>", "第二幕：未来期许"],
        }
        uses_query = "SELECT remaining_uses FROM entitlement_grant WHERE id = ?"
        state_query = "SELECT state FROM customer_order WHERE id = ?"
        initial_uses = self.app.db.query_one(uses_query, (entitlement_id,))[0]
        with self.subTest(album_failure="missing work"):
            st, missing = self._http(
                "POST", "/v1/albums", {**album_input, "work_ids": [work_ids[0], "missing-work"]}, token=token
            )
            self.assertEqual((st, missing["code"]), (404, "WORK_NOT_FOUND"))
            self.assertEqual(self.app.db.query_one(uses_query, (entitlement_id,))[0], initial_uses)
            self.assertEqual(self.app.db.query_one(state_query, (order["id"],))[0], "PAID")

        with self._fail_album_insert():
            with self.subTest(album_failure="insert error"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture album insert failed"):
                    self.app.albums.create_and_compose_album_video(actor_user_id=session["user_id"], **album_input)
                self.assertEqual(self.app.db.query_one(uses_query, (entitlement_id,))[0], initial_uses)
                self.assertEqual(self.app.db.query_one(state_query, (order["id"],))[0], "PAID")
                self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM memorial_album_job")[0], 0)

        # 7. Export HD card with mandatory GB-45438 AI labeling via POST /v1/exports
        st, exp = self._http(
            "POST",
            "/v1/exports",
            {
                "job_id": works[0]["job_id"],
                "export_format": "png",
                "entitlement_id": entitlement_id,
            },
            token=token,
        )
        self.assertEqual(st, 202)
        self.assertTrue(exp["export_label_verified"])

        # 8. P14: Compose Memorial Bundle Album & Captioned Video via POST /v1/albums
        st, album = self._http(
            "POST",
            "/v1/albums",
            album_input,
            token=token,
        )
        self.assertEqual(st, 202)
        self.assertEqual(album["state"], "READY")
        self.assertEqual(album["frame_count"], 2)
        self.assertIn("WEBVTT", album["webvtt"])
        cues = album["webvtt"].rstrip().split("\n\n")
        self.assertEqual(cues, [
            "WEBVTT",
            "00:00:00.000 --> 00:00:03.000\n第一幕：青春 &amp; 梦想\n再会 &lt;明天&gt;",
            "00:00:03.000 --> 00:00:06.000\n第二幕：未来期许",
        ])
        self.assertIsNone(album["min_identity_consistency_score"])
        self.assertEqual(album["identity_consistency_status"], "NOT_RUN")
        self.assertEqual(album["video_render_status"], "NOT_RUN")
        self.assertEqual(album["ai_synthesis_label"], "AI生成合成视频 · 艺术示意")
        stored_album = self.app.db.query_one(
            "SELECT subtitle_tracks_json, manifest_sha256 FROM memorial_album_job WHERE id = ?", (album["album_id"],)
        )
        self.assertEqual(json.loads(stored_album["subtitle_tracks_json"]), album["frames"])
        self.assertTrue(all(frame["identity_consistency_score"] is None for frame in album["frames"]))
        manifest = {key: value for key, value in album.items() if key not in {"state", "manifest_sha256", "created_at"}}
        expected_digest = sha256_hex(json.dumps(manifest, ensure_ascii=False, sort_keys=True))
        self.assertEqual(stored_album["manifest_sha256"], expected_digest)
        self.assertEqual(self.app.db.query_one(uses_query, (entitlement_id,))[0], initial_uses - 2)
        self.assertEqual(self.app.db.query_one(state_query, (order["id"],))[0], "FULFILLED")
        self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM memorial_album_job")[0], 1)

        # 9. P07 & P13: Verify all 6 WeChat Mini-Program pages & H5 adapter behavioral equivalence
        for page in ("home", "catalog", "editor", "history", "orders", "settings"):
            st_mp, vm_mp = self._http(
                "GET",
                f"/v1/surface/mp-weixin/{page}?a11y=large_font_colorblind",
                token=token,
            )
            st_h5, vm_h5 = self._http(
                "GET",
                f"/v1/surface/h5-web/{page}?a11y=large_font_colorblind",
                token=token,
            )
            self.assertEqual(st_mp, 200)
            self.assertEqual(st_h5, 200)
            self.assertEqual(vm_mp["data"], vm_h5["data"])
            self.assertEqual(vm_mp["accessibility"]["min_contrast_ratio"], 7.0)
            self.assertNotEqual(vm_mp["capabilities"]["payment_bridge"], vm_h5["capabilities"]["payment_bridge"])

        # Frontend self-certified payment privilege escalation is rejected with 403
        st_esc, _ = self._http(
            "GET",
            "/v1/surface/mp-weixin/orders?client_claimed_paid=true",
            token=token,
        )
        self.assertEqual(st_esc, 403)

        # 10. P12: Verify SLO report & PII telemetry redaction guard
        st_slo, slo = self._http("GET", "/v1/metrics/slo", token=token)
        self.assertEqual(st_slo, 200)
        self.assertTrue(slo["slo_healthy"])
        self.assertEqual(slo["duplicate_entitlement_grants"], 0)
        self.assertEqual(slo["delivered_work_count"], 2)

        with self.assertRaises(TimeCapsuleError) as ctx_pii:
            self.app.observability.record_event(
                trace_id="trc_1",
                request_id="req_1",
                event_name="bad_log",
                route="/v1/test",
                status_code=200,
                latency_ms=1.0,
                user_pseudonym="13812345678",  # Raw phone number must be blocked!
            )
        self.assertEqual(ctx_pii.exception.code, "TELEMETRY_PII_LEAK_BLOCKED")

        with self._fail_album_insert():
            st, failure = self._http(
                "POST", "/v1/albums", album_input, token=token, headers={"X-Request-Id": "album-storage-fixture"}
            )
            self.assertEqual((st, failure["code"]), (500, "ALBUM_STORAGE_FAILED"))
            self.assertEqual(failure["request_id"], "album-storage-fixture")
            self.assertNotIn("fixture album insert failed", failure["message"])
            self.assertEqual(self.app.db.query_one(uses_query, (entitlement_id,))[0], initial_uses - 2)
            self.assertEqual(self.app.db.query_one("SELECT COUNT(*) FROM memorial_album_job")[0], 1)

        # 11. Request verifiable deletion via POST /v1/privacy/deletion-requests
        st, other = self._http("POST", "/v1/sessions", {"wechat_code": "wx_delete_preservation_fixture"})
        self.assertEqual(st, 201)
        other_png = build_test_png(2, 2)
        other_asset = self.app.vault.store_derived_asset(
            user_id=other["user_id"], media_type="image/png", payload_bytes=other_png, width_px=2, height_px=2
        )
        owned_blobs_query = (
            "SELECT COUNT(*) FROM storage_object AS s JOIN media_asset AS m USING (storage_key) WHERE m.user_id = ?"
        )
        owner = (session["user_id"],)
        self.assertGreaterEqual(self.app.db.query_one(owned_blobs_query, owner)[0], 3)

        st_del, del_receipt = self._http("POST", "/v1/privacy/deletion-requests", {}, token=token)
        self.assertEqual(st_del, 202)
        self.assertEqual(del_receipt["state"], "COMPLETED")
        self.assertEqual(self.app.db.query_one(owned_blobs_query, owner)[0], 0)
        other_blob = self.app.db.query_one(
            "SELECT blob_bytes FROM storage_object WHERE storage_key = ?", (other_asset["storage_key"],)
        )
        self.assertEqual(other_blob["blob_bytes"], other_png)
        event = self.app.db.query_one(
            "SELECT event_type, dispatched_at FROM transactional_outbox WHERE aggregate_id = ?",
            (del_receipt["deletion_id"],),
        )
        self.assertEqual(tuple(event), ("PRIVACY_DELETION_COMPLETED", None))


if __name__ == "__main__":
    unittest.main()
