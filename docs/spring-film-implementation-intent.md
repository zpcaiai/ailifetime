# AILifetime Spring30 · Implementation Intent (AGENTS.md Pre-Execution Contract)

## 1. Affected Components
- **Baseline & Local Studio (`Spring30-full.patch` + Defect Fix)**:
  - `apps/wechat-mini/miniprogram/pages/spring-film/*` & `apps/wechat-mini/tools/spring-film.test.mjs`: 30s storyboard (`[4,4,4,4,4,4,6]`, cuts `[0,4,8,12,16,20,24,30]`, 24 fps, 720 frames), guide UI in independent WeChat subpackage.
  - `tools/spring-film/{studio.py,render.py,index.html,test_studio.py,README.md}`: Single-operator loopback-only studio (`127.0.0.1:8765`), fixed Pillow `JpegImageFile` `getattr(im, "is_animated", False)` bug so real JPEG uploads and Vertex JPEG outputs do not raise unhandled `AttributeError`.
  - `spec/spring-film/`: Preserved four sibling skills (`spring-film-characters`, `spring-film-orchestrator`, `spring-film-render`, `spring-film-shots`), `contracts/implementation.md`, `ACCEPTANCE.tsv`, and offline verification suites while keeping root `skills/` at 22 canonical platform skills.
- **Vertical Slice S03 (Purpose & Consent Isolation + WeChat Client Adapter)**:
  - `packages/core/src/consent-scope.ts` & `packages/core/src/index.ts`: Canonical `spring_film` purpose constants and record-to-consent derivation for `media.spring-film-intakes` and `generation.spring-films` (`age_transformation` grants strictly rejected).
  - `services/api/src/wechat-identity.ts`: Enroll `spring_film` in closed server purpose list.
  - `apps/wechat-mini/miniprogram/policies/spring-film.js`, `services/api.js`, `services/upload.js`, `services/spring-film.js`: Standalone `spring-film-consent-v1` disclosure, 10 MiB / 512px / 25MP source preflight, `spring_film`-scoped resumable upload, and zero-secret server API client (never connecting release clients to `localhost`).
- **Vertical Slice S04 (Private Scoped Media, Source Sanitizer & Vertex Model Adapter)**:
  - `infra/photo-service/003_spring_film.sql`: Additive PostgreSQL tables for quotes, immutable job revisions, per-attempt node intents, private scoped media (`image/jpeg`, `image/png`, `video/mp4`, `application/x-subrip`), provider receipt deduplication, and transactional outbox.
  - `services/api/src/spring-film-media.ts`: JPEG/PNG signature & non-animated verification, EXIF/XMP/ICC stripping & orientation normalization, `A`-only source photo access with immediate post-`A` deletion, and owner/tenant/purpose/job/revision/TTL-scoped private media store.
  - `services/api/src/spring-film-vertex.ts`: Server-side Vertex adapter (`gemini-2.5-flash-image` at `global`, `veo-3.1-generate-001` at `us-central1`), zero hardcoded/logged credentials, zero implicit paid retries.
- **Vertical Slice S05 (VideoPipelineService Hard-Cut & Real FFmpeg Renderer)**:
  - `services/experience-platform/src/media-pipeline.ts`: Extend `VideoRenderGraph` & `VideoPipelineService` with `"hard_cut"` transition, 7 unique ordered per-shot clip assets (`[96,96,96,96,96,96,144]` = 720 frames @ 24 fps), visible AI label enforcement, and honest `visualReviewStatus` without fabricated quality scores.
  - `services/api/src/spring-film-renderer.ts`: Deterministic FFmpeg synthesis & `ffprobe`/full-decode verifier adapter.
- **Vertical Slice S06 & S07 (Transactional Orchestrator, Durable Outbox Worker & Production HTTP/OpenAPI Surface)**:
  - `services/api/src/spring-film.ts`, `services/api/src/server.ts`, `services/api/openapi.yaml`:
    - `POST /v1/spring-films/quote` (provider raw billable seconds pricing)
    - `POST /v1/spring-films` (202 Accepted, atomic job + budget reservation + outbox, session-bound tenant/actor, idempotency replay & 409 conflict)
    - `GET /v1/spring-films/{jobId}` (owner-only status, nodes, short-lived cast review refs, cost ledger, allowedActions)
    - `POST /v1/spring-films/{jobId}/approve` (`If-Match` revision + `castDigest` check, 409 on stale revision)
    - `POST /v1/spring-films/{jobId}/shots/{n}/retry` (confirmed-failed node only, budget-checked new attempt)
    - `POST /v1/spring-films/{jobId}/cancel` (stops new submissions, quarantines/cleans late callbacks)
    - `DELETE /v1/spring-films/{jobId}` (cascade private object cleanup + redacted audit receipt)
    - `GET /v1/spring-films/{jobId}/delivery` (dual technical + human review & active consent check -> short-lived owner-bound download)

## 2. Non-Goals & Safety Boundaries
- Never initiate unapproved live paid Vertex calls, never upload real user portraits without explicit authorization, never deploy/merge/mutate production databases, and never expose `tools/spring-film` (`127.0.0.1:8765`) to public networks or mini-program `localhost`.
- Never claim `S16` (paid real-model production video generation) or WeChat physical device certification (`S15`真机侧) as `PASS` without real provider receipts and human visual sign-off.
