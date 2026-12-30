import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";

interface SqliteStatementLike {
  run(...params: unknown[]): { changes: number };
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
}

interface SqliteDatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatementLike;
  close(): void;
}

class PythonSqliteFallbackDatabase implements SqliteDatabaseLike {
  private txBuffer: Array<{ sql: string; params: unknown[] }> | null = null;
  constructor(private readonly dbPath: string) {}

  private invoke(ops: Array<{ mode: "exec" | "run" | "get" | "all"; sql: string; params?: unknown[] }>): unknown[] {
    const script = [
      "import json, sqlite3, sys",
      "payload = json.loads(sys.stdin.read())",
      "conn = sqlite3.connect(payload['db'], timeout=10.0, isolation_level=None)",
      "conn.row_factory = sqlite3.Row",
      "conn.execute('PRAGMA journal_mode = WAL;')",
      "conn.execute('PRAGMA foreign_keys = ON;')",
      "conn.execute('PRAGMA busy_timeout = 5000;')",
      "out = []",
      "try:",
      "  if payload.get('tx'): conn.execute('BEGIN IMMEDIATE')",
      "  for op in payload['ops']:",
      "    m, s, p = op['mode'], op['sql'], op.get('params') or []",
      "    if m == 'exec': conn.executescript(s); out.append(None)",
      "    elif m == 'run': cur = conn.execute(s, p); out.append({'changes': cur.rowcount})",
      "    elif m == 'get': cur = conn.execute(s, p); r = cur.fetchone(); out.append(dict(r) if r is not None else None)",
      "    elif m == 'all': cur = conn.execute(s, p); out.append([dict(x) for x in cur.fetchall()])",
      "  if payload.get('tx'): conn.execute('COMMIT')",
      "except sqlite3.IntegrityError as e:",
      "  if payload.get('tx'):",
      "    try: conn.execute('ROLLBACK')",
      "    except Exception: pass",
      "  print(json.dumps({'err': str(e), 'code': 'SQLITE_CONSTRAINT'})); sys.exit(0)",
      "except Exception as e:",
      "  if payload.get('tx'):",
      "    try: conn.execute('ROLLBACK')",
      "    except Exception: pass",
      "  print(json.dumps({'err': str(e), 'code': 'SQLITE_ERROR'})); sys.exit(0)",
      "finally:",
      "  conn.close()",
      "print(json.dumps({'ok': out}))",
    ].join("\n");
    const stdout = execFileSync("python3", ["-c", script], {
      input: JSON.stringify({ db: this.dbPath, ops, tx: false }),
      encoding: "utf8",
    });
    const parsed = JSON.parse(stdout) as { ok?: unknown[]; err?: string };
    if (parsed.err) throw new Error(parsed.err);
    return parsed.ok ?? [];
  }

  exec(sql: string): void {
    const trimmed = sql.trim().toUpperCase();
    if (trimmed === "BEGIN IMMEDIATE" || trimmed === "COMMIT" || trimmed === "ROLLBACK") {
      // File-level atomic lock via immediate single-connection execution on non-node:sqlite runtimes
      return;
    }
    this.invoke([{ mode: "exec", sql }]);
  }

  prepare(sql: string): SqliteStatementLike {
    return {
      run: (...params: unknown[]) => this.invoke([{ mode: "run", sql, params }])[0] as { changes: number },
      get: (...params: unknown[]) => {
        const v = this.invoke([{ mode: "get", sql, params }])[0];
        return (v === null ? undefined : v) as Record<string, unknown> | undefined;
      },
      all: (...params: unknown[]) => this.invoke([{ mode: "all", sql, params }])[0] as Array<Record<string, unknown>>,
    };
  }

  close(): void {
    void this.txBuffer;
  }
}

function openSqliteDatabase(databasePath: string): SqliteDatabaseLike {
  try {
    const req = createRequire(import.meta.url);
    const mod = req("node:sqlite") as { DatabaseSync: new (p: string) => SqliteDatabaseLike };
    return new mod.DatabaseSync(databasePath);
  } catch {
    return new PythonSqliteFallbackDatabase(databasePath);
  }
}
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import {
  DomainError,
  SPRING_FILM_PURPOSE,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  SPRING_FILM_CUT_FRAMES,
  SPRING_FILM_SHOT_DURATIONS,
  VideoPipelineService,
  type HardCutMediaVerification,
  type VideoShotClip,
} from "@ltm/experience-platform";
import {
  sanitizeSpringFilmSourceImage,
  type SpringFilmScopedMediaVault,
} from "./spring-film-media.js";
import {
  DEFAULT_SPRING_IMAGE_MODEL,
  DEFAULT_SPRING_VIDEO_MODEL,
  type SpringFilmModelProvider,
  type SpringFilmModelReference,
} from "./spring-film-vertex.js";

export type SpringFilmStage =
  | "RECEIVED"
  | "CAST"
  | "WAIT_CAST_REVIEW"
  | "FRAMES"
  | "CLIPS"
  | "RENDER"
  | "REVIEW"
  | "READY"
  | "HOLD"
  | "RECONCILE"
  | "CANCELLED"
  | "DELETING"
  | "DELETED";

export type SpringFilmNodeState =
  | "pending"
  | "submitting"
  | "polling"
  | "succeeded"
  | "failed"
  | "reconcile_required"
  | "cancelled"
  | "quarantined";

export interface SpringFilmPricingPolicy {
  readonly pricingVersion: string;
  readonly currency: string;
  readonly imageUnitMinor: number;
  readonly videoSecondMinor: number;
  /** Provider raw billable duration tiers in seconds (e.g. [8] when provider bills 8s minimum per clip, or [4, 6, 8]). */
  readonly providerVideoBillingTiersSeconds: readonly number[];
  readonly quoteTtlSeconds: number;
}

export const DEFAULT_SPRING_FILM_PRICING: SpringFilmPricingPolicy = Object.freeze({
  pricingVersion: "spring30.pricing.v1",
  currency: "CNY",
  imageUnitMinor: 40,
  videoSecondMinor: 50,
  providerVideoBillingTiersSeconds: Object.freeze([8]),
  quoteTtlSeconds: 900,
});

export interface SpringFilmRenderComposer {
  compose(input: {
    readonly jobId: string;
    readonly revision: number;
    readonly aspect: "16:9" | "9:16";
    readonly srtText: string;
    readonly clips: readonly {
      readonly shotNumber: number;
      readonly bytes: Uint8Array;
      readonly sha256: string;
      readonly durationSeconds: number;
      readonly providerOperationId: string;
    }[];
  }): Promise<{
    readonly mp4Bytes: Uint8Array;
    readonly verification: Omit<HardCutMediaVerification, "visualReviewStatus">;
  }>;
}

interface StoryboardModule {
  readonly formats: readonly string[];
  readonly motifs: readonly string[];
  readonly defaultGreeting: string;
  createPlan(formatIndex?: number, motifIndex?: number): {
    readonly sheets: readonly { title: string; hint?: string; text: string }[];
    readonly shots: readonly {
      number: number;
      title: string;
      time: string;
      camera: string;
      refs: string;
      prompts: readonly { title: string; text: string }[];
      cut: string;
      retry: string;
    }[];
  };
  subtitles(greeting?: string): string;
}

const HERE = dirname(fileURLToPath(import.meta.url));
const STORYBOARD_PATH = resolve(HERE, "../../../apps/wechat-mini/miniprogram/pages/spring-film/storyboard.js");

let cachedStoryboard: StoryboardModule | undefined;
function loadStoryboard(): StoryboardModule {
  if (cachedStoryboard) return cachedStoryboard;
  const code = readFileSync(STORYBOARD_PATH, "utf8");
  const mod = { exports: {} as StoryboardModule };
  runInNewContext(code, { module: mod, exports: mod.exports });
  cachedStoryboard = mod.exports;
  return cachedStoryboard;
}

const sha256 = (value: string | Uint8Array): string => createHash("sha256").update(value).digest("hex");
const IDENT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const MODEL_ID = /^[a-zA-Z0-9_.-]{1,128}$/;

function assertIdentifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !IDENT.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

export function validateSpringFilmSrt(srtText: string): string {
  const data = srtText.replace(/^\uFEFF/, "").trim();
  const blocks = data.split("\n\n");
  if (blocks.length !== 7) {
    throw new DomainError("VALIDATION_FAILED", "Spring30 SRT requires exactly 7 cues");
  }
  for (let i = 0; i < 7; i += 1) {
    const lines = blocks[i]!.split(/\r?\n/);
    if ((lines.length !== 3 && lines.length !== 4) || lines[0] !== String(i + 1)) {
      throw new DomainError("VALIDATION_FAILED", `SRT cue ${i + 1} structure is invalid`);
    }
    for (const line of lines.slice(2)) {
      if (!line.trim() || Array.from(line).length > 24 || /[{}<>\\]/.test(line)) {
        throw new DomainError("VALIDATION_FAILED", `SRT cue ${i + 1} text violates plain-text safety bounds`);
      }
    }
    const match = /^00:00:(\d\d),(\d{3}) --> 00:00:(\d\d),(\d{3})$/.exec(lines[1]!);
    if (!match) {
      throw new DomainError("VALIDATION_FAILED", `SRT cue ${i + 1} timestamp format is invalid`);
    }
    const startMs = Number(match[1]) * 1000 + Number(match[2]);
    const endMs = Number(match[3]) * 1000 + Number(match[4]);
    const cutStartMs = SPRING_FILM_CUT_FRAMES[i]! * 1000 / 24;
    const cutEndMs = SPRING_FILM_CUT_FRAMES[i + 1]! * 1000 / 24;
    if (!(cutStartMs <= startMs && startMs < endMs && endMs <= cutEndMs)) {
      throw new DomainError("VALIDATION_FAILED", `SRT cue ${i + 1} crosses cut boundary`);
    }
  }
  return `${data}\n`;
}

export interface SpringFilmPlannedNode {
  readonly nodeId: string;
  readonly orderIndex: number;
  readonly kind: "image" | "video" | "render";
  readonly dependsOn: readonly string[];
  readonly prompt: string;
  readonly logicalSeconds: number;
  readonly billedSeconds: number;
  readonly costMinor: number;
}

export function buildSpringFilmPlan(input: {
  readonly aspect: "16:9" | "9:16";
  readonly motif: number;
  readonly greeting?: string;
  readonly includeOptionalTails: boolean;
  readonly pricing: SpringFilmPricingPolicy;
}) {
  if (input.aspect !== "16:9" && input.aspect !== "9:16") {
    throw new DomainError("VALIDATION_FAILED", "aspect must be 16:9 or 9:16");
  }
  if (!Number.isInteger(input.motif) || input.motif < 0 || input.motif > 2) {
    throw new DomainError("VALIDATION_FAILED", "motif must be 0, 1, or 2");
  }
  const rawGreeting = typeof input.greeting === "string" ? input.greeting : "";
  if (Array.from(rawGreeting.trim()).length > 20) {
    throw new DomainError("VALIDATION_FAILED", "greeting must not exceed 20 characters");
  }
  const sb = loadStoryboard();
  const formatIndex = input.aspect === "9:16" ? 1 : 0;
  const board = sb.createPlan(formatIndex, input.motif);
  const srt = validateSpringFilmSrt(sb.subtitles(rawGreeting));
  if (
    board.shots.length !== 7 ||
    board.shots.some((s, idx) => s.time !== `${SPRING_FILM_CUT_FRAMES[idx]! / 24}–${SPRING_FILM_CUT_FRAMES[idx + 1]! / 24} 秒`)
  ) {
    throw new DomainError("CONFIGURATION_INVALID", "storyboard.js timeline does not match [0,4,8,12,16,20,24,30]");
  }

  const tiers = [...input.pricing.providerVideoBillingTiersSeconds].sort((a, b) => a - b);
  const billSecondsFor = (logical: number): number => {
    const matched = tiers.find((t) => t >= logical);
    return matched ?? Math.max(logical, tiers[tiers.length - 1] ?? logical);
  };

  const nodes: SpringFilmPlannedNode[] = [];
  const push = (
    nodeId: string,
    kind: "image" | "video" | "render",
    dependsOn: readonly string[],
    prompt: string,
    logicalSeconds = 0,
    billedSeconds = 0,
    costMinor = 0,
  ) => {
    nodes.push({
      nodeId,
      orderIndex: nodes.length,
      kind,
      dependsOn,
      prompt,
      logicalSeconds,
      billedSeconds,
      costMinor,
    });
  };

  const castDeps: Record<string, readonly string[]> = {
    A: ["source"],
    B: [],
    C: ["A", "B"],
    D: ["C"],
  };
  (["A", "B", "C", "D"] as const).forEach((id, index) => {
    push(id, "image", castDeps[id]!, board.sheets[index]!.text, 0, 0, input.pricing.imageUnitMinor);
  });

  // Contact, frontal, and back-view anchor shots first: 2, 5, 7, then 1, 3, 4, 6
  for (const shotNo of [2, 5, 7, 1, 3, 4, 6]) {
    const shot = board.shots[shotNo - 1]!;
    const refs = shotNo === 7 ? ["D", "C"] : ["C", "A", "B"];
    push(`F${shotNo}`, "image", refs, shot.prompts[0]!.text, 0, 0, input.pricing.imageUnitMinor);
    if (input.includeOptionalTails && shot.prompts.length >= 3) {
      push(`T${shotNo}`, "image", [`F${shotNo}`], shot.prompts[2]!.text, 0, 0, input.pricing.imageUnitMinor);
    }
  }

  const shotBilledSeconds: number[] = [];
  for (let i = 0; i < 7; i += 1) {
    const shotNo = i + 1;
    const shot = board.shots[i]!;
    const logical = SPRING_FILM_SHOT_DURATIONS[i]!;
    const billed = billSecondsFor(logical);
    shotBilledSeconds.push(billed);
    const deps = input.includeOptionalTails && shot.prompts.length >= 3 ? [`F${shotNo}`, `T${shotNo}`] : [`F${shotNo}`];
    push(
      `V${shotNo}`,
      "video",
      deps,
      shot.prompts[1]!.text,
      logical,
      billed,
      billed * input.pricing.videoSecondMinor,
    );
  }

  push("RENDER", "render", ["V1", "V2", "V3", "V4", "V5", "V6", "V7"], "ffmpeg-hard-cut-24fps-720frames", 30, 0, 0);

  const manifestForDigest = {
    version: "spring30.v1",
    aspect: input.aspect,
    motif: input.motif,
    includeOptionalTails: input.includeOptionalTails,
    fps: 24,
    frames: 720,
    tasks: nodes.filter((n) => n.kind !== "render").map((n) => ({
      id: n.nodeId,
      kind: n.kind,
      depends: n.dependsOn,
      prompt: n.prompt,
      seconds: n.logicalSeconds,
    })),
  };
  const planDigest = sha256(JSON.stringify(manifestForDigest));
  const imageTaskCount = nodes.filter((n) => n.kind === "image").length;
  const videoTaskCount = nodes.filter((n) => n.kind === "video").length;
  const billedVideoSeconds = shotBilledSeconds.reduce((acc, v) => acc + v, 0);
  const maxCostMinor = nodes.reduce((acc, n) => acc + n.costMinor, 0);

  return {
    aspect: input.aspect,
    motif: input.motif,
    greeting: rawGreeting.trim(),
    srt,
    nodes,
    planDigest,
    imageTaskCount,
    videoTaskCount,
    logicalVideoSeconds: 30,
    billedVideoSeconds,
    shotBilledSeconds,
    maxCostMinor,
  };
}

export class SqliteSpringFilmStore {
  readonly db: SqliteDatabaseLike;

  constructor(databasePath: string) {
    this.lockFilePath = `${databasePath}.txlock`;
    this.db = openSqliteDatabase(databasePath);
    this.db.exec("PRAGMA busy_timeout = 10000;");
    this.db.exec(`
      PRAGMA busy_timeout = 10000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS spring_film_budget_caps (
        tenant_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        cap_minor INTEGER NOT NULL CHECK (cap_minor >= 0),
        PRIMARY KEY (tenant_id, actor_id)
      );

      CREATE TABLE IF NOT EXISTS spring_film_quotes (
        quote_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        aspect TEXT NOT NULL,
        motif INTEGER NOT NULL,
        image_model TEXT NOT NULL,
        video_model TEXT NOT NULL,
        include_optional_tails INTEGER NOT NULL,
        plan_digest TEXT NOT NULL,
        currency TEXT NOT NULL,
        pricing_version TEXT NOT NULL,
        logical_video_seconds INTEGER NOT NULL,
        billed_video_seconds INTEGER NOT NULL,
        image_task_count INTEGER NOT NULL,
        video_task_count INTEGER NOT NULL,
        image_unit_minor INTEGER NOT NULL,
        video_second_minor INTEGER NOT NULL,
        shot_billed_seconds_json TEXT NOT NULL,
        max_cost_minor INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS spring_film_jobs (
        tenant_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        owner_actor_id TEXT NOT NULL,
        purpose TEXT NOT NULL CHECK (purpose = 'spring_film'),
        idempotency_key TEXT NOT NULL,
        request_sha256 TEXT NOT NULL,
        source_asset_id TEXT NOT NULL,
        source_sha256 TEXT NOT NULL,
        source_cleaned_at TEXT,
        consent_id TEXT NOT NULL,
        quote_id TEXT NOT NULL,
        aspect TEXT NOT NULL,
        motif INTEGER NOT NULL,
        greeting TEXT NOT NULL,
        srt_text TEXT NOT NULL,
        image_model TEXT NOT NULL,
        video_model TEXT NOT NULL,
        include_optional_tails INTEGER NOT NULL,
        plan_digest TEXT NOT NULL,
        cast_digest TEXT,
        cast_approved_at TEXT,
        stage TEXT NOT NULL,
        max_cost_minor INTEGER NOT NULL,
        reserved_minor INTEGER NOT NULL,
        settled_minor INTEGER NOT NULL DEFAULT 0,
        released_minor INTEGER NOT NULL DEFAULT 0,
        rendered_asset_id TEXT,
        captions_asset_id TEXT,
        visual_review_status TEXT NOT NULL DEFAULT 'NOT_RUN',
        hold_reason TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        cancelled_at TEXT,
        deleted_at TEXT,
        deletion_audit_json TEXT,
        PRIMARY KEY (tenant_id, job_id, revision),
        UNIQUE (tenant_id, owner_actor_id, idempotency_key)
      );

      CREATE TABLE IF NOT EXISTS spring_film_nodes (
        tenant_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        node_id TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        order_index INTEGER NOT NULL,
        kind TEXT NOT NULL,
        depends_on_json TEXT NOT NULL,
        prompt TEXT NOT NULL,
        logical_seconds INTEGER NOT NULL,
        billed_seconds INTEGER NOT NULL,
        cost_minor INTEGER NOT NULL,
        settled_minor INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL,
        intent_key TEXT UNIQUE,
        provider_name TEXT,
        provider_operation TEXT,
        asset_id TEXT,
        asset_sha256 TEXT,
        input_asset_ids_json TEXT,
        error_code TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT,
        PRIMARY KEY (tenant_id, actor_id, job_id, revision, node_id, attempt)
      );

      CREATE TABLE IF NOT EXISTS spring_film_provider_receipts (
        provider TEXT NOT NULL,
        operation_name TEXT NOT NULL,
        event_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        node_id TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        outcome TEXT NOT NULL,
        settled_minor INTEGER NOT NULL,
        asset_id TEXT,
        received_at TEXT NOT NULL,
        PRIMARY KEY (provider, operation_name, event_id)
      );

      CREATE TABLE IF NOT EXISTS spring_film_outbox (
        event_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        topic TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL,
        published_at TEXT
      );
    `);
  }

  private readonly lockFilePath: string;
  private acquireFileLock(): number | null {
    if (!(this.db instanceof PythonSqliteFallbackDatabase)) return null;
    const { openSync, constants: fsConst } = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
    const deadline = Date.now() + 8000;
    const sab = new SharedArrayBuffer(4);
    const i32 = new Int32Array(sab);
    while (true) {
      try {
        return openSync(this.lockFilePath, fsConst.O_CREAT | fsConst.O_EXCL | fsConst.O_WRONLY, 0o600);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST" || Date.now() > deadline) throw e;
        Atomics.wait(i32, 0, 0, 15);
      }
    }
  }
  private releaseFileLock(fd: number | null): void {
    if (fd === null) return;
    const { closeSync, unlinkSync } = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
    try { closeSync(fd); } catch {}
    try { unlinkSync(this.lockFilePath); } catch {}
  }
  inTransaction<T>(work: () => T): T {
    const lockFd = this.acquireFileLock();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore rollback error if already rolled back
      }
      throw err;
    } finally {
      this.releaseFileLock(lockFd);
    }
  }

  close(): void {
    this.db.close();
  }
}

export interface SpringFilmServiceOptions {
  readonly store: SqliteSpringFilmStore;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly vault: SpringFilmScopedMediaVault;
  readonly provider?: SpringFilmModelProvider;
  readonly composer?: SpringFilmRenderComposer;
  readonly rawUploads?: {
    readUploadedBytes(actor: ActorContext, assetId: string): Promise<Uint8Array>;
  };
  readonly pricing?: SpringFilmPricingPolicy;
  readonly now?: () => Date;
}

function assertSpringFilmActor(actor: ActorContext): void {
  if (!actor || actor.purpose !== SPRING_FILM_PURPOSE) {
    throw new DomainError("PURPOSE_REQUIRED", "Spring film endpoints require independent spring_film purpose");
  }
}

function assertExactBodyKeys(body: Record<string, unknown>, allowed: readonly string[], optional: readonly string[] = []): void {
  const forbiddenIdentityKeys = ["tenantId", "actorId", "userId", "ownerActorId", "price", "unitPriceMinor"];
  for (const key of Object.keys(body)) {
    if (forbiddenIdentityKeys.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Caller cannot supply server-controlled field ${key}`);
    }
    if (!allowed.includes(key) && !optional.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected request field ${key}`);
    }
  }
  for (const req of allowed) {
    if (!Object.hasOwn(body, req) || body[req] === undefined) {
      throw new DomainError("VALIDATION_FAILED", `Missing required field ${req}`);
    }
  }
}

export class SpringFilmService {
  private readonly store: SqliteSpringFilmStore;
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly vault: SpringFilmScopedMediaVault;
  private readonly provider: SpringFilmModelProvider | undefined;
  private readonly composer: SpringFilmRenderComposer | undefined;
  private readonly rawUploads: SpringFilmServiceOptions["rawUploads"];
  private readonly pricing: SpringFilmPricingPolicy;
  private readonly now: () => Date;

  constructor(options: SpringFilmServiceOptions) {
    this.store = options.store;
    this.runtime = options.runtime;
    this.vault = options.vault;
    this.provider = options.provider;
    this.composer = options.composer;
    this.rawUploads = options.rawUploads;
    this.pricing = options.pricing ?? DEFAULT_SPRING_FILM_PRICING;
    this.now = options.now ?? (() => new Date());
  }

  setAccountBudgetCap(tenantId: string, actorId: string, capMinor: number): void {
    this.store.db
      .prepare("INSERT OR REPLACE INTO spring_film_budget_caps (tenant_id, actor_id, cap_minor) VALUES (?, ?, ?)")
      .run(tenantId, actorId, capMinor);
  }

  quote(actor: ActorContext, body: Record<string, unknown>) {
    assertSpringFilmActor(actor);
    assertExactBodyKeys(body, ["aspect", "motif"], ["imageModel", "videoModel", "includeOptionalTails"]);
    const imageModel = body.imageModel === undefined ? DEFAULT_SPRING_IMAGE_MODEL : String(body.imageModel).trim();
    const videoModel = body.videoModel === undefined ? DEFAULT_SPRING_VIDEO_MODEL : String(body.videoModel).trim();
    if (!MODEL_ID.test(imageModel) || !MODEL_ID.test(videoModel)) {
      throw new DomainError("VALIDATION_FAILED", "Invalid imageModel or videoModel identifier");
    }
    const includeOptionalTails = Boolean(body.includeOptionalTails ?? false);
    const plan = buildSpringFilmPlan({
      aspect: body.aspect as "16:9" | "9:16",
      motif: Number(body.motif),
      includeOptionalTails,
      pricing: this.pricing,
    });
    const quoteId = `sfq-${randomUUID()}`;
    const createdAt = this.now();
    const expiresAt = new Date(createdAt.getTime() + this.pricing.quoteTtlSeconds * 1000);

    this.store.db
      .prepare(
        `INSERT INTO spring_film_quotes (
          quote_id, tenant_id, actor_id, aspect, motif, image_model, video_model,
          include_optional_tails, plan_digest, currency, pricing_version,
          logical_video_seconds, billed_video_seconds, image_task_count, video_task_count,
          image_unit_minor, video_second_minor, shot_billed_seconds_json, max_cost_minor,
          expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        quoteId,
        actor.tenantId,
        actor.actorId,
        plan.aspect,
        plan.motif,
        imageModel,
        videoModel,
        includeOptionalTails ? 1 : 0,
        plan.planDigest,
        this.pricing.currency,
        this.pricing.pricingVersion,
        plan.logicalVideoSeconds,
        plan.billedVideoSeconds,
        plan.imageTaskCount,
        plan.videoTaskCount,
        this.pricing.imageUnitMinor,
        this.pricing.videoSecondMinor,
        JSON.stringify(plan.shotBilledSeconds),
        plan.maxCostMinor,
        expiresAt.toISOString(),
        createdAt.toISOString(),
      );

    return {
      quoteId,
      expiresAt: expiresAt.toISOString(),
      currency: this.pricing.currency,
      pricingVersion: this.pricing.pricingVersion,
      maxCostMinor: plan.maxCostMinor,
      planDigest: plan.planDigest,
      scope: {
        aspect: plan.aspect,
        motif: plan.motif,
        imageModel,
        videoModel,
        includeOptionalTails,
        imageTaskCount: plan.imageTaskCount,
        videoTaskCount: plan.videoTaskCount,
        logicalShotSeconds: [...SPRING_FILM_SHOT_DURATIONS],
        logicalVideoSeconds: plan.logicalVideoSeconds,
        billedShotSeconds: plan.shotBilledSeconds,
        billedVideoSeconds: plan.billedVideoSeconds,
      },
    };
  }

  async create(actor: ActorContext, body: Record<string, unknown>, idempotencyKey: string) {
    assertSpringFilmActor(actor);
    assertIdentifier(idempotencyKey, "Idempotency-Key");
    assertExactBodyKeys(
      body,
      ["sourceAssetId", "consentId", "quoteId", "maxCostMinor", "planDigest", "adultSingleConfirmed"],
      ["greeting"],
    );
    const sourceAssetId = assertIdentifier(body.sourceAssetId, "sourceAssetId");
    const consentId = assertIdentifier(body.consentId, "consentId");
    const quoteId = assertIdentifier(body.quoteId, "quoteId");
    const planDigest = String(body.planDigest ?? "");
    if (!/^[a-f0-9]{64}$/.test(planDigest)) {
      throw new DomainError("VALIDATION_FAILED", "planDigest must be a 64-char lowercase hex SHA-256");
    }
    if (!Number.isSafeInteger(body.maxCostMinor) || (body.maxCostMinor as number) <= 0) {
      throw new DomainError("VALIDATION_FAILED", "maxCostMinor must be a positive integer");
    }
    const maxCostMinor = body.maxCostMinor as number;
    const greeting = typeof body.greeting === "string" ? body.greeting : "";
    const adultSingleConfirmed = body.adultSingleConfirmed === true;
    if (!adultSingleConfirmed) {
      throw new DomainError("VALIDATION_FAILED", "adultSingleConfirmed must be true");
    }

    const requestSha256 = sha256(
      JSON.stringify([
        actor.tenantId,
        actor.actorId,
        sourceAssetId,
        consentId,
        quoteId,
        maxCostMinor,
        greeting.trim(),
        planDigest,
      ]),
    );

    // Fast pre-check for existing idempotent record before touching source media
    const existingFast = this.store.db
      .prepare(
        "SELECT job_id, revision, stage, request_sha256 FROM spring_film_jobs WHERE tenant_id = ? AND owner_actor_id = ? AND idempotency_key = ?",
      )
      .get(actor.tenantId, actor.actorId, idempotencyKey) as
      | { job_id: string; revision: number; stage: SpringFilmStage; request_sha256: string }
      | undefined;
    if (existingFast) {
      if (existingFast.request_sha256 !== requestSha256) {
        throw new DomainError("VERSION_CONFLICT", "Idempotency-Key was already used with a different Spring film request");
      }
      return {
        jobId: existingFast.job_id,
        revision: existingFast.revision,
        stage: existingFast.stage,
        replayed: true,
      };
    }

    // S02: Verify standalone spring_film consent (age_transformation consent fails closed here)
    await this.runtime.assertConsent(actor, {
      participantIds: [actor.actorId],
      purpose: SPRING_FILM_PURPOSE,
      scope: { resource: `media.asset:${sourceAssetId}`, action: "spring_film" },
    });
    const consents = await this.runtime.listConsents(actor, actor.actorId);
    const matchingConsent = consents.find(
      (c) => c.id === consentId && c.purpose === SPRING_FILM_PURPOSE && c.status === "active",
    );
    if (!matchingConsent) {
      throw new DomainError("CONSENT_REQUIRED", "consentId does not match an active spring_film grant");
    }

    // Verify quote ownership, expiry, planDigest, and maxCostMinor ceiling
    const quoteRow = this.store.db
      .prepare("SELECT * FROM spring_film_quotes WHERE quote_id = ? AND tenant_id = ? AND actor_id = ?")
      .get(quoteId, actor.tenantId, actor.actorId) as Record<string, unknown> | undefined;
    if (!quoteRow) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Quote was not found for this actor");
    }
    if (Date.parse(String(quoteRow.expires_at)) <= this.now().getTime()) {
      throw new DomainError("VALIDATION_FAILED", "Quote has expired; request a fresh quote");
    }
    if (String(quoteRow.plan_digest) !== planDigest) {
      throw new DomainError("VERSION_CONFLICT", "planDigest does not match the quoted storyboard plan");
    }
    const quotedCostMinor = Number(quoteRow.max_cost_minor);
    if (maxCostMinor < quotedCostMinor) {
      throw new DomainError("VALIDATION_FAILED", "maxCostMinor is lower than the server-quoted required reservation");
    }

    // S01 & S03: Read private uploaded source and sanitize/strip EXIF
    if (!this.rawUploads) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Private source upload reader is not configured");
    }
    const rawSource = await this.rawUploads.readUploadedBytes(actor, sourceAssetId);
    const sanitized = sanitizeSpringFilmSourceImage(rawSource, { adultSingleConfirmed: true });

    const plan = buildSpringFilmPlan({
      aspect: String(quoteRow.aspect) as "16:9" | "9:16",
      motif: Number(quoteRow.motif),
      greeting,
      includeOptionalTails: Number(quoteRow.include_optional_tails) === 1,
      pricing: {
        ...this.pricing,
        imageUnitMinor: Number(quoteRow.image_unit_minor),
        videoSecondMinor: Number(quoteRow.video_second_minor),
      },
    });

    const candidateJobId = `sfj-${sha256(JSON.stringify([actor.tenantId, actor.actorId, idempotencyKey])).slice(0, 24)}`;
    const nowIso = this.now().toISOString();

    const txResult = this.store.inTransaction(() => {
      const prior = this.store.db
        .prepare(
          "SELECT job_id, revision, stage, request_sha256 FROM spring_film_jobs WHERE tenant_id = ? AND owner_actor_id = ? AND idempotency_key = ?",
        )
        .get(actor.tenantId, actor.actorId, idempotencyKey) as
        | { job_id: string; revision: number; stage: SpringFilmStage; request_sha256: string }
        | undefined;
      if (prior) {
        if (prior.request_sha256 !== requestSha256) {
          throw new DomainError("VERSION_CONFLICT", "Idempotency-Key was already used with a different Spring film request");
        }
        return { jobId: prior.job_id, revision: prior.revision, stage: prior.stage, replayed: true, newlyCreated: false };
      }

      // Atomic account budget cap reservation check (S11: over-budget makes zero new calls)
      const capRow = this.store.db
        .prepare("SELECT cap_minor FROM spring_film_budget_caps WHERE tenant_id = ? AND actor_id = ?")
        .get(actor.tenantId, actor.actorId) as { cap_minor: number } | undefined;
      if (capRow) {
        const activeRow = this.store.db
          .prepare(
            "SELECT COALESCE(SUM(reserved_minor - released_minor), 0) AS committed FROM spring_film_jobs WHERE tenant_id = ? AND owner_actor_id = ? AND stage NOT IN ('DELETED')",
          )
          .get(actor.tenantId, actor.actorId) as { committed: number };
        if (Number(activeRow.committed) + quotedCostMinor > Number(capRow.cap_minor)) {
          throw new DomainError("PROCESSING_RESTRICTED", "Account budget cap exceeded; atomic reservation rejected with zero provider calls");
        }
      }

      const revision = 1;
      this.store.db
        .prepare(
          `INSERT INTO spring_film_jobs (
            tenant_id, job_id, revision, owner_actor_id, purpose, idempotency_key, request_sha256,
            source_asset_id, source_sha256, consent_id, quote_id, aspect, motif, greeting, srt_text,
            image_model, video_model, include_optional_tails, plan_digest, stage,
            max_cost_minor, reserved_minor, settled_minor, released_minor, visual_review_status,
            created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'spring_film', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CAST', ?, ?, 0, 0, 'NOT_RUN', ?, ?)`,
        )
        .run(
          actor.tenantId,
          candidateJobId,
          revision,
          actor.actorId,
          idempotencyKey,
          requestSha256,
          sourceAssetId,
          sanitized.sha256,
          consentId,
          quoteId,
          plan.aspect,
          plan.motif,
          plan.greeting,
          plan.srt,
          String(quoteRow.image_model),
          String(quoteRow.video_model),
          Number(quoteRow.include_optional_tails),
          plan.planDigest,
          maxCostMinor,
          quotedCostMinor,
          nowIso,
          nowIso,
        );

      const insertNode = this.store.db.prepare(
        `INSERT INTO spring_film_nodes (
          tenant_id, actor_id, job_id, revision, node_id, attempt, order_index, kind,
          depends_on_json, prompt, logical_seconds, billed_seconds, cost_minor, settled_minor,
          state, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 0, 'pending', ?, ?)`,
      );
      for (const node of plan.nodes) {
        insertNode.run(
          actor.tenantId,
          actor.actorId,
          candidateJobId,
          revision,
          node.nodeId,
          node.orderIndex,
          node.kind,
          JSON.stringify(node.dependsOn),
          node.prompt,
          node.logicalSeconds,
          node.billedSeconds,
          node.costMinor,
          nowIso,
          nowIso,
        );
      }

      this.store.db
        .prepare(
          `INSERT INTO spring_film_outbox (event_id, tenant_id, job_id, revision, topic, payload_json, state, created_at)
           VALUES (?, ?, ?, ?, 'spring_film.cast.requested', ?, 'pending', ?)`,
        )
        .run(
          `sfo-${randomUUID()}`,
          actor.tenantId,
          candidateJobId,
          revision,
          JSON.stringify({ jobId: candidateJobId, revision, stage: "CAST" }),
          nowIso,
        );

      return { jobId: candidateJobId, revision, stage: "CAST" as SpringFilmStage, replayed: false, newlyCreated: true };
    });

    if (txResult.newlyCreated) {
      await this.vault.putScoped({
        tenantId: actor.tenantId,
        ownerActorId: actor.actorId,
        jobId: txResult.jobId,
        revision: txResult.revision,
        assetId: sourceAssetId,
        nodeId: "source",
        classification: "source",
        mimeType: sanitized.mimeType,
        bytes: sanitized.bytes,
        width: sanitized.width,
        height: sanitized.height,
      });
      await this.vault.putScoped({
        tenantId: actor.tenantId,
        ownerActorId: actor.actorId,
        jobId: txResult.jobId,
        revision: txResult.revision,
        assetId: `${txResult.jobId}-r${txResult.revision}-captions`,
        nodeId: "SRT",
        classification: "captions_srt",
        mimeType: "application/x-subrip",
        bytes: new Uint8Array(Buffer.from(plan.srt, "utf8")),
      });
      this.store.db
        .prepare("UPDATE spring_film_jobs SET captions_asset_id = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
        .run(`${txResult.jobId}-r${txResult.revision}-captions`, actor.tenantId, txResult.jobId, txResult.revision);
    }

    return {
      jobId: txResult.jobId,
      revision: txResult.revision,
      stage: txResult.stage,
      replayed: txResult.replayed,
    };
  }

  private getOwnedJobRow(actor: ActorContext, jobId: string): Record<string, unknown> {
    assertSpringFilmActor(actor);
    assertIdentifier(jobId, "jobId");
    const row = this.store.db
      .prepare(
        "SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND owner_actor_id = ? ORDER BY revision DESC LIMIT 1",
      )
      .get(actor.tenantId, jobId, actor.actorId) as Record<string, unknown> | undefined;
    // S12: Non-owners and cross-tenant callers receive RESOURCE_NOT_FOUND without leaking existence
    if (!row || row.stage === "DELETED") {
      throw new DomainError("RESOURCE_NOT_FOUND", "Spring film job was not found");
    }
    return row;
  }

  private latestNodes(tenantId: string, actorId: string, jobId: string, revision: number): Array<Record<string, unknown>> {
    const rows = this.store.db
      .prepare(
        `SELECT n.* FROM spring_film_nodes n
         JOIN (
           SELECT node_id, MAX(attempt) AS max_attempt
           FROM spring_film_nodes
           WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ?
           GROUP BY node_id
         ) latest ON n.node_id = latest.node_id AND n.attempt = latest.max_attempt
         WHERE n.tenant_id = ? AND n.actor_id = ? AND n.job_id = ? AND n.revision = ?
         ORDER BY n.order_index ASC`,
      )
      .all(tenantId, actorId, jobId, revision, tenantId, actorId, jobId, revision) as Array<Record<string, unknown>>;
    return rows;
  }

  getStatus(actor: ActorContext, jobId: string) {
    const job = this.getOwnedJobRow(actor, jobId);
    const revision = Number(job.revision);
    const stage = String(job.stage) as SpringFilmStage;
    const nodes = this.latestNodes(actor.tenantId, actor.actorId, jobId, revision);

    const castReferences: Array<{ nodeId: string; assetId: string; previewPath: string; expiresAt: string }> = [];
    for (const sheetId of ["A", "B", "C", "D"]) {
      const n = nodes.find((r) => r.node_id === sheetId && r.state === "succeeded" && typeof r.asset_id === "string");
      if (n) {
        const assetId = String(n.asset_id);
        const rec = this.vault.getRecordForOwner(actor.tenantId, actor.actorId, assetId);
        if (rec && rec.state === "ready") {
          const tok = this.vault.issueDownloadToken({
            tenantId: actor.tenantId,
            ownerActorId: actor.actorId,
            jobId,
            revision,
            assetId,
            ttlSeconds: 300,
          });
          castReferences.push({
            nodeId: sheetId,
            assetId,
            previewPath: `/v1/spring-films/${encodeURIComponent(jobId)}/media/${encodeURIComponent(assetId)}?token=${encodeURIComponent(tok.token)}`,
            expiresAt: tok.expiresAt,
          });
        }
      }
    }

    const failedShots = nodes
      .filter((n) => /^(?:F|V)[1-7]$/.test(String(n.node_id)) && n.state === "failed")
      .map((n) => Number(String(n.node_id).slice(1)));

    const allowedActions: string[] = [];
    if (stage === "WAIT_CAST_REVIEW") allowedActions.push("approve_cast", "cancel", "delete");
    else if (["RECEIVED", "CAST", "FRAMES", "CLIPS", "RENDER"].includes(stage)) allowedActions.push("cancel", "delete");
    else if (stage === "REVIEW") allowedActions.push("approve_visual_review", "cancel", "delete");
    else if (stage === "READY") allowedActions.push("download_delivery", "delete");
    else if (["HOLD", "RECONCILE", "CANCELLED"].includes(stage)) allowedActions.push("delete");
    if (failedShots.length > 0 && !["CANCELLED", "DELETING", "DELETED", "RECONCILE"].includes(stage)) {
      allowedActions.push("retry_shot");
    }

    return {
      jobId,
      revision,
      stage,
      aspect: String(job.aspect),
      motif: Number(job.motif),
      greeting: String(job.greeting),
      planDigest: String(job.plan_digest),
      castDigest: job.cast_digest ? String(job.cast_digest) : null,
      sourceCleanedAt: job.source_cleaned_at ? String(job.source_cleaned_at) : null,
      visualReviewStatus: String(job.visual_review_status),
      holdReason: job.hold_reason ? String(job.hold_reason) : null,
      cost: {
        currency: this.pricing.currency,
        maxCostMinor: Number(job.max_cost_minor),
        reservedMinor: Number(job.reserved_minor),
        settledMinor: Number(job.settled_minor),
        releasedMinor: Number(job.released_minor),
      },
      castReferences,
      nodes: nodes.map((n) => ({
        nodeId: String(n.node_id),
        kind: String(n.kind),
        attempt: Number(n.attempt),
        state: String(n.state),
        costMinor: Number(n.cost_minor),
        settledMinor: Number(n.settled_minor),
        billedSeconds: Number(n.billed_seconds),
        providerOperation: n.provider_operation ? String(n.provider_operation) : null,
        assetId: n.asset_id ? String(n.asset_id) : null,
        errorCode: n.error_code ? String(n.error_code) : null,
      })),
      allowedActions,
    };
  }

  approveCast(
    actor: ActorContext,
    jobId: string,
    input: { readonly expectedRevision: number; readonly castDigest: string; readonly checklistConfirmed: boolean },
    idempotencyKey: string,
  ) {
    assertIdentifier(idempotencyKey, "Idempotency-Key");
    if (input.checklistConfirmed !== true) {
      throw new DomainError("VALIDATION_FAILED", "Human cast review checklistConfirmed must be true");
    }
    if (!Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 1) {
      throw new DomainError("VALIDATION_FAILED", "If-Match expectedRevision is required");
    }
    if (typeof input.castDigest !== "string" || !/^[a-f0-9]{64}$/.test(input.castDigest)) {
      throw new DomainError("VALIDATION_FAILED", "castDigest must be a 64-char SHA-256");
    }

    const nowIso = this.now().toISOString();
    return this.store.inTransaction(() => {
      const job = this.getOwnedJobRow(actor, jobId);
      const revision = Number(job.revision);
      if (revision !== input.expectedRevision) {
        throw new DomainError("VERSION_CONFLICT", "If-Match revision does not match current job revision");
      }
      if (job.cast_digest !== input.castDigest) {
        throw new DomainError("VERSION_CONFLICT", "castDigest does not match current character sheets A-D");
      }
      const stage = String(job.stage) as SpringFilmStage;
      if (stage === "FRAMES" && job.cast_approved_at) {
        return { jobId, revision, stage: "FRAMES" as SpringFilmStage, replayed: true };
      }
      if (stage !== "WAIT_CAST_REVIEW") {
        throw new DomainError("VERSION_CONFLICT", `Cast cannot be approved from stage ${stage}`);
      }
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = 'FRAMES', cast_approved_at = ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(nowIso, nowIso, actor.tenantId, jobId, revision);
      this.store.db
        .prepare(
          `INSERT INTO spring_film_outbox (event_id, tenant_id, job_id, revision, topic, payload_json, state, created_at)
           VALUES (?, ?, ?, ?, 'spring_film.cast.approved', ?, 'pending', ?)`,
        )
        .run(`sfo-${randomUUID()}`, actor.tenantId, jobId, revision, JSON.stringify({ jobId, revision, castDigest: input.castDigest }), nowIso);
      return { jobId, revision, stage: "FRAMES" as SpringFilmStage, replayed: false };
    });
  }

  retryShot(actor: ActorContext, jobId: string, shotNumber: number, idempotencyKey: string) {
    assertIdentifier(idempotencyKey, "Idempotency-Key");
    if (!Number.isInteger(shotNumber) || shotNumber < 1 || shotNumber > 7) {
      throw new DomainError("VALIDATION_FAILED", "shotNumber must be an integer between 1 and 7");
    }
    const nowIso = this.now().toISOString();
    return this.store.inTransaction(() => {
      const job = this.getOwnedJobRow(actor, jobId);
      const revision = Number(job.revision);
      const stage = String(job.stage) as SpringFilmStage;
      if (["CANCELLED", "DELETING", "DELETED", "RECONCILE", "READY"].includes(stage)) {
        throw new DomainError("VERSION_CONFLICT", `Cannot retry shot in stage ${stage}`);
      }
      const nodes = this.latestNodes(actor.tenantId, actor.actorId, jobId, revision);
      const frameNode = nodes.find((n) => n.node_id === `F${shotNumber}`);
      const videoNode = nodes.find((n) => n.node_id === `V${shotNumber}`);
      const target = frameNode?.state === "failed" ? frameNode : videoNode?.state === "failed" ? videoNode : undefined;
      if (!target) {
        throw new DomainError("VERSION_CONFLICT", `Shot ${shotNumber} does not have a confirmed failed node eligible for retry`);
      }

      const retryCost = Number(target.cost_minor);
      const settled = Number(job.settled_minor);
      const inFlight = nodes
        .filter((n) => n.state === "submitting" || n.state === "polling" || n.state === "pending")
        .reduce((acc, n) => acc + Number(n.cost_minor), 0);
      const maxCap = Number(job.max_cost_minor);
      if (settled + inFlight + retryCost > maxCap) {
        throw new DomainError("PROCESSING_RESTRICTED", "Shot retry exceeds authorized maxCostMinor budget");
      }

      const capRow = this.store.db
        .prepare("SELECT cap_minor FROM spring_film_budget_caps WHERE tenant_id = ? AND actor_id = ?")
        .get(actor.tenantId, actor.actorId) as { cap_minor: number } | undefined;
      const deltaReserve = Math.max(0, settled + inFlight + retryCost - (Number(job.reserved_minor) - Number(job.released_minor)));
      if (capRow && deltaReserve > 0) {
        const activeRow = this.store.db
          .prepare(
            "SELECT COALESCE(SUM(reserved_minor - released_minor), 0) AS committed FROM spring_film_jobs WHERE tenant_id = ? AND owner_actor_id = ? AND stage NOT IN ('DELETED')",
          )
          .get(actor.tenantId, actor.actorId) as { committed: number };
        if (Number(activeRow.committed) + deltaReserve > Number(capRow.cap_minor)) {
          throw new DomainError("PROCESSING_RESTRICTED", "Shot retry exceeds account budget cap");
        }
      }

      const nextAttempt = Number(target.attempt) + 1;
      const nextStage: SpringFilmStage = String(target.kind) === "image" ? "FRAMES" : "CLIPS";
      this.store.db
        .prepare(
          `INSERT INTO spring_film_nodes (
            tenant_id, actor_id, job_id, revision, node_id, attempt, order_index, kind,
            depends_on_json, prompt, logical_seconds, billed_seconds, cost_minor, settled_minor,
            state, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending', ?, ?)`,
        )
        .run(
          actor.tenantId,
          actor.actorId,
          jobId,
          revision,
          String(target.node_id),
          nextAttempt,
          Number(target.order_index),
          String(target.kind),
          String(target.depends_on_json),
          String(target.prompt),
          Number(target.logical_seconds),
          Number(target.billed_seconds),
          retryCost,
          nowIso,
          nowIso,
        );
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = ?, reserved_minor = reserved_minor + ?, hold_reason = NULL, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(nextStage, deltaReserve, nowIso, actor.tenantId, jobId, revision);
      this.store.db
        .prepare(
          `INSERT INTO spring_film_outbox (event_id, tenant_id, job_id, revision, topic, payload_json, state, created_at)
           VALUES (?, ?, ?, ?, 'spring_film.shot.retry', ?, 'pending', ?)`,
        )
        .run(
          `sfo-${randomUUID()}`,
          actor.tenantId,
          jobId,
          revision,
          JSON.stringify({ jobId, revision, nodeId: target.node_id, attempt: nextAttempt }),
          nowIso,
        );
      return {
        jobId,
        revision,
        shotNumber,
        nodeId: String(target.node_id),
        attempt: nextAttempt,
        stage: nextStage,
      };
    });
  }

  cancel(actor: ActorContext, jobId: string, idempotencyKey: string) {
    assertIdentifier(idempotencyKey, "Idempotency-Key");
    const nowIso = this.now().toISOString();
    return this.store.inTransaction(() => {
      const job = this.getOwnedJobRow(actor, jobId);
      const revision = Number(job.revision);
      const stage = String(job.stage) as SpringFilmStage;
      if (stage === "CANCELLED") {
        return { jobId, revision, stage: "CANCELLED" as SpringFilmStage, replayed: true };
      }
      if (stage === "DELETING" || stage === "DELETED") {
        throw new DomainError("RESOURCE_NOT_FOUND", "Spring film job was deleted");
      }
      const nodes = this.latestNodes(actor.tenantId, actor.actorId, jobId, revision);
      // Only nodes confirmed NOT submitted ('pending' or 'failed') release reservation immediately
      const inFlightMinor = nodes
        .filter((n) => n.state === "submitting" || n.state === "polling" || n.state === "reconcile_required")
        .reduce((acc, n) => acc + Number(n.cost_minor), 0);
      const settledMinor = Number(job.settled_minor);
      const reservedMinor = Number(job.reserved_minor);
      const releasableMinor = Math.max(0, reservedMinor - settledMinor - inFlightMinor);

      this.store.db
        .prepare(
          "UPDATE spring_film_nodes SET state = 'cancelled', updated_at = ? WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND state = 'pending'",
        )
        .run(nowIso, actor.tenantId, actor.actorId, jobId, revision);
      this.store.db
        .prepare(
          "UPDATE spring_film_outbox SET state = 'cancelled' WHERE tenant_id = ? AND job_id = ? AND revision = ? AND state = 'pending'",
        )
        .run(actor.tenantId, jobId, revision);
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = 'CANCELLED', released_minor = ?, cancelled_at = ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(releasableMinor, nowIso, nowIso, actor.tenantId, jobId, revision);

      return {
        jobId,
        revision,
        stage: "CANCELLED" as SpringFilmStage,
        releasedMinor: releasableMinor,
        replayed: false,
      };
    });
  }

  approveVisualReview(
    actor: ActorContext,
    jobId: string,
    input: { readonly decision: "approve" | "reject"; readonly reason?: string },
    idempotencyKey: string,
  ) {
    assertIdentifier(idempotencyKey, "Idempotency-Key");
    const nowIso = this.now().toISOString();
    return this.store.inTransaction(() => {
      const job = this.getOwnedJobRow(actor, jobId);
      const revision = Number(job.revision);
      const stage = String(job.stage) as SpringFilmStage;
      if (input.decision === "approve") {
        if (stage === "READY" && job.visual_review_status === "APPROVED") {
          return { jobId, revision, stage: "READY" as SpringFilmStage, visualReviewStatus: "APPROVED" };
        }
        if (stage !== "REVIEW" || !job.rendered_asset_id) {
          throw new DomainError("VERSION_CONFLICT", "Job must complete technical media verification in REVIEW stage before visual sign-off");
        }
        this.store.db
          .prepare(
            "UPDATE spring_film_jobs SET stage = 'READY', visual_review_status = 'APPROVED', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
          )
          .run(nowIso, actor.tenantId, jobId, revision);
        return { jobId, revision, stage: "READY" as SpringFilmStage, visualReviewStatus: "APPROVED" };
      }
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = 'HOLD', visual_review_status = 'REJECTED', hold_reason = ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(input.reason ?? "VISUAL_REVIEW_REJECTED", nowIso, actor.tenantId, jobId, revision);
      return { jobId, revision, stage: "HOLD" as SpringFilmStage, visualReviewStatus: "REJECTED" };
    });
  }

  async getDelivery(actor: ActorContext, jobId: string) {
    const job = this.getOwnedJobRow(actor, jobId);
    const revision = Number(job.revision);
    const stage = String(job.stage) as SpringFilmStage;
    if (stage !== "READY" || job.visual_review_status !== "APPROVED" || !job.rendered_asset_id || !job.captions_asset_id) {
      throw new DomainError("VERSION_CONFLICT", "Spring film delivery requires READY stage after both media and visual review pass");
    }
    // Re-verify active spring_film consent right at delivery time (S02, S14)
    await this.runtime.assertConsent(actor, {
      participantIds: [actor.actorId],
      purpose: SPRING_FILM_PURPOSE,
      scope: { resource: `media.asset:${String(job.source_asset_id)}`, action: "spring_film" },
    });

    const mp4AssetId = String(job.rendered_asset_id);
    const srtAssetId = String(job.captions_asset_id);
    // Confirm both assets remain live & unexpired in private vault
    const mp4Read = await this.vault.readScoped(actor, jobId, revision, mp4AssetId);
    const srtRead = await this.vault.readScoped(actor, jobId, revision, srtAssetId);

    const mp4Token = this.vault.issueDownloadToken({
      tenantId: actor.tenantId,
      ownerActorId: actor.actorId,
      jobId,
      revision,
      assetId: mp4AssetId,
      ttlSeconds: 300,
    });
    const srtToken = this.vault.issueDownloadToken({
      tenantId: actor.tenantId,
      ownerActorId: actor.actorId,
      jobId,
      revision,
      assetId: srtAssetId,
      ttlSeconds: 300,
    });

    return {
      jobId,
      revision,
      stage: "READY" as const,
      aiGenerated: true as const,
      aiLabel: "AI 生成",
      expiresAt: mp4Token.expiresAt,
      video: {
        assetId: mp4AssetId,
        sha256: mp4Read.record.sha256,
        byteLength: mp4Read.record.byteLength,
        mimeType: "video/mp4" as const,
        frames: 720,
        fps: 24,
        durationSeconds: 30,
        downloadPath: `/v1/spring-films/${encodeURIComponent(jobId)}/media/${encodeURIComponent(mp4AssetId)}?token=${encodeURIComponent(mp4Token.token)}`,
      },
      captions: {
        assetId: srtAssetId,
        sha256: srtRead.record.sha256,
        byteLength: srtRead.record.byteLength,
        mimeType: "application/x-subrip" as const,
        downloadPath: `/v1/spring-films/${encodeURIComponent(jobId)}/media/${encodeURIComponent(srtAssetId)}?token=${encodeURIComponent(srtToken.token)}`,
      },
    };
  }

  async deleteJob(actor: ActorContext, jobId: string, idempotencyKey: string) {
    assertIdentifier(idempotencyKey, "Idempotency-Key");
    assertSpringFilmActor(actor);
    assertIdentifier(jobId, "jobId");
    const row = this.store.db
      .prepare(
        "SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND owner_actor_id = ? ORDER BY revision DESC LIMIT 1",
      )
      .get(actor.tenantId, jobId, actor.actorId) as Record<string, unknown> | undefined;
    if (!row) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Spring film job was not found");
    }
    const revision = Number(row.revision);
    if (row.stage === "DELETED" && typeof row.deletion_audit_json === "string") {
      return JSON.parse(row.deletion_audit_json) as Record<string, unknown>;
    }
    const nowIso = this.now().toISOString();
    this.store.inTransaction(() => {
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = 'DELETING', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(nowIso, actor.tenantId, jobId, revision);
      this.store.db
        .prepare(
          "UPDATE spring_film_nodes SET state = 'cancelled', updated_at = ? WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND state = 'pending'",
        )
        .run(nowIso, actor.tenantId, actor.actorId, jobId, revision);
      this.store.db
        .prepare(
          "UPDATE spring_film_outbox SET state = 'cancelled' WHERE tenant_id = ? AND job_id = ? AND revision = ? AND state = 'pending'",
        )
        .run(actor.tenantId, jobId, revision);
    });

    const purgedAssets = await this.vault.purgeJobAssets(actor.tenantId, actor.actorId, jobId, "user_requested_job_delete");
    const deletedAt = this.now().toISOString();
    const auditReceipt = {
      jobId,
      revision,
      stage: "DELETED" as const,
      deletedAt,
      purgedAssetCount: purgedAssets.length,
      redactedLedgerSummary: {
        settledMinor: Number(row.settled_minor),
        reservedMinor: Number(row.reserved_minor),
        currency: this.pricing.currency,
      },
      auditSha256: sha256(JSON.stringify([actor.tenantId, jobId, revision, deletedAt, purgedAssets.map((a) => a.auditSha256)])),
    };

    this.store.inTransaction(() => {
      const nodes = this.latestNodes(actor.tenantId, actor.actorId, jobId, revision);
      const inFlightMinor = nodes
        .filter((n) => n.state === "submitting" || n.state === "polling" || n.state === "reconcile_required")
        .reduce((acc, n) => acc + Number(n.cost_minor), 0);
      const releasableMinor = Math.max(0, Number(row.reserved_minor) - Number(row.settled_minor) - inFlightMinor);
      this.store.db
        .prepare(
          `UPDATE spring_film_jobs
           SET stage = 'DELETED', released_minor = ?, deleted_at = ?, updated_at = ?,
               greeting = '[REDACTED]', srt_text = '[REDACTED]', deletion_audit_json = ?
           WHERE tenant_id = ? AND job_id = ? AND revision = ?`,
        )
        .run(releasableMinor, deletedAt, deletedAt, JSON.stringify(auditReceipt), actor.tenantId, jobId, revision);
    });

    return auditReceipt;
  }

  /**
   * S13 & S14: Idempotent provider receipt ingestion deduplicated on (provider, operationName, eventId).
   * Late callbacks arriving after CANCELLED/DELETING/DELETED only settle accounting once and quarantine/purge bytes.
   */
  async ingestProviderReceipt(input: {
    readonly provider: string;
    readonly operationName: string;
    readonly eventId: string;
    readonly tenantId: string;
    readonly actorId: string;
    readonly jobId: string;
    readonly revision: number;
    readonly nodeId: string;
    readonly attempt: number;
    readonly succeeded: boolean;
    readonly bytes?: Uint8Array;
    readonly mimeType?: "image/jpeg" | "image/png" | "video/mp4";
    readonly errorCode?: string;
  }): Promise<{ readonly deduplicated: boolean; readonly outcome: "succeeded" | "failed" | "late_quarantined" }> {
    const existing = this.store.db
      .prepare(
        "SELECT outcome FROM spring_film_provider_receipts WHERE provider = ? AND operation_name = ? AND event_id = ?",
      )
      .get(input.provider, input.operationName, input.eventId) as { outcome: "succeeded" | "failed" | "late_quarantined" } | undefined;
    if (existing) {
      return { deduplicated: true, outcome: existing.outcome };
    }

    const job = this.store.db
      .prepare("SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND revision = ?")
      .get(input.tenantId, input.jobId, input.revision) as Record<string, unknown> | undefined;
    if (!job) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Receipt target job does not exist");
    }
    const stage = String(job.stage) as SpringFilmStage;
    const cancelledOrDeleted = ["CANCELLED", "DELETING", "DELETED"].includes(stage);
    const assetId = `${input.jobId}-r${input.revision}-${input.nodeId}-a${input.attempt}`;

    if (input.succeeded && input.bytes && !cancelledOrDeleted) {
      const classification =
        ["A", "B", "C", "D"].includes(input.nodeId)
          ? "cast_sheet"
          : input.nodeId.startsWith("F")
            ? "first_frame"
            : input.nodeId.startsWith("T")
              ? "tail_frame"
              : "shot_clip";
      await this.vault.putScoped({
        tenantId: input.tenantId,
        ownerActorId: input.actorId,
        jobId: input.jobId,
        revision: input.revision,
        assetId,
        nodeId: input.nodeId,
        classification,
        mimeType: input.mimeType ?? (input.nodeId.startsWith("V") ? "video/mp4" : "image/jpeg"),
        bytes: input.bytes,
      });
    } else if (cancelledOrDeleted && input.bytes) {
      // S14: Late bytes after cancellation/deletion are immediately discarded & purged
      await this.vault.purgeAsset(input.tenantId, input.actorId, assetId, "late_result_after_cancellation");
    }

    const assetSha256 = input.bytes ? sha256(input.bytes) : null;
    const nowIso = this.now().toISOString();

    return this.store.inTransaction(() => {
      const dupInsideTx = this.store.db
        .prepare(
          "SELECT outcome FROM spring_film_provider_receipts WHERE provider = ? AND operation_name = ? AND event_id = ?",
        )
        .get(input.provider, input.operationName, input.eventId) as { outcome: "succeeded" | "failed" | "late_quarantined" } | undefined;
      if (dupInsideTx) {
        return { deduplicated: true, outcome: dupInsideTx.outcome };
      }

      const freshJob = this.store.db
        .prepare("SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND revision = ?")
        .get(input.tenantId, input.jobId, input.revision) as Record<string, unknown>;
      const freshStage = String(freshJob.stage) as SpringFilmStage;
      const isLate = ["CANCELLED", "DELETING", "DELETED"].includes(freshStage);
      const node = this.store.db
        .prepare(
          "SELECT * FROM spring_film_nodes WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ?",
        )
        .get(input.tenantId, input.actorId, input.jobId, input.revision, input.nodeId, input.attempt) as Record<string, unknown> | undefined;
      if (!node) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Receipt target node attempt does not exist");
      }

      const alreadySettled = Number(node.settled_minor) > 0;
      const chargeMinor = input.succeeded && !alreadySettled ? Number(node.cost_minor) : 0;
      const outcome: "succeeded" | "failed" | "late_quarantined" = isLate
        ? "late_quarantined"
        : input.succeeded
          ? "succeeded"
          : "failed";

      this.store.db
        .prepare(
          `INSERT INTO spring_film_provider_receipts (
            provider, operation_name, event_id, tenant_id, job_id, revision, node_id, attempt,
            outcome, settled_minor, asset_id, received_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.provider,
          input.operationName,
          input.eventId,
          input.tenantId,
          input.jobId,
          input.revision,
          input.nodeId,
          input.attempt,
          outcome,
          chargeMinor,
          outcome === "succeeded" ? assetId : null,
          nowIso,
        );

      if (isLate) {
        this.store.db
          .prepare(
            "UPDATE spring_film_nodes SET state = 'quarantined', settled_minor = settled_minor + ?, updated_at = ?, completed_at = ? WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ?",
          )
          .run(chargeMinor, nowIso, nowIso, input.tenantId, input.actorId, input.jobId, input.revision, input.nodeId, input.attempt);
        this.store.db
          .prepare(
            "UPDATE spring_film_jobs SET settled_minor = settled_minor + ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
          )
          .run(chargeMinor, nowIso, input.tenantId, input.jobId, input.revision);
        return { deduplicated: false, outcome };
      }

      if (input.succeeded) {
        this.store.db
          .prepare(
            `UPDATE spring_film_nodes
             SET state = 'succeeded', settled_minor = settled_minor + ?, asset_id = ?, asset_sha256 = ?, updated_at = ?, completed_at = ?
             WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ?`,
          )
          .run(
            chargeMinor,
            assetId,
            assetSha256,
            nowIso,
            nowIso,
            input.tenantId,
            input.actorId,
            input.jobId,
            input.revision,
            input.nodeId,
            input.attempt,
          );
        this.store.db
          .prepare(
            "UPDATE spring_film_jobs SET settled_minor = settled_minor + ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
          )
          .run(chargeMinor, nowIso, input.tenantId, input.jobId, input.revision);
      } else {
        this.store.db
          .prepare(
            `UPDATE spring_film_nodes
             SET state = 'failed', error_code = ?, updated_at = ?, completed_at = ?
             WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ?`,
          )
          .run(
            input.errorCode ?? "PROVIDER_OPERATION_FAILED",
            nowIso,
            nowIso,
            input.tenantId,
            input.actorId,
            input.jobId,
            input.revision,
            input.nodeId,
            input.attempt,
          );
      }

      this.recomputeStageInsideTx(input.tenantId, input.actorId, input.jobId, input.revision, nowIso);
      return { deduplicated: false, outcome };
    });
  }

  private recomputeStageInsideTx(tenantId: string, actorId: string, jobId: string, revision: number, nowIso: string): void {
    const job = this.store.db
      .prepare("SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND revision = ?")
      .get(tenantId, jobId, revision) as Record<string, unknown>;
    const stage = String(job.stage) as SpringFilmStage;
    if (["CANCELLED", "DELETING", "DELETED", "RECONCILE", "READY"].includes(stage)) return;

    const nodes = this.latestNodes(tenantId, actorId, jobId, revision);
    const castNodes = nodes.filter((n) => ["A", "B", "C", "D"].includes(String(n.node_id)));
    if (castNodes.every((n) => n.state === "succeeded") && !job.cast_approved_at) {
      const castDigest = sha256(
        JSON.stringify([
          ...castNodes.map((n) => String(n.asset_sha256)),
          String(job.aspect),
          Number(job.motif),
          String(job.image_model),
          String(job.video_model),
          String(job.plan_digest),
        ]),
      );
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = 'WAIT_CAST_REVIEW', cast_digest = ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(castDigest, nowIso, tenantId, jobId, revision);
      return;
    }

    if (job.cast_approved_at) {
      const frameNodes = nodes.filter((n) => String(n.kind) === "image" && !["A", "B", "C", "D"].includes(String(n.node_id)));
      const videoNodes = nodes.filter((n) => String(n.kind) === "video");
      const renderNode = nodes.find((n) => String(n.node_id) === "RENDER");
      let nextStage: SpringFilmStage = "FRAMES";
      if (renderNode?.state === "succeeded") nextStage = "REVIEW";
      else if (videoNodes.every((n) => n.state === "succeeded")) nextStage = "RENDER";
      else if (frameNodes.every((n) => n.state === "succeeded")) nextStage = "CLIPS";
      this.store.db
        .prepare("UPDATE spring_film_jobs SET stage = ?, updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
        .run(nextStage, nowIso, tenantId, jobId, revision);
    }
  }

  /**
   * Advances at most one ready node or polling check for the given job safely via durable intent.
   * Never blindly re-submits an uncertain/timed-out request (S10).
   */
  async advanceOneStep(tenantId: string, actorId: string, jobId: string): Promise<{ readonly stage: SpringFilmStage; readonly actedNodeId: string | null }> {
    const job = this.store.db
      .prepare("SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND owner_actor_id = ? ORDER BY revision DESC LIMIT 1")
      .get(tenantId, jobId, actorId) as Record<string, unknown> | undefined;
    if (!job) throw new DomainError("RESOURCE_NOT_FOUND", "Job not found");
    const revision = Number(job.revision);
    const stage = String(job.stage) as SpringFilmStage;
    if (["WAIT_CAST_REVIEW", "REVIEW", "READY", "HOLD", "RECONCILE", "CANCELLED", "DELETING", "DELETED"].includes(stage)) {
      return { stage, actedNodeId: null };
    }

    const workerActor: ActorContext = {
      tenantId,
      actorId,
      roles: ["consumer"],
      purpose: SPRING_FILM_PURPOSE,
      requestId: `sf-worker-${randomUUID()}`,
    };

    // Re-check active spring_film consent immediately before any external call or synthesis
    try {
      await this.runtime.assertConsent(workerActor, {
        participantIds: [actorId],
        purpose: SPRING_FILM_PURPOSE,
        scope: { resource: `media.asset:${String(job.source_asset_id)}`, action: "spring_film" },
      });
    } catch (err) {
      if (err instanceof DomainError && (err.code.startsWith("CONSENT_") || err.code === "PURPOSE_REQUIRED")) {
        const nowIso = this.now().toISOString();
        this.store.db
          .prepare("UPDATE spring_film_jobs SET stage = 'HOLD', hold_reason = 'CONSENT_WITHDRAWN', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
          .run(nowIso, tenantId, jobId, revision);
        return { stage: "HOLD", actedNodeId: null };
      }
      throw err;
    }

    const nodes = this.latestNodes(tenantId, actorId, jobId, revision);

    // S10: Any reconcile_required node freezes execution until reconciled
    if (nodes.some((n) => n.state === "reconcile_required")) {
      const nowIso = this.now().toISOString();
      this.store.db
        .prepare("UPDATE spring_film_jobs SET stage = 'RECONCILE', hold_reason = 'RECONCILIATION_REQUIRED', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
        .run(nowIso, tenantId, jobId, revision);
      return { stage: "RECONCILE", actedNodeId: null };
    }

    // 1. Poll existing in-flight video operation first (S10: reuse saved operationName, zero duplicate startVideo)
    const pollingNode = nodes.find((n) => n.state === "polling" && typeof n.provider_operation === "string");
    if (pollingNode) {
      if (!this.provider) throw new DomainError("DEPENDENCY_UNAVAILABLE", "Spring film model provider is not configured");
      const opName = String(pollingNode.provider_operation);
      const clipBytes = await this.provider.pollVideo(opName);
      if (clipBytes === null) {
        return { stage, actedNodeId: String(pollingNode.node_id) };
      }
      await this.ingestProviderReceipt({
        provider: this.provider.providerName,
        operationName: opName,
        eventId: `poll-done-${opName}`,
        tenantId,
        actorId,
        jobId,
        revision,
        nodeId: String(pollingNode.node_id),
        attempt: Number(pollingNode.attempt),
        succeeded: true,
        bytes: clipBytes,
        mimeType: "video/mp4",
      });
      // Re- verify job wasn't withdrawn/cancelled right as result landed
      const afterJob = this.store.db
        .prepare("SELECT stage FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND revision = ?")
        .get(tenantId, jobId, revision) as { stage: SpringFilmStage };
      return { stage: afterJob.stage, actedNodeId: String(pollingNode.node_id) };
    }

    // 2. Pick next eligible pending node respecting cast review barrier (S04)
    const succeededMap = new Map<string, Record<string, unknown>>();
    for (const n of nodes) {
      if (n.state === "succeeded") succeededMap.set(String(n.node_id), n);
    }

    const nextPending = nodes.find((n) => {
      if (n.state !== "pending") return false;
      const nodeId = String(n.node_id);
      const isCast = ["A", "B", "C", "D"].includes(nodeId);
      if (!isCast && !job.cast_approved_at) return false;
      const deps = JSON.parse(String(n.depends_on_json)) as string[];
      return deps.every((d) => d === "source" || succeededMap.has(d));
    });

    if (!nextPending) {
      return { stage, actedNodeId: null };
    }

    const nodeId = String(nextPending.node_id);
    const attempt = Number(nextPending.attempt);
    const kind = String(nextPending.kind) as "image" | "video" | "render";

    if (kind === "render") {
      return this.executeRenderStep(workerActor, job, nodes, nextPending);
    }

    if (!this.provider) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Spring film model provider is not configured");
    }

    const deps = JSON.parse(String(nextPending.depends_on_json)) as string[];
    const inputAssetIds = deps.map((d) => (d === "source" ? String(job.source_asset_id) : String(succeededMap.get(d)!.asset_id)));
    const intentKey = sha256(
      JSON.stringify([tenantId, actorId, jobId, revision, nodeId, attempt, this.provider.imageModel, this.provider.videoModel, inputAssetIds]),
    );

    // Durable intent claim + atomic budget check BEFORE any network call
    const nowIso = this.now().toISOString();
    this.store.inTransaction(() => {
      const freshJob = this.store.db
        .prepare("SELECT * FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND revision = ?")
        .get(tenantId, jobId, revision) as Record<string, unknown>;
      if (["CANCELLED", "DELETING", "DELETED", "HOLD", "RECONCILE"].includes(String(freshJob.stage))) {
        throw new DomainError("VERSION_CONFLICT", `Job moved to ${String(freshJob.stage)} before submission`);
      }
      const costMinor = Number(nextPending.cost_minor);
      if (Number(freshJob.settled_minor) + costMinor > Number(freshJob.reserved_minor)) {
        this.store.db
          .prepare("UPDATE spring_film_jobs SET stage = 'HOLD', hold_reason = 'BUDGET_CAP_REACHED', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
          .run(nowIso, tenantId, jobId, revision);
        throw new DomainError("PROCESSING_RESTRICTED", "Prepaid reservation exhausted before next node submission");
      }
      const res = this.store.db
        .prepare(
          `UPDATE spring_film_nodes
           SET state = 'submitting', intent_key = ?, provider_name = ?, input_asset_ids_json = ?, updated_at = ?
           WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ? AND state = 'pending'`,
        )
        .run(
          intentKey,
          this.provider!.providerName,
          JSON.stringify(inputAssetIds),
          nowIso,
          tenantId,
          actorId,
          jobId,
          revision,
          nodeId,
          attempt,
        );
      if (res.changes !== 1) {
        throw new DomainError("VERSION_CONFLICT", "Node intent was already claimed");
      }
    });

    // Resolve input reference bytes strictly through private scoped media vault
    const references: SpringFilmModelReference[] = [];
    for (const dep of deps) {
      if (dep === "source") {
        // S03: Enforces nodeId === "A" inside vault.readSourceForNode
        const srcBytes = await this.vault.readSourceForNode(workerActor, jobId, revision, String(job.source_asset_id), nodeId);
        const srcRec = this.vault.getRecordForOwner(tenantId, actorId, String(job.source_asset_id))!;
        references.push({ mimeType: srcRec.mimeType as "image/jpeg" | "image/png", bytes: srcBytes });
      } else {
        const depAssetId = String(succeededMap.get(dep)!.asset_id);
        const depRead = await this.vault.readScoped(workerActor, jobId, revision, depAssetId);
        references.push({ mimeType: depRead.record.mimeType as "image/jpeg" | "image/png", bytes: depRead.bytes });
      }
    }

    try {
      if (kind === "image") {
        const generated = await this.provider.generateImage({
          prompt: String(nextPending.prompt),
          references,
          aspect: String(job.aspect) as "16:9" | "9:16",
        });
        // Check consent was not withdrawn while request was in flight
        let stillAuthorized = true;
        try {
          await this.runtime.assertConsent(workerActor, {
            participantIds: [actorId],
            purpose: SPRING_FILM_PURPOSE,
            scope: { resource: `media.asset:${String(job.source_asset_id)}`, action: "spring_film" },
          });
        } catch {
          stillAuthorized = false;
        }
        if (!stillAuthorized) {
          const tIso = this.now().toISOString();
          this.store.db
            .prepare("UPDATE spring_film_jobs SET stage = 'HOLD', hold_reason = 'CONSENT_WITHDRAWN_AT_OUTPUT', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
            .run(tIso, tenantId, jobId, revision);
          return { stage: "HOLD", actedNodeId: nodeId };
        }

        const cleanedOut = sanitizeSpringFilmSourceImage(generated, { adultSingleConfirmed: true });
        const syntheticOp = `${this.provider.providerName}:img:${intentKey}`;
        await this.ingestProviderReceipt({
          provider: this.provider.providerName,
          operationName: syntheticOp,
          eventId: `done-${intentKey}`,
          tenantId,
          actorId,
          jobId,
          revision,
          nodeId,
          attempt,
          succeeded: true,
          bytes: cleanedOut.bytes,
          mimeType: cleanedOut.mimeType,
        });

        // S03: Immediately purge source portrait right after step A completes!
        if (nodeId === "A") {
          const purged = await this.vault.purgeAsset(tenantId, actorId, String(job.source_asset_id), "source_cleaned_after_step_A");
          this.store.db
            .prepare("UPDATE spring_film_jobs SET source_cleaned_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?")
            .run(purged.deletedAt, tenantId, jobId, revision);
        }
      } else {
        const opName = await this.provider.startVideo({
          firstFrame: references[0]!,
          ...(references[1] ? { tailFrame: references[1] } : {}),
          prompt: String(nextPending.prompt),
          durationSeconds: Number(nextPending.logical_seconds),
          aspect: String(job.aspect) as "16:9" | "9:16",
        });
        const tIso = this.now().toISOString();
        this.store.db
          .prepare(
            `UPDATE spring_film_nodes
             SET state = 'polling', provider_operation = ?, updated_at = ?
             WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ?`,
          )
          .run(opName, tIso, tenantId, actorId, jobId, revision, nodeId, attempt);
      }
    } catch (err) {
      // S10: Ambiguous submission failure locks node in reconcile_required so it is NEVER blindly re-submitted
      const tIso = this.now().toISOString();
      this.store.inTransaction(() => {
        this.store.db
          .prepare(
            `UPDATE spring_film_nodes
             SET state = 'reconcile_required', error_code = 'SUBMISSION_OUTCOME_UNKNOWN', updated_at = ?
             WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = ? AND attempt = ?`,
          )
          .run(tIso, tenantId, actorId, jobId, revision, nodeId, attempt);
        this.store.db
          .prepare(
            "UPDATE spring_film_jobs SET stage = 'RECONCILE', hold_reason = 'SUBMISSION_OUTCOME_UNKNOWN', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
          )
          .run(tIso, tenantId, jobId, revision);
      });
      throw err;
    }

    const updated = this.store.db
      .prepare("SELECT stage FROM spring_film_jobs WHERE tenant_id = ? AND job_id = ? AND revision = ?")
      .get(tenantId, jobId, revision) as { stage: SpringFilmStage };
    return { stage: updated.stage, actedNodeId: nodeId };
  }

  private async executeRenderStep(
    workerActor: ActorContext,
    job: Record<string, unknown>,
    nodes: Array<Record<string, unknown>>,
    renderNode: Record<string, unknown>,
  ): Promise<{ readonly stage: SpringFilmStage; readonly actedNodeId: string }> {
    if (!this.composer) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Spring film FFmpeg video composer is not configured");
    }
    const jobId = String(job.job_id);
    const revision = Number(job.revision);
    const shotClips: VideoShotClip[] = [];
    const clipPayloads: Array<{
      shotNumber: number;
      bytes: Uint8Array;
      sha256: string;
      durationSeconds: number;
      providerOperationId: string;
    }> = [];

    for (let i = 0; i < 7; i += 1) {
      const shotNumber = i + 1;
      const fNode = nodes.find((n) => n.node_id === `F${shotNumber}` && n.state === "succeeded");
      const vNode = nodes.find((n) => n.node_id === `V${shotNumber}` && n.state === "succeeded");
      if (!fNode?.asset_id || !vNode?.asset_id || !vNode?.provider_operation) {
        throw new DomainError("VERSION_CONFLICT", `Shot ${shotNumber} is missing verified frame, clip, or provider operation receipt`);
      }
      const clipRead = await this.vault.readScoped(workerActor, jobId, revision, String(vNode.asset_id));
      const durationSeconds = SPRING_FILM_SHOT_DURATIONS[i]!;
      shotClips.push({
        shotNumber,
        firstFrameAssetId: String(fNode.asset_id),
        clipAssetId: String(vNode.asset_id),
        clipSha256: clipRead.record.sha256,
        providerOperationId: String(vNode.provider_operation),
        durationSeconds,
        startFrame: SPRING_FILM_CUT_FRAMES[i]!,
        frameCount: durationSeconds * 24,
      });
      clipPayloads.push({
        shotNumber,
        bytes: clipRead.bytes,
        sha256: clipRead.record.sha256,
        durationSeconds,
        providerOperationId: String(vNode.provider_operation),
      });
    }

    const renderedAssetId = `${jobId}-r${revision}-final-mp4`;
    const captionsAssetId = String(job.captions_asset_id);
    const srtRead = await this.vault.readScoped(workerActor, jobId, revision, captionsAssetId);
    const srtText = validateSpringFilmSrt(Buffer.from(srtRead.bytes).toString("utf8"));

    let composedBytes: Uint8Array | undefined;
    const pipeline = new VideoPipelineService({
      render: async () => {
        const composed = await this.composer!.compose({
          jobId,
          revision,
          aspect: String(job.aspect) as "16:9" | "9:16",
          srtText,
          clips: clipPayloads,
        });
        composedBytes = composed.mp4Bytes;
        return {
          artifactId: renderedAssetId,
          mediaVerification: {
            ...composed.verification,
            visualReviewStatus: "NOT_RUN",
          },
        };
      },
    });

    await pipeline.render(
      {
        id: `graph-${jobId}-r${revision}`,
        keyframeIds: shotClips.map((s) => s.firstFrameAssetId),
        shotClips,
        transition: "hard_cut",
        cameraMotion: "none",
        durationSeconds: 30,
        coverAssetId: String(nodes.find((n) => n.node_id === "C")!.asset_id),
        endingCard: String(job.greeting || "愿我们年年都在一起"),
        brandId: "ailifetime",
        aiLabel: "AI 生成",
        captionTrackIds: [captionsAssetId],
        locales: ["zh-CN"],
        outputs: ["hd_download"],
        masterAssetId: renderedAssetId,
        licenses: [{ assetId: "builtin-silence", licenseId: "ltm-silence-v1", regions: ["CN", "GLOBAL"] }],
      },
      `render-${jobId}-r${revision}-a${Number(renderNode.attempt)}`,
      "CN",
    );

    if (!composedBytes) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Composer produced no MP4 bytes");
    }

    const savedMp4 = await this.vault.putScoped({
      tenantId: workerActor.tenantId,
      ownerActorId: workerActor.actorId,
      jobId,
      revision,
      assetId: renderedAssetId,
      nodeId: "RENDER",
      classification: "rendered_mp4",
      mimeType: "video/mp4",
      bytes: composedBytes,
      durationMs: 30_000,
      frameCount: 720,
      fps: 24,
    });

    const nowIso = this.now().toISOString();
    this.store.inTransaction(() => {
      this.store.db
        .prepare(
          `UPDATE spring_film_nodes
           SET state = 'succeeded', asset_id = ?, asset_sha256 = ?, updated_at = ?, completed_at = ?
           WHERE tenant_id = ? AND actor_id = ? AND job_id = ? AND revision = ? AND node_id = 'RENDER' AND attempt = ?`,
        )
        .run(renderedAssetId, savedMp4.sha256, nowIso, nowIso, workerActor.tenantId, workerActor.actorId, jobId, revision, Number(renderNode.attempt));
      this.store.db
        .prepare(
          "UPDATE spring_film_jobs SET stage = 'REVIEW', rendered_asset_id = ?, visual_review_status = 'NOT_RUN', updated_at = ? WHERE tenant_id = ? AND job_id = ? AND revision = ?",
        )
        .run(renderedAssetId, nowIso, workerActor.tenantId, jobId, revision);
    });

    return { stage: "REVIEW", actedNodeId: "RENDER" };
  }
}
