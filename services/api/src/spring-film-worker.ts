import { randomUUID } from "node:crypto";
import type { SpringFilmService, SpringFilmStage, SqliteSpringFilmStore } from "./spring-film.js";

export interface SpringFilmWorkerStepEvent {
  readonly workerId: string;
  readonly tenantId: string;
  readonly jobId: string;
  readonly stage: SpringFilmStage;
  readonly actedNodeId: string | null;
}

export interface SpringFilmWorkerOptions {
  readonly store: SqliteSpringFilmStore;
  readonly service: SpringFilmService;
  readonly workerId?: string;
  readonly leaseDurationMs?: number;
  readonly batchSize?: number;
  readonly now?: () => Date;
  readonly onStep?: (event: SpringFilmWorkerStepEvent) => void;
  readonly onError?: (error: unknown) => void;
}

const RUNNABLE_STAGES = ["RECEIVED", "CAST", "FRAMES", "CLIPS", "RENDER"] as const;

/**
 * Standalone background queue worker for Spring30 jobs per contracts/implementation.md.
 * Keeps long-running model & media tasks out of synchronous HTTP handlers and coordinates
 * multi-worker concurrency via SQLite WAL job leases.
 */
export class SpringFilmWorker {
  readonly workerId: string;
  private readonly store: SqliteSpringFilmStore;
  private readonly service: SpringFilmService;
  private readonly leaseDurationMs: number;
  private readonly batchSize: number;
  private readonly now: () => Date;
  private readonly onStep: ((event: SpringFilmWorkerStepEvent) => void) | undefined;
  private readonly onError: ((error: unknown) => void) | undefined;

  constructor(options: SpringFilmWorkerOptions) {
    this.store = options.store;
    this.service = options.service;
    this.workerId = options.workerId ?? `sf-worker-${randomUUID()}`;
    this.leaseDurationMs = Math.max(1_000, options.leaseDurationMs ?? 30_000);
    this.batchSize = Math.max(1, Math.min(32, options.batchSize ?? 4));
    this.now = options.now ?? (() => new Date());
    this.onStep = options.onStep;
    this.onError = options.onError;
    this.store.db.exec(`
      CREATE TABLE IF NOT EXISTS spring_film_worker_leases (
        tenant_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        worker_id TEXT NOT NULL,
        leased_until_ms INTEGER NOT NULL,
        PRIMARY KEY (tenant_id, job_id)
      );
    `);
  }

  private claimNextJob(): { tenantId: string; ownerActorId: string; jobId: string } | null {
    const nowMs = this.now().getTime();
    const untilMs = nowMs + this.leaseDurationMs;
    return this.store.inTransaction(() => {
      const candidates = this.store.db
        .prepare(
          `SELECT j.tenant_id, j.owner_actor_id, j.job_id, j.revision
           FROM spring_film_jobs j
           WHERE j.stage IN (${RUNNABLE_STAGES.map(() => "?").join(",")})
             AND j.revision = (
               SELECT MAX(j2.revision) FROM spring_film_jobs j2
               WHERE j2.tenant_id = j.tenant_id AND j2.job_id = j.job_id
             )
             AND NOT EXISTS (
               SELECT 1 FROM spring_film_worker_leases l
               WHERE l.tenant_id = j.tenant_id
                 AND l.job_id = j.job_id
                 AND l.leased_until_ms > ?
             )
           ORDER BY j.updated_at ASC
           LIMIT 1`,
        )
        .all(...RUNNABLE_STAGES, nowMs) as Array<Record<string, unknown>>;
      const first = candidates[0];
      if (!first) return null;
      const tenantId = String(first.tenant_id);
      const ownerActorId = String(first.owner_actor_id);
      const jobId = String(first.job_id);
      this.store.db
        .prepare(
          `INSERT INTO spring_film_worker_leases (tenant_id, job_id, worker_id, leased_until_ms)
           VALUES (?, ?, ?, ?)
           ON CONFLICT (tenant_id, job_id) DO UPDATE SET
             worker_id = excluded.worker_id,
             leased_until_ms = excluded.leased_until_ms`,
        )
        .run(tenantId, jobId, this.workerId, untilMs);
      return { tenantId, ownerActorId, jobId };
    });
  }

  private releaseLease(tenantId: string, jobId: string): void {
    this.store.inTransaction(() => {
      this.store.db
        .prepare("DELETE FROM spring_film_worker_leases WHERE tenant_id = ? AND job_id = ? AND worker_id = ?")
        .run(tenantId, jobId, this.workerId);
    });
  }

  private markOutboxPublished(tenantId: string, jobId: string): void {
    const nowIso = this.now().toISOString();
    this.store.inTransaction(() => {
      this.store.db
        .prepare(
          "UPDATE spring_film_outbox SET state = 'published', published_at = ? WHERE tenant_id = ? AND job_id = ? AND state = 'pending'",
        )
        .run(nowIso, tenantId, jobId);
    });
  }

  async runOnce(): Promise<{ readonly processedCount: number; readonly events: readonly SpringFilmWorkerStepEvent[] }> {
    const events: SpringFilmWorkerStepEvent[] = [];
    for (let i = 0; i < this.batchSize; i += 1) {
      const claimed = this.claimNextJob();
      if (!claimed) break;
      try {
        const result = await this.service.advanceOneStep(claimed.tenantId, claimed.ownerActorId, claimed.jobId);
        this.markOutboxPublished(claimed.tenantId, claimed.jobId);
        const ev: SpringFilmWorkerStepEvent = {
          workerId: this.workerId,
          tenantId: claimed.tenantId,
          jobId: claimed.jobId,
          stage: result.stage,
          actedNodeId: result.actedNodeId,
        };
        events.push(ev);
        this.onStep?.(ev);
        if (result.actedNodeId === null) break;
      } finally {
        this.releaseLease(claimed.tenantId, claimed.jobId);
      }
    }
    return { processedCount: events.length, events };
  }

  async start(options: { readonly pollIntervalMs?: number; readonly signal: AbortSignal }): Promise<void> {
    const pollMs = Math.max(5, options.pollIntervalMs ?? 250);
    while (!options.signal.aborted) {
      try {
        const { processedCount } = await this.runOnce();
        if (processedCount > 0 || options.signal.aborted) continue;
      } catch (error) {
        this.onError?.(error);
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, pollMs);
        options.signal.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true },
        );
      });
    }
  }
}
