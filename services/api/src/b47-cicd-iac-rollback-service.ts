import type { Pool, PoolClient } from "pg";
import {
  B47DomainError,
  evaluateB47CiPipeline,
  evaluateB47IacCompliance,
  evaluateB47MigrationGate,
  evaluateB47ProgressiveRollout,
  sha256Hex,
  verifyB47ArtifactPromotion,
  type B47ArtifactManifest,
  type B47CiEvaluationResult,
  type B47CiGateResult,
  type B47DependencyDigestCheck,
  type B47IacResourceState,
  type B47MigrationGateInput,
  type B47ReleaseStage,
  type B47RolloutEvaluationInput,
  type B47RolloutEvaluationResult,
} from "./b47-cicd-iac-rollback-engine.js";

export interface B47ServiceConfig {
  artifactSigningSecret: string;
}

export interface B47ReleaseCandidateRecord {
  releaseId: string;
  tenantId: string;
  commitSha: string;
  artifactDigestSha256: string;
  stage: B47ReleaseStage;
  ciPassed: boolean;
  b49CertificateId: string | null;
  updatedAtIso: string;
}

const B47_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b47_release_candidates (
  tenant_id TEXT NOT NULL,
  release_id TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  artifact_digest_sha256 TEXT NOT NULL,
  stage TEXT NOT NULL,
  ci_passed BOOLEAN NOT NULL,
  b49_certificate_id TEXT,
  manifest_json JSONB NOT NULL,
  ci_report_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, release_id)
);

CREATE TABLE IF NOT EXISTS b47_migration_gates (
  tenant_id TEXT NOT NULL,
  migration_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  allowed BOOLEAN NOT NULL,
  reason_codes_json JSONB NOT NULL,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, migration_id)
);

CREATE TABLE IF NOT EXISTS b47_rollout_events (
  tenant_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  release_id TEXT NOT NULL,
  from_stage TEXT NOT NULL,
  to_stage TEXT NOT NULL,
  action TEXT NOT NULL,
  reason_codes_json JSONB NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, event_id)
);

ALTER TABLE b47_release_candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE b47_release_candidates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b47_release_candidates_tenant ON b47_release_candidates;
CREATE POLICY b47_release_candidates_tenant ON b47_release_candidates
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b47_migration_gates ENABLE ROW LEVEL SECURITY;
ALTER TABLE b47_migration_gates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b47_migration_gates_tenant ON b47_migration_gates;
CREATE POLICY b47_migration_gates_tenant ON b47_migration_gates
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b47_rollout_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE b47_rollout_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b47_rollout_events_tenant ON b47_rollout_events;
CREATE POLICY b47_rollout_events_tenant ON b47_rollout_events
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

function mapReleaseRow(row: Record<string, unknown>): B47ReleaseCandidateRecord {
  return {
    releaseId: String(row.release_id),
    tenantId: String(row.tenant_id),
    commitSha: String(row.commit_sha),
    artifactDigestSha256: String(row.artifact_digest_sha256),
    stage: String(row.stage) as B47ReleaseStage,
    ciPassed: Boolean(row.ci_passed),
    b49CertificateId: row.b49_certificate_id ? String(row.b49_certificate_id) : null,
    updatedAtIso:
      row.updated_at instanceof Date ? row.updated_at.toISOString() : String(row.updated_at),
  };
}

export class B47CicdIacRollbackService {
  private readonly pool: Pool;
  private readonly config: B47ServiceConfig;

  constructor(pool: Pool, config: B47ServiceConfig) {
    this.pool = pool;
    this.config = config;
    if (!config.artifactSigningSecret) {
      throw new B47DomainError("B47_CONFIG_INVALID", "artifactSigningSecret is required.", 500);
    }
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B47_SCHEMA_SQL);
  }

  private async withTenantTx<T>(tenantId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const res = await fn(client);
      await client.query("COMMIT");
      return res;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async registerReleaseCandidate(params: {
    tenantId: string;
    releaseId: string;
    manifest: B47ArtifactManifest;
    gates: B47CiGateResult[];
    dependencies: B47DependencyDigestCheck[];
  }): Promise<{ release: B47ReleaseCandidateRecord; ciReport: B47CiEvaluationResult }> {
    const ciReport = evaluateB47CiPipeline(params.gates, params.dependencies);
    if (!ciReport.passed) {
      throw new B47DomainError(
        "B47_CI_GATE_FAILED",
        `CI pipeline gate failed (missing=${ciReport.missingGates.join(",")}, skipped=${ciReport.skippedGates.join(",")}, failed=${ciReport.failedGates.join(",")}, poisoned=${ciReport.poisonedDependencies.join(",")}).`,
        422,
      );
    }

    verifyB47ArtifactPromotion({
      manifest: params.manifest,
      signingSecret: this.config.artifactSigningSecret,
      targetStage: "preview",
      expectedDigestSha256: params.manifest.digestSha256,
    });

    const release = await this.withTenantTx(params.tenantId, async (client) => {
      const res = await client.query(
        `
        INSERT INTO b47_release_candidates (
          tenant_id, release_id, commit_sha, artifact_digest_sha256, stage,
          ci_passed, b49_certificate_id, manifest_json, ci_report_json, updated_at
        ) VALUES ($1,$2,$3,$4,'preview',TRUE,$5,$6::jsonb,$7::jsonb,NOW())
        ON CONFLICT (tenant_id, release_id) DO NOTHING
        RETURNING *
        `,
        [
          params.tenantId,
          params.releaseId,
          params.manifest.commitSha,
          params.manifest.digestSha256.toLowerCase(),
          params.manifest.b49CertificateId,
          JSON.stringify(params.manifest),
          JSON.stringify(ciReport),
        ],
      );
      if (res.rowCount === 0) {
        const existing = await client.query(
          `SELECT * FROM b47_release_candidates WHERE tenant_id = $1 AND release_id = $2`,
          [params.tenantId, params.releaseId],
        );
        return mapReleaseRow(existing.rows[0] as Record<string, unknown>);
      }
      return mapReleaseRow(res.rows[0] as Record<string, unknown>);
    });

    return { release, ciReport };
  }

  async checkIacCompliance(resources: B47IacResourceState[]) {
    return evaluateB47IacCompliance(resources);
  }

  async recordMigrationGateCheck(tenantId: string, input: B47MigrationGateInput) {
    const result = evaluateB47MigrationGate(input);
    await this.withTenantTx(tenantId, async (client) => {
      await client.query(
        `
        INSERT INTO b47_migration_gates (
          tenant_id, migration_id, phase, allowed, reason_codes_json, checked_at
        ) VALUES ($1,$2,$3,$4,$5::jsonb,NOW())
        ON CONFLICT (tenant_id, migration_id) DO UPDATE SET
          allowed = EXCLUDED.allowed,
          reason_codes_json = EXCLUDED.reason_codes_json,
          checked_at = NOW()
        `,
        [tenantId, input.migrationId, input.phase, result.allowed, JSON.stringify(result.reasonCodes)],
      );
    });
    return result;
  }

  async executeRolloutTransition(params: {
    tenantId: string;
    releaseId: string;
    manifest: B47ArtifactManifest;
    rolloutInput: Omit<B47RolloutEvaluationInput, "currentStage">;
  }): Promise<{ release: B47ReleaseCandidateRecord; rollout: B47RolloutEvaluationResult }> {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT * FROM b47_release_candidates WHERE tenant_id = $1 AND release_id = $2 FOR UPDATE`,
        [params.tenantId, params.releaseId],
      );
      if (existing.rowCount === 0) {
        throw new B47DomainError("B47_RELEASE_NOT_FOUND", `Release ${params.releaseId} not found.`, 404);
      }
      const release = mapReleaseRow(existing.rows[0] as Record<string, unknown>);

      verifyB47ArtifactPromotion({
        manifest: params.manifest,
        signingSecret: this.config.artifactSigningSecret,
        targetStage: params.rolloutInput.targetStage,
        expectedDigestSha256: release.artifactDigestSha256,
      });

      const rollout = evaluateB47ProgressiveRollout({
        ...params.rolloutInput,
        currentStage: release.stage,
      });

      const eventId = `rev-${sha256Hex(`${params.tenantId}|${params.releaseId}|${release.stage}|${rollout.targetStage}|${rollout.action}|${Date.now()}`).slice(0, 16)}`;
      await client.query(
        `
        INSERT INTO b47_rollout_events (
          tenant_id, event_id, release_id, from_stage, to_stage, action, reason_codes_json
        ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)
        `,
        [
          params.tenantId,
          eventId,
          params.releaseId,
          release.stage,
          rollout.targetStage,
          rollout.action,
          JSON.stringify(rollout.reasonCodes),
        ],
      );

      const updated = await client.query(
        `
        UPDATE b47_release_candidates
        SET stage = $3,
            b49_certificate_id = COALESCE($4, b49_certificate_id),
            updated_at = NOW()
        WHERE tenant_id = $1 AND release_id = $2
        RETURNING *
        `,
        [params.tenantId, params.releaseId, rollout.targetStage, params.manifest.b49CertificateId],
      );

      return {
        release: mapReleaseRow(updated.rows[0] as Record<string, unknown>),
        rollout,
      };
    });
  }

  async getRelease(tenantId: string, releaseId: string): Promise<B47ReleaseCandidateRecord | null> {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT * FROM b47_release_candidates WHERE tenant_id = $1 AND release_id = $2`,
        [tenantId, releaseId],
      );
      if (res.rowCount === 0) return null;
      return mapReleaseRow(res.rows[0] as Record<string, unknown>);
    });
  }
}
