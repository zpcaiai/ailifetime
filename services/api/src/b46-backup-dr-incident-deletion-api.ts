import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B46BackupDrIncidentDeletionService,
  assertAuthenticatedB46Actor,
} from "./b46-backup-dr-incident-deletion-service.js";

export interface B46BackupDrIncidentDeletionHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly appEnvironment?: string;
  readonly now?: () => Date;
}

export type B46HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const B46_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
  "x-content-type-options": "nosniff",
});

function withB46Headers(
  extra?: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  return extra ? { ...B46_SECURITY_HEADERS, ...extra } : B46_SECURITY_HEADERS;
}

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of url.searchParams.keys()) {
    if (!allowedSet.has(key) || url.searchParams.getAll(key).length > 1) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Unexpected or duplicate query parameter '${key}' on ${label}`,
      );
    }
  }
}

function decodePathParam(raw: string, label: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new DomainError("VALIDATION_FAILED", `Malformed URL encoding in ${label}`);
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (
    typeof key !== "string" ||
    key.trim().length < 8 ||
    key.trim().length > 128 ||
    /[\u0000-\u001f\u007f]/u.test(key)
  ) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..128 printable chars) is required for B46 recovery, incident, deletion, and switch mutations",
    );
  }
  return key.trim();
}

export async function handleB46BackupDrIncidentDeletionRequest(
  input: B46BackupDrIncidentDeletionHttpInput,
): Promise<B46HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/operations/b46" && !path.startsWith("/v1/operations/b46/")) {
    return undefined;
  }

  const nowMs = (input.now === undefined ? runtime.currentTime() : input.now()).getTime();
  const isSwitchMutation =
    method === "POST" &&
    (path === "/v1/operations/b46/switches/proposals" ||
      /^\/v1\/operations\/b46\/switches\/proposals\/[^/]+\/approve$/u.test(path));

  const authMode =
    method === "GET"
      ? "read"
      : isSwitchMutation
        ? "two_person_switch"
        : method === "POST"
          ? "mutate"
          : "read";

  // Enforce authentication, RBAC, purpose, and fresh step-up BEFORE query, Idempotency-Key, or body parsing!
  assertAuthenticatedB46Actor(context, authMode, nowMs);

  const service = new B46BackupDrIncidentDeletionService(runtime, {
    ...(input.now === undefined ? {} : { now: input.now }),
    ...(input.appEnvironment === undefined ? {} : { appEnvironment: input.appEnvironment }),
  });

  // 1. Policy descriptor
  if (
    method === "GET" &&
    (path === "/v1/operations/b46" || path === "/v1/operations/b46/policy")
  ) {
    assertAllowedQueryParams(url, [], "GET /v1/operations/b46/policy");
    return Object.freeze({
      status: 200,
      headers: withB46Headers(),
      data: service.getPolicyDescriptor(context),
    });
  }

  // 2. Backup encryption keyring & crypto-shredding / key loss (Negative Case 1)
  if (path === "/v1/operations/b46/keys") {
    assertAllowedQueryParams(url, [], `${method} /v1/operations/b46/keys`);
    if (method === "GET") {
      return Object.freeze({
        status: 200,
        headers: withB46Headers(),
        data: { keys: await service.listBackupEncryptionKeys(context) },
      });
    }
    if (method === "POST") {
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.registerBackupEncryptionKey(context, body, idem);
      return Object.freeze({
        status: res.replayed ? 200 : 201,
        headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
        data: res.value,
      });
    }
  }

  const keyShredMatch = /^\/v1\/operations\/b46\/keys\/([^/]+)\/shred$/u.exec(path);
  if (method === "POST" && keyShredMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/operations/b46/keys/:keyId/shred");
    const keyId = decodePathParam(keyShredMatch[1]!, "keyId");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.shredOrMarkBackupKeyLost(context, keyId, body, idem);
    return Object.freeze({
      status: 200,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  // 3. 6-Domain RPO/RTO backup catalog (B46-R01 + Constraint 1)
  if (path === "/v1/operations/b46/catalogs") {
    if (method === "GET") {
      assertAllowedQueryParams(url, ["catalogId"], "GET /v1/operations/b46/catalogs");
      const catalogId = url.searchParams.get("catalogId") ?? undefined;
      return Object.freeze({
        status: 200,
        headers: withB46Headers(),
        data: await service.getBackupCatalog(context, catalogId),
      });
    }
    if (method === "POST") {
      assertAllowedQueryParams(url, [], "POST /v1/operations/b46/catalogs");
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.upsertBackupCatalog(context, body, idem);
      return Object.freeze({
        status: res.replayed ? 200 : 201,
        headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
        data: res.value,
      });
    }
  }

  // 4. Encrypted backup snapshots (B46-R01 + B46-R02 + Constraint 1)
  if (path === "/v1/operations/b46/snapshots") {
    assertAllowedQueryParams(url, [], `${method} /v1/operations/b46/snapshots`);
    if (method === "GET") {
      return Object.freeze({
        status: 200,
        headers: withB46Headers(),
        data: { snapshots: await service.listBackupSnapshots(context) },
      });
    }
    if (method === "POST") {
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.captureEncryptedBackupSnapshot(context, body, idem);
      return Object.freeze({
        status: res.replayed ? 200 : 201,
        headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
        data: res.value,
      });
    }
  }

  // 5. Clean-room 5-way consistency restore drills + tombstone auto-replay (B46-R02 + B46-R04 + Constraint 3 + Negative Cases 1 & 2)
  if (path === "/v1/operations/b46/restore-drills") {
    assertAllowedQueryParams(url, [], `${method} /v1/operations/b46/restore-drills`);
    if (method === "GET") {
      return Object.freeze({
        status: 200,
        headers: withB46Headers(),
        data: { drills: await service.listRestoreDrills(context) },
      });
    }
    if (method === "POST") {
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.runCleanRoomRestoreDrill(context, body, idem);
      return Object.freeze({
        status: res.replayed ? 200 : 201,
        headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
        data: res.value,
      });
    }
  }

  // 6. 6-Category Incident workflow & Forensic legal-hold copies (B46-R03 + Constraint 2 + Negative Case 3)
  if (method === "POST" && path === "/v1/operations/b46/incidents") {
    assertAllowedQueryParams(url, [], "POST /v1/operations/b46/incidents");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.openIncident(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  const incidentGetMatch = /^\/v1\/operations\/b46\/incidents\/([^/]+)$/u.exec(path);
  if (method === "GET" && incidentGetMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/operations/b46/incidents/:incidentId");
    const incidentId = decodePathParam(incidentGetMatch[1]!, "incidentId");
    return Object.freeze({
      status: 200,
      headers: withB46Headers(),
      data: await service.getIncident(context, incidentId),
    });
  }

  const incidentTransitionMatch =
    /^\/v1\/operations\/b46\/incidents\/([^/]+)\/transitions$/u.exec(path);
  if (method === "POST" && incidentTransitionMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/operations/b46/incidents/:incidentId/transitions",
    );
    const incidentId = decodePathParam(incidentTransitionMatch[1]!, "incidentId");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.transitionIncident(context, incidentId, body, idem);
    return Object.freeze({
      status: 200,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  const incidentForensicsMatch =
    /^\/v1\/operations\/b46\/incidents\/([^/]+)\/forensics$/u.exec(path);
  if (method === "POST" && incidentForensicsMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/operations/b46/incidents/:incidentId/forensics",
    );
    const incidentId = decodePathParam(incidentForensicsMatch[1]!, "incidentId");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.captureForensicCopy(context, incidentId, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  const forensicGetMatch = /^\/v1\/operations\/b46\/forensics\/([^/]+)$/u.exec(path);
  if (method === "GET" && forensicGetMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/operations/b46/forensics/:forensicCopyId");
    const forensicCopyId = decodePathParam(forensicGetMatch[1]!, "forensicCopyId");
    return Object.freeze({
      status: 200,
      headers: withB46Headers(),
      data: await service.getForensicCopy(context, forensicCopyId),
    });
  }

  const forensicReleaseMatch =
    /^\/v1\/operations\/b46\/forensics\/([^/]+)\/release-hold$/u.exec(path);
  if (method === "POST" && forensicReleaseMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/operations/b46/forensics/:forensicCopyId/release-hold",
    );
    const forensicCopyId = decodePathParam(forensicReleaseMatch[1]!, "forensicCopyId");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.releaseForensicLegalHold(context, forensicCopyId, body, idem);
    return Object.freeze({
      status: 200,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  // 7. Deletion Tombstones, Vendor Signing Secrets, Vendor Deletion Receipts, Lifecycle Purge & Verification Report (B46-R04)
  if (method === "POST" && path === "/v1/operations/b46/tombstones") {
    assertAllowedQueryParams(url, [], "POST /v1/operations/b46/tombstones");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.registerDeletionTombstone(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  if (method === "POST" && path === "/v1/operations/b46/vendors/secrets") {
    assertAllowedQueryParams(url, [], "POST /v1/operations/b46/vendors/secrets");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.provisionVendorDeletionSigningSecret(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  const vendorReceiptMatch =
    /^\/v1\/operations\/b46\/tombstones\/([^/]+)\/vendor-receipts$/u.exec(path);
  if (method === "POST" && vendorReceiptMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/operations/b46/tombstones/:tombstoneId/vendor-receipts",
    );
    const tombstoneId = decodePathParam(vendorReceiptMatch[1]!, "tombstoneId");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordVendorDeletionReceipt(context, tombstoneId, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  const verificationReportMatch =
    /^\/v1\/operations\/b46\/tombstones\/([^/]+)\/verification-report$/u.exec(path);
  if (method === "GET" && verificationReportMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "GET /v1/operations/b46/tombstones/:tombstoneId/verification-report",
    );
    const tombstoneId = decodePathParam(verificationReportMatch[1]!, "tombstoneId");
    return Object.freeze({
      status: 200,
      headers: withB46Headers(),
      data: await service.getDeletionVerificationReport(context, tombstoneId),
    });
  }

  if (method === "POST" && path === "/v1/operations/b46/lifecycle/purge-expired") {
    assertAllowedQueryParams(url, [], "POST /v1/operations/b46/lifecycle/purge-expired");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.purgeExpiredBackupsAndForensics(context, body, idem);
    return Object.freeze({
      status: 200,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  // 8. Five Two-Person SoD Emergency Protection Switches (B46-R05)
  if (method === "GET" && path === "/v1/operations/b46/switches") {
    assertAllowedQueryParams(url, [], "GET /v1/operations/b46/switches");
    return Object.freeze({
      status: 200,
      headers: withB46Headers(),
      data: await service.getEmergencySwitchState(context),
    });
  }

  if (method === "POST" && path === "/v1/operations/b46/switches/proposals") {
    assertAllowedQueryParams(url, [], "POST /v1/operations/b46/switches/proposals");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.proposeEmergencySwitchChange(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  const switchApproveMatch =
    /^\/v1\/operations\/b46\/switches\/proposals\/([^/]+)\/approve$/u.exec(path);
  if (method === "POST" && switchApproveMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/operations/b46/switches/proposals/:proposalId/approve",
    );
    const proposalId = decodePathParam(switchApproveMatch[1]!, "proposalId");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.approveAndExecuteEmergencySwitchChange(
      context,
      proposalId,
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      headers: withB46Headers({ "x-idempotency-replayed": String(res.replayed) }),
      data: res.value,
    });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `B46 backup, DR, incident response, and deletion proof route not found: ${method} ${path}`,
  );
}
