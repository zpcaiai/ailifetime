import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const B35_APPROVAL_ACTIONS = [
  "approve",
  "reject_member",
  "request_remake",
  "consent_showcase",
  "place_order",
] as const;
export type B35ApprovalAction = (typeof B35_APPROVAL_ACTIONS)[number];

export interface B35ParticipantConsent {
  participantId: string;
  isAdult: boolean;
  consented: boolean;
  purpose: "studio_session" | "sample_showcase";
  channelScope?: string | null;
}

export interface B35StudioSessionInput {
  sessionId: string;
  tenantId: string;
  studioId: string;
  customerActorId: string;
  photographerActorId: string;
  uploadedCustomerId: string;
  participants: B35ParticipantConsent[];
  staffRequestsRawDownloadToPersonalDevice: boolean;
  templateIds: string[];
}

export interface B35CustomerApprovalInput {
  sessionId: string;
  tenantId: string;
  customerActorId: string;
  actingActorId: string;
  actingRole: "customer" | "photographer" | "sales" | "studio_admin";
  action: B35ApprovalAction;
  targetParticipantId?: string | null;
  showcaseChannelScope?: string | null;
  showcaseRevocable?: boolean;
  approvalTokenHex: string;
  expectedExpiresAtMs: number;
  nowMs: number;
}

export interface B35KioskState {
  deviceId: string;
  paired: boolean;
  pairingExpiresAtMs: number | null;
  online: boolean;
  remoteRevoked: boolean;
  cachedPreviousCustomerPhotoCount: number;
  screenPrivacyEnabled: boolean;
}

export interface B35StudioConfigInput {
  studioId: string;
  brandName: string;
  packageIds: string[];
  commissionBps: number;
  aiLabelEnabled: boolean;
  privacyNoticeEnabled: boolean;
  consentGateEnabled: boolean;
}

export interface B35StoreMetricsSnapshot {
  studioId: string;
  funnelVisits: number;
  completedOrders: number;
  failedJobs: number;
  avgWaitSeconds: number;
  aovCents: number;
  refundCount: number;
  healthyDevices: number;
  totalDevices: number;
  staffProfileContainsFacialResult: boolean;
}

export class B35DomainError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 400) {
    super(message);
    this.name = "B35DomainError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hmacHex(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

function constantTimeMatchHex(expectedHex: string, actualHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(expectedHex) || !/^[0-9a-f]{64}$/i.test(actualHex)) {
    return false;
  }
  const a = Buffer.from(expectedHex.toLowerCase(), "hex");
  const b = Buffer.from(actualHex.toLowerCase(), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function validateB35StudioSessionIntake(input: B35StudioSessionInput): {
  allowed: true;
  sessionHash: string;
} {
  if (!input.sessionId || !input.tenantId || !input.studioId || !input.customerActorId) {
    throw new B35DomainError("B35_VALIDATION_FAILED", "Missing required studio session identifiers.", 400);
  }
  if (input.staffRequestsRawDownloadToPersonalDevice) {
    throw new B35DomainError(
      "B35_RAW_DOWNLOAD_TO_PERSONAL_DEVICE_FORBIDDEN",
      "Studio staff must not download original customer photos to personal devices.",
      403,
    );
  }
  if (input.uploadedCustomerId !== input.customerActorId) {
    throw new B35DomainError(
      "B35_CUSTOMER_MISMATCH",
      "Batch upload customer ID does not match active studio session customer.",
      409,
    );
  }
  if (!Array.isArray(input.participants) || input.participants.length === 0) {
    throw new B35DomainError("B35_PARTICIPANTS_REQUIRED", "At least one participant is required.", 400);
  }
  for (const p of input.participants) {
    if (!p.consented || p.purpose !== "studio_session") {
      throw new B35DomainError(
        "B35_PARTICIPANT_CONSENT_REQUIRED",
        `Participant '${p.participantId}' lacks active studio_session consent.`,
        403,
      );
    }
  }
  return {
    allowed: true,
    sessionHash: sha256Hex(
      JSON.stringify({
        sessionId: input.sessionId,
        tenantId: input.tenantId,
        studioId: input.studioId,
        customerActorId: input.customerActorId,
        participantIds: input.participants.map((p) => p.participantId).sort(),
        templateIds: [...input.templateIds].sort(),
      }),
    ),
  };
}

export function signB35CustomerApprovalToken(params: {
  sessionId: string;
  tenantId: string;
  customerActorId: string;
  expiresAtMs: number;
  secret: string;
}): string {
  return hmacHex(
    params.secret,
    `b35|${params.tenantId}|${params.sessionId}|${params.customerActorId}|${params.expiresAtMs}`,
  );
}

export function verifyB35CustomerApproval(
  input: B35CustomerApprovalInput,
  secret: string,
): { accepted: true; action: B35ApprovalAction; targetParticipantId: string | null } {
  if (input.actingRole !== "customer" || input.actingActorId !== input.customerActorId) {
    throw new B35DomainError(
      "B35_STAFF_CONFIRMATION_FORBIDDEN",
      "Photographers or studio staff cannot confirm, approve, or order on behalf of adult customers.",
      403,
    );
  }
  if (input.nowMs > input.expectedExpiresAtMs) {
    throw new B35DomainError("B35_APPROVAL_LINK_EXPIRED", "Customer approval link has expired.", 410);
  }
  const expected = signB35CustomerApprovalToken({
    sessionId: input.sessionId,
    tenantId: input.tenantId,
    customerActorId: input.customerActorId,
    expiresAtMs: input.expectedExpiresAtMs,
    secret,
  });
  if (!constantTimeMatchHex(expected, input.approvalTokenHex)) {
    throw new B35DomainError("B35_INVALID_APPROVAL_TOKEN", "Invalid customer approval token.", 401);
  }
  if (input.action === "consent_showcase") {
    if (!input.showcaseChannelScope || input.showcaseRevocable !== true) {
      throw new B35DomainError(
        "B35_SHOWCASE_CONSENT_SCOPE_REQUIRED",
        "Sample showcase consent must be independent, revocable, and channel-scoped.",
        422,
      );
    }
  }
  return {
    accepted: true,
    action: input.action,
    targetParticipantId: input.targetParticipantId ?? null,
  };
}

export function evaluateB35KioskOperation(state: B35KioskState, nowMs: number): {
  allowed: boolean;
  reasonCodes: string[];
} {
  const reasonCodes: string[] = [];
  if (state.remoteRevoked) reasonCodes.push("KIOSK_REMOTE_REVOKED");
  if (!state.paired || state.pairingExpiresAtMs === null || nowMs > state.pairingExpiresAtMs) {
    reasonCodes.push("KIOSK_PAIRING_EXPIRED_OR_UNPAIRED");
  }
  if (!state.online) reasonCodes.push("KIOSK_OFFLINE_OPERATION_RESTRICTED");
  if (state.cachedPreviousCustomerPhotoCount > 0) {
    reasonCodes.push("KIOSK_PREVIOUS_CUSTOMER_CACHE_NOT_WIPED");
  }
  if (!state.screenPrivacyEnabled) reasonCodes.push("KIOSK_SCREEN_PRIVACY_REQUIRED");

  return { allowed: reasonCodes.length === 0, reasonCodes };
}

export function validateB35StudioConfig(input: B35StudioConfigInput): {
  valid: true;
  configHash: string;
} {
  if (!input.aiLabelEnabled || !input.privacyNoticeEnabled || !input.consentGateEnabled) {
    throw new B35DomainError(
      "B35_MANDATORY_SAFEGUARD_CANNOT_BE_DISABLED",
      "Mandatory AI label, privacy notice, and consent gate cannot be disabled by studio config.",
      422,
    );
  }
  if (!Number.isInteger(input.commissionBps) || input.commissionBps < 0 || input.commissionBps > 5000) {
    throw new B35DomainError("B35_INVALID_COMMISSION", "Commission bps must be 0..5000.", 400);
  }
  return {
    valid: true,
    configHash: sha256Hex(JSON.stringify(input)),
  };
}

export function validateB35StoreMetricsSnapshot(snapshot: B35StoreMetricsSnapshot): {
  valid: true;
  conversionBps: number;
} {
  if (snapshot.staffProfileContainsFacialResult) {
    throw new B35DomainError(
      "B35_FACIAL_RESULT_IN_STAFF_PROFILE_FORBIDDEN",
      "Personal facial output results must never enter staff performance profiles.",
      422,
    );
  }
  const conversionBps =
    snapshot.funnelVisits > 0
      ? Math.floor((snapshot.completedOrders * 10000) / snapshot.funnelVisits)
      : 0;
  return { valid: true, conversionBps };
}
