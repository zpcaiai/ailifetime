import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { COMMANDS, QUERIES } from "../dist/index.js";

const specification = readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8");
test("OpenAPI publishes closed owner-bound age timeline, retry and original-byte download contracts", () => {
  for (const path of ["/v1/timelines/{commandId}:", "/v1/timelines/{commandId}/retry:", "/v1/timelines/{commandId}/nodes/{targetAge}/image:"]) assert.ok(specification.includes(path));
  for (const schema of ["TimelineImageAsset", "TimelineResultManifest", "TimelineDeliveryResponse"]) assert.ok(specification.includes(`    ${schema}:`));
  assert.match(specification, /required: \[targetAge, attempt\]/);
  assert.match(specification, /schema: \{ const: age_transformation \}/);
  assert.match(specification, /X-Ltm-Image-Sha256:/);
  assert.match(specification, /No media URL is accepted here/);
});

test("OpenAPI discriminates every executable command and query", () => {
  assert.match(specification, /CommandEnvelope:\n\s+oneOf:/);
  assert.match(specification, /QueryEnvelope:\n\s+oneOf:/);
  assert.doesNotMatch(specification, /OperationEnvelope:/);
  for (const command of COMMANDS) {
    assert.equal(
      specification.includes(`- ${command}`) || specification.includes(`const: ${command}`),
      true,
      `OpenAPI is missing command ${command}`,
    );
  }
  for (const query of QUERIES) {
    assert.equal(
      specification.includes(`- ${query}`) || specification.includes(`const: ${query}`),
      true,
      `OpenAPI is missing query ${query}`,
    );
  }
});

test("OpenAPI external business contracts are closed and cryptographically bound", () => {
  assert.match(specification, /18 external-command batches resolve to 19 fixed signed callback contracts/);
  for (const schema of [
    "ExternalEventApplyEnvelope",
    "ExternalEventApplyInput",
    "VerifiedBusinessEvent",
    "SignedExternalEvidence",
    "ExternalCommandTransitionEnvelope",
    "ExternalCommandTransitionInput",
    "ExternalCommandGetEnvelope",
    "ExternalCommandRecord",
    "ShareGrantRevokeEnvelope",
    "ShareGrantGetEnvelope",
    "ShareGrantListEnvelope",
    "ShareGrantProjection",
  ]) {
    const start = specification.indexOf(`    ${schema}:`);
    assert.notEqual(start, -1, `OpenAPI is missing schema ${schema}`);
  }
  assert.match(specification, /ExternalEventApplyInput:[\s\S]*?additionalProperties: false[\s\S]*?required: \[event, evidence\]/);
  assert.match(specification, /VerifiedBusinessEvent:[\s\S]*?const: ltm\.external-business-event\.v1/);
  assert.match(specification, /SignedBusinessEvidence:[\s\S]*?required: \[canonicalClaimsSha256, businessEventSha256\]/);
  assert.match(specification, /Sha256:[\s\S]*?pattern: '\^\[a-f0-9\]\{64\}\$'/);
  assert.match(specification, /ExternalCommandRecord:[\s\S]*?reconciliation_required/);
  assert.match(specification, /ShareGrantRevokeEnvelope:[\s\S]*?additionalProperties: false[\s\S]*?const: share-grant\.revoke/);
  assert.match(specification, /ShareGrantProjection:[\s\S]*?revocation_requested[\s\S]*?revoked/);
});

test("OpenAPI publishes authenticated session and server-filtered portal contracts", () => {
  assert.match(specification, /\/v1\/auth\/browser\/config:[\s\S]*?operationId: getBrowserOidcConfiguration/);
  assert.match(specification, /BrowserOidcConfiguration:[\s\S]*?additionalProperties: false[\s\S]*?ltm\.browser-oidc-config\.v1/);
  assert.match(specification, /BrowserOidcConfiguration:[\s\S]*?authorizationEndpoint[\s\S]*?tokenEndpoint[\s\S]*?redirectUri[\s\S]*?contains:\n\s+const: openid/);
  assert.match(specification, /\/v1\/session:[\s\S]*?operationId: getAuthenticatedSession/);
  assert.match(specification, /\/v1\/capabilities\/visible:[\s\S]*?operationId: listVisibleCapabilities/);
  assert.match(specification, /Capability:[\s\S]*?required: \[batchId, skill, operation, permission, portalId, mode,/);
  assert.match(specification, /AuthenticatedSession:[\s\S]*?const: server_verified/);
  assert.match(specification, /VisibleCapabilityCatalog:[\s\S]*?ltm\.visible-capability-manifest\.v1[\s\S]*?VisibleCapabilityPortal/);
  assert.match(specification, /\/v1\/consent-policy\/authority:[\s\S]*?operationId: getConsentPolicyAuthority/);
  assert.match(specification, /ConsentPolicyAuthorityResponse:[\s\S]*?additionalProperties: false[\s\S]*?catalogSha256/);
});

test("OpenAPI publishes WeChat identity and bounded resumable upload contracts", () => {
  for (const operationId of [
    "exchangeWechatLoginCode",
    "refreshClientSession",
    "revokeClientSession",
    "createResumableUpload",
    "appendResumableUploadChunk",
    "completeResumableUpload",
    "cancelResumableUpload",
  ]) assert.match(specification, new RegExp(`operationId: ${operationId}`));
  assert.match(specification, /WechatSessionRequest:[\s\S]*?additionalProperties: false/);
  assert.match(specification, /UploadCreateRequest:[\s\S]*?maximum: 26214400/);
  assert.match(specification, /UploadDigest:[\s\S]*?pattern: '\^\[a-f0-9\]\{64\}\$'[\s\S]*?const: sha256/);
  assert.match(specification, /appendResumableUploadChunk[\s\S]*?name: Content-Range[\s\S]*?name: X-Chunk-Sha256[\s\S]*?format: binary[\s\S]*?maxLength: 5242880/);
  assert.match(specification, /UploadSession:[\s\S]*?required: \[uploadId, nextOffset, chunkBytes, expiresAt\][\s\S]*?const: 5242880/);
  assert.match(specification, /ClientSession:[\s\S]*?accessToken:[\s\S]*?readOnly: true/);
  assert.doesNotMatch(specification, /ClientSession:[\s\S]*?accessToken:[\s\S]*?writeOnly: true/);
});

test("OpenAPI publishes the minimized authenticated native telemetry contract", () => {
  assert.match(specification, /\/v1\/mobile\/telemetry:[\s\S]*?operationId: ingestMinimizedNativeMobileTelemetry/);
  assert.match(specification, /MobileTelemetryEvent:[\s\S]*?additionalProperties: false[\s\S]*?required: \[eventId, name, occurredAt, fields\]/);
  assert.match(specification, /MobileTelemetryEvent:[\s\S]*?fields:[\s\S]*?additionalProperties: false[\s\S]*?durationMs/);
});

test("OpenAPI publishes the closed server-policy B05 deletion and per-target receipt contracts", () => {
  assert.match(specification, /B05CapabilityInput:[\s\S]*?additionalProperties: false[\s\S]*?required: \[assetId, reason\]/);
  assert.match(specification, /MediaDeletionProjection:[\s\S]*?additionalProperties: false[\s\S]*?targetReceipts/);
  assert.match(specification, /MediaDeletionTargetReceipt:[\s\S]*?ltm\.media-deletion-target-receipt\.v1[\s\S]*?policySha256/);
  assert.match(specification, /Caller-supplied policy or deletion-target fields are rejected/);
});

test("OpenAPI exposes separate wardrobe consent, closed clothing choices and immutable accepted-source edit contract",()=>{
  assert.match(specification,/\/v1\/timelines\/\{commandId\}\/nodes\/\{targetAge\}\/wardrobe:/);
  assert.match(specification,/operationId: getWardrobeContext/);assert.match(specification,/operationId: createWardrobeEdit/);
  assert.match(specification,/wardrobe-edit-consent-v1/);assert.match(specification,/required: \[selections\]/);
  assert.match(specification,/styleId: \{ \$ref: "#\/components\/schemas\/WardrobeStyleId" \}/);
  assert.match(specification,/name: catalogVersion[\s\S]*?in: query/);
  assert.match(specification,/WardrobeDiscoveryVersion:[\s\S]*?enum: \[lifetime-wardrobe.v3, lifetime-wardrobe.v4, lifetime-wardrobe.v5\]/);
  assert.match(specification,/WardrobeContextResponse:[\s\S]*?styles: \{ minItems: 237, maxItems: 237 \}/);
  const ids=specification.match(/    WardrobeStyleId:[\s\S]*?enum: \[([^\]]+)\]/)[1].split(', ');
  assert.equal(ids.length,34);assert.equal(new Set(ids).size,34);
  assert.deepEqual(ids.slice(0,3),['casual','formal','traditional']);
  for(const prefix of ['east','retro','together','daily','wedding','milestone','winter','newyear'])assert.ok(ids.some(id=>id.startsWith(prefix+'-')));
  assert.match(specification,/creationKind: \{ enum: \[age, wardrobe\] \}/);
  assert.match(specification,/WardrobeContextResponse:[\s\S]*?required: \[participantId, position, authorized\]/);
});

test("B02-R03 OpenAPI 3.1 enforces closed command/query envelopes against unknown client fields, required idempotency headers, and stable error contracts", () => {
  assert.match(specification, /^openapi: 3\.1\.0$/m);
  for (const protectedPath of [
    "/v1/commands:",
    "/v1/queries:",
    "/v1/capabilities:",
    "/v1/capabilities/visible:",
    "/v1/capabilities/{batchId}:",
    "/v1/session:",
    "/v1/consent-policy/authority:",
    "/v1/photo-purchases:",
    "/v1/timelines/{commandId}:",
  ]) {
    assert.equal(specification.includes(protectedPath), true, `Breaking OpenAPI removal detected for ${protectedPath}`);
  }

  const extractEnvelopeRefs = (envelopeName) => {
    const blockMatch = specification.match(
      new RegExp(`    ${envelopeName}:\\n      oneOf:\\n((?:        - \\$ref: "[^"]+"\\n)+)`),
    );
    assert.ok(blockMatch, `Missing ${envelopeName} oneOf block`);
    return [...blockMatch[1].matchAll(/#\/components\/schemas\/([A-Za-z0-9_]+)/g)].map((match) => match[1]);
  };

  const commandRefs = extractEnvelopeRefs("CommandEnvelope");
  const queryRefs = extractEnvelopeRefs("QueryEnvelope");
  assert.ok(commandRefs.length >= 13);
  assert.ok(queryRefs.length >= 7);

  for (const schemaName of [...commandRefs, ...queryRefs]) {
    const schemaMatch = specification.match(
      new RegExp(`    ${schemaName}:\\n([\\s\\S]*?)(?=\\n    [A-Z][A-Za-z0-9_]*:|\\n  responses:|$)`),
    );
    assert.ok(schemaMatch, `Missing referenced envelope schema ${schemaName}`);
    assert.match(
      schemaMatch[1],
      /additionalProperties: false/,
      `Envelope schema ${schemaName} must reject unknown client fields (additionalProperties: false)`,
    );
  }

  assert.match(
    specification,
    /\/v1\/commands:[\s\S]*?IdempotencyKey[\s\S]*?CommandEnvelope/,
  );
  assert.match(
    specification,
    /IdempotencyKey:\n\s+name: Idempotency-Key\n\s+in: header\n\s+required: true[\s\S]*?maxLength: 200/,
  );
  assert.match(
    specification,
    /    Error:\n\s+type: object\n\s+required: \[error, requestId\][\s\S]*?required: \[code, message, retryable, details\]/,
  );
});
