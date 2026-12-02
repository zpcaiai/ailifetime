import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { DomainError, parseTimelineImageAsset, type ActorContext, type TimelineImageAsset } from "@ltm/core";
import { BrokerClient } from "./client-integrations.js";
import type { TimelineArtifactReader } from "./timeline-artifacts.js";

/** Only accepted portrait or wardrobe-template metadata is supplied, never a client URL. */
export class BrokerTimelineSourceReader implements TimelineArtifactReader {
  constructor(private readonly broker: BrokerClient) {}
  async read(value: TimelineImageAsset, actor?: Pick<ActorContext,"tenantId"|"actorId">, purpose?: "wardrobe-template"): Promise<Uint8Array> {
    const asset = parseTimelineImageAsset(value);
    if (!actor || asset.mimeType !== "image/jpeg") throw new DomainError("AUTH_FORBIDDEN", "approved source owner and JPEG are required");
    const principal = { tenantId: actor.tenantId, actorId: actor.actorId, roles: ["consumer"] as const, purpose: "age_transformation" };
    const context: ActorContext = { ...principal, requestId: "seedream-source-read" };
    const key = createHash("sha256").update(JSON.stringify([actor.tenantId,actor.actorId,asset])).digest("hex");
    if (purpose === "wardrobe-template") {
      const approved = await this.broker.json("POST", "/v1/media/wardrobe-templates/resolve",
        { principal, mediaReference: asset.id }, `seedream-template:${key}`, context.requestId);
      if (!isDeepStrictEqual(parseTimelineImageAsset(approved), asset)) {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "approved wardrobe template changed");
      }
    }
    const result = await this.broker.json("POST", `/v1/media/assets/${encodeURIComponent(asset.id)}/download-authorizations`, {
      principal, audience: actor.actorId,
      purpose: context.purpose, ttlSeconds: 60,
    }, `seedream-source:${key}`, context.requestId) as Record<string,unknown>;
    if (result === null || typeof result !== "object" || typeof result.token !== "string" ||
        typeof result.expiresAt !== "string" || !Number.isFinite(Date.parse(result.expiresAt)) || Date.parse(result.expiresAt) <= Date.now()) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "source download authorization is invalid");
    }
    return this.broker.authorizedImage(result.token, context, asset);
  }
}
