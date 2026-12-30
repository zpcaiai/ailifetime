import { DomainError } from "@ltm/core";

export const DEFAULT_SPRING_IMAGE_MODEL = "gemini-2.5-flash-image";
export const DEFAULT_SPRING_VIDEO_MODEL = "veo-3.1-generate-001";

const MODEL_TOKEN = /^[a-zA-Z0-9_.-]+$/;
const VERTEX_API_DOMAIN = ["aiplatform", "googleapis", "com"].join(".");

export interface SpringFilmModelReference {
  readonly mimeType: "image/jpeg" | "image/png";
  readonly bytes: Uint8Array;
}

export interface SpringFilmModelProvider {
  readonly providerName: string;
  readonly imageModel: string;
  readonly videoModel: string;
  generateImage(input: {
    readonly prompt: string;
    readonly references: readonly SpringFilmModelReference[];
    readonly aspect: "16:9" | "9:16";
  }): Promise<Uint8Array>;
  startVideo(input: {
    readonly firstFrame: SpringFilmModelReference;
    readonly tailFrame?: SpringFilmModelReference;
    readonly prompt: string;
    readonly durationSeconds: number;
    readonly aspect: "16:9" | "9:16";
  }): Promise<string>;
  pollVideo(operationName: string): Promise<Uint8Array | null>;
}

export interface VertexSpringFilmAdapterOptions {
  readonly project: string;
  readonly imageModel?: string;
  readonly videoModel?: string;
  /** Server-side credential callback only. Never log or serialize returned tokens. */
  readonly tokenProvider: () => Promise<string>;
  readonly transport?: typeof fetch;
  readonly timeoutMs?: number;
}

/**
 * Production Vertex AI adapter matching tools/spring-film/studio.py REST contract:
 * - Images: global endpoint, gemini-2.5-flash-image (:generateContent)
 * - Videos: us-central1 endpoint, veo-3.1-generate-001 (:predictLongRunning & :fetchPredictOperation)
 * - Zero implicit retries or redirects on paid requests; bearer tokens redacted from all thrown errors.
 */
export class VertexSpringFilmAdapter implements SpringFilmModelProvider {
  readonly providerName = "google-vertex";
  readonly imageModel: string;
  readonly videoModel: string;
  private readonly project: string;
  private readonly tokenProvider: () => Promise<string>;
  private readonly transport: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: VertexSpringFilmAdapterOptions) {
    const project = options?.project?.trim() ?? "";
    const imageModel = options?.imageModel?.trim() ?? DEFAULT_SPRING_IMAGE_MODEL;
    const videoModel = options?.videoModel?.trim() ?? DEFAULT_SPRING_VIDEO_MODEL;
    if (![project, imageModel, videoModel].every((v) => MODEL_TOKEN.test(v))) {
      throw new DomainError("CONFIGURATION_INVALID", "Vertex project or model identifier is missing or invalid");
    }
    if (typeof options.tokenProvider !== "function") {
      throw new DomainError("CONFIGURATION_INVALID", "Server-side Vertex tokenProvider is required");
    }
    this.project = project;
    this.imageModel = imageModel;
    this.videoModel = videoModel;
    this.tokenProvider = options.tokenProvider;
    this.transport = options.transport ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 240_000;
  }

  private async postJson(action: "generateContent" | "predictLongRunning" | "fetchPredictOperation", payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const isImage = action === "generateContent";
    const location = isImage ? "global" : "us-central1";
    const model = isImage ? this.imageModel : this.videoModel;
    const host = isImage ? VERTEX_API_DOMAIN : `${location}-${VERTEX_API_DOMAIN}`;
    const url = `https://${host}/v1/projects/${this.project}/locations/${location}/publishers/google/models/${model}:${action}`;
    const token = await this.tokenProvider();
    if (typeof token !== "string" || token.trim().length === 0 || /\s/.test(token)) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Vertex server credential is unavailable");
    }
    let response: Response;
    try {
      response = await this.transport(url, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "x-goog-user-project": this.project,
        },
        body: JSON.stringify(payload),
      });
    } catch (err) {
      const safeMsg = err instanceof Error ? err.message.replaceAll(token, "[REDACTED]") : "transport_failed";
      throw new DomainError("DEPENDENCY_UNAVAILABLE", `Vertex ${action} transport failed: ${safeMsg}`);
    }
    if (!response.ok) {
      let detail = "";
      try {
        const errTxt = (await response.text()).slice(0, 400);
        detail = errTxt ? `: ${errTxt.replaceAll(token, "[REDACTED]").replace(/ya29\.[A-Za-z0-9._\-]+/g, "[REDACTED]")}` : "";
      } catch {
        detail = "";
      }
      throw new DomainError("DEPENDENCY_UNAVAILABLE", `Vertex ${action} failed with HTTP ${response.status}${detail}`);
    }
    const parsed = (await response.json()) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", `Vertex ${action} returned invalid JSON payload`);
    }
    return parsed as Record<string, unknown>;
  }

  async generateImage(input: {
    readonly prompt: string;
    readonly references: readonly SpringFilmModelReference[];
    readonly aspect: "16:9" | "9:16";
  }): Promise<Uint8Array> {
    if (!["16:9", "9:16"].includes(input.aspect) || typeof input.prompt !== "string" || !input.prompt.trim()) {
      throw new DomainError("VALIDATION_FAILED", "Vertex image prompt or aspect is invalid");
    }
    const parts: Record<string, unknown>[] = input.references.map((ref) => ({
      inlineData: {
        mimeType: ref.mimeType,
        data: Buffer.from(ref.bytes).toString("base64"),
      },
    }));
    parts.push({ text: input.prompt });
    const data = await this.postJson("generateContent", {
      contents: [{ role: "user", parts }],
      generationConfig: {
        responseModalities: ["IMAGE"],
        candidateCount: 1,
        imageConfig: { aspectRatio: input.aspect },
      },
    });
    const candidates = Array.isArray(data.candidates) ? data.candidates : [];
    const first = candidates[0] as { content?: { parts?: Array<{ inlineData?: { mimeType?: string; data?: string } }> } } | undefined;
    const rawParts = Array.isArray(first?.content?.parts) ? first!.content!.parts! : [];
    const images = rawParts.filter(
      (p) => (p.inlineData?.mimeType === "image/png" || p.inlineData?.mimeType === "image/jpeg") && typeof p.inlineData?.data === "string",
    );
    if (images.length !== 1) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", `Vertex returned ${images.length} images (finishReason=${String((first as Record<string, unknown> | undefined)?.finishReason ?? "unknown")})`);
    }
    return new Uint8Array(Buffer.from(images[0]!.inlineData!.data!, "base64"));
  }

  async startVideo(input: {
    readonly firstFrame: SpringFilmModelReference;
    readonly tailFrame?: SpringFilmModelReference;
    readonly prompt: string;
    readonly durationSeconds: number;
    readonly aspect: "16:9" | "9:16";
  }): Promise<string> {
    if (!["16:9", "9:16"].includes(input.aspect) || !Number.isInteger(input.durationSeconds) || input.durationSeconds < 1) {
      throw new DomainError("VALIDATION_FAILED", "Vertex video parameters are invalid");
    }
    const instance: Record<string, unknown> = {
      prompt: input.prompt,
      image: {
        bytesBase64Encoded: Buffer.from(input.firstFrame.bytes).toString("base64"),
        mimeType: input.firstFrame.mimeType,
      },
    };
    if (input.tailFrame) {
      instance.lastFrame = {
        bytesBase64Encoded: Buffer.from(input.tailFrame.bytes).toString("base64"),
        mimeType: input.tailFrame.mimeType,
      };
    }
    const data = await this.postJson("predictLongRunning", {
      instances: [instance],
      parameters: {
        aspectRatio: input.aspect,
        durationSeconds: input.durationSeconds,
        sampleCount: 1,
        resolution: "720p",
        generateAudio: false,
        personGeneration: "allow_adult",
      },
    });
    if (typeof data.name !== "string" || data.name.trim().length === 0) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Vertex predictLongRunning did not return an operation name");
    }
    return data.name;
  }

  async pollVideo(operationName: string): Promise<Uint8Array | null> {
    if (typeof operationName !== "string" || operationName.trim().length === 0) {
      throw new DomainError("VALIDATION_FAILED", "operationName is required");
    }
    const data = await this.postJson("fetchPredictOperation", { operationName });
    if (data.error) {
      const errObj = data.error as { code?: unknown; message?: unknown };
      const safeDetail = typeof errObj?.message === "string"
        ? `: ${errObj.message.slice(0, 240).replace(/ya29\.[A-Za-z0-9._\-]+/g, "[REDACTED]")}`
        : "";
      throw new DomainError("DEPENDENCY_UNAVAILABLE", `Vertex video operation failed (code=${String(errObj?.code ?? "unknown")})${safeDetail}`);
    }
    if (data.done !== true) {
      return null;
    }
    const resp = data.response as {
      videos?: Array<{ bytesBase64Encoded?: string }>;
      raiMediaFilteredCount?: number;
      raiMediaFilteredReasons?: string[];
    } | undefined;
    const videos = Array.isArray(resp?.videos) ? resp!.videos! : [];
    if (videos.length !== 1 || typeof videos[0]?.bytesBase64Encoded !== "string") {
      const raiInfo = resp?.raiMediaFilteredCount
        ? ` (raiMediaFilteredCount=${resp.raiMediaFilteredCount}, reasons=${JSON.stringify(resp.raiMediaFilteredReasons ?? [])})`
        : "";
      throw new DomainError("DEPENDENCY_UNAVAILABLE", `Vertex completed operation missing video payload${raiInfo}`);
    }
    const decoded = Buffer.from(videos[0].bytesBase64Encoded, "base64");
    if (decoded.byteLength < 12 || decoded.subarray(4, 8).toString("ascii") !== "ftyp") {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Vertex video payload is not a valid MP4");
    }
    return new Uint8Array(decoded);
  }
}
