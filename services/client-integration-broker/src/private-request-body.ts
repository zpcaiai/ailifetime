import type { IncomingMessage } from "node:http";
import { BrokerError, validation } from "./contracts.js";

/** Owns private body bytes until the awaited operation settles. */
export async function withPrivateRequestBody<T>(
  request: IncomingMessage,
  maximum: number,
  timeoutMs: number | undefined,
  operation: (bytes: Buffer) => T | Promise<T>,
): Promise<T> {
  const bytes = await readBody(request, maximum, timeoutMs);
  return withPrivateBuffers([bytes], () => operation(bytes));
}

/** Clears only the owned buffers, including entries acquired during the operation. */
export async function withPrivateBuffers<T>(
  ownedBuffers: readonly Buffer[],
  operation: () => T | Promise<T>,
): Promise<T> {
  try { return await operation(); }
  finally { for (const bytes of ownedBuffers) bytes.fill(0); }
}

async function readBody(request: IncomingMessage, maximum: number, timeoutMs = 10_000): Promise<Buffer> {
  const lengthValue = request.headers["content-length"];
  if (Array.isArray(lengthValue)) throw validation("content-length must be supplied once");
  if (lengthValue !== undefined && (!/^\d+$/.test(lengthValue) || Number(lengthValue) > maximum)) throw validation("request body is too large");
  const chunks: Buffer[] = [];
  let size = 0;
  const timer = setTimeout(() => request.destroy(new Error("body timeout")), timeoutMs);
  try {
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      chunks.push(bytes);
      size += bytes.byteLength;
      if (size > maximum) throw validation("request body is too large");
    }
    return Buffer.concat(chunks, size);
  } catch (error) {
    if (error instanceof BrokerError) throw error;
    throw validation("request body could not be read");
  } finally {
    clearTimeout(timer);
    for (const chunk of chunks) chunk.fill(0);
  }
}
