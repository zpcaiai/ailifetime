import type { ServerResponse } from "node:http";

/** Transfers an owned private buffer to the response without changing bytes
 * while the transport can still reference them. No provider URLs are exposed. */
export function sendPrivateMediaBytes(response: ServerResponse, bytes: Uint8Array): void {
  const release = () => {
    response.off("finish", release);
    response.off("close", release);
    bytes.fill(0);
  };
  if (response.destroyed || response.writableEnded) {
    release();
    return;
  }
  response.once("finish", release);
  response.once("close", release);
  try {
    response.end(bytes);
  } catch (error) {
    release();
    throw error;
  }
}
