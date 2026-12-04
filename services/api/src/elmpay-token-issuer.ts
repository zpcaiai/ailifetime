import { request } from "node:https";
import { DomainError } from "@ltm/core";
import { decodeJwt, decodeProtectedHeader } from "jose";
import type { ElmPayTlsCredentials } from "./elmpay-credentials.js";

const unavailable = () => new DomainError("DEPENDENCY_UNAVAILABLE", "ElmPay token issuer did not return usable credentials");
const scopes = ["payments.read", "payments.write"];
const tokenLimit = 16_384;

function httpsUrl(value: string | undefined): URL {
  const url = new URL(value ?? "");
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) throw new Error();
  return url;
}

export function configureElmPayTokenIssuer(environment: NodeJS.ProcessEnv) {
  const endpointValue = environment.LTM_ELMPAY_TOKEN_ENDPOINT;
  const clientId = environment.LTM_ELMPAY_TOKEN_CLIENT_ID;
  const issuer = environment.LTM_ELMPAY_TOKEN_ISSUER;
  const audience = environment.LTM_ELMPAY_TOKEN_AUDIENCE;
  if ([endpointValue, clientId, issuer, audience].every(value => value === undefined)) return undefined;
  const project = environment.LTM_ELMPAY_PROJECT_ID;
  let endpoint: URL;
  try {
    endpoint = httpsUrl(endpointValue);
    httpsUrl(issuer);
    if (!clientId || !/^[A-Za-z0-9._:-]{1,160}$/.test(clientId) ||
        !audience || audience.length > 256 || /\s/.test(audience) || !project) throw new Error();
  } catch {
    throw new DomainError("CONFIGURATION_INVALID", "ElmPay token issuer requires HTTPS endpoints and a bound client, audience and project");
  }
  const body = new URLSearchParams({ grant_type: "client_credentials", client_id: clientId!, scope: scopes.join(" ") }).toString();
  let current: { version: string; thumbprint: string; refreshAt: number; token: Promise<string> } | undefined;

  async function issue(tls: ElmPayTlsCredentials, thumbprint: string) {
    const response = await requestToken(endpoint, body, tls);
    const token = response.access_token;
    if (typeof response.token_type !== "string" || response.token_type.toLowerCase() !== "bearer") throw unavailable();
    if (typeof token !== "string" || token.length > tokenLimit) throw unavailable();
    const claims = decodeJwt(token);
    const header = decodeProtectedHeader(token);
    const now = Math.floor(Date.now() / 1000);
    const binding = claims.cnf as Record<string, unknown> | undefined;
    const granted = typeof claims.scope === "string" ? claims.scope.split(" ") : [];
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (header.alg !== "RS256" || header.typ !== "at+jwt" || claims.token_use !== "access" ||
        claims.iss !== issuer || !audiences.includes(audience) || claims.client_id !== clientId || claims.sub !== clientId ||
        claims.project_id !== project || granted.length !== scopes.length || !scopes.every(scope => granted.includes(scope)) ||
        binding?.["x5t#S256"] !== thumbprint || !Number.isSafeInteger(claims.iat) || claims.iat! > now ||
        !Number.isSafeInteger(claims.exp) || claims.exp! - now <= 15 || claims.exp! - claims.iat! > 300 ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > now))) throw unavailable();
    return { token, refreshAt: (claims.exp! - 15) * 1000 };
  }

  return async (version: string, tls: ElmPayTlsCredentials, thumbprint: string): Promise<string> => {
    if (current?.version === version && current.thumbprint === thumbprint && current.refreshAt > Date.now()) return current.token;
    const entry = { version, thumbprint, refreshAt: Infinity, token: issue(tls, thumbprint).then(result => {
      entry.refreshAt = result.refreshAt;
      return result.token;
    }).catch(() => {
      if (current === entry) current = undefined;
      throw unavailable();
    }) };
    current = entry;
    return entry.token;
  };
}

function requestToken(endpoint: URL, body: string, tls: ElmPayTlsCredentials): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const req = request(endpoint, {
      ...tls, method: "POST", agent: false, minVersion: "TLSv1.3", rejectUnauthorized: true,
      signal: AbortSignal.timeout(4000),
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Content-Length": Buffer.byteLength(body), Accept: "application/json" },
    }, response => {
      response.on("error", () => reject(unavailable()));
      if (response.statusCode !== 200 || !/^application\/json(?:;|$)/i.test(response.headers["content-type"] ?? "")) {
        response.destroy();
        reject(unavailable());
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 32_768) {
          response.destroy();
          reject(unavailable());
        } else chunks.push(chunk);
      });
      response.on("end", () => {
        try {
          const value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          if (!value || typeof value !== "object" || Array.isArray(value)) throw unavailable();
          resolve(value);
        } catch { reject(unavailable()); }
      });
    });
    req.on("error", () => reject(unavailable()));
    req.end(body);
  });
}
