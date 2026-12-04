import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DomainError } from "@ltm/core";
import { decodeJwt } from "jose";

export interface ElmPayTlsCredentials {
  cert: Buffer;
  key: Buffer;
  ca?: Buffer;
}

export interface ElmPayCredentials extends ElmPayTlsCredentials {
  token: string;
}

export interface ElmPayCredentialFiles {
  tokenFile: string;
  certFile: string;
  keyFile: string;
  caFile?: string;
}

export async function readElmPayCredentialFiles(files: ElmPayCredentialFiles): Promise<ElmPayCredentials> {
  const [token, cert, key, ca] = await Promise.all([
    readFile(files.tokenFile, "utf8"), readFile(files.certFile), readFile(files.keyFile),
    files.caFile ? readFile(files.caFile) : undefined,
  ]);
  return { token: token.trim(), cert, key, ...(ca ? { ca } : {}) };
}

/** A managed secret version contains the complete credential set. Each caller
 * uses its own files, so a rotation cannot mix components across requests. */
export async function readManagedElmPayCredentials(
  value: string,
  issueToken?: (tls: ElmPayTlsCredentials, thumbprint: string) => Promise<string>,
): Promise<ElmPayCredentials> {
  const unavailable = () => new DomainError("DEPENDENCY_UNAVAILABLE", "ElmPay managed credentials are unavailable");
  let directory: string | undefined;
  try {
    if (Buffer.byteLength(value) > 65_536) throw unavailable();
    const bundle = JSON.parse(value);
    if (!bundle || typeof bundle !== "object" || Array.isArray(bundle) ||
        Object.keys(bundle).some(key => !["token", "cert", "key", "ca"].includes(key))) throw unavailable();
    const { cert, key, ca } = bundle;
    if ((issueToken ? Object.hasOwn(bundle, "token") : typeof bundle.token !== "string") || typeof cert !== "string" ||
        typeof key !== "string" || (ca !== undefined && typeof ca !== "string")) throw unavailable();
    const certificate = new X509Certificate(cert);
    const thumbprint = createHash("sha256").update(certificate.raw).digest("base64url");
    if (!certificate.checkPrivateKey(createPrivateKey(key)) ||
        certificate.validFromDate.getTime() > Date.now() || certificate.validToDate.getTime() <= Date.now() + 8000) throw unavailable();
    const token = issueToken ? await issueToken({ cert: Buffer.from(cert), key: Buffer.from(key),
      ...(ca ? { ca: Buffer.from(ca) } : {}) }, thumbprint) : bundle.token as string;
    if (token.length > 16_384) throw unavailable();
    const claims = decodeJwt(token);
    const binding = claims.cnf as Record<string, unknown> | undefined;
    const now = Date.now();
    if (certificate.validToDate.getTime() <= now + 8000 ||
        !Number.isSafeInteger(claims.exp) || claims.exp! * 1000 <= now + 8000 ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf * 1000 > now)) ||
        binding?.["x5t#S256"] !== thumbprint) throw unavailable();

    directory = await mkdtemp(join(tmpdir(), "ltm-elmpay-"));
    const files = { tokenFile: join(directory, "token"), certFile: join(directory, "client.pem"),
      keyFile: join(directory, "key.pem"), ...(ca ? { caFile: join(directory, "ca.pem") } : {}) };
    const options = { mode: 0o600, flag: "wx" } as const;
    await writeFile(files.tokenFile, token, options);
    await writeFile(files.certFile, cert, options);
    await writeFile(files.keyFile, key, options);
    if (files.caFile) await writeFile(files.caFile, ca, options);
    return await readElmPayCredentialFiles(files);
  } catch {
    throw unavailable();
  } finally {
    if (directory) await rm(directory, { recursive: true, force: true }).catch(() => { throw unavailable(); });
  }
}
