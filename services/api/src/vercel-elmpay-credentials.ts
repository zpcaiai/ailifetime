import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { fromWebToken } from "@aws-sdk/credential-provider-web-identity";
import { DomainError } from "@ltm/core";
import { readManagedElmPayCredentials } from "./elmpay-credentials.js";
import { configureElmPayTokenIssuer } from "./elmpay-token-issuer.js";

const secretPattern = /^arn:(aws(?:-cn|-us-gov)?):secretsmanager:([a-z0-9-]+):(\d{12}):secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$/;
const rolePattern = /^arn:(aws(?:-cn|-us-gov)?):iam::(\d{12}):role\/[A-Za-z0-9/_+=,.@-]+$/;
const unavailable = () => new DomainError("DEPENDENCY_UNAVAILABLE", "ElmPay managed credentials are unavailable");

export function configureVercelElmPayCredentials(environment: NodeJS.ProcessEnv, oidcToken: () => string | undefined) {
  const issueToken = configureElmPayTokenIssuer(environment);
  const secretArn = environment.LTM_ELMPAY_CREDENTIALS_SECRET_ARN;
  const roleArn = environment.LTM_ELMPAY_CREDENTIALS_ROLE_ARN;
  if (secretArn === undefined && roleArn === undefined && !issueToken) return undefined;
  const secret = secretPattern.exec(secretArn ?? "");
  const role = rolePattern.exec(roleArn ?? "");
  if (!secret || !role || secret[1] !== role[1] || secret[3] !== role[2]) {
    throw new DomainError("CONFIGURATION_INVALID", "ElmPay managed credential and role ARNs must match the same AWS account");
  }
  const region = secret[2]!;
  function requireOidcToken(): string {
    const token = oidcToken();
    if (!token || token.length > 16_384 || !/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}$/.test(token)) throw unavailable();
    return token;
  }
  const client = new SecretsManagerClient({
    region,
    maxAttempts: 1,
    credentials: async () => fromWebToken({
      roleArn: roleArn!, webIdentityToken: requireOidcToken(), roleSessionName: "ltm-elmpay-vercel",
      clientConfig: { region, maxAttempts: 1, requestHandler: { connectionTimeout: 2000, requestTimeout: 3500 } },
    })(),
  });
  return {
    async load() {
      requireOidcToken();
      try {
        const result = await client.send(new GetSecretValueCommand({ SecretId: secretArn, VersionStage: "AWSCURRENT" }),
          { abortSignal: AbortSignal.timeout(5000) });
        if (result.ARN !== secretArn || !result.VersionStages?.includes("AWSCURRENT") || !result.SecretString) throw unavailable();
        const version = result.VersionId;
        if (issueToken && (!version || version.length < 32 || version.length > 64)) throw unavailable();
        return await readManagedElmPayCredentials(result.SecretString,
          issueToken && version ? (tls, thumbprint) => issueToken(version, tls, thumbprint) : undefined);
      } catch {
        throw unavailable();
      }
    },
    close: () => client.destroy(),
  };
}
