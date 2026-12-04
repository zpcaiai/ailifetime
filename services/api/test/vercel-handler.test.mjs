import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { readFile,stat,access } from 'node:fs/promises';
import { dirname } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { signConsentPolicyCatalog } from '@ltm/core';
import { createVercelHandler,materializeVercelConfiguration,loadVercelStartupConfiguration,vercelRuntimeEnvironment } from '../dist/vercel-handler.js';

test('startup configuration forwards diagnostics in both profiles while preview isolation still precedes loading', () => {
  const configured = {
    VERCEL_ENV: 'preview', LTM_VERCEL_PREVIEW_PROFILE: 'staging', LTM_AUTH_MODE: 'oidc',
    DATABASE_URL: 'postgresql://prod:fixture@db.example.test/prod?sslmode=verify-full',
    LTM_MINIAPP_PREVIEW_DATABASE_URL: 'postgresql://preview:fixture@db.example.test/preview?sslmode=verify-full',
    LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT: 'https://preview-objects.example.test',
    LTM_MINIAPP_PREVIEW_PHOTO_S3_REGION: 'ap-southeast-1',
    LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET: 'preview',
    LTM_MINIAPP_PREVIEW_PHOTO_S3_ACCESS_KEY_ID: 'fixture',
    LTM_MINIAPP_PREVIEW_PHOTO_S3_SECRET_ACCESS_KEY: 'fixture',
    LTM_WECHAT_IDENTITY_BROKER_URL: 'https://identity.example.test',
    LTM_WECHAT_PLATFORM_BROKER_URL: 'https://platform.example.test',
    LTM_UPLOAD_BROKER_URL: 'https://upload.example.test',
    LTM_EVIDENCE_PRIVATE_KEY: 'forbidden-fixture',
  };
  for (const VERCEL_ENV of ['preview', 'production']) {
    const original = { ...configured, VERCEL_ENV }, stages = [];
    const env = vercelRuntimeEnvironment(original);
    assert.throws(() => loadVercelStartupConfiguration(env, process.cwd(), original,
      undefined, stage => stages.push(stage)), /forbidden in the API verifier/);
    assert.deepEqual(stages, ['evidence_trust']);
    assert.equal(env.APP_ENV, VERCEL_ENV === 'preview' ? 'staging' : 'production');
  }
  const stages = [], env = vercelRuntimeEnvironment(configured);
  env.DATABASE_URL = configured.DATABASE_URL;
  assert.throws(() => loadVercelStartupConfiguration(env, process.cwd(), configured,
    undefined, stage => stages.push(stage)), /STAGING_PREVIEW_CONFIGURATION_INVALID/);
  assert.deepEqual(stages, []);
});

test('Vercel materializes exact bounded documents and credentials into owner-only files and removes them on close',async()=>{
 const env={LTM_UPLOAD_BROKER_TOKEN:'synthetic-broker',LTM_PHOTO_SCORER_TOKEN:'synthetic-scorer',
  LTM_PHOTO_SCORER_POLICIES_JSON:'[{"id":"synthetic-policy"}]',LTM_CONSENT_POLICY_CATALOG_JSON:'{"syntheticUnsignedTest":true}',ARK_API_KEY:'synthetic-ark'};
 const app=await materializeVercelConfiguration(env);let directory;
 try{
  for(const [name,target] of [['LTM_UPLOAD_BROKER_TOKEN','LTM_UPLOAD_BROKER_TOKEN_FILE'],['LTM_PHOTO_SCORER_TOKEN','LTM_PHOTO_SCORER_TOKEN_FILE'],['LTM_PHOTO_SCORER_POLICIES_JSON','LTM_PHOTO_SCORER_POLICY_FILE'],['LTM_CONSENT_POLICY_CATALOG_JSON','LTM_CONSENT_POLICY_CATALOG_FILE']]){
   const path=app.environment[target];assert.equal(await readFile(path,'utf8'),env[name]);assert.equal((await stat(path)).mode&0o777,0o600);
   directory??=dirname(path);assert.equal(dirname(path),directory);assert.equal(app.environment[name],undefined);assert.equal(env[name].startsWith('synthetic')||env[name].startsWith('[')||env[name].startsWith('{'),true);
  }
  assert.equal((await stat(directory)).mode&0o777,0o700);assert.equal(app.environment.ARK_API_KEY,env.ARK_API_KEY);
  assert.equal(env.LTM_UPLOAD_BROKER_TOKEN_FILE,undefined);
 }finally{await app.close();await app.close();}
 await assert.rejects(access(directory),{code:'ENOENT'});
});

test('Vercel refuses ambiguous, empty, malformed and oversized configuration without reflecting values',async()=>{
 for(const env of [
  {LTM_UPLOAD_BROKER_TOKEN:'synthetic',LTM_UPLOAD_BROKER_TOKEN_FILE:'/private/existing'},
  {LTM_PHOTO_SCORER_TOKEN:''},{LTM_PHOTO_SCORER_TOKEN:'x'.repeat(8193)},
  {LTM_PHOTO_SCORER_POLICIES_JSON:'not-json'},
  {LTM_CONSENT_POLICY_CATALOG_JSON:'{"invalid":'},
  {LTM_CONSENT_POLICY_CATALOG_JSON:'"'+'界'.repeat(700000)+'"'},
 ])await assert.rejects(materializeVercelConfiguration(env),{message:'CONFIGURATION_INVALID'});
 const existing=await materializeVercelConfiguration({LTM_UPLOAD_BROKER_TOKEN_FILE:'/private/operator-managed'});
 assert.equal(existing.environment.LTM_UPLOAD_BROKER_TOKEN_FILE,'/private/operator-managed');await existing.close();
});

test('Vercel HTTP entry exposes actual liveness/catalog while missing production auth stays503 and cron is protected',async()=>{
 const secret='synthetic-cron-secret-'.repeat(3),app=createVercelHandler({CRON_SECRET:secret},process.cwd());
 const server=createServer((req,res)=>void app.handler(req,res));server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
 try{
  const live=await fetch(base+'/health/live');assert.equal(live.status,200);assert.equal((await live.json()).runtime,process.version);
  const catalog=await fetch(base+'/v1/photo-products');assert.equal(catalog.status,200);assert.deepEqual((await catalog.json()).data.products.map(p=>p.amountMinor),[1990,2990,2990,4990,590,1990]);
  for(const path of ['/health/ready','/v1/session','/v1/auth/wechat/session']){
   const r=await fetch(base+path);assert.equal(r.status,503);assert.equal((await r.json()).error.code,'BACKEND_NOT_CONFIGURED');
  }
  for(const headers of [{},{authorization:'Bearer wrong'},{authorization:'Bearer '+secret.slice(1)}])assert.equal((await fetch(base+'/internal/media-cleanup',{headers})).status,401);
  assert.equal((await fetch(base+'/internal/media-cleanup?limit=100',{headers:{authorization:'Bearer '+secret}})).status,400);
  assert.equal((await fetch(base+'/internal/media-cleanup',{headers:{authorization:'Bearer '+secret}})).status,503);
 }finally{await new Promise(r=>server.close(r));await app.close();}
});

test('Vercel logs the actual failed startup gate once and keeps the HTTP response generic', async t => {
  const warning = t.mock.method(console, 'warn', () => {});
  const marker = 'PRIVATE_VALUE_DO_NOT_LOG';
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const issuedAt = new Date(Date.now() - 60_000).toISOString();
  const expiresAt = new Date(Date.now() + 60_000 * 60).toISOString();
  const catalog = signConsentPolicyCatalog({
    schemaVersion: 'ltm.consent-policy-catalog.v1', catalogId: 'local-gate-test',
    issuer: 'privacy-test-authority', environment: 'production', algorithm: 'Ed25519',
    keyId: 'local-policy-key', issuedAt, expiresAt,
    policies: [{
      policyVersion: 'local-policy-v1', purpose: 'product_operation', locale: 'zh-CN',
      jurisdictions: ['CN'], resourceKinds: ['record'], allowedActions: ['read'],
      grantorCapacities: ['self'], minorApplicability: 'adult', disclosureSha256: 'd'.repeat(64),
      effectiveFrom: issuedAt, effectiveUntil: expiresAt, maxConsentLifetimeSeconds: 3600,
    }],
  }, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
  const env = {
    LTM_AUTH_MODE: 'oidc', LTM_OIDC_ISSUER: 'https://oidc.example.test',
    LTM_OIDC_AUDIENCE: 'gate-test', LTM_OIDC_JWKS_URL: 'https://oidc.example.test/jwks',
    LTM_METRICS_TOKEN_SHA256: 'a'.repeat(64),
    LTM_EVIDENCE_TRUST_KEYS_JSON: JSON.stringify([{
      issuer: 'evidence-test-authority', provider: 'test-provider', keyId: 'local-evidence-key',
      algorithm: 'Ed25519', publicKeyPem, allowedScopes: ['local-test'],
      allowedEnvironments: ['production'],
    }]),
    LTM_WECHAT_IDENTITY_BROKER_URL: 'https://identity.example.test',
    LTM_WECHAT_IDENTITY_TOKEN: marker,
    LTM_WECHAT_PLATFORM_BROKER_URL: 'https://platform.example.test',
    LTM_WECHAT_PLATFORM_BROKER_TOKEN: marker,
    LTM_WECHAT_CUSTOMER_SERVICE_ALLOWED_ORIGINS: 'https://service.example.test',
    LTM_UPLOAD_BROKER_URL: 'https://upload.example.test',
    LTM_UPLOAD_BROKER_TOKEN: marker,
    LTM_CONSENT_POLICY_CATALOG_JSON: JSON.stringify({ ...catalog, catalogId: 'modified-after-signing' }),
    LTM_CONSENT_POLICY_TRUST_KEYS_JSON: JSON.stringify([{
      keyId: catalog.keyId, issuer: catalog.issuer, algorithm: 'Ed25519', publicKeyPem,
      allowedEnvironments: ['production'], notBefore: issuedAt, notAfter: expiresAt,
    }]),
    LTM_CONSENT_POLICY_JURISDICTION: 'CN', LTM_CONSENT_POLICY_LOCALE: 'zh-CN',
  };
  const cases = [
    ['invalid evidence', 'evidence_trust', { LTM_EVIDENCE_TRUST_KEYS_JSON: marker }],
    ['invalid privacy signature', 'privacy_signature', {}],
    ['malformed privacy document', 'privacy_signature', { LTM_CONSENT_POLICY_CATALOG_JSON: marker }],
    ['missing platform configuration', 'wechat_platform', { LTM_WECHAT_PLATFORM_BROKER_URL: undefined }],
    ['invalid platform origin', 'wechat_platform', { LTM_WECHAT_PLATFORM_BROKER_URL: 'https://example.test/' + marker }],
    ['missing upload configuration', 'upload', { LTM_UPLOAD_BROKER_URL: undefined }],
    ['invalid upload origin', 'upload', { LTM_UPLOAD_BROKER_URL: 'https://example.test/' + marker }],
    ['ambiguous upload credential', 'upload', { LTM_UPLOAD_BROKER_TOKEN_FILE: '/private/' + marker }],
    ['invalid managed ElmPay configuration', 'elmpay_credentials', { LTM_ELMPAY_CREDENTIALS_SECRET_ARN: marker }],
    ['incomplete ElmPay payment configuration', 'elmpay_credentials', { LTM_ELMPAY_API_ORIGIN: 'https://payments.example.test' }],
    ['missing general auth configuration', 'api_configuration', { LTM_AUTH_MODE: undefined }],
  ];
  for (const [name, stage, overrides] of cases) await t.test(name, async () => {
    warning.mock.resetCalls();
    const app = createVercelHandler({ ...env, ...overrides }, process.cwd());
    const server = createServer((req, res) => void app.handler(req, res));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const base = 'http://127.0.0.1:' + server.address().port;
    try {
      const responses = await Promise.all(['/health/ready', '/v1/session', '/health/ready'].map(path =>
        fetch(base + path, { headers: { Authorization: 'Bearer ' + marker } })));
      for (const response of responses) {
        assert.equal(response.status, 503);
        assert.equal(response.headers.get('cache-control'), 'private, no-store');
        assert.deepEqual(await response.json(), { error: { code: 'BACKEND_NOT_CONFIGURED' }, status: 'not_ready' });
      }
      assert.equal(warning.mock.callCount(), 1);
      const [message] = warning.mock.calls[0].arguments;
      assert.deepEqual(JSON.parse(message), { event: 'backend_gate_failed', phase: 'startup', stage });
      assert.ok(!message.includes(marker));
    } finally {
      await new Promise(resolve => server.close(resolve));
      await app.close();
    }
  });
});
