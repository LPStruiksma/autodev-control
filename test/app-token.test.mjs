// autodev#1677: offline test of scripts/app-token.mjs. Run: node test/app-token.test.mjs
// (autodev-control has no pull_request workflow by design; Review runs this by hand at the exact head.)
import assert from 'node:assert/strict';
import { generateKeyPairSync, createVerify } from 'node:crypto';
import { appJwt, mint } from '../scripts/app-token.mjs';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = privateKey.export({ type: 'pkcs1', format: 'pem' });
const NOW = 1_796_000_000;
const headers = (date = 'Mon, 07 Dec 2026 12:00:00 GMT') => new Map([['date', date], ['x-github-request-id', 'REQ']]);
const respond = (status, json) => ({ ok: status < 300, status, text: async () => JSON.stringify(json), headers: headers() });

// JWT: RS256, iss = app id, 60 s back-dated, under 10 minutes, verifiable with the public key.
const jwt = appJwt('123', pem, NOW);
const [h, p, s] = jwt.split('.');
const verifier = createVerify('RSA-SHA256');
verifier.update(h + '.' + p);
assert.ok(verifier.verify(publicKey, Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64')));
const claims = JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());
assert.deepEqual(claims, { iat: NOW - 60, exp: NOW + 540, iss: '123' });

// Success: installation lookup on the owner account, then the token.
const seen = [];
const ok = await mint({ appId: '123', privateKey: pem, nowSeconds: NOW, fetchImpl: async (url, init) => {
  seen.push([init.method, url]);
  if (url.endsWith('users/LPStruiksma/installation')) return respond(200, { id: 42 });
  return respond(201, { token: 'fixture-installation-token', expires_at: '2026-12-07T13:00:00Z', permissions: { issues: 'write' } });
} });
assert.equal(ok.token, 'fixture-installation-token');
assert.deepEqual(seen, [['GET', 'https://api.github.com/users/LPStruiksma/installation'], ['POST', 'https://api.github.com/app/installations/42/access_tokens']]);

// Escaped newlines in the secret are accepted.
assert.equal((await mint({ appId: '123', privateKey: pem.replace(/\n/g, '\\n'), nowSeconds: NOW, fetchImpl: async (url) => (url.endsWith('installation') ? respond(200, { id: 1 }) : respond(201, { token: 't' })) })).token, 't');

// Failure keeps the full raw response and never the key or the JWT.
const bad = await mint({ appId: '123', privateKey: pem, nowSeconds: NOW, fetchImpl: async () => respond(401, { message: 'A JSON web token could not be decoded', documentation_url: 'https://docs.github.com/rest' }) });
assert.deepEqual(bad.failure, { step: 'installation', method: 'GET', path: 'users/LPStruiksma/installation', status: 401, message: 'A JSON web token could not be decoded',
  documentation_url: 'https://docs.github.com/rest', errors: null, date: 'Mon, 07 Dec 2026 12:00:00 GMT', request_id: 'REQ' });
const text = JSON.stringify(bad);
assert.ok(!text.includes('PRIVATE KEY') && !text.includes(h + '.'));

// Missing inputs and a thrown request are specific, not generic.
assert.match((await mint({ appId: '', privateKey: pem })).failure.message, /WORKER_APP_ID is missing/);
assert.match((await mint({ appId: '1', privateKey: '' })).failure.message, /WORKER_APP_PRIVATE_KEY is missing/);
assert.match((await mint({ appId: '1', privateKey: '-----BEGIN RSA PRIVATE KEY-----\nnope\n-----END RSA PRIVATE KEY-----' })).failure.message, /could not sign the App JWT/);
const thrown = await mint({ appId: '1', privateKey: pem, nowSeconds: NOW, fetchImpl: async () => { throw new Error('getaddrinfo ENOTFOUND api.github.com'); } });
assert.equal(thrown.failure.message, 'getaddrinfo ENOTFOUND api.github.com');

console.log('app-token: all checks passed');
