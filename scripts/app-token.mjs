#!/usr/bin/env node
// autodev#1677: mint a short-lived installation token for the worker GitHub App, without a
// third-party action. Reads WORKER_APP_ID and WORKER_APP_PRIVATE_KEY (Actions secrets), signs an
// RS256 App JWT with node:crypto, finds the App's installation on the owner account and asks for an
// installation token. The token is masked in the log before it is written to $GITHUB_OUTPUT.
//
// On failure it prints the full raw response of the failing call (step, method, endpoint, HTTP
// status, GitHub's message, documentation URL, errors, Date header, request id) and exits 1. It never
// prints the private key, the JWT or a token.
import { createSign } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const OWNER = 'LPStruiksma';
const API = 'https://api.github.com/';

const b64url = (value) => Buffer.from(value).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');

/** RS256 JWT for the App, valid from 60 s ago for 9 minutes (GitHub allows at most 10). */
export function appJwt(appId, privateKey, nowSeconds) {
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({ iat: nowSeconds - 60, exp: nowSeconds + 540, iss: String(appId) }));
  const signer = createSign('RSA-SHA256');
  signer.update(header + '.' + payload);
  return header + '.' + payload + '.' + b64url(signer.sign(privateKey));
}

async function call(fetchImpl, step, method, path, jwt) {
  let res;
  try {
    res = await fetchImpl(API + path, {
      method,
      signal: AbortSignal.timeout(30000),
      headers: { authorization: 'Bearer ' + jwt, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': 'autodev-control-token' },
    });
  } catch (error) {
    return { failure: { step, method, path, status: null, message: String(error?.message ?? error), cause: error?.cause ? String(error.cause?.message ?? error.cause) : null } };
  }
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  if (!res.ok) {
    return { failure: { step, method, path, status: res.status, message: json?.message ?? null, documentation_url: json?.documentation_url ?? null,
      errors: json?.errors ?? null, date: res.headers.get('date'), request_id: res.headers.get('x-github-request-id'), ...(json ? {} : { body_bytes: text.length }) } };
  }
  return { json };
}

/** Returns { token } or { failure }. */
export async function mint({ appId, privateKey, fetchImpl = globalThis.fetch, nowSeconds = Math.floor(Date.now() / 1000) }) {
  if (!appId || !/^\d+$/.test(String(appId).trim())) return { failure: { step: 'input', message: 'WORKER_APP_ID is missing or not a number' } };
  if (!privateKey || !privateKey.includes('PRIVATE KEY')) return { failure: { step: 'input', message: 'WORKER_APP_PRIVATE_KEY is missing or not a PEM private key' } };
  let jwt;
  try {
    jwt = appJwt(String(appId).trim(), privateKey.replace(/\\n/g, '\n'), nowSeconds);
  } catch (error) {
    return { failure: { step: 'sign', message: 'could not sign the App JWT: ' + String(error?.message ?? error) } };
  }
  const installation = await call(fetchImpl, 'installation', 'GET', `users/${OWNER}/installation`, jwt);
  if (installation.failure) return installation;
  const id = installation.json?.id;
  if (!Number.isSafeInteger(id)) return { failure: { step: 'installation', message: 'response has no installation id' } };
  const token = await call(fetchImpl, 'token', 'POST', `app/installations/${id}/access_tokens`, jwt);
  if (token.failure) return token;
  if (typeof token.json?.token !== 'string' || !token.json.token) return { failure: { step: 'token', message: 'response has no token' } };
  return { token: token.json.token, installation: id, expires_at: token.json.expires_at ?? null, permissions: token.json.permissions ?? null };
}

async function main() {
  const result = await mint({ appId: process.env.WORKER_APP_ID, privateKey: process.env.WORKER_APP_PRIVATE_KEY });
  if (result.failure) {
    console.log('app-token failure ' + JSON.stringify(result.failure));
    process.exitCode = 1;
    return;
  }
  console.log('::add-mask::' + result.token);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, 'token=' + result.token + '\n');
  // Permissions are names and levels only; they show what the first live run can reach.
  console.log('app-token ok ' + JSON.stringify({ installation: result.installation, expires_at: result.expires_at, permissions: result.permissions }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
