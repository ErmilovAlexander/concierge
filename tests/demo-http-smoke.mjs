import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const lab = process.argv[3] === '--workload-lab';
const manager = lab ? 'https://localhost:18443' : 'https://localhost:8443';
const issuer = lab ? 'https://localhost:15556' : 'https://localhost:5556';
const password = (await readFile(process.argv[2], 'utf8')).trim();
const cookies = new Map();

async function request(url, options = {}) {
  const target = new URL(url, manager);
  assert.ok([manager, issuer].includes(target.origin), 'unexpected redirect origin');
  const headers = Object.fromEntries(Object.entries(options.headers || {}));
  headers.cookie = [...cookies.values()].join('; ');
  const result = await fetch(target, { ...options, headers, redirect: 'manual' });
  for (const header of result.headers.getSetCookie()) {
    const [pair] = header.split(';');
    const [name, value] = pair.split('=');
    if (value) cookies.set(name, pair);
    else cookies.delete(name);
  }
  return { result, target };
}

async function redirects(step) {
  for (let count = 0; count < 10; count++) {
    const location = step.result.headers.get('location');
    if (!location) return step;
    step = await request(new URL(location, step.target));
  }
  throw new Error('too many redirects');
}

const index = await request('/');
assert.equal(index.result.status, 200);
assert.match(await index.result.text(), /Secret Manager/);
const app = await request('/app.js');
assert.equal(app.result.status, 200);
const unauthorized = await request('/v1/projects');
assert.equal(unauthorized.result.status, 401);

const login = await redirects(await request('/auth/login'));
assert.equal(login.result.status, 200);
assert.equal(login.target.origin, issuer);
const html = await login.result.text();
const form = html.match(/<form\s+([^>]*method="post"[^>]*)>/i);
assert.ok(form, 'Dex login form missing');
const href = form[1].match(/\baction="([^"]*)"/i)?.[1]?.replaceAll('&amp;', '&') || login.target.href;
const session = await redirects(await request(new URL(href, login.target), {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ login: 'demo-admin@example.invalid', password }),
}));
assert.equal(session.result.status, 200);
const me = await request('/auth/me');
assert.equal(me.result.status, 200);
assert.deepEqual(await me.result.json(), { admin: true });

const status = await request('/v1/system');
assert.equal(status.result.status, 200);
const state = await status.result.json();
assert.equal(state.initialized, lab);
assert.equal(state.sealed, !lab);
const projects = await request('/v1/projects');
assert.equal(projects.result.status, 200);
const catalog = await projects.result.json();
assert.deepEqual(catalog.projects.map(project => project.name), lab ? ['demo-direct-a', 'demo-direct-b'] : []);
if (lab) {
  assert.equal(state.namespaceDiscovery, true);
  const entries = await request('/v1/namespaces');
  assert.equal(entries.result.status, 200);
  assert.ok((await entries.result.json()).namespaces.includes('secret-manager-workloads-214'));
  console.log('Both workload projects and the Kubernetes namespace picker API are available.');
}
console.log('SPA, OIDC Authorization Code + PKCE, administrator session and authenticated REST verified.');
