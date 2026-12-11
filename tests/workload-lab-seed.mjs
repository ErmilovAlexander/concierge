import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const [passwordFile, namespace] = process.argv.slice(2);
assert.ok(passwordFile && namespace, 'expected password file and namespace');
const password = (await readFile(passwordFile, 'utf8')).trim();
const admin = await fetch('https://localhost:15556/dex/token', {
  method: 'POST',
  body: new URLSearchParams({
    grant_type: 'password', client_id: 'secret-manager-demo', scope: 'openid',
    username: 'demo-admin@example.invalid', password,
  }),
});
assert.equal(admin.status, 200, 'Dex test credentials rejected');
const { id_token: token } = await admin.json();
assert.ok(token);

async function call(path, method = 'GET', body) {
  const response = await fetch('https://localhost:18443/v1/' + path, {
    method,
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  assert.equal(response.status, 200, method + ' ' + path + ' failed');
  return response.json();
}

let active = [];
let cursor = '';
do {
  const page = await call('namespaces?pageToken=' + encodeURIComponent(cursor));
  active = [...active, ...page.namespaces];
  cursor = page.nextPageToken;
} while (cursor);
assert.ok(active.includes(namespace), 'Kubernetes namespace discovery did not return this namespace');

const state = await call('system');
assert.equal(state.namespaceDiscovery, true);
if (!state.initialized) {
  const setup = await call('system/initialize', 'POST', { mode: 'SEAL_MODE_SHAMIR', shares: 3, threshold: 2 });
  await call('system/confirm', 'POST', { setupId: setup.setupId, shares: setup.shares.slice(0, 2) });
}

const output = {};
for (const name of ['demo-direct-a', 'demo-direct-b']) {
  const project = await call('projects', 'POST', { name, environment: 'smoke', namespace });
  const result = await call('projects/' + project.id + '/secrets/database-password/value', 'PUT', {
    expectedVersion: '0',
    value: randomBytes(24).toString('base64'),
  });
  assert.equal(result.encryptionSuite, 'kuznyechik-mgm');
  await call('projects/' + project.id + '/grants', 'PUT', {
    grant: { principal: 'k8s:' + namespace + ':' + name, role: 'ROLE_READER' },
  });
  output[name] = project.id;
}
console.log(JSON.stringify(output));
