import { readFileSync } from 'node:fs';
import { Agent, request } from 'node:https';
import { performance } from 'node:perf_hooks';

function integer(name, fallback, min, max) {
  const raw = process.env[name] ?? String(fallback);
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer from ${min} to ${max}`);
  }
  return value;
}

function configuration() {
  const origin = URL.parse(process.env.CONCIERGE_ORIGIN ?? '');
  if (!origin || origin.protocol !== 'https:' || origin.username || origin.password ||
      origin.pathname !== '/' || origin.search || origin.hash) {
    throw new Error('CONCIERGE_ORIGIN must be an HTTPS origin');
  }
  const project = process.env.PROJECT_ID ?? '';
  if (!/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/.test(project) ||
      project === '00000000-0000-0000-0000-000000000000') {
    throw new Error('PROJECT_ID must be a canonical nonzero UUID');
  }
  const secret = process.env.SECRET_NAME ?? '';
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(secret)) {
    throw new Error('SECRET_NAME must be a secret name');
  }
  const operation = process.env.BENCH_OPERATION ?? 'read';
  if (operation !== 'read' && operation !== 'write') {
    throw new Error('BENCH_OPERATION must be read or write');
  }
  if (operation === 'write' && !secret.startsWith('benchmark-')) {
    throw new Error('Write runs require a dedicated secret whose name starts with benchmark-');
  }
  let token;
  let ca;
  try {
    token = readFileSync(process.env.CONCIERGE_TOKEN_FILE, 'utf8').trim();
    if (process.env.CONCIERGE_CA) ca = readFileSync(process.env.CONCIERGE_CA);
  } catch {
    throw new Error('Unable to read CONCIERGE_TOKEN_FILE or CONCIERGE_CA');
  }
  if (!/^[A-Za-z0-9._~-]+$/.test(token)) {
    throw new Error('CONCIERGE_TOKEN_FILE must contain a bearer token');
  }
  const valueBytes = operation === 'write' ? integer('BENCH_VALUE_BYTES', 256, 1, 262144) : undefined;
  return {
    url: new URL(`/v1/projects/${project}/secrets/${secret}/value`, origin), token, ca, operation,
    concurrency: integer('BENCH_CONCURRENCY', 4, 1, 128),
    requests: integer('BENCH_REQUESTS', 100, 1, 100000),
    runs: integer('BENCH_RUNS', 3, 1, 20),
    timeout: integer('BENCH_TIMEOUT_MS', 10000, 100, 60000), valueBytes,
  };
}

function exchange(url, options, body, timeout) {
  return new Promise((resolve) => {
    const req = request(url, options, (res) => {
      res.on('error', () => resolve('network_error'));
      res.on('aborted', () => resolve('network_error'));
      res.on('end', () => resolve(String(res.statusCode)));
      res.resume();
    });
    const deadline = setTimeout(() => req.destroy(new Error('timeout')), timeout);
    req.on('error', () => resolve('network_error'));
    req.on('close', () => clearTimeout(deadline));
    req.end(body);
  });
}

const round = (value) => Number(value.toFixed(2));

async function benchmark(config) {
  const { url, token, ca, operation, concurrency, requests, runs, timeout, valueBytes } = config;
  const agent = new Agent({ keepAlive: true, maxSockets: concurrency, ca });
  const headers = { Authorization: `Bearer ${token}` };
  let body;
  if (operation === 'write') {
    body = JSON.stringify({ value: Buffer.alloc(valueBytes, 'x').toString('base64') });
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = Buffer.byteLength(body);
  }
  const options = { method: operation === 'read' ? 'GET' : 'PUT', headers, agent };
  try {
    for (let run = 1; run <= runs; run++) {
      const outcomes = {};
      const successfulLatencies = [];
      let next = 0;
      const start = performance.now();
      const workers = Array.from({ length: Math.min(concurrency, requests) }, async () => {
        while (next < requests) {
          next++;
          const started = performance.now();
          const status = await exchange(url, options, body, timeout);
          outcomes[status] = (outcomes[status] ?? 0) + 1;
          if (status === '200') successfulLatencies.push(performance.now() - started);
        }
      });
      await Promise.all(workers);
      const duration = (performance.now() - start) / 1000;
      const successes = successfulLatencies.length;
      successfulLatencies.sort((a, b) => a - b);
      const percentile = (p) => successes ? round(successfulLatencies[Math.ceil(p * successes) - 1]) : null;
      console.log(JSON.stringify({ operation, run, concurrency, requests, valueBytes, outcomes, successes,
        elapsedSeconds: round(duration), successfulRequestsPerSecond: round(successes / duration),
        successfulLatencyMs: { p50: percentile(.5), p95: percentile(.95), p99: percentile(.99) } }));
      if (successes !== requests) process.exitCode = 1;
    }
  } finally {
    agent.destroy();
  }
}

try {
  await benchmark(configuration());
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
