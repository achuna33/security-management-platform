'use strict';

const http = require('http');
const { analyzeProject } = require('./pipeline');

const runs = new Map();
const MAX_CONCURRENT = 2;
const QUEUE_CAP = 64;
let active = 0;
const queue = [];

function startServer(port, token) {
  const { createHeartbeat } = require('./heartbeat');
  const heartbeat = createHeartbeat({
    serverUrl: process.env.ENGINE_HEARTBEAT_SERVER_URL || '',
    token: process.env.ENGINE_HEARTBEAT_TOKEN || '',
    intervalSeconds: process.env.ENGINE_HEARTBEAT_INTERVAL_SECONDS,
    port: port,
    load: () => ({ maxConcurrency: MAX_CONCURRENT, activeRuns: active, queueDepth: queue.length }),
  });
  heartbeat.start();
  const stopHeartbeat = () => {
    heartbeat.stop().catch(() => undefined);
  };
  process.on('SIGTERM', stopHeartbeat);
  process.on('SIGINT', stopHeartbeat);
  const server = http.createServer((req, res) => {
    if (token) {
      const got = req.headers['x-worker-token'];
      if (got !== token) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ errorCode: 'UNAUTHORIZED' }));
        return;
      }
    }
    const url = req.url.split('?')[0];
    if (req.method === 'GET' && url === '/healthz') {
      json(res, 200, { status: 'ok', engine: 'NODE_SAST' });
      return;
    }
    if (req.method === 'GET' && url === '/metrics') {
      const mem = process.memoryUsage();
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('node_worker_queue_depth ' + queue.length + '\n'
        + 'node_worker_active ' + active + '\n'
        + 'node_worker_rss_bytes ' + mem.rss + '\n');
      return;
    }
    if (req.method === 'GET' && url === '/worker/v1/capabilities') {
      return json(res, 200, {
        engine: 'NODE_SAST',
        language: 'javascript',
        capabilities: [{ id: 'analysis.runs' }],
      });
    }
    if (req.method === 'POST' && url === '/worker/v1/analysis-runs') {
      return readJson(req).then((body) => {
        const id = sanitizeRunId(body.analysisRunId || ('run-' + Date.now()));
        if (active >= MAX_CONCURRENT && queue.length >= QUEUE_CAP) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ errorCode: 'SCAN_RESOURCE_BUSY', retryable: true }));
          return;
        }
        const run = { id: id, state: 'QUEUED', engine: 'NODE_SAST' };
        runs.set(id, run);
        enqueue(() => execute(run, body));
        json(res, 202, { analysisRunId: id, state: 'QUEUED', engine: 'NODE_SAST' });
      }).catch((e) => json(res, 400, { errorCode: 'VALIDATION_FAILED', message: String(e) }));
    }
    const m = url.match(/^\/worker\/v1\/analysis-runs\/([^/]+)(\/result)?$/);
    if (m && req.method === 'GET') {
      const run = runs.get(sanitizeRunId(m[1]));
      if (!run) {
        json(res, 404, { errorCode: 'NOT_FOUND' });
        return;
      }
      if (m[2]) {
        if (run.state !== 'COMPLETED' && run.state !== 'FAILED') {
          json(res, 409, { errorCode: 'WORKER_RESULT_NOT_READY', retryable: false });
          return;
        }
        json(res, 200, run.result || {
          analysisRunId: run.id, state: run.state, engine: 'NODE_SAST', facts: run.facts,
        });
        return;
      }
      json(res, 200, { analysisRunId: run.id, state: run.state, engine: 'NODE_SAST' });
      return;
    }
    const c = url.match(/^\/worker\/v1\/analysis-runs\/([^/]+)\/cancel$/);
    if (c && req.method === 'POST') {
      const run = runs.get(sanitizeRunId(c[1]));
      if (run && run.state === 'RUNNING') run.state = 'CANCELLED';
      json(res, 200, { analysisRunId: c[1], state: run ? run.state : 'CANCELLED' });
      return;
    }
    json(res, 404, { errorCode: 'NOT_FOUND' });
  });
  return new Promise((resolve) => {
    server.listen(port, '0.0.0.0', () => resolve(server));
  });
}

function enqueue(job) {
  queue.push(job);
  pump();
}

function pump() {
  while (active < MAX_CONCURRENT && queue.length) {
    const job = queue.shift();
    active++;
    Promise.resolve()
      .then(job)
      .catch(() => undefined)
      .then(() => {
        active--;
        pump();
      });
  }
}

function execute(run, body) {
  run.state = 'RUNNING';
  try {
    const artifact = body.artifactPath || body.projectPath;
    const pack = body.rulePack || {};
    const facts = analyzeProject(artifact, {
      enabledRules: pack.enabledRules || body.ruleCodes,
      disabledRules: pack.disabledRules,
      changedFiles: body.changedFiles,
      maxCallDepth: body.maxCallDepth,
      candidateSinkMethods: body.candidateSinkMethods,
    });
    run.facts = facts;
    run.state = 'COMPLETED';
    run.result = {
      analysisRunId: run.id,
      state: 'COMPLETED',
      engine: 'NODE_SAST',
      facts: facts,
    };
  } catch (e) {
    run.state = 'FAILED';
    run.result = {
      analysisRunId: run.id,
      state: 'FAILED',
      engine: 'NODE_SAST',
      warnings: [{ message: String(e && e.message ? e.message : e) }],
    };
  }
}

function sanitizeRunId(raw) {
  return raw == null ? null : String(raw).replace(/[^A-Za-z0-9._-]/g, '_');
}

function json(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

module.exports = { startServer, sanitizeRunId };
