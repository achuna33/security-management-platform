'use strict';

const http = require('http');
const crypto = require('crypto');
const { analyzeProject } = require('./pipeline');

const runs = new Map();
const runLogs = new Map();
const MAX_CONCURRENT = 2;
const QUEUE_CAP = 64;
const MAX_LOG_LINES = 2000;
const MAX_LOG_BYTES = 256 * 1024;
let active = 0;
const queue = [];

function effectiveToken(cliToken) {
  return cliToken || process.env.NODE_WORKER_TOKEN || '';
}

/** 常量时间比较（长度差异通过哈希归一，不提前泄露长度信息）。 */
function tokenEquals(provided, expected) {
  const a = crypto.createHash('sha256').update(String(provided || '')).digest();
  const b = crypto.createHash('sha256').update(String(expected || '')).digest();
  return crypto.timingSafeEqual(a, b);
}

// run 日志双写：内存环形缓冲（/logs 端点）+ stdout 镜像。
// 此前仅内存——worker 重启即失忆，docker logs 里扫描全程零痕迹，排障无从下手。
function appendLog(runId, line) {
  let ring = runLogs.get(runId);
  if (!ring) {
    ring = { lines: [], bytes: 0, truncated: false };
    runLogs.set(runId, ring);
  }
  const stamped = '[' + new Date().toISOString().slice(11, 23) + '] ' + line;
  process.stdout.write('[' + runId + '] ' + stamped + '\n');
  ring.lines.push(stamped);
  ring.bytes += Buffer.byteLength(stamped);
  while ((ring.lines.length > MAX_LOG_LINES || ring.bytes > MAX_LOG_BYTES) && ring.lines.length > 1) {
    ring.bytes -= Buffer.byteLength(ring.lines.shift());
    ring.truncated = true;
  }
}

function startServer(port, token) {
  const authToken = effectiveToken(token);
  if (!authToken) {
    process.stderr.write('[NODE_WORKER] NODE_WORKER_TOKEN 未配置：所有端点无鉴权（仅建议内网/开发环境）；/logs 端点将拒绝服务\n');
  }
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
    const parsed = new URL(req.url, 'http://localhost');
    if (authToken && !tokenEquals(req.headers['x-worker-token'], authToken)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ errorCode: 'UNAUTHORIZED' }));
      return;
    }
    const url = parsed.pathname;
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
        authorizationFacts: { schemaVersion: 'node-express-prisma-facts/3', adapterVersion: 'node-express-prisma/3', completeness: 'PARTIAL' },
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
        appendLog(id, '运行已受理 制品=' + (body.artifactPath || body.projectPath || '') + ' 队列=' + queue.length);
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
      appendLog(sanitizeRunId(c[1]), '收到取消请求 状态=' + (run ? run.state : 'UNKNOWN'));
      json(res, 200, { analysisRunId: c[1], state: run ? run.state : 'CANCELLED' });
      return;
    }
    // worker 日志通道（fail-closed：无 token 配置时该端点一律 401）
    const lg = url.match(/^\/worker\/v1\/analysis-runs\/([^/]+)\/logs$/);
    if (lg && req.method === 'GET') {
      if (!authToken) {
        json(res, 401, { errorCode: 'UNAUTHORIZED', message: 'NODE_WORKER_TOKEN 未配置，logs 端点拒绝服务' });
        return;
      }
      const run = runs.get(sanitizeRunId(lg[1]));
      if (!run) {
        json(res, 404, { errorCode: 'NOT_FOUND' });
        return;
      }
      const tail = Math.min(Math.max(parseInt(parsed.searchParams.get('tail') || '500', 10) || 500, 1), 5000);
      const ring = runLogs.get(run.id) || { lines: [], truncated: false };
      const lines = ring.lines.slice(-tail);
      const header = '# 引擎=NODE_SAST 来源=worker 状态=' + run.state
        + ' 已截断=' + ring.truncated + ' 行数=' + lines.length;
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(header + '\n' + lines.join('\n') + (lines.length ? '\n' : ''));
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
  appendLog(run.id, '开始分析 制品=' + (body.artifactPath || body.projectPath || ''));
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
      businessRelationFacts: facts.businessRelationFacts,
    };
    appendLog(run.id, '分析完成 facts键数=' + Object.keys(facts || {}).length);
  } catch (e) {
    run.state = 'FAILED';
    run.result = {
      analysisRunId: run.id,
      state: 'FAILED',
      engine: 'NODE_SAST',
      warnings: [{ message: String(e && e.message ? e.message : e) }],
    };
    appendLog(run.id, '分析失败：' + String(e && e.message ? e.message : e));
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
