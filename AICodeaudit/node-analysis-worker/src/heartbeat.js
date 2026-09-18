'use strict';

const http = require('http');
const https = require('https');
const os = require('os');
const { URL } = require('url');
const crypto = require('crypto');

function createHeartbeat(options) {
  const serverUrl = String(options.serverUrl || '').trim();
  const token = options.token || '';
  const intervalSeconds = Math.max(5, Number(options.intervalSeconds || 15));
  const port = Number(options.port || 18089);
  const load = typeof options.load === 'function' ? options.load : () => ({ maxConcurrency: 2, activeRuns: 0, queueDepth: 0 });
  const bootId = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
  const hostname = os.hostname() || 'node-analysis-worker';
  let fails = 0;
  let timer = null;
  let stopped = false;

  function buildPayload(shuttingDown) {
    const snap = load() || {};
    return {
      engineCode: 'NODE_SAST',
      instanceKey: hostname + ':' + port,
      bootId: bootId,
      hostname: hostname,
      port: port,
      engineVersion: 'node-analysis-worker',
      contractVersion: 'worker-v1',
      advertisedUrl: 'http://' + hostname + ':' + port,
      maxConcurrency: snap.maxConcurrency || 0,
      activeRuns: snap.activeRuns || 0,
      queueDepth: snap.queueDepth || 0,
      shuttingDown: !!shuttingDown,
    };
  }

  function sendOnce(shuttingDown) {
    if (!serverUrl) {
      return Promise.resolve(false);
    }
    const target = new URL(serverUrl.replace(/\/$/, '') + '/internal/engine-heartbeat');
    const body = Buffer.from(JSON.stringify(buildPayload(shuttingDown)), 'utf8');
    const lib = target.protocol === 'https:' ? https : http;
    return new Promise((resolve) => {
      const req = lib.request({
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        path: target.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': body.length,
          'X-Heartbeat-Token': token,
        },
        timeout: 5000,
      }, (res) => {
        res.resume();
        if (res.statusCode >= 200 && res.statusCode < 300) {
          fails = 0;
          resolve(true);
        } else {
          recordFail('HTTP ' + res.statusCode);
          resolve(false);
        }
      });
      req.on('error', (err) => {
        recordFail(err.message);
        resolve(false);
      });
      req.write(body);
      req.end();
    });
  }

  function recordFail(message) {
    fails += 1;
    if (fails === 1 || fails % 10 === 0) {
      process.stderr.write('[heartbeat] failed (' + fails + ') ' + message + '\n');
    }
  }

  function nextDelayMs() {
    const base = intervalSeconds * 1000;
    if (fails > 0) {
      return Math.min(60000, base * Math.pow(2, Math.min(fails, 3)));
    }
    return Math.floor(base * (0.8 + Math.random() * 0.4));
  }

  function start() {
    if (!serverUrl) {
      process.stderr.write('[heartbeat] ENGINE_HEARTBEAT_SERVER_URL empty; heartbeat client not started\n');
      return;
    }
    const tick = () => {
      if (stopped) return;
      sendOnce(false).then(() => {
        if (stopped) return;
        timer = setTimeout(tick, nextDelayMs());
      });
    };
    tick();
  }

  function stop() {
    stopped = true;
    if (timer) clearTimeout(timer);
    return sendOnce(true);
  }

  return { start, stop, sendOnce, buildPayload };
}

module.exports = { createHeartbeat };
