'use strict';

const http = require('http');
const https = require('https');
const os = require('os');
const { URL } = require('url');
const crypto = require('crypto');

function createHeartbeat(options) {
  let serverUrl = String(options.serverUrl || '').trim();
  const token = options.token || '';
  // 安装命令接入的实例密钥（ADR-8）：服务端绑定后必须随心跳携带
  const instanceSecret = String(options.instanceSecret || process.env.ENGINE_HEARTBEAT_INSTANCE_SECRET || '').trim();
  const intervalSeconds = Math.max(5, Number(options.intervalSeconds || 15));
  const port = Number(options.port || 18089);
  const load = typeof options.load === 'function' ? options.load : () => ({ maxConcurrency: 2, activeRuns: 0, queueDepth: 0 });
  const bootId = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
  const hostname = os.hostname() || 'node-analysis-worker';
  let fails = 0;
  // 累计口径（存活监控盲区修复）：连续计数成功即清零，散发性失败在日志里
  // 永远显示 (1)；累计数与最近成功时间随 payload.meta 上报，服务端可见通道抖动。
  let totalFails = 0;
  let lastOkEpochMs = 0;
  let timer = null;
  let stopped = false;
  let inFlight = null;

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
      meta: {
        hbFailsStreak: fails,
        hbFailsTotal: totalFails,
        hbLastOkEpochMs: lastOkEpochMs,
      },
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
        headers: instanceSecret ? {
          'Content-Type': 'application/json',
          'Content-Length': body.length,
          'X-Heartbeat-Token': token,
          'X-Heartbeat-Instance-Secret': instanceSecret,
        } : {
          'Content-Type': 'application/json',
          'Content-Length': body.length,
          'X-Heartbeat-Token': token,
        },
        timeout: 5000,
      }, (res) => {
        res.resume();
        if (res.statusCode >= 200 && res.statusCode < 300) {
          fails = 0;
          lastOkEpochMs = Date.now();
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
    totalFails += 1;
    if (fails === 1 || fails % 10 === 0) {
      const lastOk = lastOkEpochMs
        ? Math.round((Date.now() - lastOkEpochMs) / 1000) + 's ago' : 'never';
      process.stderr.write('[heartbeat] failed (streak=' + fails + ' total=' + totalFails
        + ' lastOk=' + lastOk + ') ' + message + '\n');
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
      // 同步异常（如 serverUrl 非法导致 new URL() 抛错）也要吞掉并继续调度，
      // 否则心跳链会静默断掉，进程存活却永远不再上报（服务端误判离线）。
      let sending;
      try {
        sending = sendOnce(false);
      } catch (err) {
        recordFail(err && err.message ? err.message : String(err));
        sending = Promise.resolve(false);
      }
      inFlight = Promise.resolve(sending)
        .catch(() => undefined)
        .then(() => {
          inFlight = null;
          if (stopped) return;
          timer = setTimeout(tick, nextDelayMs());
        });
    };
    tick();
  }

  // 先停调度、等 in-flight 的 normal 心跳落地，再发末次心跳：
  // 若 shutdown 心跳先于 in-flight normal 心跳到达，服务端会把它翻回 ONLINE
  // （RESUMED），进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
  async function stop() {
    stopped = true;
    if (timer) clearTimeout(timer);
    if (inFlight) await inFlight;
    return sendOnce(true);
  }

  return { start, stop, sendOnce, buildPayload,
    meta: () => buildPayload(false).meta,
    retarget: (url) => { serverUrl = String(url || '').trim(); } };
}

module.exports = { createHeartbeat };
