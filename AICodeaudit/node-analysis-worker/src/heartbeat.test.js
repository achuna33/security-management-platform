'use strict';

const http = require('http');
const assert = require('assert');
const { createHeartbeat } = require('./heartbeat');

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

async function run() {
  await testPosts();
  await testEmptyUrl();
  await test5xx();
  await testMetaCarriesHealthStats();
  await testStopWaitsForInFlight();
  console.log('heartbeat tests ok');
}

async function testPosts() {
  let token = '';
  let body = '';
  const stub = http.createServer((req, res) => {
    token = req.headers['x-heartbeat-token'];
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      body = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"accepted":true,"serverTime":1,"intervalSeconds":15}');
    });
  });
  const port = await listen(stub);
  try {
    const hb = createHeartbeat({
      serverUrl: 'http://127.0.0.1:' + port,
      token: 'hb-secret',
      port: 18089,
      load: () => ({ maxConcurrency: 2, activeRuns: 1, queueDepth: 0 }),
    });
    const ok = await hb.sendOnce(false);
    assert.strictEqual(ok, true);
    assert.strictEqual(token, 'hb-secret');
    const json = JSON.parse(body);
    assert.strictEqual(json.engineCode, 'NODE_SAST');
    assert.ok(json.instanceKey);
    assert.ok(json.bootId);
    assert.ok(json.hostname);
    assert.strictEqual(json.port, 18089);
  } finally {
    stub.close();
  }
}

async function testEmptyUrl() {
  let hits = 0;
  const stub = http.createServer((_req, res) => {
    hits += 1;
    res.end();
  });
  await listen(stub);
  try {
    const hb = createHeartbeat({ serverUrl: '', token: 'tok', port: 18089 });
    const ok = await hb.sendOnce(false);
    assert.strictEqual(ok, false);
    assert.strictEqual(hits, 0);
  } finally {
    stub.close();
  }
}

async function test5xx() {
  const stub = http.createServer((_req, res) => {
    res.writeHead(500);
    res.end();
  });
  const port = await listen(stub);
  try {
    const hb = createHeartbeat({ serverUrl: 'http://127.0.0.1:' + port, token: 'tok', port: 18089 });
    const ok = await hb.sendOnce(false);
    assert.strictEqual(ok, false);
  } finally {
    stub.close();
  }
}

// 心跳通道健康统计（存活监控盲区修复）：散发性失败成功即清零连续计数，
// 累计数与最近成功时间必须随 payload.meta 上报，服务端才能感知通道抖动。
async function testMetaCarriesHealthStats() {
  const bad = http.createServer((_req, res) => {
    res.writeHead(503);
    res.end();
  });
  const badPort = await listen(bad);
  let lastBody = '';
  const good = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      lastBody = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200);
      res.end();
    });
  });
  const goodPort = await listen(good);
  try {
    const hb = createHeartbeat({ serverUrl: 'http://127.0.0.1:' + badPort, token: 'tok', port: 18089 });
    await hb.sendOnce(false);
    await hb.sendOnce(false);
    // 失败态：streak=2、total=2、lastOk=0（从未成功）
    let meta = hb.meta();
    assert.deepStrictEqual(meta, { hbFailsStreak: 2, hbFailsTotal: 2, hbLastOkEpochMs: 0 });

    hb.retarget('http://127.0.0.1:' + goodPort);
    const ok = await hb.sendOnce(false);
    assert.strictEqual(ok, true);
    meta = hb.meta();
    // 恢复态：streak 清零、total 保留累计、lastOk 已记录
    assert.strictEqual(meta.hbFailsStreak, 0);
    assert.strictEqual(meta.hbFailsTotal, 2);
    assert.ok(meta.hbLastOkEpochMs > 0);
  } finally {
    bad.close();
    good.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});

// 回归：优雅停机时，末次 shutdown 心跳必须是最后一条到达服务端的心跳。
// 若 in-flight 的 normal 心跳后到，服务端会把实例翻回 ONLINE（RESUMED），
// 进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
async function testStopWaitsForInFlight() {
  const received = [];
  const stub = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const json = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const respond = () => {
        received.push(!!json.shuttingDown);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"accepted":true}');
      };
      if (json.shuttingDown) respond();
      else setTimeout(respond, 300); // 模拟 in-flight normal 心跳网络延迟
    });
  });
  const port = await listen(stub);
  try {
    const hb = createHeartbeat({ serverUrl: 'http://127.0.0.1:' + port, token: 'hb-secret', port: 18089 });
    hb.start();
    await new Promise((r) => setTimeout(r, 50)); // 让首条 normal 心跳处于 in-flight
    await hb.stop();
    await new Promise((r) => setTimeout(r, 50)); // 等服务端记录落地
    assert.ok(received.length >= 2, 'expected >=2 heartbeats, got ' + received.length);
    assert.strictEqual(received[received.length - 1], true,
      'final heartbeat must be shuttingDown=true, sequence=' + JSON.stringify(received));
  } finally {
    stub.close();
  }
}
