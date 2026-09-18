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

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
