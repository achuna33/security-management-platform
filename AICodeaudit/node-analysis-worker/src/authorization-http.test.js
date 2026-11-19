'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { analyzeProject } = require('./pipeline');
const { startServer } = require('./server');

function request(port, method, route, body, token = 'local-authorization-test') {
  return new Promise((resolve, reject) => {
    const encoded = body === undefined ? null : JSON.stringify(body);
    const connection = http.request({ hostname: '127.0.0.1', port, method, path: route, headers: { 'X-Worker-Token': token, 'Content-Type': 'application/json', ...(encoded ? { 'Content-Length': Buffer.byteLength(encoded) } : {}) }, timeout: 5000 }, response => {
      const parts = [];
      response.on('data', part => parts.push(part));
      response.on('end', () => {
        try { resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(parts).toString('utf8')) }); }
        catch (error) { reject(error); }
      });
    });
    connection.on('error', reject);
    connection.on('timeout', () => connection.destroy(new Error('local worker test timed out')));
    connection.end(encoded);
  });
}

async function main() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'node-authz-http-'));
  const originalHeartbeat = process.env.ENGINE_HEARTBEAT_SERVER_URL;
  process.env.ENGINE_HEARTBEAT_SERVER_URL = '';
  let server;
  try {
    fs.writeFileSync(path.join(directory, 'orders.js'), `const express = require('express');
const { PrismaClient } = require('@prisma/client');
const app = express();
const db = new PrismaClient();
app.get('/orders', async (req, res) => { res.json(await db.order.findMany({where: {id: req.params.id}})); });
`);
    const local = analyzeProject(directory);
    server = await startServer(0, 'local-authorization-test');
    const port = server.address().port;
    assert.strictEqual((await request(port, 'GET', '/worker/v1/capabilities', undefined, 'wrong-token')).status, 401);
    const capabilities = await request(port, 'GET', '/worker/v1/capabilities');
    assert.strictEqual(capabilities.body.authorizationFacts.schemaVersion, 'node-express-prisma-facts/3');
    const accepted = await request(port, 'POST', '/worker/v1/analysis-runs', { analysisRunId: 'authorization-local', artifactPath: directory });
    assert.strictEqual(accepted.status, 202);
    const completed = await request(port, 'GET', '/worker/v1/analysis-runs/authorization-local/result');
    assert.strictEqual(completed.status, 200);
    assert.strictEqual(completed.body.state, 'COMPLETED');
    assert.deepStrictEqual(completed.body.businessRelationFacts, local.businessRelationFacts);
    assert.deepStrictEqual(completed.body.facts.businessRelationFacts, local.businessRelationFacts);
    assert.strictEqual(completed.body.businessRelationFacts.operations.length, 1);
    const query = completed.body.businessRelationFacts.operations[0].queryConstraints;
    assert.strictEqual(query.schemaVersion, 'prisma-query-constraints/1');
    assert.strictEqual(query.policyAndPrincipalTrust, 'UNRESOLVED');
    assert.strictEqual(query.runtimeQueryEffect, 'UNRESOLVED');
    assert.ok(query.nodes.some(node => Array.isArray(node.path) && node.path.join('.') === 'req.params.id'));
    const values = completed.body.businessRelationFacts.operations[0].valueRelations;
    assert.strictEqual(values.schemaVersion, 'audit-value-relations/1');
    assert.strictEqual(values.heapAndRuntimeValues, 'UNRESOLVED');
    assert.ok(values.queryBindings.length > 0);
    console.log('Authorization HTTP tests passed: token check, capability, real queued execution and CLI/HTTP facts parity');
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    if (originalHeartbeat === undefined) delete process.env.ENGINE_HEARTBEAT_SERVER_URL;
    else process.env.ENGINE_HEARTBEAT_SERVER_URL = originalHeartbeat;
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
