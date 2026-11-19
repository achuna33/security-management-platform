'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const ts = require('typescript');
const { analyzeProject } = require('./pipeline');
const { AuthorizationFacts } = require('./authorization-facts');

const prefix = `import express from 'express';
import { PrismaClient } from '@prisma/client';
const app = express();
const router = express.Router();
const db = new PrismaClient();
function authenticated(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }
async function read(req, res) { return res.json(await db.order.findUnique({ where: { id: req.params.id } })); }
async function write(req, res) { return res.json(await db.order.update({ where: { id: req.params.id, ownerId: req.user.id }, data: { note: req.body.note } })); }
`;

function analyze(source, filename = 'orders.ts') {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'node-authz-'));
  try {
    fs.writeFileSync(path.join(directory, filename), source);
    const result = analyzeProject(directory);
    const facts = result.businessRelationFacts;
    const bytes = Buffer.from(source);
    const check = value => {
      if (!value || typeof value !== 'object') return;
      if (value.nodeKind) {
        assert.strictEqual(value.sourceSha256, crypto.createHash('sha256').update(bytes).digest('hex'));
        assert.ok(value.byteStart < value.byteEndExclusive && value.byteEndExclusive <= bytes.length);
        assert.strictEqual(bytes.subarray(value.byteStart, value.byteEndExclusive).toString('utf8').length > 0, true);
      }
      Object.values(value).forEach(check);
    };
    check(facts);
    return result;
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

{
  const result = analyze(prefix + `router.use(authenticated);
router.get('/:id', read);
router.post('/:id', write);
app.use('/orders', router);
app.use('/public-orders', router);
`);
  const facts = result.businessRelationFacts;
  assert.strictEqual(facts.schemaVersion, 'node-express-prisma-facts/3');
  assert.strictEqual(facts.completeness, 'PARTIAL');
  assert.strictEqual(facts.resources.length, 1);
  assert.strictEqual(facts.operations.length, 2);
  assert.strictEqual(facts.routes.length, 4);
  assert.strictEqual(result.routes.length, 4);
  assert.deepStrictEqual(result.routes.map(route => route.path).sort(), ['/orders/:id', '/orders/:id', '/public-orders/:id', '/public-orders/:id']);
  assert.strictEqual(facts.operations.find(operation => operation.api === 'findUnique').awaited, true);
  assert.ok(facts.operations.find(operation => operation.api === 'update').dataSource);
  assert.ok(facts.routes.every(route => route.middlewareSources.length === 2 && route.mountSources.length === 1));
  assert.ok(facts.routes.filter(route => route.method === 'GET').every(route => route.handlerRef.endsWith('#read')));
}

{
  const facts = analyze(prefix + `router.get('/:id', read);
router.use(authenticated);
router.post('/:id', authenticated, write);
app.use('/orders', router);
`).businessRelationFacts;
  assert.strictEqual(facts.routes.find(route => route.method === 'GET').middlewareSources.length, 0);
  assert.strictEqual(facts.routes.find(route => route.method === 'POST').middlewareSources.length, 3);
}

for (const source of [
  prefix.replace("from 'express'", "from 'not-express'") + "app.get('/orders', read);",
  prefix.replace("from '@prisma/client'", "from 'not-prisma'") + "app.get('/orders', read);",
  prefix.replace('read(req, res)', 'read(req, res, db)') + "app.get('/orders', read);",
  prefix + "db = unrelated; app.get('/orders', read);",
]) {
  assert.strictEqual(analyze(source).businessRelationFacts.operations.length, 0);
}

{
  const facts = analyze(`const express = require('express');
const { PrismaClient: Client } = require('@prisma/client');
const app = express();
const db = new Client();
app.get('/orders', async (req, res) => { return res.json(await db.order.findMany({where: {tenantId: req.user.tenantId}})); });
`, 'orders.js').businessRelationFacts;
  assert.strictEqual(facts.routes.length, 1);
  assert.strictEqual(facts.operations.length, 1);
}

{
  const source = '// 中文😀\r\n' + prefix.replace(/\n/g, '\r\n') + "app.get('/orders', read);\r\n";
  assert.strictEqual(analyze(source).businessRelationFacts.operations.length, 1);
}

{
  const facts = analyze(prefix + "app.get(dynamicPath, read); app.get('/other', [read]); app.get('/missing', importedHandler);").businessRelationFacts;
  assert.strictEqual(facts.routes.length, 0);
  for (const code of ['DYNAMIC_ROUTE_PATH', 'HANDLER_ARRAY_OR_SPREAD_UNRESOLVED', 'HANDLER_IMPLEMENTATION_UNRESOLVED']) assert.ok(facts.discoveryDebts.some(debt => debt.startsWith(code)));
}

{
  const facts = analyze(prefix.replace('return res.json(await db.order.findUnique({ where: { id: req.params.id } }));', 'return Promise.resolve().then(() => db.order.findUnique({where: {id: req.params.id}}));') + "app.get('/orders', read);").businessRelationFacts;
  assert.strictEqual(facts.operations.length, 0);
  assert.ok(facts.discoveryDebts.some(debt => debt.startsWith('NESTED_EXECUTION_UNRESOLVED')));
}

{
  const source = prefix + "app.get('/orders', read);";
  const collector = new AuthorizationFacts(ts);
  collector.work = 2000000;
  collector.collect(ts.createSourceFile('orders.ts', source, ts.ScriptTarget.Latest, true), 'orders.ts', source);
  assert.ok(collector.finish().discoveryDebts.includes('EXTRACTION_WORK_LIMIT'));
  const cancelled = new AuthorizationFacts(ts, { signal: { aborted: true } });
  cancelled.collect(ts.createSourceFile('orders.ts', source, ts.ScriptTarget.Latest, true), 'orders.ts', source);
  assert.ok(cancelled.finish().discoveryDebts.includes('CANCELLED'));
}

console.log('Authorization facts tests passed: static mounts, exact handlers, Prisma sources, order, imports, shadowing, Unicode, gaps and limits');
