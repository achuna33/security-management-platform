'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const ts = require('typescript');
const { analyzeProject } = require('./pipeline');
const { buildQueryConstraints } = require('./prisma-query-constraints');

function cases() {
  return {
    direct: '{where:{id:req.params.id,tenantId:req.user.tenantId}}',
    or: '{where:{OR:[{tenantId:req.user.tenantId},{public:true}]}}',
    'and-not': '{where:{AND:[{tenantId:req.user.tenantId},{NOT:{state:"ARCHIVED"}}]}}',
    duplicate: '{where:{tenantId:req.user.tenantId},where:{id:req.params.id}}',
    'nested-duplicate': '{where:{tenantId:req.user.tenantId,tenantId:req.query.tenantId}}',
    'spread-before': '{...req.body,where:{id:req.params.id}}',
    'spread-after': '{where:{tenantId:req.user.tenantId},...req.body}',
    computed: '{where:{id:req.params.id},[req.query.key]:req.body}',
    shorthand: '{where}',
    getter: '{get where(){return req.body;}}',
    prototype: '{__proto__:req.body,where:{id:req.params.id}}',
    branches: '{where:{id:req.params.id},create:{tenantId:req.body.tenantId},update:{tenantId:req.user.tenantId}}',
    empty: '{where:{}}',
    absent: '{take:10}',
    dynamic: '{where:req.body.where}',
    optional: '{where:{tenantId:req.user?.tenantId}}',
    call: '{where:{id:normalize(req.params.id)}}',
    template: '{where:{id:`${req.params.id}`}}',
    regex: '{where:{note:/a,b/}}',
    'array-spread': '{where:{AND:[...req.body.filters,{id:req.params.id}]}}',
    coordinates: '{ /* 中文😀 */ where /* before */ : {id:req . params . id, tenantId:req.user.tenantId,}, }',
    'escaped-key': "{'\\u0077here':{id:req.params.id}}",
    'member-limit': '{where:{' + Array.from({length: 65}, (_, index) => 'field' + index + ':req.params.id').join(',') + '}}',
    'node-limit': '{where:{' + Array.from({length: 64}, (_, index) => 'field' + index + ':{id:req.params.id}').join(',') + '}}',
    'depth-limit': '{where:' + '{field:'.repeat(18) + 'req.params.id' + '}'.repeat(18) + '}',
    'source-limit': '{where:{note:`' + ('a'.repeat(1000) + '\n').repeat(66) + '`}}',
    omitted: '{where:{AND:[,,]}}',
  };
}

function sourceFor(variant, query) {
  if (variant === 'member-limit' || variant === 'node-limit') query = query.replace(/,/g, ',\n');
  let source = "import express from 'express';\nimport { PrismaClient } from '@prisma/client';\nconst app=express();\nconst db=new PrismaClient();\n"
    + 'async function read(req,res){const where={id:req.params.id};return res.json(await db.order.'
    + (variant === 'branches' ? 'upsert' : 'findMany') + '(' + query + '));}\n'
    + "app.get('/orders',read);\n";
  if (variant === 'coordinates') source = '// 中文😀\r\n' + source.replace(/\n/g, '\r\n\t');
  return source;
}

function main() {
  let count = 0;
  for (const [variant, query] of Object.entries(cases())) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'prisma-query-test-'));
    try {
      fs.writeFileSync(path.join(directory, 'orders.ts'), sourceFor(variant, query));
      const facts = analyzeProject(directory).businessRelationFacts;
      assert.strictEqual(facts.schemaVersion, 'node-express-prisma-facts/3');
      assert.strictEqual(facts.operations.length, 1, variant);
      const structure = facts.operations[0].queryConstraints;
      assert.strictEqual(structure.schemaVersion, 'prisma-query-constraints/1');
      assert.strictEqual(structure.policyAndPrincipalTrust, 'UNRESOLVED');
      assert.strictEqual(structure.runtimeQueryEffect, 'UNRESOLVED');
      if (variant.endsWith('-limit') || variant === 'omitted') {
        assert.strictEqual(structure.resolution, 'UNRESOLVED', variant);
        assert.deepStrictEqual(structure.nodes, []); assert.deepStrictEqual(structure.slots, []); assert.strictEqual(structure.rootRef, null);
      } else {
        assert.ok(structure.nodes.length <= 256);
        assert.strictEqual(new Set(structure.nodes.map(node => node.nodeId)).size, structure.nodes.length);
        const slot = role => structure.slots.find(binding => binding.role === role);
        if (variant === 'duplicate') {
          assert.strictEqual(slot('where').propertyRefs.length, 2);
          assert.strictEqual(slot('where').effectivePropertyRef, slot('where').propertyRefs[1]);
        }
        if (['spread-after', 'computed', 'shorthand', 'getter', 'escaped-key'].includes(variant)) {
          assert.strictEqual(slot('where').resolution, 'SOURCE_DYNAMIC_OVERRIDE_UNRESOLVED', variant);
          assert.strictEqual(slot('where').effectivePropertyRef, null);
        }
        if (['spread-before', 'prototype'].includes(variant)) assert.strictEqual(slot('where').resolution, 'SOURCE_LAST_LITERAL_PROPERTY');
        if (variant === 'absent') assert.strictEqual(slot('where').resolution, 'NO_LITERAL_PROPERTY_NOT_RUNTIME_ABSENCE_PROOF');
        if (variant === 'branches') for (const role of ['where', 'create', 'update']) assert.strictEqual(slot(role).resolution, 'SOURCE_LAST_LITERAL_PROPERTY');
        if (variant === 'or') assert.ok(structure.nodes.some(node => node.kind === 'PROPERTY' && node.key === 'OR'));
        if (variant === 'and-not') for (const key of ['AND', 'NOT']) assert.ok(structure.nodes.some(node => node.kind === 'PROPERTY' && node.key === key));
        if (variant === 'direct') assert.ok(structure.nodes.some(node => Array.isArray(node.path) && node.path.join('.') === 'req.user.tenantId'));
      }
      count++;
    } finally { fs.rmSync(directory, {recursive: true, force: true}); }
  }
  const sf = ts.createSourceFile('orders.ts', 'const query={where:{id:input}};', ts.ScriptTarget.Latest, true);
  const syntax = sf.statements[0].declarationList.declarations[0].initializer;
  const source = node => ({byteStart: node.getStart(sf), byteEndExclusive: node.end});
  assert.strictEqual(buildQueryConstraints(ts, syntax, source, () => {}, {remaining: 0}).resolution, 'UNRESOLVED');
  const shared = {remaining: 10};
  assert.strictEqual(buildQueryConstraints(ts, syntax, source, () => {}, shared).nodes.length, 5);
  assert.strictEqual(buildQueryConstraints(ts, syntax, source, () => {}, shared).nodes.length, 5);
  assert.strictEqual(buildQueryConstraints(ts, syntax, source, () => {}, shared).resolution, 'UNRESOLVED');
  assert.throws(() => buildQueryConstraints(ts, syntax, source, () => {throw new Error('cancelled');}, {remaining: 20000}), /cancelled/);
  console.log('Prisma query tests passed: ' + count + ' actual AST variants, ordered overrides, boolean structure, unknown values, coordinates and fail-closed limits');
}

if (require.main === module) main();
module.exports = {cases, sourceFor};
