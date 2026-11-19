'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const ts = require('typescript');
const {analyzeProject} = require('./pipeline');
const {collectValueRelations} = require('./value-relations');

function cases() {
  const query = 'await db.order.findMany({where:{tenantId:tenant,id:req.params.id}})';
  const bodies = {
    direct: 'const tenant=req.user.tenantId;return res.json(' + query + ');',
    reassigned: 'let tenant=req.user.tenantId;tenant=req.query.tenant;return res.json(' + query + ');',
    shadow: 'const tenant=req.user.tenantId;{const tenant=req.query.tenant;' + query + ';}return res.json(' + query + ');',
    branch: 'let tenant=req.user.tenantId;if(req.query.flag){tenant=req.query.tenant;}return res.json(' + query + ');',
    'both-branches': 'let tenant;if(req.query.flag){tenant=req.user.tenantId;}else{tenant=req.query.tenant;}return res.json(' + query + ');',
    'before-declaration': query + ';const tenant=req.user.tenantId;',
    self: 'let tenant=tenant;return res.json(' + query + ');',
    compound: 'let tenant=req.user.tenantId;tenant+=req.query.tenant;return res.json(' + query + ');',
    increment: 'let tenant=1;tenant++;return res.json(' + query + ');',
    logical: 'let tenant=req.user.tenantId;req.query.flag&&(tenant=req.query.tenant);return res.json(' + query + ');',
    'logical-assignment': 'let tenant=req.user.tenantId;tenant&&=(tenant=req.query.tenant);return res.json(' + query + ');',
    conditional: 'let tenant=req.user.tenantId;req.query.flag?(tenant=req.query.tenant):(tenant=req.params.tenant);return res.json(' + query + ');',
    'heap-write': 'const tenant=req.user;tenant.tenantId=req.query.tenant;return res.json(await db.order.findMany({where:{tenantId:tenant.tenantId}}));',
    'await-boundary': 'const tenant=req.user;await unknown(tenant);return res.json(await db.order.findMany({where:{tenantId:tenant.tenantId}}));',
    'spread-after': 'const tenant=req.user.tenantId;return res.json(await db.order.findMany({where:{tenantId:tenant},...req.body}));',
    unknown: 'return res.json(await db.order.findMany({where:{tenantId:outside.tenant}}));',
    loop: 'let tenant=req.user.tenantId;while(req.query.flag){tenant=req.query.tenant;}return res.json(' + query + ');',
    exception: 'let tenant;try{tenant=req.user.tenantId;}catch(error){tenant=req.query.tenant;}return res.json(' + query + ');',
    closure: 'let tenant=req.user.tenantId;const mutate=()=>{tenant=req.query.tenant;};mutate();return res.json(' + query + ');',
    var: 'var tenant=req.user.tenantId;return res.json(' + query + ');',
    eval: 'let tenant=req.user.tenantId;eval(req.query.script);return res.json(' + query + ');',
    destructure: 'let tenant;({tenant}=req.body);return res.json(' + query + ');',
    'node-limit': Array.from({length: 130}, (_, index) => 'const field' + index + '=req.params.id;\n').join('') + 'const tenant=req.user.tenantId;return res.json(' + query + ');',
    'binding-limit': Array.from({length: 260}, (_, index) => 'let field' + index + ';\n').join('') + 'const tenant=req.user.tenantId;return res.json(' + query + ');',
    'depth-limit': '{\n'.repeat(70) + 'const tenant=req.user.tenantId;return res.json(' + query + ');' + '\n}'.repeat(70),
    coordinates: 'const tenant=req.user.tenantId;return res.json(' + query + ');',
    parameter: 'return res.json(await db.order.findMany({where:{id:req.params.id}}));',
    default: 'return res.json(await db.order.findMany({where:{id:req.params.id}}));',
    'destructured-parameter': 'return res.json(await db.order.findMany({where:{id:id}}));',
  };
  return Object.fromEntries(Object.entries(bodies).map(([variant, body]) => {
    let source = "import express from 'express';\nimport {PrismaClient} from '@prisma/client';\nconst app=express();\nconst db=new PrismaClient();\n"
      + 'async function read(' + (variant === 'default' ? 'req=unknown(),res' : variant === 'destructured-parameter' ? '{id},res' : 'req,res') + '){\n' + body + '\n}\n'
      + "app.get('/orders',read);\n";
    if (variant === 'coordinates') source = '// 中文😀\r\n' + source.replace(/\n/g, '\r\n\t');
    return [variant, source];
  }));
}

function main() {
  let count = 0;
  for (const [variant, text] of Object.entries(cases())) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'node-values-'));
    try {
      fs.writeFileSync(path.join(directory, 'orders.ts'), text);
      const facts = analyzeProject(directory).businessRelationFacts;
      assert.strictEqual(facts.schemaVersion, 'node-express-prisma-facts/3');
      assert.strictEqual(facts.operations.length, variant === 'shadow' ? 2 : 1, variant);
      for (const operation of facts.operations) {
        const graph = operation.valueRelations;
        assert.strictEqual(graph.schemaVersion, 'audit-value-relations/1');
        for (const key of ['policyAndPrincipalTrust', 'heapAndRuntimeValues', 'controlAndReachability']) assert.strictEqual(graph[key], 'UNRESOLVED');
        const unsupported = ['loop', 'exception', 'closure', 'var', 'eval', 'destructure', 'logical-assignment', 'node-limit', 'binding-limit', 'depth-limit', 'default', 'destructured-parameter'].includes(variant);
        if (unsupported) { assert.strictEqual(graph.resolution, 'UNRESOLVED', variant); assert.ok(graph.reasonCode); assert.deepStrictEqual(graph.nodes, []); assert.deepStrictEqual(graph.queryBindings, []); continue; }
        assert.strictEqual(graph.reasonCode, null, variant);
        const indexed = new Map(graph.nodes.map(node => [node.nodeId, node]));
        for (const node of graph.nodes) {
          for (const input of node.inputRefs) assert.ok(indexed.has(input));
          assert.ok(node.source.byteStart >= graph.handlerSource.byteStart);
          assert.ok(node.source.byteEndExclusive <= graph.handlerSource.byteEndExclusive);
        }
        for (const binding of graph.queryBindings) assert.strictEqual(indexed.get(binding.readRef).kind, 'READ');
        const tenantBinding = graph.queryBindings.map(binding => indexed.get(binding.readRef)).find(node => node.path[0] === 'tenant');
        if (['branch', 'both-branches', 'logical', 'conditional'].includes(variant)) assert.strictEqual(tenantBinding.inputRefs.length, 2, variant);
        if (['before-declaration', 'self'].includes(variant)) {
          const read = graph.nodes.find(node => node.kind === 'READ' && node.path[0] === 'tenant'); assert.deepStrictEqual(read.inputRefs, [], variant);
        }
        if (variant === 'reassigned') assert.strictEqual(indexed.get(tenantBinding.inputRefs[0]).kind, 'ASSIGNMENT');
        if (['compound', 'increment'].includes(variant)) assert.strictEqual(indexed.get(tenantBinding.inputRefs[0]).resolution, 'UNRESOLVED_COMPOUND_WRITE');
        if (variant === 'unknown') assert.strictEqual(graph.nodes.find(node => node.kind === 'READ' && node.path[0] === 'outside').symbolRef, null);
        if (variant === 'spread-after') assert.strictEqual(operation.queryConstraints.slots[0].resolution, 'SOURCE_DYNAMIC_OVERRIDE_UNRESOLVED');
      }
      if (variant === 'shadow') {
        const symbols = facts.operations.map(operation => {
          const graph = operation.valueRelations;
          return graph.nodes.find(node => node.nodeId === graph.queryBindings[0].readRef).symbolRef;
        });
        assert.notStrictEqual(symbols[0], symbols[1]);
      }
      count++;
    } finally { fs.rmSync(directory, {recursive: true, force: true}); }
  }
  const sf = ts.createSourceFile('orders.ts', 'function read(req){return req.id;}', ts.ScriptTarget.Latest, true);
  const handler = sf.statements[0];
  const source = node => ({byteStart: node.getStart(sf), byteEndExclusive: node.end});
  const factory = collectValueRelations(ts, handler, source, () => {});
  const result = factory(handler, {argumentSource: source(handler), resolution: 'OK', nodes: []}, {remaining: 0});
  assert.strictEqual(result.reasonCode, 'VALUE_RELATION_CUMULATIVE_LIMIT');
  const shared = {remaining: 100};
  const first = factory(handler, {argumentSource: source(handler), resolution: 'OK', nodes: []}, shared);
  const countBefore = shared.remaining;
  assert.ok(first.nodes.length > 0); assert.strictEqual(countBefore, 100 - first.nodes.length);
  shared.remaining = first.nodes.length;
  assert.strictEqual(factory(handler, {argumentSource: source(handler), resolution: 'OK', nodes: []}, shared).nodes.length, first.nodes.length);
  assert.strictEqual(factory(handler, {argumentSource: source(handler), resolution: 'OK', nodes: []}, shared).reasonCode, 'VALUE_RELATION_CUMULATIVE_LIMIT');
  assert.throws(() => collectValueRelations(ts, handler, source, () => {throw new Error('cancelled');}), /cancelled/);
  console.log('Value relations passed: ' + count + ' actual AST variants, shadowing, definition versions, branch candidates, unsupported effects and budgets');
}

if (require.main === module) main();
module.exports = {cases};
