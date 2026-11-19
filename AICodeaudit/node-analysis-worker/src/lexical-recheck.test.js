'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {analyzeProject} = require('./pipeline');

function cases() {
  const operation = 'return res.json(await db.order.findMany({where:{tenantId:tenant,id:req.params.id}}));';
  const bodies = {
    comments: 'let tenant=req.user.tenantId;/* tenant=req.body.tenant; */\n// tenant=req.query.tenant;\n' + operation,
    strings: 'const text="tenant=req.body.tenant;";let tenant=req.user.tenantId;tenant=req.query.tenant;' + operation,
    'branch-nested': 'let tenant=req.user.tenantId;if(req.query.flag){if(req.query.other){tenant=req.query.tenant;}else{tenant=req.params.tenant;}}' + operation,
    'shadow-future': 'let tenant=req.user.tenantId;{' + operation + 'const tenant=req.query.tenant;}',
    'shadow-same-value': 'const tenant=req.user.tenantId;{const tenant=req.user.tenantId;' + operation + '}',
    'comma-declarations': 'let tenant=req.user.tenantId,other=req.query.tenant;tenant=other;' + operation,
    'parentheses': 'let tenant=(req.user.tenantId);tenant=(req.query.tenant);' + operation,
    'prefix': 'let tenant=1;++tenant;' + operation,
    'field-write': 'const holder=req.user;holder.tenantId=req.query.tenant;const tenant=holder.tenantId;' + operation,
    'array': 'const values=[req.user.tenantId,req.query.tenant];let tenant=values[0];' + operation,
    'unknown-assignment': 'outside=req.query.tenant;const tenant=req.user.tenantId;' + operation,
    'unicode': 'const message="中文😀";/* 中文😀 */const tenant=req.user.tenantId;' + operation,
    'asi': 'let tenant=req.user.tenantId\ntenant=req.query.tenant\n' + operation,
    'template': 'const message=`${req.query.message}`;const tenant=req.user.tenantId;' + operation,
    'regex': 'const matcher=/a+b/;const tenant=req.user.tenantId;' + operation,
    'division': 'const amount=req.query.amount/2;const tenant=req.user.tenantId;' + operation,
    'computed-property': 'const holder={[req.query.key]:req.user.tenantId};const tenant=holder.tenantId;' + operation,
    'non-simple-property': 'const tenant=getUser().tenantId;' + operation,
    'commented-property': 'const tenant=req/* origin */.user.tenantId;' + operation,
    'long-property': 'const tenant=req.user.' + 'x'.repeat(130) + ';' + operation,
    'typed-parameter': 'const tenant=req.user.tenantId;' + operation,
    'typed-declaration': 'const tenant:string=req.user.tenantId;' + operation,
    'optional': 'const tenant=req.user?.tenantId;' + operation,
    'arguments-alias': 'arguments[0]=req.query;const tenant=req.user.tenantId;' + operation,
    'arrow': 'const tenant=req.user.tenantId;' + operation,
    'source-limit': ('/*' + 'a'.repeat(990) + '*/\n').repeat(67) + 'const tenant=req.user.tenantId;\n' + operation,
  };
  return Object.fromEntries(Object.entries(bodies).map(([variant, body]) => {
    const header = "import express from 'express';\nimport {PrismaClient} from '@prisma/client';\nconst app=express();\nconst db=new PrismaClient();\n";
    const declaration = variant === 'arrow' ? 'const read=async (req,res)=>{' : 'async function read(' + (variant === 'typed-parameter' ? 'req:any,res:any' : 'req,res') + '){';
    return [variant, header + declaration + '\n' + body + '\n}' + (variant === 'arrow' ? ';' : '') + "\napp.get('/orders',read);\n"];
  }));
}

function main() {
  for (const [variant, source] of Object.entries(cases())) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'node-lexical-fixture-'));
    try {
      fs.writeFileSync(path.join(directory, 'orders.ts'), source);
      const facts = analyzeProject(directory).businessRelationFacts;
      assert.strictEqual(facts.operations.length, 1, variant);
      assert.strictEqual(facts.operations[0].valueRelations.schemaVersion, 'audit-value-relations/1');
    } finally { fs.rmSync(directory, {recursive: true, force: true}); }
  }
  console.log('Lexical recheck source fixtures: ' + Object.keys(cases()).length + ' actual producer cases; independent consumer results verified separately');
}

if (require.main === module) main();
module.exports = {cases};
