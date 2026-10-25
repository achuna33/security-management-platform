#!/usr/bin/env node
// Node 引擎基准语料生成器（TODO-162 多语言专属基准 · P4，docs/多语言引擎基准设计.md §3.3）。
// 用法：cd node-analysis-worker/eval && node generate-datasets.js
// 产出：datasets/<sample-id>/code.js + label.json（确定性枚举——序即种子）
// 规则面对齐 node worker 内建检测器（src/pipeline.js）：js-sql-injection / js-command-injection /
// js-code-execution / js-path-traversal / js-ssrf / js-open-redirect / js-nosql-injection。
'use strict';
const fs = require('fs');
const path = require('path');

const sources = [
  { id: 'query', decl: 'const userInput = req.query.id;' },
  { id: 'body', decl: 'const userInput = req.body.id;' },
  { id: 'params', decl: 'const userInput = req.params.id;' },
  { id: 'header', decl: "const userInput = req.headers['x-id'];" },
];

const categories = [
  { cat: 'sqli', expect: 'SQL 拼接（js-sql-injection）',
    vuln: [`sqlDb.query("SELECT * FROM users WHERE id='" + userInput + "'")`,
           `sqlDb.execute("UPDATE t SET v='" + userInput + "'")`],
    safe: [`sqlDb.query("SELECT * FROM users WHERE id=?", [userInput])`] },
  { cat: 'cmdi', expect: '命令拼接（js-command-injection）',
    vuln: [`exec("ls " + userInput)`,
           `execSync("cat " + userInput)`],
    safe: [`execFile("ls", [userInput])`] },
  { cat: 'pathtraver', expect: '路径拼接（js-path-traversal）',
    vuln: [`fs.readFile("/data/" + userInput, () => {})`,
           `fs.readFileSync("/data/" + userInput)`],
    safe: [`fs.readFile("/data/static/known.txt", () => {})`] },
  { cat: 'ssrf', expect: '用户控 URL（js-ssrf）',
    vuln: [`axios.get(userInput)`,
           `fetch(userInput)`],
    safe: [`axios.get("https://api.internal.example.com/v1")`] },
  { cat: 'code-execution', expect: '动态代码执行（js-code-execution）',
    vuln: [`eval(userInput)`,
           `new Function(userInput)()`],
    safe: [`eval("1 + 1")`] },
  { cat: 'open-redirect', expect: '用户控重定向（js-open-redirect）',
    vuln: [`res.redirect(userInput)`,
           `res.location(userInput)`],
    safe: [`res.redirect("/home")`] },
  { cat: 'nosql-injection', expect: 'NoSQL 对象注入（js-nosql-injection）',
    vuln: [`mongoColl.find({ name: userInput }).toArray()`],
    safe: [] },
];

function importsFor(snippet) {
  const imp = [];
  if (/exec|execFile|execSync/.test(snippet)) imp.push("const { exec, execSync, execFile } = require('child_process');");
  if (/fs\./.test(snippet)) imp.push("const fs = require('fs');");
  if (/axios/.test(snippet)) imp.push("const axios = require('axios');");
  if (/sqlDb\./.test(snippet)) imp.push("const sqlDb = require('mysql2');");
  if (/mongoColl/.test(snippet)) imp.push("const mongoColl = require('mongodb').collection('users');");
  return imp;
}

function buildCode(catName, sub, decl, snippet, vuln) {
  const imp = importsFor(snippet).map(l => '  ' + l).join('\n');
  return `// 生成样本 node-generate-datasets@v1｜${catName}/${sub}｜${vuln ? 'vulnerable' : 'safe'}\n` +
    `const express = require('express');\n${imp ? imp + '\n' : ''}` +
    `const app = express();\n\napp.get('/t', (req, res) => {\n  ${decl}\n  ${snippet};\n  res.send('ok');\n});\n`;
}

let total = 0;
const outDir = path.join(__dirname, 'datasets');
fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });
for (const c of categories) {
  c.vuln.forEach((snippet, vi) => sources.forEach((s, si) => {
    const id = `${c.cat}-v${String(vi + 1).padStart(2, '0')}-s${si}`;
    write(outDir, id, buildCode(c.cat, `vuln${vi + 1}/src${si}`, s.decl, snippet, true), c, true);
    total++;
  }));
  c.safe.forEach((snippet, si2) => {
    const id = `${c.cat}-safe${String(si2 + 1).padStart(2, '0')}`;
    write(outDir, id, buildCode(c.cat, `safe${si2 + 1}`, sources[0].decl, snippet, false), c, false);
    total++;
  });
}
function write(dir, id, code, c, vuln) {
  const d = path.join(dir, id);
  fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(d, 'code.js'), code);
  fs.writeFileSync(path.join(d, 'label.json'), JSON.stringify({
    sampleId: id, countsTowardMetrics: true, category: c.cat, vulnerable: vuln,
    expectedFinding: vuln ? c.expect : '', generatedBy: 'node-generate-datasets@v1',
  }, null, 2) + '\n');
}
console.log(`generated ${total} samples -> ${outDir}`);
