'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { analyzeProject } = require('./pipeline');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'node-boundary-'));
try {
  const source = '// 中文😀\r\nfunction load() { return "订单😀"; } const suffix = 2;\r\n'
    + 'function load(id: number): string;\r\n';
  fs.writeFileSync(path.join(root, 'orders.ts'), source);
  const bytes = Buffer.from(source);
  const facts = analyzeProject(root);
  const symbols = facts.symbols.filter(symbol => symbol.name === 'load');
  assert.strictEqual(symbols.length, 2);
  for (const symbol of symbols) {
    const boundary = symbol.sourceBoundary;
    assert.strictEqual(boundary.contractVersion, 2);
    assert.strictEqual(boundary.parser, 'typescript-api');
    assert.ok(boundary.parserVersion);
    assert.strictEqual(boundary.sourceSha256, crypto.createHash('sha256').update(bytes).digest('hex'));
    const selected = bytes.subarray(boundary.byteStart, boundary.byteEndExclusive).toString('utf8');
    assert.ok(selected.startsWith('function load'));
    assert.ok(!selected.includes('suffix'));
  }
  assert.strictEqual(symbols[0].sourceBoundary.bodyState, 'BODY_PRESENT');
  assert.strictEqual(symbols[1].sourceBoundary.bodyState, 'SIGNATURE_ONLY');
  fs.writeFileSync(path.join(root, 'orders.ts'), 'function load() { return "broken";');
  assert.ok(analyzeProject(root).symbols.every(symbol => !symbol.sourceBoundary));
  console.log('Source method boundary tests passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
