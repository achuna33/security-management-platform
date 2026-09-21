'use strict';

// M1-4 回归：中间件/包装 sanitizer 的过程间清污点 + sanitize 家族扩充。
// 运行：node src/pipeline.test.js（npm test 一并执行）

const assert = require('assert');
const path = require('path');
const { analyzeProject } = require('./pipeline');

function verdicts(projectDir) {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', projectDir));
  const out = {};
  (facts.findings || []).forEach((f) => {
    out[f.ruleCode] = out[f.ruleCode] || [];
    out[f.ruleCode].push(f);
  });
  return out;
}

function run() {
  testDirectBasenameStillSanitized();
  testLocalSanitizerWrapperSanitizesCommandInjection();
  testLocalSanitizerWrapperSanitizesPathTraversal();
  testUnsanitizedWrapperStillProven();
  testEncodeURIComponentSanitizesOpenRedirect();
  testMiddlewareCopiesQueryOntoReqIsProven();
  testMiddlewareBasenameOntoReqIsSanitized();
  console.log('pipeline tests ok');
}

function testDirectBasenameStillSanitized() {
  const v = verdicts('sanitizer');
  const cmd = v['js-command-injection'] || [];
  assert.ok(cmd.length >= 1, 'sanitizer fixture should keep a finding');
  assert.ok(cmd.every((f) => f.verdict === 'SANITIZED'), 'basename should stay SANITIZED');
  assert.ok(cmd.every((f) => f.confidence <= 0.4), 'SANITIZED must use negative cap');
}

function testLocalSanitizerWrapperSanitizesCommandInjection() {
  const v = verdicts('sanitizer-wrapper');
  const wrapped = v['js-command-injection'] || [];
  const sanitized = wrapped.filter((f) => f.verdict === 'SANITIZED' && (f.sanitizers || []).join(',').indexOf('cleanCmd') >= 0);
  assert.ok(sanitized.length >= 1, 'cleanCmd(req.query.q) wrapper should produce SANITIZED with wrapper name, got: '
    + JSON.stringify(wrapped));
}

function testLocalSanitizerWrapperSanitizesPathTraversal() {
  const v = verdicts('sanitizer-wrapper');
  const pt = v['js-path-traversal'] || [];
  const sanitized = pt.filter((f) => f.verdict === 'SANITIZED');
  assert.ok(sanitized.length >= 1, 'safePath wrapper should sanitize path traversal, got: '
    + JSON.stringify(pt));
}

function testUnsanitizedWrapperStillProven() {
  const v = verdicts('sanitizer-wrapper');
  const cmd = v['js-command-injection'] || [];
  const proven = cmd.filter((f) => f.verdict === 'PROVEN');
  assert.ok(proven.length >= 1, 'runRaw(req.query.q) must stay PROVEN, got: ' + JSON.stringify(cmd));
  assert.ok(proven.every((f) => f.confidence === 1.0), 'PROVEN traced pin is 1.0');
}

function testEncodeURIComponentSanitizesOpenRedirect() {
  const v = verdicts('sanitizer-wrapper');
  const redirect = v['js-open-redirect'] || [];
  assert.ok(redirect.length >= 1, 'redirect finding expected');
  assert.ok(redirect.every((f) => f.verdict === 'SANITIZED'),
    'encodeURIComponent redirect should be SANITIZED, got: ' + JSON.stringify(redirect));
}

function testMiddlewareCopiesQueryOntoReqIsProven() {
  const v = verdicts('middleware-req');
  const cmd = v['js-command-injection'] || [];
  const proven = cmd.filter((f) => f.verdict === 'PROVEN' && String(f.methodName || '').indexOf('handleRaw') >= 0);
  assert.ok(proven.length >= 1, 'req.cmd copied from query in middleware must PROVEN at handler, got: '
    + JSON.stringify(cmd));
  assert.ok(proven.every((f) => f.confidence === 1.0), 'PROVEN traced pin is 1.0');
}

function testMiddlewareBasenameOntoReqIsSanitized() {
  const v = verdicts('middleware-req');
  const pt = v['js-path-traversal'] || [];
  const sanitized = pt.filter((f) => f.verdict === 'SANITIZED');
  assert.ok(sanitized.length >= 1, 'req.file = path.basename(...) then readFileSync must SANITIZED, got: '
    + JSON.stringify(pt));
  assert.ok(sanitized.every((f) => f.confidence <= 0.4), 'SANITIZED must use negative cap');
}

run();
