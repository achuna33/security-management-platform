'use strict';

// M1-4 回归：中间件/包装 sanitizer 的过程间清污点 + sanitize 家族扩充。
// 运行：node src/pipeline.test.js（npm test 一并执行）

const assert = require('assert');
const path = require('path');
const { analyzeProject, SOURCE_KIND_BASE_PERCENT } = require('./pipeline');

function verdicts(projectDir) {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', projectDir));
  const out = {};
  (facts.findings || []).forEach((f) => {
    out[f.ruleCode] = out[f.ruleCode] || [];
    out[f.ruleCode].push(f);
  });
  return out;
}

// TODO-203 契约第二批：source-taxonomy-v1 契约一致性闸门（Java SourceTaxonomyContractTest
// / Go taxonomy_test.go / Python test_taxonomy.py 同款）——解析 contracts/source-taxonomy-v1/
// taxonomy.json 断言 basePercent 映射一致，任一漂移即失败。
function testSourceTaxonomyContract() {
  const fs = require('fs');
  const contractPath = path.join(__dirname, '..', '..', 'contracts',
    'source-taxonomy-v1', 'taxonomy.json');
  const contract = JSON.parse(fs.readFileSync(contractPath, 'utf8'));
  const kinds = {};
  contract.kinds.forEach((k) => { kinds[k.name] = k; });
  const expected = { // Node 支持的 3 档（workerSupport 矩阵）
    WEB_REQUEST: kinds.WEB_REQUEST.basePercent,
    ASSUMED_ALL_PARAMS: kinds.ASSUMED_ALL_PARAMS.basePercent,
    UNKNOWN: kinds.UNKNOWN.basePercent,
  };
  assert.deepStrictEqual(SOURCE_KIND_BASE_PERCENT, expected,
    'basePercent 映射与契约漂移: ' + JSON.stringify(SOURCE_KIND_BASE_PERCENT)
      + ' vs ' + JSON.stringify(expected));
  // 真实 finding 落地抽查：express-exec fixture 的 handler finding 必须携带契约刻度
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'express-exec'));
  const withHttp = (facts.findings || []).find((f) => f.sourceKind === 'WEB_REQUEST');
  assert.ok(withHttp, 'fixtures 应产出 WEB_REQUEST 档 finding');
  assert.strictEqual(withHttp.scoreBreakdown.basePercent, kinds.WEB_REQUEST.basePercent,
    'WEB_REQUEST finding 的 scoreBreakdown.basePercent 未按契约刻度落值');
}

function run() {
  testDirectBasenameStillSanitized();
  testLocalSanitizerWrapperSanitizesCommandInjection();
  testLocalSanitizerWrapperSanitizesPathTraversal();
  testUnsanitizedWrapperStillProven();
  testEncodeURIComponentSanitizesOpenRedirect();
  testMiddlewareCopiesQueryOntoReqIsProven();
  testMiddlewareBasenameOntoReqIsSanitized();
  testCrossFileRequireBindsImportedCalleeNotSameNameDecoy();
  testCrossFileImportBindsImportedCalleeNotSameNameDecoy();
  testHeaderSourceCarriesCategory();
  testCrossFileChainCarriesNodesEdgesAndRouteEntry();
  testSameFrameHandlerChainIsSingleNode();
  testJsxTsxFilesAreScannedAndChained();
  testHandlerNameCollisionNeedsRouteMountEvidence();
  testDestructuredReqSourceIsProven();
  testSourceTaxonomyContract();
  testKoaCtxBodyAndLongTailSources();
  testRenamedParamStillDetected();
  testMiddlewareReqPropsAreDirScoped();
  console.log('pipeline tests ok');
}

// 多语言链证据 PR-4（N1）：过程间 finding 的 chains[]——栈展开节点 + 调用点边 + 路由入口。
function testCrossFileChainCarriesNodesEdgesAndRouteEntry() {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'cross-file-require'));
  const proven = (facts.findings || []).filter((f) =>
    f.ruleCode === 'js-command-injection' && f.verdict === 'PROVEN'
      && String(f.file || '').indexOf('runCmd.js') >= 0);
  assert.ok(proven.length >= 1, '跨文件 exec 应在 lib/runCmd.js 产 PROVEN，got: '
    + JSON.stringify(facts.findings));
  const chain = proven[0].chains && proven[0].chains[0];
  assert.ok(chain, 'finding 应携带 chains[0]: ' + JSON.stringify(proven[0]));
  assert.strictEqual(chain.entry && chain.entry.type, 'HTTP_ROUTE');
  assert.strictEqual(chain.entry && chain.entry.ref, 'GET /run');
  assert.strictEqual(chain.nodes.length, 2, '链节点 = handler + sink 帧: '
    + JSON.stringify(chain.nodes));
  assert.ok(chain.nodes[0].logicalId.indexOf('handler.js') >= 0,
    '首节点应为 handler 帧: ' + JSON.stringify(chain.nodes));
  assert.ok(chain.nodes[1].logicalId.indexOf('runCmd.js') >= 0,
    '末节点应为 sink 帧: ' + JSON.stringify(chain.nodes));
  assert.ok(chain.nodes.every((n) => n.logicalId && n.file), '节点携带 logicalId+file');
  assert.strictEqual(chain.edges.length, 1);
  assert.ok(chain.edges[0].callSiteLine > 0, '边携带调用点行号');
  assert.strictEqual(chain.edges[0].kind, 'STATIC_CALL');
  // trace 全序列：2 帧链 source → sink；多帧链（deep-chain）source → propagation… → sink
  const kinds = proven[0].trace.map((t) => t.kind);
  assert.deepStrictEqual(kinds, ['source', 'sink']);
  assert.strictEqual(proven[0].scoreBreakdown.totalChains, proven[0].chains.length);
  const deep = analyzeProject(path.join(__dirname, '..', 'fixtures', 'chain-mid-hop'));
  const deepFinding = (deep.findings || []).find((f) =>
    f.ruleCode === 'js-command-injection' && f.verdict === 'PROVEN');
  assert.ok(deepFinding, 'chain-mid-hop 三帧链应 PROVEN');
  const deepChain = deepFinding.chains[0];
  assert.ok(deepChain.nodes.length >= 3, '多跳链节点 ≥3: ' + JSON.stringify(deepChain.nodes));
  const deepKinds = deepFinding.trace.map((t) => t.kind);
  assert.strictEqual(deepKinds[0], 'source');
  assert.ok(deepKinds.slice(1, -1).every((k) => k === 'propagation'),
    '中间帧全为 propagation: ' + JSON.stringify(deepKinds));
  assert.strictEqual(deepKinds[deepKinds.length - 1], 'sink');
  assert.strictEqual(deepChain.edges.length, deepChain.nodes.length - 1);
}

// 各语言 Web 输入源判定调研 §10-1：markHandlersFromText 需路由挂载强证据——
// 文件内仅有框架字样（require('express')）而无挂载调用时，参数名撞 req/ctx 的
// 内部工具函数不得被标 handler 播种 HTTP 污点；真实挂载（对照组）保持 PROVEN。
function testHandlerNameCollisionNeedsRouteMountEvidence() {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'handler-collision'));
  const findings = facts.findings || [];
  assert.ok(!findings.some((f) => f.verdict === 'PROVEN'
      && String(f.file || '').indexOf('no-route-util.js') >= 0),
    '无路由挂载的 req 命名工具函数不应 PROVEN: ' + JSON.stringify(findings));
  const proven = findings.filter((f) => f.verdict === 'PROVEN'
      && String(f.file || '').indexOf('with-route.js') >= 0);
  assert.ok(proven.length >= 1, '真实挂载的 handler 应保持 PROVEN: ' + JSON.stringify(findings));
}

// 调研 §10-2：解构赋值形态的 req 源（const {cmd} = req.body 等）此前 LHS 只认
// 单标识符，解构出的变量后续到 sink 的链路全断。
function testDestructuredReqSourceIsProven() {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'destructuring'));
  const proven = (facts.findings || []).filter((f) =>
    f.ruleCode === 'js-command-injection' && f.verdict === 'PROVEN');
  // 三路：对象解构 / 数组解构（经中间变量）/ 重命名解构
  assert.strictEqual(proven.length, 3,
    '三路解构源均应 PROVEN: ' + JSON.stringify(facts.findings));
  assert.ok(proven.every((f) => f.sourceKind === 'WEB_REQUEST'),
    '解构源应标 WEB_REQUEST: ' + JSON.stringify(proven));
}

// N1：同帧 handler→sink 单节点链（零边）——entry 来自 handler 路由。
function testSameFrameHandlerChainIsSingleNode() {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'express-exec'));
  const proven = (facts.findings || []).filter((f) =>
    f.ruleCode === 'js-command-injection' && f.verdict === 'PROVEN');
  assert.ok(proven.length >= 1, 'express-exec 同帧 exec 应 PROVEN');
  const chain = proven[0].chains && proven[0].chains[0];
  assert.ok(chain, '同帧 finding 应携带单节点链');
  assert.strictEqual(chain.nodes.length, 1, '同帧链单节点: ' + JSON.stringify(chain));
  assert.strictEqual(chain.edges.length, 0);
  assert.strictEqual(chain.entry && chain.entry.type, 'HTTP_ROUTE');
  assert.strictEqual(chain.entry && chain.entry.ref, 'GET /run');
  const kinds = proven[0].trace.map((t) => t.kind);
  assert.deepStrictEqual(kinds, ['source', 'sink']);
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

function assertCrossFileImportedRunCmd(projectDir) {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', projectDir));
  const handlerCalls = (facts.calls || []).filter((c) =>
    String(c.callerLogicalId || '').indexOf('handler.js') >= 0
    && String(c.calleeLogicalId || '').indexOf('runCmd') >= 0);
  assert.ok(handlerCalls.length >= 1, projectDir + ' should emit handler→runCmd calls, got: '
    + JSON.stringify(facts.calls));
  handlerCalls.forEach((c) => {
    const callee = String(c.calleeLogicalId || '');
    assert.ok(callee.indexOf('lib/runCmd.js') >= 0,
      projectDir + ' calleeLogicalId must point at imported lib/runCmd.js, got: ' + callee);
    assert.ok(callee.indexOf('aaa-decoy.js') < 0,
      projectDir + ' must not bind the same-name decoy, got: ' + callee);
  });
  const cmd = (facts.findings || []).filter((f) => f.ruleCode === 'js-command-injection');
  const provenImported = cmd.filter((f) => f.verdict === 'PROVEN'
    && String(f.file || '').indexOf('lib/runCmd.js') >= 0);
  assert.ok(provenImported.length >= 1,
    projectDir + ' cross-file taint into imported sink must be PROVEN at lib/runCmd.js, got: '
    + JSON.stringify(cmd));
  assert.ok(cmd.every((f) => String(f.file || '').indexOf('aaa-decoy.js') < 0),
    projectDir + ' must not follow decoy runCmd, got: ' + JSON.stringify(cmd));
}

function testCrossFileRequireBindsImportedCalleeNotSameNameDecoy() {
  assertCrossFileImportedRunCmd('cross-file-require');
}

function testCrossFileImportBindsImportedCalleeNotSameNameDecoy() {
  assertCrossFileImportedRunCmd('cross-file-import');
}

// TODO-138：Header/Cookie/上传与参数、请求体同为攻击者可控 Web 输入面，
// sourceCategory 细档须正确落到 finding 与 scoreBreakdown。
function testHeaderSourceCarriesCategory() {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'header-source'));
  const cmd = (facts.findings || []).filter((f) =>
    f.ruleCode === 'js-command-injection' && f.verdict === 'PROVEN');
  assert.ok(cmd.length >= 3, 'header/cookie/upload 三路均应 PROVEN，got: '
    + JSON.stringify(facts.findings));
  const byCategory = {};
  cmd.forEach((f) => {
    assert.strictEqual(f.sourceKind, 'WEB_REQUEST', 'header 族 sourceKind: ' + JSON.stringify(f));
    assert.strictEqual(f.scoreBreakdown.sourceKind, 'WEB_REQUEST');
    byCategory[f.sourceCategory] = (byCategory[f.sourceCategory] || 0) + 1;
    assert.strictEqual(f.scoreBreakdown.sourceCategory, f.sourceCategory,
      'scoreBreakdown 细档须与顶层一致: ' + JSON.stringify(f));
  });
  assert.ok(byCategory.HTTP_HEADER >= 1, 'req.headers 应标 HTTP_HEADER，got: ' + JSON.stringify(byCategory));
  assert.ok(byCategory.COOKIE >= 1, 'req.cookie 应标 COOKIE，got: ' + JSON.stringify(byCategory));
  assert.ok(byCategory.FILE_UPLOAD >= 1, 'req.file 应标 FILE_UPLOAD，got: ' + JSON.stringify(byCategory));
}


// TODO-206 P2 批现状守护（2026-11-07 验证）：Koa ctx.body 响应体不作为源键（零误报）；
// req.signedCookies / req.raw 经首参播种 + receiver 传播已有 CANDIDATE 检出（调研"缺链"
// 表述过时）——细档（sourceCategory）缺失登记为后续小项。
function testKoaCtxBodyAndLongTailSources() {
  const fs = require('fs');
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n2n3-'));
  fs.writeFileSync(path.join(dir, 'app.js'), `const Koa = require('koa');
const app = new Koa();
const router = require('@koa/router')();

router.get('/t', (ctx) => {
  const data = ctx.query.name;
  ctx.body = 'hello ' + data;
});

router.get('/safe', (ctx) => {
  ctx.body = 'static response';
});

app.use(router.routes());
`);
  const koa = analyzeProject(dir);
  assert.strictEqual((koa.findings || []).length, 0,
    'Koa ctx.body 响应体不得作为源键产出 finding: ' + JSON.stringify(koa.findings));

  fs.writeFileSync(path.join(dir, 'app2.js'), `const express = require('express');
const app = express();

app.get('/sc', (req, res) => {
  const sid = req.signedCookies.sid;
  res.redirect('/home/' + sid);
});
`);
  const sc = analyzeProject(dir);
  const hit = (sc.findings || []).find((f) => f.verdict === 'CANDIDATE');
  assert.ok(hit, 'req.signedCookies 应经首参播种+receiver 传播保持 CANDIDATE 检出');
  fs.rmSync(dir, { recursive: true, force: true });
}


// TODO-206/N4 现状守护（2026-11-07 验证）：路由回调参数改名（(r, res) => r.query.id）经
// handler 首参整体播种已有 CANDIDATE 检出（ASSUMED 封顶语义），调研"改名即漏"表述适用于
// 边断场景——路由形态免修固化。
function testRenamedParamStillDetected() {
  const fs = require('fs');
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n4-'));
  fs.writeFileSync(path.join(dir, 'app.js'), `const express = require('express');
const app = express();

app.get('/t', (r, res) => {
  const u = r.query.id;
  res.redirect('/home/' + u);
});

app.listen(3000);
`);
  const facts = analyzeProject(dir);
  const hit = (facts.findings || []).find((f) => f.verdict === 'CANDIDATE');
  assert.ok(hit, '参数改名 (r, res) 应经 handler 播种保持 CANDIDATE 检出');
  assert.strictEqual(hit.sourceKind, 'WEB_REQUEST');
  fs.rmSync(dir, { recursive: true, force: true });
}


// TODO-206/N1 对拍守护：同目录中间件属性注入保持（middleware-req，PROVEN）；
// 跨目录（middleware/ 与 routes/）断链——req.cmd 不再全项目污染（方案 §4.4 N1 语义）。
function testMiddlewareReqPropsAreDirScoped() {
  const same = analyzeProject(path.join(__dirname, '..', 'fixtures', 'middleware-req'));
  const raw = (same.findings || []).find((f) => f.verdict === 'PROVEN'
    && String(f.file || '').indexOf('app.js') >= 0);
  assert.ok(raw, '同目录中间件 req.cmd=污点 → handler exec 应保持 PROVEN');

  const cross = analyzeProject(path.join(__dirname, '..', 'fixtures', 'middleware-scope'));
  const leaked = (cross.findings || []).filter((f) => f.verdict === 'PROVEN'
    && String(f.file || '').indexOf('routes/use.js') >= 0);
  assert.strictEqual(leaked.length, 0,
    '跨目录 req.cmd 不得再注入（N1 同目录作用域化）: ' + JSON.stringify(leaked));
}

run();

// 多语言链证据 P1（node.md §4）：.jsx/.tsx 扫描覆盖——.tsx 的 handler 产完整链，
// .jsx 至少进入解析与符号提取（组件无 Web 源，按设计不产假定参数 finding）。
function testJsxTsxFilesAreScannedAndChained() {
  const facts = analyzeProject(path.join(__dirname, '..', 'fixtures', 'jsx-tsx'));
  assert.strictEqual(facts.project.parser, 'typescript-api');
  const files = new Set((facts.symbols || []).map((s) => s.file));
  assert.ok(files.has('component.jsx'), '.jsx 应进入符号提取: ' + JSON.stringify([...files]));
  assert.ok(files.has('api.tsx'), '.tsx 应进入符号提取');
  const proven = (facts.findings || []).filter((f) =>
    f.ruleCode === 'js-command-injection' && f.verdict === 'PROVEN');
  assert.ok(proven.length >= 1, '.tsx handler 的 exec 应 PROVEN');
  const chain = proven[0].chains && proven[0].chains[0];
  assert.ok(chain, '.tsx finding 应携带链');
  assert.strictEqual(chain.entry.type, 'HTTP_ROUTE');
  assert.strictEqual(chain.entry.ref, 'GET /run');
  assert.strictEqual(chain.nodes.length, 1, '.tsx 同帧链单节点');
}
