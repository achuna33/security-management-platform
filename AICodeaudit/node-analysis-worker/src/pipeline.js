'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { extractIfArchive } = require('./zip');
const { matchGadgets } = require('./gadgets');
const { AuthorizationFacts } = require('./authorization-facts');

// 多语言链证据 P1（事实包 node.md §4）：补 .jsx/.tsx 扫描覆盖（React/Next 主体面）；
// .vue/.svelte 需 SFC 解析器，专项处理，不在此列
const JS_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx']);
const MAX_FILES = 20000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const PROVEN = 1.0;
const CANDIDATE = 0.45;
const SANITIZED = 0.4;
const INCONCLUSIVE = 0.3;
// TODO-203 契约第二批：basePercent 维度（contracts/source-taxonomy-v1 唯一权威刻度，
// pipeline.test.js 的 taxonomy 契约测试断言一致——任一漂移即测试失败）。
const SOURCE_KIND_BASE_PERCENT = {
  WEB_REQUEST: 50,
  ASSUMED_ALL_PARAMS: 30,
  UNKNOWN: 20,
};

function basePercentFor(kind) {
  return SOURCE_KIND_BASE_PERCENT[kind] || 20;
}
const HTTP_SOURCE_KINDS = ['generic', 'cmd', 'path', 'ssrf', 'sql', 'nosql', 'tmpl', 'pp', 'code'];
// cookie(s) 为 cookie-parser 原生属性；file/files 不入此表——req.file 是
// 中间件自定义属性机制（带 sanitized 跟踪，见 collectReqPropertyTaint），
// multer 原生上传经 handler 的 nativeUpload 别名覆盖（TODO-138）
const REQ_SOURCE_PROPS = { query: true, body: true, params: true, headers: true, cookie: true, cookies: true };

function loadTypescript() {
  try {
    return require('typescript');
  } catch (e) {
    return null;
  }
}

// 第三方前端产物目录：内容为构建产物/拷贝的类库，不是项目源码（污点分析不适用，是误报重灾区）
const STATIC_ASSET_DIR_NAMES = new Set(['static', 'public', 'webjars', 'assets', 'vendor']);
// 逃生口：确有项目把自有源码放 static/ 下时置 NODE_WORKER_KEEP_STATIC_ASSETS=true
const KEEP_STATIC_ASSETS = String(process.env.NODE_WORKER_KEEP_STATIC_ASSETS || '').toLowerCase() === 'true';
const MINIFIED_NAME_RE = /\.min\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i;

function walkSourceFiles(root) {
  const out = [];
  const skipped = { minified: 0, assetDirs: 0 };
  const excludeAssetDirs = !KEEP_STATIC_ASSETS;
  function rec(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      return;
    }
    for (let i = 0; i < entries.length; i++) {
      const ent = entries[i];
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === 'dist') {
          continue;
        }
        if (excludeAssetDirs && STATIC_ASSET_DIR_NAMES.has(ent.name.toLowerCase())) {
          skipped.assetDirs++;
          continue;
        }
        rec(full);
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        if (JS_EXTS.has(ext)) {
          // minified 产物（jquery.min.js 等）对污点分析无意义且不可读，无条件跳过
          if (MINIFIED_NAME_RE.test(ent.name)) {
            skipped.minified++;
            continue;
          }
          out.push(full);
        }
      }
    }
  }
  rec(root);
  // 统计挂数组不可枚举属性，调用方按需读取（walkSourceFiles 的返回语义保持为纯文件数组）
  Object.defineProperty(out, 'skippedStats', { value: skipped, enumerable: false });
  return out;
}

/** minified 内容特征兜底（文件名无 .min 标记的压缩产物，如打包器改名的 bundle）：超长单行。 */
function isLikelyMinifiedText(text) {
  if (!text) return false;
  let maxLine = 0;
  let lines = 0;
  let idx = 0;
  while (idx < text.length && lines < 50) {
    const nl = text.indexOf('\n', idx);
    const end = nl === -1 ? text.length : nl;
    if (end - idx > maxLine) maxLine = end - idx;
    lines++;
    if (nl === -1) break;
    idx = nl + 1;
  }
  return maxLine > 1500;
}

function relFile(root, file) {
  return path.relative(root, file).split(path.sep).join('/');
}

function confinedResolve(artifactRoot, fromFile, specifier) {
  if (!specifier || specifier.startsWith('node:') || isCore(specifier)) {
    return { kind: 'core' };
  }
  const root = path.resolve(artifactRoot);
  let candidate;
  if (specifier.startsWith('/')) {
    candidate = path.resolve(root, specifier.replace(/^\/+/, ''));
  } else if (specifier.startsWith('./') || specifier.startsWith('../')) {
    candidate = path.resolve(path.dirname(fromFile), specifier);
  } else {
    return { kind: 'unresolved' };
  }
  const tries = [];
  const base = candidate;
  tries.push(base);
  ['.js', '.ts', '.mjs', '.cjs', '.mts', '.cts'].forEach((ext) => tries.push(base + ext));
  tries.push(path.join(base, 'index.js'), path.join(base, 'index.ts'));
  for (let i = 0; i < tries.length; i++) {
    const p = tries[i];
    if (fs.existsSync(p) && fs.statSync(p).isFile()) {
      const real = fs.realpathSync(p);
      const rootReal = fs.realpathSync(root);
      if (!real.startsWith(rootReal + path.sep) && real !== rootReal) {
        return { kind: 'unresolved' };
      }
      return { kind: 'file', path: real };
    }
  }
  return { kind: 'unresolved' };
}

function capDepth(raw) {
  const n = raw == null ? 8 : Number(raw);
  if (!n || n < 1) return 8;
  return n > 12 ? 12 : n;
}

function filterByRulePack(findings, options) {
  const enabled = options.enabledRules || options.enabledRuleCodes;
  const disabled = options.disabledRules || options.disabledRuleCodes;
  if (enabled && enabled.length) {
    const allow = {};
    enabled.forEach((r) => { allow[r] = true; });
    for (let i = findings.length - 1; i >= 0; i--) {
      if (!allow[findings[i].ruleCode]) findings.splice(i, 1);
    }
  }
  if (disabled && disabled.length) {
    const deny = {};
    disabled.forEach((r) => { deny[r] = true; });
    for (let i = findings.length - 1; i >= 0; i--) {
      if (deny[findings[i].ruleCode]) findings.splice(i, 1);
    }
  }
}

function parseLockfile(root) {
  const empty = { packages: [], dependencies: [] };
  const p = path.join(root, 'package-lock.json');
  if (!fs.existsSync(p)) {
    return empty;
  }
  try {
    const json = JSON.parse(fs.readFileSync(p, 'utf8'));
    const dependencies = [];
    if (json.packages && typeof json.packages === 'object') {
      Object.keys(json.packages).forEach((key) => {
        if (!key || key === '.') return;
        const pkg = json.packages[key] || {};
        const name = pkg.name || lockPathToName(key);
        const version = pkg.version;
        if (name && version) {
          dependencies.push({ ecosystem: 'npm', name: name, version: String(version) });
        }
      });
    } else if (json.dependencies && typeof json.dependencies === 'object') {
      Object.keys(json.dependencies).forEach((name) => {
        const pkg = json.dependencies[name] || {};
        if (name && pkg.version) {
          dependencies.push({ ecosystem: 'npm', name: name, version: String(pkg.version) });
        }
      });
    }
    return {
      packages: dependencies.map((d) => d.name),
      dependencies: dependencies.slice(0, 500),
    };
  } catch (e) {
    return empty;
  }
}

function lockPathToName(key) {
  const normalized = String(key).replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('node_modules/');
  const tail = idx >= 0 ? normalized.slice(idx + 'node_modules/'.length) : normalized;
  if (tail.charAt(0) === '@') {
    const parts = tail.split('/');
    return parts.length >= 2 ? parts[0] + '/' + parts[1] : tail;
  }
  return tail.split('/')[0];
}

function isCore(name) {
  return /^(fs|path|child_process|http|https|vm|url|os|crypto|util|stream|events|net|tls|zlib|buffer|querystring|assert)$/.test(name);
}

function analyzeProject(projectPath, options) {
  options = options || {};
  let root = path.resolve(projectPath);
  const extracted = extractIfArchive(root);
  if (extracted) {
    root = extracted;
  } else if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw Object.assign(new Error('project path must be a directory or zip'), { exitCode: 2 });
  }
  const ts = loadTypescript();
  let files = walkSourceFiles(root);
  const skippedStats = files.skippedStats || { minified: 0, assetDirs: 0 };
  if (options.changedFiles && options.changedFiles.length) {
    const allow = {};
    options.changedFiles.forEach((f) => { allow[String(f).replace(/\\/g, '/')] = true; });
    files = files.filter((file) => allow[relFile(root, file)]);
  }
  files = files.slice(0, MAX_FILES);
  const parseErrors = [];
  const symbols = [];
  const calls = [];
  const functions = [];
  const findings = [];
  const importsByFile = {};
  // 包级 import（require('mongodb') / from 'mongoose'）：importsByFile 只收相对路径
  //（供项目内 callee 解析），裸包名不进——MongoDB 语境门单独收集，否则语境门恒空
  //（.find() 全被拦死，NoSQL 检测整体失效）
  const pkgImportsByFile = {};
  const fileTextsForContext = {};
  const authorization = new AuthorizationFacts(ts, options);
  if (options.changedFiles && options.changedFiles.length) authorization.debt('CHANGED_FILES_ONLY');
  if (files.length >= MAX_FILES) authorization.debt('SOURCE_FILE_LIMIT');

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    let stat;
    try {
      stat = fs.statSync(file);
    } catch (e) {
      authorization.debt('SOURCE_STAT_UNRESOLVED:' + relFile(root, file));
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) {
      parseErrors.push({ file: relFile(root, file), message: 'file too large' });
      authorization.debt('SOURCE_FILE_TOO_LARGE:' + relFile(root, file));
      continue;
    }
    const text = fs.readFileSync(file, 'utf8');
    const rel = relFile(root, file);
    pkgImportsByFile[rel] = collectPackageSpecifiers(text);
    fileTextsForContext[rel] = text;
    if (isLikelyMinifiedText(text)) {
      skippedStats.minified++;
      authorization.debt('MINIFIED_SOURCE_SKIPPED:' + rel);
      continue;
    }
    if (ts) {
      extractWithTs(ts, root, file, rel, text, symbols, calls, functions, parseErrors, importsByFile, authorization);
    } else {
      extractWithText(root, file, rel, text, symbols, calls, functions, importsByFile);
    }
  }
  resolveProjectCallees(root, functions, calls, importsByFile);
  // TODO-188②：闭包捕获建模——Promise/回调嵌套闭包按名播种外层 handler 的污点局部
  attachClosureSeeds(functions);
  // TODO-T2：imports 收集完毕后计算 MongoDB 语境文件集（.find/aggregate 判 NoSQL 的前置门）
  MONGO_FILES = computeMongoFiles(pkgImportsByFile);
  SQL_FILES = computeSqlFiles(pkgImportsByFile, fileTextsForContext);
  try {
    const result = analyzeProjectWithFiles(projectPath, root, files, options, ts, skippedStats,
      symbols, calls, functions, findings, importsByFile, parseErrors);
    const business = authorization.finish();
    result.businessRelationFacts = business;
    const legacy = result.routes.filter(route => !authorization.expressFiles.has((symbols.find(symbol => symbol.logicalId === route.handlerLogicalId) || {}).file));
    result.routes = legacy.concat(business.routes.map(route => ({ method: route.method, path: route.path, handlerLogicalId: route.handlerRef, file: route.file, line: route.handlerLine,
      mountChain: route.mountSources.map(source => ({ kind: 'EXPRESS_MOUNT_CANDIDATE', source })) })));
    return result;
  } finally {
    MONGO_FILES = null;
    SQL_FILES = null;
  }
}

/**
 * TODO-188② 闭包捕获：`fastify.get('/x', async (req) => { const h = req.query.h;
 * return new Promise((resolve) => { exec('...'+h, ...) }); })` 是 Node 惯用形态——
 * sink 在嵌套闭包内，外层 handler 的污点局部（h）此前不跨闭包传播（多语言框架基准
 * fastify cmdi/path 漏检实证）。按文本包含关系认定嵌套（flat 函数模型的近似），
 * 把外层 handler 的污点局部名播种进嵌套函数；被嵌套函数自身形参遮蔽的名字不播。
 * 语境：M1 两遍分析的 analyzeFunction 经 fn.closureTaintNames 消费。
 */
function attachClosureSeeds(functions) {
  const handlers = functions.filter((f) => f.isHandler && f.text);
  if (!handlers.length) return;
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    if (fn.isHandler || !fn.text) continue;
    const seeds = new Set();
    for (let h = 0; h < handlers.length; h++) {
      const handler = handlers[h];
      if (handler.file !== fn.file || !handler.text.includes(fn.text)) continue;
      const temp = {};
      if (handler.params[0]) {
        temp[handler.params[0]] = { kinds: HTTP_SOURCE_KINDS.slice() };
      }
      propagateAssignments(handler.text, temp, null);
      Object.keys(temp).forEach((key) => {
        // 纯标识符局部（带点成员键如 req.query 不进闭包种子——闭包按变量名捕获）
        if (!/^[A-Za-z_$][\w$]*$/.test(key)) return;
        if (key === handler.params[0]) return;
        if (fn.params && fn.params.indexOf(key) >= 0) return; // 形参遮蔽
        seeds.add(key);
      });
    }
    if (seeds.size) fn.closureTaintNames = Array.from(seeds);
  }
}

/** analyzeProject 主体（文件已收集、语境已计算）；拆出以便 MONGO_FILES 生命周期收口。 */
function analyzeProjectWithFiles(projectPath, root, files, options, ts, skippedStats,
  symbols, calls, functions, findings, importsByFile, parseErrors) {
  const summaries = {};
  // M1-4 两遍分析：第一遍无包装名单（算出各函数 sinkHits），第二遍把
  // 「自身无 sink 且所有 return 均为 sanitize 家族表达式」的本地函数注册为 sanitizer 包装，
  // 使调用方 exprTaint/isSanitizerExpr 对 wrapper(tainted) 按已清污点处理。
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    summaries[fn.logicalId] = analyzeFunction(fn, null, null);
  }
  const sanitizerFnNames = detectSanitizerFunctions(functions, summaries);
  if (sanitizerFnNames.size) {
    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      summaries[fn.logicalId] = analyzeFunction(fn, sanitizerFnNames, null);
    }
  }
  const reqPropsByDir = collectReqPropertyTaint(functions, sanitizerFnNames);
  if (Object.keys(reqPropsByDir).length) {
    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      // TODO-206/N1：同目录注入（跨目录 req 属性不再全项目污染）
      summaries[fn.logicalId] = analyzeFunction(fn, sanitizerFnNames,
        reqPropsByDir[path.posix.dirname(String(fn.file || '.'))] || {});
    }
  }
  const entries = functions.filter((fn) => fn.isHandler);
  const startIds = entries.length ? entries.map((e) => e.logicalId) : functions.map((f) => f.logicalId);
  for (const id of Object.keys(summaries)) {
    const s = summaries[id];
    if (s.fn.isHandler) {
      for (let j = 0; j < s.findings.length; j++) {
        findings.push(s.findings[j]);
      }
    }
  }
  const hasCandidates = options.candidateSinkMethods && options.candidateSinkMethods.length;
  const maxDepth = capDepth(hasCandidates && options.maxCallDepth == null
      ? 12 : options.maxCallDepth);
  for (let i = 0; i < startIds.length; i++) {
    collectFindings(startIds[i], summaries, functions, findings, 0, [], maxDepth, []);
  }
  // TODO-188②：闭包内 sink（Promise/回调嵌套，fastify/async 惯用形态）——闭包种子
  // 分析过的非 handler 函数其 findings 直接并入：匿名闭包不进调用图 hop，
  // collectFindings 结构性到不了；种子即外层 handler 污点（来源语义成立），
  // 重复风险由 dedupeFindings 兜底
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    if (fn.isHandler || !fn.closureTaintNames || !fn.closureTaintNames.length) continue;
    const sum = summaries[fn.logicalId];
    if (!sum) continue;
    for (let j = 0; j < sum.findings.length; j++) {
      findings.push(sum.findings[j]);
    }
  }
  dedupeFindings(findings);
  matchGadgets(functions, findings);
  for (let i = 0; i < findings.length; i++) {
    if (findings[i].ruleCode === 'js-pp-gadget' && findings[i].verdict === 'PROVEN') {
      findings[i].verdict = 'CANDIDATE';
      findings[i].confidence = CANDIDATE;
    }
  }
  filterByRulePack(findings, options);

  if (!calls.length) {
    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const fnCalls = fn.calls || [];
      for (let j = 0; j < fnCalls.length; j++) {
        const c = fnCalls[j];
        const resolved = resolveCalleeName(c.callee);
        if (!resolved) continue;
        calls.push({
          callerLogicalId: fn.logicalId,
          calleeLogicalId: c.calleeLogicalId || null,
          kind: 'call',
          line: c.line,
          file: fn.file,
          calleeText: c.callee,
        });
      }
    }
    resolveProjectCallees(root, functions, calls, importsByFile);
  }

  const framework = detectFramework(root, functions);
  const lockfile = parseLockfile(root);
  return {
    schemaVersion: 'node-facts-v1',
    project: {
      language: 'javascript',
      framework: framework,
      parser: ts ? 'typescript-api' : 'text-fallback',
      lockfilePackages: lockfile.packages,
      lockfileDependencies: lockfile.dependencies,
      thirdPartySkipped: skippedStats,
    },
    symbols: symbols,
    routes: functions.filter((f) => f.isHandler).map((f) => ({
      method: f.routeMethod || 'GET',
      path: f.routePath || '/',
      handlerLogicalId: f.logicalId,
    })),
    calls: calls,
    findings: findings,
    parseErrors: parseErrors,
  };
}

// M3/TODO-098：前端子目录 manifest 识别——polyglot 项目（PHP/Java 后端 + web/ 子目录 Vue）
// 的 package.json 不在制品根目录，此前框架识别恒为 NONE。全树搜索（深度帽 3，跳过依赖/构建产物），
// 根目录优先，子目录命中时回传 frontendRoot 供调用方定位前端工程根。
function findPackageJson(root, maxDepth = 3) {
  const skip = new Set(['node_modules', 'vendor', 'dist', 'build', 'out', '.git']);
  const rootPkg = path.join(root, 'package.json');
  if (fs.existsSync(rootPkg)) {
    return { pkgPath: rootPkg, frontendRoot: root };
  }
  const queue = [{ dir: root, depth: 0 }];
  while (queue.length > 0) {
    const { dir, depth } = queue.shift();
    if (depth >= maxDepth) continue;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      continue;
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || skip.has(entry.name)) continue;
      const child = path.join(dir, entry.name);
      const pkg = path.join(child, 'package.json');
      if (fs.existsSync(pkg)) {
        return { pkgPath: pkg, frontendRoot: child };
      }
      queue.push({ dir: child, depth: depth + 1 });
    }
  }
  return null;
}

function detectFramework(root, functions) {
  const found = findPackageJson(root);
  if (found) {
    try {
      const json = JSON.parse(fs.readFileSync(found.pkgPath, 'utf8'));
      const deps = Object.assign({}, json.dependencies, json.devDependencies);
      if (deps.express) return 'EXPRESS';
      if (deps.koa) return 'KOA';
      if (deps.fastify) return 'FASTIFY';
      if (deps['@nestjs/core']) return 'NEST';
      // 前端工程 manifest（vue/vite/webpack，无服务端框架）：标记 FRONTEND，
      // 框架语义上无 handler 入口，文件仍参与通用 sink 规则扫描
      if (deps.vue || deps.vite || deps.webpack || deps['@vitejs/plugin-vue']) return 'FRONTEND';
    } catch (e) {
      /* ignore */
    }
  }
  if (functions.some((f) => f.isHandler)) return 'EXPRESS';
  return 'NONE';
}

function extractWithTs(ts, root, file, rel, text, symbols, calls, functions, parseErrors, importsByFile, authorization) {
  // N1：本文件内待认领的匿名回调路由（app.get('/x', (req,res)=>{})）
  const pendingRoutes = [];
  const kind = file.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : file.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : file.endsWith('.ts') || file.endsWith('.mts') || file.endsWith('.cts')
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const sourceSha256 = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
  const parsedCleanly = sf.parseDiagnostics.length === 0;
  if (authorization) authorization.collect(sf, rel, text);
  collectTsImports(ts, sf, rel, importsByFile);
  function visit(node, owner) {
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node) || ts.isMethodDeclaration(node)) {
      const start = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
      const name = functionName(ts, node) || 'file-scope';
      const logicalId = 'js:' + rel + '#' + name + (name === 'file-scope' ? '#' + start : '');
      const params = (node.parameters || []).map((p) => p.name && p.name.getText ? p.name.getText(sf) : 'p');
      const fn = {
        logicalId: logicalId,
        name: name,
        file: rel,
        startLine: start,
        params: params,
        isHandler: false,
        text: node.getText(sf),
        calls: [],
      };
      // 路由挂载（N1 修复）：app.get('/x', (req,res)=>{}) 的回调在调用表达式之后才入表——
      // markLastAnonymousHandler 先登记 pendingRoutes，此处按 file+line 认领路由
      const pendingIdx = pendingRoutes.findIndex((r) => r.file === rel && r.line === start);
      if (pendingIdx >= 0) {
        const pending = pendingRoutes.splice(pendingIdx, 1)[0];
        fn.isHandler = true;
        fn.routeMethod = pending.method;
        fn.routePath = pending.path;
      }
      functions.push(fn);
      symbols.push({
        kind: ts.isArrowFunction(node) && name === 'file-scope' ? 'const-fn' : 'function',
        name: name,
        logicalId: logicalId,
        file: rel,
        startLine: start,
        sourceBoundary: parsedCleanly ? {
          contractVersion: 2, file: rel, methodName: name, qualifiedName: name,
          sourceSha256: sourceSha256,
          byteStart: Buffer.byteLength(text.slice(0, node.getStart(sf)), 'utf8'),
          byteEndExclusive: Buffer.byteLength(text.slice(0, node.end), 'utf8'),
          parser: 'typescript-api', parserVersion: ts.version, parseStatus: 'PARSED',
          bodyState: node.body ? 'BODY_PRESENT' : 'SIGNATURE_ONLY',
        } : null,
      });
      owner = fn;
    }
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf);
      // new Fn(args)() 立即调用：实参在内层 NewExpression（外层 CallExpression 的 arguments 为空）
      const argSource = node.expression && ts.isNewExpression(node.expression)
        ? node.expression.arguments : node.arguments;
      const args = argSource.map((a) => a.getText(sf));
      const callLine = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
      // owner 判定解绑（N1 修复）：app.get('/x', cb) 常在模块顶层（owner=null），
      // 路由挂载（pendingRoutes）不依赖 owner；仅调用记录需要归属函数
      if (owner) {
        owner.calls.push({ callee: callee, args: args, line: callLine });
        const resolved = resolveCalleeName(callee);
        if (resolved) {
          calls.push({
            callerLogicalId: owner.logicalId,
            calleeLogicalId: null,
            kind: 'call',
            line: callLine,
            file: rel,
            calleeText: callee,
          });
        }
      }
      if (/^(app|router)\.(get|post|put|delete|patch|use|all)$/.test(callee)
          || /\.get$|\.post$|\.use$/.test(callee)) {
        markLastAnonymousHandler(functions, rel, node, sf, ts, callee, args, pendingRoutes);
      }
    }
    ts.forEachChild(node, (c) => visit(c, owner));
  }
  visit(sf, null);
  markHandlersFromText(functions, rel, text);
}

function markLastAnonymousHandler(functions, rel, node, sf, ts, callee, args, pendingRoutes) {
  const m = callee.match(/\.(get|post|put|delete|patch|use|all)$/);
  const method = m ? m[1].toUpperCase() : 'GET';
  let path = null;
  if (args[0] && /^['"`]/.test(args[0])) {
    path = args[0].slice(1, -1);
  }
  // 回调入表晚于调用表达式：匿名回调路由登记 pending，函数 push 时按 file+line 认领；
  // 具名回调引用（app.get('/x', handler)）无法预定位——保留旧行为标最近函数
  const fnArg = node.arguments.find((a) => ts.isArrowFunction(a) || ts.isFunctionExpression(a));
  if (fnArg) {
    const line = sf.getLineAndCharacterOfPosition(fnArg.getStart(sf)).line + 1;
    pendingRoutes.push({ file: rel, line: line, method: method, path: path || '/' });
    return;
  }
  const last = functions[functions.length - 1];
  if (!last) return;
  last.isHandler = true;
  last.routeMethod = method;
  if (path != null) {
    last.routePath = path;
  }
}

// 路由挂载强证据（各语言 Web 输入源判定调研 §10-1）：文件内须存在真实挂载调用
// （app/router/server/api/fastify.get(...)、.use(...) 等）——此前只要求文本出现
// "express|koa|fastify" 字样，纯工具模块（仅 require 过框架）里参数名撞 req/ctx
// 的内部函数会被整批误标 handler 并播种 HTTP 污点。
// functions 是跨文件累积数组：挂载证据必须限定在本文件（fn.file === rel），否则
// B 文件的真实挂载会给 A 文件的 req 命名函数误标（跨文件串标）。
const ROUTE_MOUNT_TEXT = /\b(?:app|router|server|api|fastify)\s*\.\s*(?:get|post|put|delete|patch|head|options|all|use)\s*\(/;

function markHandlersFromText(functions, rel, text) {
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    if (fn.isHandler) continue;
    if (fn.file === rel
        && /\b(req|ctx|request)\b/.test(fn.params[0] || '') && ROUTE_MOUNT_TEXT.test(text)) {
      fn.isHandler = true;
    }
  }
}

function functionName(ts, node) {
  if (node.name && node.name.getText) {
    const n = node.name.getText();
    if (n && n.indexOf('#') < 0 && n.indexOf('(') < 0) return n;
  }
  return 'file-scope';
}

function resolveCalleeName(callee) {
  if (!callee) return null;
  const m = callee.match(/([A-Za-z_][A-Za-z0-9_]*)$/);
  return m ? m[1] : null;
}

function recordImport(importsByFile, rel, local, exportName, specifier, namespace) {
  if (!rel || !local || !specifier) return;
  importsByFile[rel] = importsByFile[rel] || [];
  importsByFile[rel].push({
    local: local,
    exportName: exportName || null,
    specifier: specifier,
    namespace: !!namespace,
  });
}

function collectTsImports(ts, sf, rel, importsByFile) {
  function visit(node) {
    if (ts.isImportDeclaration(node)
        && node.moduleSpecifier
        && ts.isStringLiteral(node.moduleSpecifier)) {
      const spec = node.moduleSpecifier.text;
      if (spec.startsWith('./') || spec.startsWith('../')) {
        const clause = node.importClause;
        if (clause) {
          if (clause.name) {
            recordImport(importsByFile, rel, clause.name.getText(sf), 'default', spec, true);
          }
          if (clause.namedBindings) {
            if (ts.isNamespaceImport(clause.namedBindings)) {
              recordImport(importsByFile, rel, clause.namedBindings.name.getText(sf), null, spec, true);
            } else if (ts.isNamedImports(clause.namedBindings)) {
              clause.namedBindings.elements.forEach((el) => {
                const local = el.name.getText(sf);
                const imported = el.propertyName ? el.propertyName.getText(sf) : local;
                recordImport(importsByFile, rel, local, imported, spec, false);
              });
            }
          }
        }
      }
    }
    if (ts.isVariableDeclaration(node) && node.initializer && ts.isCallExpression(node.initializer)) {
      const call = node.initializer;
      const callee = call.expression.getText(sf);
      if (callee === 'require' && call.arguments[0] && ts.isStringLiteral(call.arguments[0])) {
        const spec = call.arguments[0].text;
        if (spec.startsWith('./') || spec.startsWith('../')) {
          bindRequireName(ts, sf, node.name, spec, rel, importsByFile);
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
}

function bindRequireName(ts, sf, name, spec, rel, importsByFile) {
  if (ts.isIdentifier(name)) {
    recordImport(importsByFile, rel, name.getText(sf), null, spec, true);
    return;
  }
  if (ts.isObjectBindingPattern(name)) {
    name.elements.forEach((el) => {
      if (!el.name) return;
      const local = el.name.getText(sf);
      const imported = el.propertyName ? el.propertyName.getText(sf) : local;
      recordImport(importsByFile, rel, local, imported, spec, false);
    });
  }
}

function collectTextImports(rel, text, importsByFile) {
  const namedReq = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g;
  let m;
  while ((m = namedReq.exec(text))) {
    m[1].split(',').forEach((part) => {
      const bit = part.trim();
      if (!bit) return;
      const renamed = bit.split(/\s+as\s+/);
      if (renamed.length === 2) {
        recordImport(importsByFile, rel, renamed[1].trim(), renamed[0].trim(), m[2], false);
        return;
      }
      const alias = bit.split(':');
      if (alias.length === 2) {
        recordImport(importsByFile, rel, alias[1].trim(), alias[0].trim(), m[2], false);
        return;
      }
      recordImport(importsByFile, rel, bit, bit, m[2], false);
    });
  }
  const nsReq = /(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g;
  while ((m = nsReq.exec(text))) {
    recordImport(importsByFile, rel, m[1], null, m[2], true);
  }
  const namedImp = /import\s*\{([^}]+)\}\s*from\s*['"](\.[^'"]+)['"]/g;
  while ((m = namedImp.exec(text))) {
    m[1].split(',').forEach((part) => {
      const bit = part.trim();
      if (!bit) return;
      const renamed = bit.split(/\s+as\s+/);
      if (renamed.length === 2) {
        recordImport(importsByFile, rel, renamed[1].trim(), renamed[0].trim(), m[2], false);
      } else {
        recordImport(importsByFile, rel, bit, bit, m[2], false);
      }
    });
  }
  const nsImp = /import\s*\*\s*as\s+([A-Za-z_][A-Za-z0-9_]*)\s*from\s*['"](\.[^'"]+)['"]/g;
  while ((m = nsImp.exec(text))) {
    recordImport(importsByFile, rel, m[1], null, m[2], true);
  }
  const defImp = /import\s+([A-Za-z_][A-Za-z0-9_]*)\s+from\s*['"](\.[^'"]+)['"]/g;
  while ((m = defImp.exec(text))) {
    recordImport(importsByFile, rel, m[1], 'default', m[2], true);
  }
}

function resolveImportRel(root, fromRel, specifier) {
  const fromFile = path.resolve(root, fromRel);
  const resolved = confinedResolve(root, fromFile, specifier);
  if (!resolved || resolved.kind !== 'file' || !resolved.path) return null;
  return relFile(root, resolved.path);
}

function pickFnInFile(byFile, targetRel, name) {
  const fns = byFile[targetRel] || [];
  if (name) {
    const named = fns.filter((f) => f.name === name);
    if (named.length === 1) return named[0];
    if (named.length > 1) return named[0];
  }
  const real = fns.filter((f) => f.name && f.name !== 'file-scope');
  if (real.length === 1) return real[0];
  return null;
}

function bindCallee(root, callerRel, calleeText, importsByFile, byFile, byName) {
  const simple = resolveCalleeName(calleeText);
  if (!simple || !callerRel) return null;
  const bindings = importsByFile[callerRel] || [];
  const nsMatch = /^([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)$/.exec(String(calleeText || '').trim());
  if (nsMatch) {
    const ns = bindings.filter((b) => b.local === nsMatch[1] && (b.namespace || !b.exportName))[0];
    if (ns) {
      const targetRel = resolveImportRel(root, callerRel, ns.specifier);
      const hit = targetRel ? pickFnInFile(byFile, targetRel, nsMatch[2]) : null;
      if (hit) return hit.logicalId;
    }
  }
  const named = bindings.filter((b) => b.local === simple && !b.namespace)[0];
  if (named) {
    const targetRel = resolveImportRel(root, callerRel, named.specifier);
    const hit = targetRel ? pickFnInFile(byFile, targetRel, named.exportName || simple) : null;
    if (hit) return hit.logicalId;
  }
  const imported = bindings.filter((b) => b.local === simple)[0];
  if (imported) {
    const targetRel = resolveImportRel(root, callerRel, imported.specifier);
    const hit = targetRel
      ? pickFnInFile(byFile, targetRel, imported.exportName && imported.exportName !== 'default'
        ? imported.exportName : simple)
      : null;
    if (hit) return hit.logicalId;
  }
  const same = (byFile[callerRel] || []).filter((f) => f.name === simple);
  if (same.length === 1) return same[0].logicalId;
  const all = byName[simple] || [];
  if (all.length === 1) return all[0].logicalId;
  return null;
}

function resolveProjectCallees(root, functions, calls, importsByFile) {
  // TODO-187：byName/byFile 用无原型对象——函数名撞 Object.prototype 成员
  // （constructor/toString 等，fastify 真实代码实测）时 `|| []` 兜底取到原型函数，
  // .push 抛 "is not a function" 致整仓分析 FAILED
  const byFile = Object.create(null);
  const byName = Object.create(null);
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    byFile[fn.file] = byFile[fn.file] || [];
    byFile[fn.file].push(fn);
    byName[fn.name] = byName[fn.name] || [];
    byName[fn.name].push(fn);
  }
  for (let i = 0; i < calls.length; i++) {
    const c = calls[i];
    const callerRel = c.file || '';
    const id = bindCallee(root, callerRel, c.calleeText, importsByFile, byFile, byName);
    if (id) c.calleeLogicalId = id;
  }
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const fnCalls = fn.calls || [];
    for (let j = 0; j < fnCalls.length; j++) {
      const c = fnCalls[j];
      const id = bindCallee(root, fn.file, c.callee, importsByFile, byFile, byName);
      if (id) c.calleeLogicalId = id;
    }
  }
}

function extractWithText(root, file, rel, text, symbols, calls, functions, importsByFile) {
  collectTextImports(rel, text, importsByFile || {});
  const lines = text.split(/\n/);
  const fnRe = /function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/g;
  let m;
  while ((m = fnRe.exec(text))) {
    const start = text.slice(0, m.index).split('\n').length;
    const name = m[1];
    const params = m[2].split(',').map((s) => s.trim()).filter(Boolean);
    const logicalId = 'js:' + rel + '#' + name;
    const bodyStartLine = text.slice(0, m.index).split('\n').length;
    const body = extractBody(text, m.index);
    functions.push({
      logicalId: logicalId, name: name, file: rel, startLine: start, params: params,
      isHandler: false, text: body, bodyStartLine: bodyStartLine,
      calls: scrapeCalls(body, bodyStartLine),
    });
    symbols.push({ kind: 'function', name: name, logicalId: logicalId, file: rel, startLine: start });
  }
  // TODO-188②：路由挂载接收者去字面量依赖（fastify.get/server.get 等真实框架首跑漏检）——
  // 形状门控（动词+路由字符串+回调）下放开接收者名；use/all 保留（中间件/全动词）
  const arrowRe = /([A-Za-z_$][\w$]*)\.(get|post|put|delete|patch|use|all)\s*\(\s*(['"`][^'"`]+['"`])\s*,\s*(async\s*)?\(([^)]*)\)\s*=>/g;
  while ((m = arrowRe.exec(text))) {
    if (m[1] === 'require' || m[1] === 'exports' || m[1] === 'module') continue;
    const start = text.slice(0, m.index).split('\n').length;
    const params = m[5].split(',').map((s) => s.trim().replace(/=.*$/, '')).filter(Boolean);
    const logicalId = 'js:' + rel + '#file-scope#' + start;
    const bodyStartLine = text.slice(0, m.index).split('\n').length;
    const body = extractBody(text, m.index);
    functions.push({
      logicalId: logicalId, name: 'file-scope', file: rel, startLine: start, params: params,
      isHandler: true, routeMethod: m[2].toUpperCase(), routePath: m[3].slice(1, -1),
      text: body, bodyStartLine: bodyStartLine, calls: scrapeCalls(body, bodyStartLine),
    });
    symbols.push({ kind: 'const-fn', name: 'file-scope', logicalId: logicalId, file: rel, startLine: start });
  }
  // also (req, res) => without app. prefix already captured; catch app.get(..., function
  const exprRe = /([A-Za-z_$][\w$]*)\.(get|post|put|delete|patch|all)\s*\(\s*(['"`][^'"`]+['"`])\s*,\s*(async\s*)?function\s*\(([^)]*)\)/g;
  while ((m = exprRe.exec(text))) {
    if (m[1] === 'require' || m[1] === 'exports' || m[1] === 'module') continue;
    const start = text.slice(0, m.index).split('\n').length;
    const params = m[5].split(',').map((s) => s.trim()).filter(Boolean);
    const logicalId = 'js:' + rel + '#file-scope#' + start;
    if (functions.some((f) => f.logicalId === logicalId)) continue;
    const bodyStartLine = text.slice(0, m.index).split('\n').length;
    const body = extractBody(text, m.index);
    functions.push({
      logicalId: logicalId, name: 'file-scope', file: rel, startLine: start, params: params,
      isHandler: true, routeMethod: m[2].toUpperCase(), routePath: m[3].slice(1, -1),
      text: body, bodyStartLine: bodyStartLine, calls: scrapeCalls(body, bodyStartLine),
    });
  }
}

function extractBody(text, from) {
  const brace = text.indexOf('{', from);
  if (brace < 0) return text.slice(from, from + 800);
  let depth = 0;
  for (let i = brace; i < text.length; i++) {
    if (text[i] === '{') depth++;
    if (text[i] === '}') {
      depth--;
      if (depth === 0) return text.slice(from, i + 1);
    }
  }
  return text.slice(from);
}

function scrapeCalls(body, bodyStartLine) {
  const base = bodyStartLine == null ? 1 : bodyStartLine;
  const calls = [];
  const ident = /[A-Za-z_][A-Za-z0-9_\.]*/g;
  let m;
  while ((m = ident.exec(body))) {
    let i = m.index + m[0].length;
    while (i < body.length && (body[i] === ' ' || body[i] === '\n' || body[i] === '\t')) i++;
    if (body[i] !== '(') continue;
    i++;
    let depth = 1;
    const startArgs = i;
    while (i < body.length && depth > 0) {
      const c = body[i];
      if (c === '(' || c === '{' || c === '[') depth++;
      else if (c === ')' || c === '}' || c === ']') depth--;
      i++;
    }
    if (depth !== 0) continue;
    const argsRaw = body.slice(startArgs, i - 1);
    const relative = body.slice(0, m.index).split('\n').length;
    calls.push({
      callee: m[0],
      args: splitArgs(argsRaw),
      line: base + relative - 1,
    });
    ident.lastIndex = i;
  }
  return calls;
}

function splitArgs(s) {
  const parts = [];
  let cur = '';
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '(' || c === '{' || c === '[') depth++;
    if (c === ')' || c === '}' || c === ']') depth--;
    if (c === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function analyzeFunction(fn, sanitizerFnNames, reqProps) {
  const taint = {};
  const findings = [];
  const sinkHits = [];
  const returnKinds = new Set();
  if (fn.isHandler && fn.params[0]) {
    taint[fn.params[0]] = { kinds: HTTP_SOURCE_KINDS.slice() };
    taint[fn.params[0] + '.query'] = taint[fn.params[0]];
    taint[fn.params[0] + '.body'] = taint[fn.params[0]];
    taint[fn.params[0] + '.params'] = taint[fn.params[0]];
    taint[fn.params[0] + '.headers'] = taint[fn.params[0]];
    taint[fn.params[0] + '.cookie'] = taint[fn.params[0]];
    taint[fn.params[0] + '.cookies'] = taint[fn.params[0]];
    // TODO-138：multer 文件上传（req.file/req.files 由库中间件填充，项目代码不可见）。
    // 项目中间件若自定义了同名属性（reqProps 有条目，含 sanitized 语义），以项目证据优先。
    const uploadProps = ['file', 'files'];
    for (let i = 0; i < uploadProps.length; i++) {
      const key = fn.params[0] + '.' + uploadProps[i];
      if (!reqProps || !Object.prototype.hasOwnProperty.call(reqProps, key)) {
        taint[key] = { kinds: HTTP_SOURCE_KINDS.slice(), nativeUpload: true };
      }
    }
  }
  if (reqProps) {
    Object.keys(reqProps).forEach((k) => {
      taint[k] = reqProps[k];
    });
  }
  // TODO-188②：闭包捕获种子——外层 handler 的污点局部名（attachClosureSeeds 预计算）
  if (fn.closureTaintNames) {
    for (let i = 0; i < fn.closureTaintNames.length; i++) {
      const name = fn.closureTaintNames[i];
      if (!taint[name]) taint[name] = { kinds: HTTP_SOURCE_KINDS.slice(), closureCapture: true };
    }
  }
  for (let i = 0; i < fn.params.length; i++) {
    const p = fn.params[i];
    if (!p) continue;
    const existing = taint[p] && taint[p].kinds ? taint[p].kinds.slice() : [];
    existing.push('PARAM' + i);
    taint[p] = { kinds: existing, paramIndex: i };
  }
  const body = fn.text || '';
  propagateAssignments(body, taint, sanitizerFnNames);
  const calls = fn.calls && fn.calls.length ? fn.calls : scrapeCalls(body, fn.bodyStartLine || fn.startLine);
  fn.calls = calls;
  for (let i = 0; i < calls.length; i++) {
    const c = calls[i];
    const callee = c.callee;
    const args = c.args || [];
    const argTaint = args.map((a) => exprTaint(a, taint, sanitizerFnNames));
    maybeSink(fn, callee, args, argTaint, taint, findings, sinkHits, c.line, sanitizerFnNames);
    const simple = resolveCalleeName(callee);
    if (simple && simple !== callee.split('.').pop()) {
      /* keep */
    }
    fn._callArgTaint = fn._callArgTaint || [];
    fn._callArgTaint.push({
      name: simple,
      calleeLogicalId: c.calleeLogicalId || null,
      args: argTaint,
      line: c.line || fn.startLine,
    });
  }
  if (/\breturn\b/.test(body)) {
    const rm = body.match(/return\s+([^;]+)/);
    if (rm) {
      const k = exprTaint(rm[1], taint, sanitizerFnNames);
      k.forEach((x) => returnKinds.add(x));
    }
  }
  const paramToSink = {};
  const paramToReturn = {};
  for (let i = 0; i < fn.params.length; i++) {
    paramToSink[i] = sinkHits.filter((s) => s.fromParams.indexOf(i) >= 0);
    paramToReturn[i] = [];
  }
  return {
    findings: findings,
    sinkHits: sinkHits,
    returnKinds: Array.from(returnKinds),
    paramToSink: paramToSink,
    calls: fn._callArgTaint || [],
    fn: fn,
  };
}

// 解构赋值目标名提取（调研 §10-2）：const {a} / {a: alias} / {a = 1} / [a, b] 一层解构。
// 此前 LHS 只认单标识符，const {cmd} = req.body 的 cmd 后续链路全部漏判（PHP 侧早已支持）。
function destructureNames(target) {
  const m = target.match(/^\{([^{}]*)\}$|^\[([^[\]]*)\]$/);
  if (!m) return [];
  const inner = (m[1] != null ? m[1] : m[2] || '').trim();
  if (!inner) return [];
  return inner.split(',').map((part) => {
    let seg = part.trim();
    // {a: alias} 绑定 alias；{a = 1} / [a = 1] 默认值取 a
    if (seg.includes(':')) seg = seg.split(':')[1];
    seg = seg.split('=')[0];
    return seg.trim();
  }).filter((n) => /^[A-Za-z_$][\w$]*$/.test(n));
}

function propagateAssignments(body, taint, sanitizerFnNames) {
  const re = /(?:const|let|var)\s+([A-Za-z_$][\w$]*|\{[^{}]*\}|\[[^[\]]*\])\s*=\s*([^;]+)/g;
  let m;
  while ((m = re.exec(body))) {
    const kinds = exprTaint(m[2], taint, sanitizerFnNames);
    if (kinds.length) {
      // TODO-138：RHS 直接引用 req/ctx 属性时记录细档，供 sink 实参为变量别名时回查
      const entry = { kinds: kinds, category: exprSourceCategory(m[2]) };
      const names = destructureNames(m[1]);
      if (names.length) {
        for (let i = 0; i < names.length; i++) taint[names[i]] = entry;
      } else {
        taint[m[1]] = entry;
      }
    }
  }
}


/**
 * TODO-188①：字符串字面量剥离——exprTaint 的污点键文本匹配此前把 SQL 语句里的
 * 列名（如 where name = ? 的 name，恰为污点变量名）误判为污点（参数化查询安全
 * 用例误报）。双/单引号字面量整体剔除；模板字面量仅保留 ${...} 插值内容
 * （污点经插值进入模板是真实通路）。
 */
function stripStringLiterals(s) {
  // 三种引号单趟左到右匹配（多趟分类型替换会跨引号类型交叉吞噬，如
  // "…= '" + name + "'" 的 name 被单引号规则整段吃掉——参数化/拼接判定的根基）
  const LITERAL_RE = /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g;
  return s.replace(LITERAL_RE, (m) => {
    if (m.charAt(0) === '`') {
      const inner = m.match(/\$\{([^}]*)\}/g) || [];
      return inner.map((x) => x.slice(2, -1)).join(' ');
    }
    return '""';
  });
}

function exprTaint(expr, taint, sanitizerFnNames) {
  if (!expr) return [];
  const s = stripStringLiterals(String(expr));
  if (isSanitizerExpr(s, sanitizerFnNames)) return [];
  const propKey = reqPropertyKey(s);
  if (propKey && Object.prototype.hasOwnProperty.call(taint, propKey)) {
    return (taint[propKey].kinds || []).slice();
  }
  const kinds = new Set();
  Object.keys(taint).forEach((k) => {
    if (k.indexOf('req.') === 0 && !REQ_SOURCE_PROPS[k.slice(4)]
      // TODO-138：multer 原生上传别名（非项目自定义 reqProps）不按通用 req.* 过滤
      && !(taint[k] && taint[k].nativeUpload)) {
      return;
    }
    if (s.indexOf(k) >= 0 && taint[k] && taint[k].kinds) {
      taint[k].kinds.forEach((x) => kinds.add(x));
    }
  });
  if (/\b(?:req|request)\.(query|body|params|headers|cookie|cookies)/.test(s)
    || /\bctx\.(query|request|params|headers|header)/.test(s)) {
    HTTP_SOURCE_KINDS.forEach((x) => kinds.add(x));
  }
  return Array.from(kinds);
}

// TODO-138：Web 输入源细档（header/cookie 与参数/请求体/上传同为攻击者可控输入面）。
function propToCategory(prop) {
  if (/^headers?$/.test(prop)) return 'HTTP_HEADER';
  if (/^cookies?$/.test(prop)) return 'COOKIE';
  if (/^files?$/.test(prop)) return 'FILE_UPLOAD';
  if (/^body$/.test(prop)) return 'HTTP_BODY';
  if (/^(query|params)$/.test(prop)) return 'HTTP_PARAMETER';
  return null;
}

// 表达式文本中的 req/ctx 属性形态 → 细档（直接引用 req.headers['x'] 等）
function exprSourceCategory(expr) {
  const m = /\b(?:req|ctx|request)\.(headers?|cookies?|file|files|body|query|params)\b/.exec(String(expr || ''));
  return m ? propToCategory(m[1]) : null;
}

// sink 实参的细档：直接 req.* 引用看文本；纯变量引用回查声明扫描记录的 category 别名
function sourceCategoryOf(expr, taint) {
  const direct = exprSourceCategory(expr);
  if (direct) return direct;
  const s = String(expr || '').trim();
  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s) && taint[s] && taint[s].category) {
    return taint[s].category;
  }
  return null;
}

function reqPropertyKey(expr) {
  const s = String(expr || '');
  const m = /\breq(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\])/.exec(s);
  if (!m) return null;
  const prop = m[1] || m[2];
  if (!prop || REQ_SOURCE_PROPS[prop]) return null;
  return 'req.' + prop;
}

// TODO-206/N1 作用域化（同目录粒度）：此前项目级全局表——req.cmd = req.query.q 出现一次，
// 全项目所有函数的 req.cmd 都污（跨目录误报面）。按赋值所在文件目录分桶，消费函数只注入
// 同目录属性；跨文件中间件（middleware 与路由常规同目录布局）保持覆盖，跨目录断链由
// PARAM 链兜底。折中依据：方案 §4.4 N1 预判（文件级→若跨文件召回降则同目录折中）。
function collectReqPropertyTaint(functions, sanitizerFnNames) {
  const base = {
    req: { kinds: HTTP_SOURCE_KINDS.slice() },
    'req.query': { kinds: HTTP_SOURCE_KINDS.slice() },
    'req.body': { kinds: HTTP_SOURCE_KINDS.slice() },
    'req.params': { kinds: HTTP_SOURCE_KINDS.slice() },
  };
  const byDir = {};
  const re = /\breq(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\])\s*=\s*([^;\n]+)/g;
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const dir = path.posix.dirname(String(fn.file || '.'));
    const body = fn.text || '';
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(body))) {
      const prop = m[1] || m[2];
      if (!prop || REQ_SOURCE_PROPS[prop]) continue;
      const rhs = m[3].trim();
      const kinds = exprTaint(rhs, base, sanitizerFnNames);
      const sanitized = isSanitizerExpr(rhs, sanitizerFnNames);
      const props = byDir[dir] || (byDir[dir] = {});
      props['req.' + prop] = { kinds: sanitized ? [] : kinds, sanitized: sanitized || kinds.length === 0 };
    }
  }
  return byDir;
}

// M1-4：本地 sanitizer 包装函数（自身无 sink、return 即 sanitize 家族表达式）按名字参与过程间清污点。
function detectSanitizerFunctions(functions, summaries) {
  const names = new Set();
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const sum = summaries[fn.logicalId];
    if (sum && sum.sinkHits && sum.sinkHits.length) continue;
    const body = fn.text || '';
    const returns = body.match(/return\s+[^;]+/g) || [];
    const exprs = returns.map((r) => /return\s+([\s\S]+)/.exec(r)[1]).filter((e) => e.trim());
    if (!exprs.length) continue;
    const allSanitizing = exprs.every((e) => isSanitizerExpr(e, null));
    if (allSanitizing) names.add(fn.name);
  }
  return names;
}

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isSanitizerExpr(s, sanitizerFnNames) {
  const hit = /JSON\.parse\s*\(\s*JSON\.stringify/.test(s)
    || /\.basename\s*\(/.test(s)
    || /\bNumber\s*\(/.test(s)
    || /\bparseInt\s*\(/.test(s)
    || /\bparseFloat\s*\(/.test(s)
    || /\bescapeHtml\s*\(/.test(s)
    || /\bsanitize\w*\s*\(/.test(s)
    || /\bencodeURIComponent\s*\(/.test(s)
    || /\bencodeURI\s*\(/.test(s)
    || /\bvalidator\.(escape|whitelist|blacklist|normalizeEmail)\s*\(/.test(s)
    || /DOMPurify\.sanitize\s*\(/.test(s);
  if (hit) return true;
  if (sanitizerFnNames && sanitizerFnNames.size) {
    for (const name of sanitizerFnNames) {
      if (!name) continue;
      if (new RegExp('(^|[^A-Za-z0-9_.])' + escapeRe(name) + '\\s*\\(').test(s)) return true;
    }
  }
  return false;
}

// TODO-T2 MongoDB 语境：`.find()/.findOne()/.aggregate()` 在 DOM/数组（jQuery/lodash/原生）里是
// 查询/遍历而非 NoSQL 查询——仅当所在文件引入 mongodb/mongoose 才按 NoSQL 判定（同步分析，模块级安全）
let MONGO_FILES = null;
let SQL_FILES = null;
function computeMongoFiles(pkgImportsByFile) {
  const s = new Set();
  const re = /(^|\/)(mongodb|mongoose)(\/|$)/;
  Object.keys(pkgImportsByFile || {}).forEach((rel) => {
    const specs = pkgImportsByFile[rel] || [];
    for (let i = 0; i < specs.length; i++) {
      if (re.test(String(specs[i]))) {
        s.add(rel);
        return;
      }
    }  });
  return s;
}

/**
 * TODO-188① SQL 语境文件集：js-sql-injection 的语境门此前只查函数体文本的
 * mysql/knex 字样，而 `require('mysql')`/`createConnection` 在文件顶层——
 * 三框架 sqli 用例全漏（多语言框架基准实证）。文件级语境（与 MONGO_FILES 同型）：
 * SQL 驱动 require/连接建立出现在文件任意位置即认定该文件为 SQL 语境。
 */
function computeSqlFiles(pkgImportsByFile, fileTexts) {
  const s = new Set();
  const re = /(^|\/)(mysql|mysql2|pg|sqlite3?|knex|sequelize|better-sqlite3)(\/|$)/;
  Object.keys(pkgImportsByFile || {}).forEach((rel) => {
    const specs = pkgImportsByFile[rel] || [];
    for (let i = 0; i < specs.length; i++) {
      if (re.test(String(specs[i]))) {
        s.add(rel);
        return;
      }
    }
  });
  Object.keys(fileTexts || {}).forEach((rel) => {
    if (s.has(rel)) return;
    if (/createConnection\s*\(|new\s+Pool\s*\(/.test(fileTexts[rel])) {
      s.add(rel);
    }
  });
  return s;
}

/** 包级 specifier 提取：require('x') / import ... from 'x'，排除相对路径与绝对路径。 */
function collectPackageSpecifiers(text) {
  const specs = [];
  const re = /(?:require\s*\(\s*|from\s+)['"]([^'"]+)['"]/g;
  let m;
  while ((m = re.exec(text))) {
    const spec = m[1];
    if (!spec.startsWith('.') && !spec.startsWith('/')) {
      specs.push(spec);
    }
  }
  return specs;
}

function maybeSink(fn, callee, args, argTaint, taint, findings, sinkHits, line, sanitizerFnNames) {
  let c = callee.replace(/\s/g, '');
  // 立即调用形态 new Fn(args)()：callee 文本携带实参（"new Function(userInput)"）。
  // 仅当整串以 ')' 结尾时，剥掉末尾的平衡括号段还原被调者（基准 code-execution v02
  // 四例漏报根因）；require('fs').readFileSync 这类中缀括号不受影响（不以 ')' 结尾）
  if (c.length && c.charAt(c.length - 1) === ')') {
    let depth = 0;
    for (let k = c.length - 1; k >= 0; k--) {
      const ch = c.charAt(k);
      if (ch === ')') depth++;
      else if (ch === '(') { depth--; if (depth === 0) { c = c.slice(0, k); break; } }
    }
  }
  const loc = { file: fn.file, line: line || fn.startLine, methodName: fn.logicalId };
  function hit(ruleCode, type, severity, verdict, kinds, argIndex) {
    const tk = argTaint[argIndex] || [];
    const fromParams = [];
    tk.forEach((k) => {
      const pm = /^PARAM(\d+)$/.exec(k);
      if (pm) fromParams.push(Number(pm[1]));
    });
    fn.params.forEach((p, idx) => {
      if ((args[argIndex] || '').indexOf(p) >= 0 && fromParams.indexOf(idx) < 0) fromParams.push(idx);
    });
    const hasHttp = tk.some((k) => k !== 'PARAM0' && k.indexOf('PARAM') !== 0);
    const onlyParam = fromParams.length && !hasHttp && !fn.isHandler;
    if (isSanitizerExpr(args[argIndex] || '', sanitizerFnNames)) {
      findings.push(finding(ruleCode, type, severity, 'SANITIZED', SANITIZED, loc, fn,
        sanitizerLabel(args[argIndex], sanitizerFnNames)));
      return;
    }
    const reqKey = reqPropertyKey(args[argIndex] || '');
    if (reqKey && taint[reqKey] && taint[reqKey].sanitized) {
      findings.push(finding(ruleCode, type, severity, 'SANITIZED', SANITIZED, loc, fn,
        'req-prop:' + reqKey.slice(4)));
      return;
    }
    if (verdict === 'SANITIZED') {
      findings.push(finding(ruleCode, type, severity, 'SANITIZED', SANITIZED, loc, fn, 'JSON.parse(JSON.stringify)'));
      return;
    }
    sinkHits.push({ ruleCode: ruleCode, fromParams: fromParams, line: loc.line });
    if (onlyParam) return;
    if (!tk.length && verdict === 'PROVEN') return;
    const v = tk.length ? verdict : 'INCONCLUSIVE';
    const conf = v === 'PROVEN' ? PROVEN : v === 'CANDIDATE' ? CANDIDATE : INCONCLUSIVE;
    const sourceKind = (hasHttp || fn.isHandler) ? 'WEB_REQUEST'
      : (fromParams.length ? 'ASSUMED_ALL_PARAMS' : 'UNKNOWN');
    // TODO-138：WEB_REQUEST 档附带输入位置细档（HTTP_HEADER/COOKIE/...）
    const sourceCategory = sourceKind === 'WEB_REQUEST'
      ? sourceCategoryOf(args[argIndex] || '', taint) : null;
    findings.push(finding(ruleCode, type, severity, v, conf, loc, fn, null, sourceKind, sourceCategory));
  }
  if (/(^|\.)(exec|execSync|spawn|spawnSync|execFile)$/.test(c) || c === 'child_process.exec') {
    const spawnArr = /spawn/.test(c) && args[1] && args[1].trim().startsWith('[');
    if (spawnArr) return;
    hit('js-command-injection', 'COMMAND_INJECTION', 'critical', 'PROVEN', ['cmd'], 0);
  }
  if (/(^|\.)(new)?(eval|Function)$/.test(c)) {
    // TODO-T2 客户端动态求值归 DOM_XSS（medium）：浏览器/通用代码里的 eval(new Function) 是
    // XSS 链路而非服务端代码执行；服务端 vm.* 单独按 CODE_EXECUTION critical 处理
    hit('js-code-execution', 'DOM_XSS', 'medium', 'PROVEN', ['code'], 0);
  }
  if (c === 'vm.runInNewContext' || c === 'vm.runInThisContext') {
    hit('js-code-execution', 'CODE_EXECUTION', 'critical', 'PROVEN', ['code'], 0);
  }
  if (/(^|\.)(readFile|readFileSync|createReadStream|writeFile|writeFileSync)$/.test(c)) {
    hit('js-path-traversal', 'PATH_TRAVERSAL', 'high', 'PROVEN', ['path'], 0);
  }
  if (c === 'fetch' || /^(http|https)\.get$/.test(c) || /^axios\.(get|post|request)$/.test(c)) {
    hit('js-ssrf', 'SSRF', 'high', 'PROVEN', ['ssrf'], 0);
  }
  if (/\.redirect$/.test(c) || /\.location$/.test(c)) {
    hit('js-open-redirect', 'OPEN_REDIRECT', 'medium', 'CANDIDATE', ['generic'], 0);
  }
  if (/unserialize$/.test(c) || /node-serialize/.test(c)) {
    hit('js-unsafe-deserialize', 'UNSAFE_DESERIALIZATION', 'high', 'CANDIDATE', ['code'], 0);
  }
  // TODO-188①：语境门扩为 文件级 SQL 语境（SQL_FILES）或函数体字样 双路
  if (/(query|execute|exec)\s*$/.test(c)
      && ((SQL_FILES && SQL_FILES.has(fn.file)) || /sql|mysql|pg|knex|sequelize/i.test(fn.text + callee))) {
    hit('js-sql-injection', 'SQL_INJECTION', 'high', 'PROVEN', ['sql'], 0);
  }
  if (/\.find$|\.findOne$|\.aggregate$/.test(c)) {
    // TODO-T2 MongoDB 语境门：无 mongodb/mongoose 引用的文件里 .find() 是 DOM/数组遍历，不产 NoSQL finding
    if (MONGO_FILES && MONGO_FILES.has(fn.file)) {
      const v = (argTaint[0] || []).length ? 'CANDIDATE' : 'INCONCLUSIVE';
      hit('js-nosql-injection', 'NOSQL_INJECTION', 'high', v === 'CANDIDATE' ? 'CANDIDATE' : 'INCONCLUSIVE', ['nosql'], 0);
    }
  }
  if (/compile$|render$/.test(c) && /template|ejs|pug|handlebars/i.test(fn.text + callee)) {
    hit('js-template-injection', 'TEMPLATE_INJECTION', 'high', 'CANDIDATE', ['tmpl'], 0);
  }
  if (c === 'Object.assign' || /__proto__|constructor\.prototype/.test(args.join(','))) {
    const sanitized = /JSON\.parse\s*\(\s*JSON\.stringify/.test(args.join(','));
    const idx = argTaint.findIndex((t) => t && t.length);
    hit('js-prototype-pollution', 'PROTOTYPE_POLLUTION', 'high', sanitized ? 'SANITIZED' : 'CANDIDATE', ['pp'], idx < 0 ? 0 : idx);
  }
  if (/__proto__|constructor\.prototype/.test(fn.text)) {
    const existing = findings.filter((f) => f.ruleCode === 'js-prototype-pollution' && f.methodName === fn.logicalId);
    if (!existing.length) {
      findings.push(finding('js-prototype-pollution', 'PROTOTYPE_POLLUTION', 'high', 'CANDIDATE', CANDIDATE, loc, fn));
    } else {
      existing.forEach((f) => {
        if (f.verdict === 'INCONCLUSIVE') {
          f.verdict = 'CANDIDATE';
          f.confidence = CANDIDATE;
        }
      });
    }
  }
}

function sanitizerLabel(s, sanitizerFnNames) {
  const expr = String(s || '');
  const families = [
    ['JSON.parse(JSON.stringify)', /JSON\.parse\s*\(\s*JSON\.stringify/],
    ['path.basename', /\.basename\s*\(/],
    ['encodeURIComponent', /\bencodeURIComponent\s*\(/],
    ['encodeURI', /\bencodeURI\s*\(/],
    ['Number', /\bNumber\s*\(/],
    ['parseInt', /\bparseInt\s*\(/],
    ['parseFloat', /\bparseFloat\s*\(/],
    ['escapeHtml', /\bescapeHtml\s*\(/],
    ['validator', /\bvalidator\.(escape|whitelist|blacklist|normalizeEmail)\s*\(/],
    ['DOMPurify.sanitize', /DOMPurify\.sanitize\s*\(/],
  ];
  for (let i = 0; i < families.length; i++) {
    if (families[i][1].test(expr)) return families[i][0];
  }
  const generic = /\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(expr);
  if (generic && sanitizerFnNames && sanitizerFnNames.has(generic[1])) return generic[1] + '()';
  return 'sanitize';
}

/**
 * 链证据（多语言链证据方案 PR-4/N1）：finding 携带结构化 chains[]——
 * nodes（logicalId/file/line/name）+ edges（from/to/kind/callSiteLine）+
 * entry（handler 路由或 UNKNOWN）+ verdict + coverage。同帧 handler→sink 为单节点链。
 */
function frameNode(fn, lineOverride) {
  return {
    logicalId: fn.logicalId,
    file: fn.file,
    line: lineOverride || fn.startLine,
    name: fn.name || fn.logicalId.split('#').pop(),
  };
}

function handlerEntry(fn, functions) {
  // 入口解析：handler 帧自带路由信息；否则回退查同文件带路由的 handler 帧
  //（匿名回调注册场景：route 提取器把路由标到 file-scope 容器函数上，回调本体无路由）
  let target = fn;
  if ((!target.routeMethod || !target.routePath) && functions) {
    const sameFile = functions.find((f) =>
      f.isHandler && f.routePath && f.file === target.file && f.logicalId !== target.logicalId);
    if (sameFile) {
      target = sameFile;
    } else {
      const match = functions.find((f) => f.isHandler && f.logicalId === fn.logicalId);
      if (match) target = match;
    }
  }
  if (!target || !target.isHandler) return { type: 'UNKNOWN' };
  const method = (target.routeMethod || 'GET').toUpperCase();
  const path = target.routePath || '/';
  return { type: 'HTTP_ROUTE', ref: method + ' ' + path, logicalId: target.logicalId };
}

function sameFrameChain(fn, verdict, functions) {
  return {
    entry: handlerEntry(fn, functions),
    nodes: [frameNode(fn)],
    edges: [],
    verdict: verdict,
    coverage: { status: 'COMPLETE' },
  };
}

function finding(ruleCode, type, severity, verdict, confidence, loc, fn, sanitizerName,
  sourceKind, sourceCategory, chains, traceOverride) {
  const proven = verdict === 'PROVEN';
  const kind = sourceKind || 'UNKNOWN';
  const category = sourceCategory || null;
  const basePercent = basePercentFor(kind); // TODO-203：契约刻度进 scoreBreakdown
  const chainList = chains && chains.length ? chains : [];
  // 同帧 finding 默认单节点链（handler 帧）；过程间链由 collectFindings 传入
  const effectiveChains = chainList.length ? chainList : [sameFrameChain(fn, verdict)];
  const trace = traceOverride || [
    { kind: 'source', file: loc.file, line: loc.line, logicalId: fn.logicalId, expr: null },
  ];
  if (!trace.length || trace[trace.length - 1].kind !== 'sink') {
    trace.push({ kind: 'sink', file: loc.file, line: loc.line, logicalId: fn.logicalId, expr: null });
  }
  return {
    ruleCode: ruleCode,
    type: type,
    severity: severity,
    file: loc.file,
    line: loc.line,
    verdict: verdict,
    confidence: confidence,
    methodName: fn.logicalId,
    trace: trace,
    chains: effectiveChains,
    sanitizers: verdict === 'SANITIZED' ? [sanitizerName || 'JSON.parse(JSON.stringify)'] : [],
    sourceKind: kind,
    sourceCategory: category,
    scoreBreakdown: {
      score: confidence,
      basePercent: basePercent,
      propagationRatio: proven ? 1.0 : 0.0,
      gapCreditRatio: 0.0,
      sinkConfirmed: proven,
      totalChains: effectiveChains.length,
      completedChains: effectiveChains.length,
      sinkConfirmedChains: proven ? effectiveChains.length : 0,
      formula: 'staticVerdict',
      sourceKind: kind,
      sourceCategory: category,
    },
  };
}

function collectFindings(logicalId, summaries, functions, findings, depth, stack, maxDepth, hopLines, originHttp) {
  const cap = maxDepth == null ? 8 : maxDepth;
  if (depth > cap) return;
  if (stack.indexOf(logicalId) >= 0) return;
  const sum = summaries[logicalId];
  if (!sum) return;
  const fn = sum.fn;
  const nextStack = stack.concat([logicalId]);
  const nextHops = (hopLines || []).concat([fn.startLine]);
  const calls = sum.calls || [];
  for (let i = 0; i < calls.length; i++) {
    const c = calls[i];
    const target = c.calleeLogicalId
      ? functions.find((f) => f.logicalId === c.calleeLogicalId)
      : null;
    if (!target) continue;
    const calleeSum = summaries[target.logicalId];
    if (!calleeSum) continue;
    const argTaint = c.args || [];
    for (let p = 0; p < argTaint.length; p++) {
      if (!argTaint[p] || !argTaint[p].length) continue;
      const sinks = (calleeSum.paramToSink && calleeSum.paramToSink[p]) || [];
      if (!sinks.length) continue;
      // N1 保守降级：只在入口跳判定「污点是否来自真实 HTTP 源」——深链第二跳起
      // PARAM* 是常态（不是降级信号）；无源链（假定参数起步）不产假 PROVEN
      const hopHasHttp = argTaint[p].some((k) => k.indexOf('PARAM') !== 0);
      const hasHttp = depth === 0 ? hopHasHttp : originHttp;
      const verdict = hasHttp ? 'PROVEN' : 'CANDIDATE';
      const entry = handlerEntry(functions.find((f) => f.logicalId === stack[0]) || fn, functions);
      // 链节点 = 栈展开（entry→…→caller）+ 本跳 callsite + sink 帧
      const nodes = nextStack.concat([target.logicalId]).map((id, idx) => {
        const frameFn = id === target.logicalId ? target
          : functions.find((f) => f.logicalId === id) || fn;
        return idx < nextStack.length ? frameNode(frameFn, nextHops[idx])
          : frameNode(frameFn, sinks[0] && sinks[0].line);
      });
      const edges = [];
      for (let e = 1; e < nodes.length; e++) {
        edges.push({
          from: nodes[e - 1].logicalId,
          to: nodes[e].logicalId,
          kind: 'STATIC_CALL',
          callSiteLine: e < nextStack.length ? nextHops[e] : c.line,
        });
      }
      const chain = {
        entry: entry,
        nodes: nodes,
        edges: edges,
        verdict: verdict,
        coverage: { status: 'COMPLETE' },
      };
      const trace = nodes.map((n, idx) => ({
        kind: idx === 0 ? 'source' : idx === nodes.length - 1 ? 'sink' : 'propagation',
        file: n.file,
        line: n.line,
        logicalId: n.logicalId,
      }));
      for (let s = 0; s < sinks.length; s++) {
        findings.push(finding(sinks[s].ruleCode, ruleType(sinks[s].ruleCode),
          sinks[s].ruleCode.indexOf('command') >= 0 || sinks[s].ruleCode.indexOf('code') >= 0 ? 'critical' : 'high',
          verdict, verdict === 'PROVEN' ? PROVEN : CANDIDATE,
          { file: target.file, line: sinks[s].line, methodName: target.logicalId }, fn,
          null, hasHttp ? 'WEB_REQUEST' : 'ASSUMED_ALL_PARAMS', null, [chain], trace));
      }
    }
    collectFindings(target.logicalId, summaries, functions, findings, depth + 1, nextStack, cap, nextHops,
      depth === 0 ? argTaint.some((t) => t && t.some((k) => k.indexOf('PARAM') !== 0)) : originHttp);
  }
}

function ruleType(code) {
  const map = {
    'js-command-injection': 'COMMAND_INJECTION',
    // 客户端 eval/Function 主场景为 DOM XSS（直击 vm.* 时已在 finding 层标 CODE_EXECUTION）
    'js-code-execution': 'DOM_XSS',
    'js-path-traversal': 'PATH_TRAVERSAL',
    'js-ssrf': 'SSRF',
    'js-sql-injection': 'SQL_INJECTION',
    'js-nosql-injection': 'NOSQL_INJECTION',
    'js-template-injection': 'TEMPLATE_INJECTION',
    'js-prototype-pollution': 'PROTOTYPE_POLLUTION',
    'js-pp-gadget': 'PROTOTYPE_POLLUTION',
    'js-open-redirect': 'OPEN_REDIRECT',
    'js-unsafe-deserialize': 'UNSAFE_DESERIALIZATION',
  };
  return map[code] || 'GENERIC';
}

function dedupeFindings(findings) {
  // N1：同键（ruleCode|file|line|verdict）finding 的多路径链合并（帽 8，
  // 超限标 pathsTruncated）；同帧单节点链不与多节点链重复计数
  const byKey = new Map();
  for (let i = findings.length - 1; i >= 0; i--) {
    const f = findings[i];
    const k = [f.ruleCode, f.file, f.line, f.verdict].join('|');
    const kept = byKey.get(k);
    if (!kept) {
      byKey.set(k, f);
      continue;
    }
    if (f.chains && f.chains.length) {
      const pathKeys = new Set(kept.chains.map(chainPathKeyOf));
      for (const chain of f.chains) {
        const pk = chainPathKeyOf(chain);
        if (pathKeys.has(pk)) continue;
        pathKeys.add(pk);
        if (kept.chains.length >= 8) {
          kept.pathsTruncated = true;
          break;
        }
        kept.chains.push(chain);
      }
      kept.scoreBreakdown.totalChains = kept.chains.length;
      kept.scoreBreakdown.completedChains = kept.chains.length;
      kept.scoreBreakdown.sinkConfirmedChains = kept.verdict === 'PROVEN' ? kept.chains.length : 0;
    }
    findings.splice(i, 1);
  }
}

function chainPathKeyOf(chain) {
  if (!chain || !chain.nodes) return '';
  return chain.nodes.map((n) => n.logicalId).join('->');
}

module.exports = {
  analyzeProject,
  confinedResolve,
  SOURCE_KIND_BASE_PERCENT,
};
