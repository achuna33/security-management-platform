'use strict';

const fs = require('fs');
const path = require('path');
const { extractIfArchive } = require('./zip');
const { matchGadgets } = require('./gadgets');

const JS_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts']);
const MAX_FILES = 20000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const PROVEN = 1.0;
const CANDIDATE = 0.45;
const SANITIZED = 0.4;
const INCONCLUSIVE = 0.3;
const HTTP_SOURCE_KINDS = ['generic', 'cmd', 'path', 'ssrf', 'sql', 'nosql', 'tmpl', 'pp', 'code'];
const REQ_SOURCE_PROPS = { query: true, body: true, params: true, headers: true, cookie: true };

function loadTypescript() {
  try {
    return require('typescript');
  } catch (e) {
    return null;
  }
}

function walkSourceFiles(root) {
  const out = [];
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
        rec(full);
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        if (JS_EXTS.has(ext)) {
          out.push(full);
        }
      }
    }
  }
  rec(root);
  return out;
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

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    let stat;
    try {
      stat = fs.statSync(file);
    } catch (e) {
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) {
      parseErrors.push({ file: relFile(root, file), message: 'file too large' });
      continue;
    }
    const text = fs.readFileSync(file, 'utf8');
    const rel = relFile(root, file);
    if (ts) {
      extractWithTs(ts, root, file, rel, text, symbols, calls, functions, parseErrors);
    } else {
      extractWithText(root, file, rel, text, symbols, calls, functions);
    }
  }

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
  const reqProps = collectReqPropertyTaint(functions, sanitizerFnNames);
  if (Object.keys(reqProps).length) {
    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      summaries[fn.logicalId] = analyzeFunction(fn, sanitizerFnNames, reqProps);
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
    collectFindings(startIds[i], summaries, functions, findings, 0, [], maxDepth);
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
          calleeLogicalId: guessCalleeId(functions, fn.file, resolved),
          kind: 'call',
          line: c.line,
        });
      }
    }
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

function detectFramework(root, functions) {
  const pkg = path.join(root, 'package.json');
  if (fs.existsSync(pkg)) {
    try {
      const json = JSON.parse(fs.readFileSync(pkg, 'utf8'));
      const deps = Object.assign({}, json.dependencies, json.devDependencies);
      if (deps.express) return 'EXPRESS';
      if (deps.koa) return 'KOA';
      if (deps.fastify) return 'FASTIFY';
      if (deps['@nestjs/core']) return 'NEST';
    } catch (e) {
      /* ignore */
    }
  }
  if (functions.some((f) => f.isHandler)) return 'EXPRESS';
  return 'NONE';
}

function extractWithTs(ts, root, file, rel, text, symbols, calls, functions, parseErrors) {
  const kind = file.endsWith('.ts') || file.endsWith('.mts') || file.endsWith('.cts')
    ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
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
      functions.push(fn);
      symbols.push({
        kind: ts.isArrowFunction(node) && name === 'file-scope' ? 'const-fn' : 'function',
        name: name,
        logicalId: logicalId,
        file: rel,
        startLine: start,
      });
      owner = fn;
    }
    if (owner && ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf);
      const args = node.arguments.map((a) => a.getText(sf));
      owner.calls.push({ callee: callee, args: args, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 });
      const resolved = resolveCalleeName(callee);
      if (resolved) {
        calls.push({
          callerLogicalId: owner.logicalId,
          calleeLogicalId: resolved.indexOf(':') >= 0 ? resolved : guessCalleeId(functions, rel, resolved),
          kind: 'call',
          line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
        });
      }
      if (/^(app|router)\.(get|post|put|delete|patch|use|all)$/.test(callee)
          || /\.get$|\.post$|\.use$/.test(callee)) {
        owner.isHandler = owner.isHandler;
        markLastAnonymousHandler(functions, rel, node, sf, ts, callee, args);
      }
    }
    ts.forEachChild(node, (c) => visit(c, owner));
  }
  visit(sf, null);
  markHandlersFromText(functions, text);
}

function markLastAnonymousHandler(functions, rel, node, sf, ts, callee, args) {
  const last = functions[functions.length - 1];
  if (!last) return;
  const m = callee.match(/\.(get|post|put|delete|patch|use|all)$/);
  last.isHandler = true;
  last.routeMethod = m ? m[1].toUpperCase() : 'GET';
  if (args[0] && /^['"`]/.test(args[0])) {
    last.routePath = args[0].slice(1, -1);
  }
}

function markHandlersFromText(functions, text) {
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    if (fn.isHandler) continue;
    if (/\b(req|ctx|request)\b/.test(fn.params[0] || '') && /express|koa|fastify|app\.(get|post|use)/.test(text)) {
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

function guessCalleeId(functions, rel, name) {
  for (let i = 0; i < functions.length; i++) {
    if (functions[i].name === name) return functions[i].logicalId;
  }
  return 'js:' + rel + '#' + name;
}

function extractWithText(root, file, rel, text, symbols, calls, functions) {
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
  const arrowRe = /(app|router)\.(get|post|put|delete|patch|use|all)\s*\(\s*(['"`][^'"`]+['"`])\s*,\s*(async\s*)?\(([^)]*)\)\s*=>/g;
  while ((m = arrowRe.exec(text))) {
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
  const exprRe = /(app|router)\.(get|post|put|delete|patch|use|all)\s*\(\s*(['"`][^'"`]+['"`])\s*,\s*(async\s*)?function\s*\(([^)]*)\)/g;
  while ((m = exprRe.exec(text))) {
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
  }
  if (reqProps) {
    Object.keys(reqProps).forEach((k) => {
      taint[k] = reqProps[k];
    });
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
    fn._callArgTaint.push({ name: simple, args: argTaint, line: c.line || fn.startLine });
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

function propagateAssignments(body, taint, sanitizerFnNames) {
  const re = /(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+)/g;
  let m;
  while ((m = re.exec(body))) {
    const kinds = exprTaint(m[2], taint, sanitizerFnNames);
    if (kinds.length) taint[m[1]] = { kinds: kinds };
  }
}

function exprTaint(expr, taint, sanitizerFnNames) {
  if (!expr) return [];
  const s = String(expr);
  if (isSanitizerExpr(s, sanitizerFnNames)) return [];
  const propKey = reqPropertyKey(s);
  if (propKey && Object.prototype.hasOwnProperty.call(taint, propKey)) {
    return (taint[propKey].kinds || []).slice();
  }
  const kinds = new Set();
  Object.keys(taint).forEach((k) => {
    if (k.indexOf('req.') === 0 && !REQ_SOURCE_PROPS[k.slice(4)]) {
      return;
    }
    if (s.indexOf(k) >= 0 && taint[k] && taint[k].kinds) {
      taint[k].kinds.forEach((x) => kinds.add(x));
    }
  });
  if (/\breq\.(query|body|params|headers|cookie)/.test(s) || /\bctx\.(query|request|params)/.test(s)) {
    HTTP_SOURCE_KINDS.forEach((x) => kinds.add(x));
  }
  return Array.from(kinds);
}

function reqPropertyKey(expr) {
  const s = String(expr || '');
  const m = /\breq(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\])/.exec(s);
  if (!m) return null;
  const prop = m[1] || m[2];
  if (!prop || REQ_SOURCE_PROPS[prop]) return null;
  return 'req.' + prop;
}

function collectReqPropertyTaint(functions, sanitizerFnNames) {
  const base = {
    req: { kinds: HTTP_SOURCE_KINDS.slice() },
    'req.query': { kinds: HTTP_SOURCE_KINDS.slice() },
    'req.body': { kinds: HTTP_SOURCE_KINDS.slice() },
    'req.params': { kinds: HTTP_SOURCE_KINDS.slice() },
  };
  const props = {};
  const re = /\breq(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\])\s*=\s*([^;\n]+)/g;
  for (let i = 0; i < functions.length; i++) {
    const body = functions[i].text || '';
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(body))) {
      const prop = m[1] || m[2];
      if (!prop || REQ_SOURCE_PROPS[prop]) continue;
      const rhs = m[3].trim();
      const kinds = exprTaint(rhs, base, sanitizerFnNames);
      const sanitized = isSanitizerExpr(rhs, sanitizerFnNames);
      props['req.' + prop] = { kinds: sanitized ? [] : kinds, sanitized: sanitized || kinds.length === 0 };
    }
  }
  return props;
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

function maybeSink(fn, callee, args, argTaint, taint, findings, sinkHits, line, sanitizerFnNames) {
  const c = callee.replace(/\s/g, '');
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
    findings.push(finding(ruleCode, type, severity, v, conf, loc, fn));
  }
  if (/(^|\.)(exec|execSync|spawn|spawnSync|execFile)$/.test(c) || c === 'child_process.exec') {
    const spawnArr = /spawn/.test(c) && args[1] && args[1].trim().startsWith('[');
    if (spawnArr) return;
    hit('js-command-injection', 'COMMAND_INJECTION', 'critical', 'PROVEN', ['cmd'], 0);
  }
  if (/(^|\.)(eval|Function)$/.test(c) || c === 'vm.runInNewContext' || c === 'vm.runInThisContext') {
    hit('js-code-execution', 'CODE_EXECUTION', 'critical', 'PROVEN', ['code'], 0);
  }
  if (/(^|\.)(readFile|readFileSync|createReadStream|writeFile|writeFileSync)$/.test(c)) {
    hit('js-path-traversal', 'PATH_TRAVERSAL', 'high', 'PROVEN', ['path'], 0);
  }
  if (c === 'fetch' || /^(http|https)\.get$/.test(c) || /^axios\.(get|post|request)$/.test(c)) {
    hit('js-ssrf', 'SSRF', 'high', 'PROVEN', ['ssrf'], 0);
  }
  if (/\.redirect$/.test(c)) {
    hit('js-open-redirect', 'OPEN_REDIRECT', 'medium', 'CANDIDATE', ['generic'], 0);
  }
  if (/unserialize$/.test(c) || /node-serialize/.test(c)) {
    hit('js-unsafe-deserialize', 'UNSAFE_DESERIALIZATION', 'high', 'CANDIDATE', ['code'], 0);
  }
  if (/(query|execute|exec)\s*$/.test(c) && /sql|mysql|pg|knex|sequelize/i.test(fn.text + callee)) {
    hit('js-sql-injection', 'SQL_INJECTION', 'high', 'PROVEN', ['sql'], 0);
  }
  if (/\.find$|\.findOne$|\.aggregate$/.test(c)) {
    const v = (argTaint[0] || []).length ? 'CANDIDATE' : 'INCONCLUSIVE';
    hit('js-nosql-injection', 'NOSQL_INJECTION', 'high', v === 'CANDIDATE' ? 'CANDIDATE' : 'INCONCLUSIVE', ['nosql'], 0);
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

function finding(ruleCode, type, severity, verdict, confidence, loc, fn, sanitizerName) {
  return {
    ruleCode: ruleCode,
    type: type,
    severity: severity,
    file: loc.file,
    line: loc.line,
    verdict: verdict,
    confidence: confidence,
    methodName: fn.logicalId,
    trace: [{ file: loc.file, line: loc.line, logicalId: fn.logicalId }],
    sanitizers: verdict === 'SANITIZED' ? [sanitizerName || 'JSON.parse(JSON.stringify)'] : [],
  };
}

function collectFindings(logicalId, summaries, functions, findings, depth, stack, maxDepth) {
  const cap = maxDepth == null ? 8 : maxDepth;
  if (depth > cap) return;
  if (stack.indexOf(logicalId) >= 0) return;
  const sum = summaries[logicalId];
  if (!sum) return;
  const fn = sum.fn;
  const nextStack = stack.concat([logicalId]);
  const calls = sum.calls || [];
  for (let i = 0; i < calls.length; i++) {
    const c = calls[i];
    const target = functions.find((f) => f.name === c.name);
    if (!target) continue;
    const calleeSum = summaries[target.logicalId];
    if (!calleeSum) continue;
    const argTaint = c.args || [];
    for (let p = 0; p < argTaint.length; p++) {
      if (!argTaint[p] || !argTaint[p].length) continue;
      const sinks = (calleeSum.paramToSink && calleeSum.paramToSink[p]) || [];
      for (let s = 0; s < sinks.length; s++) {
        findings.push(finding(sinks[s].ruleCode, ruleType(sinks[s].ruleCode),
          sinks[s].ruleCode.indexOf('command') >= 0 || sinks[s].ruleCode.indexOf('code') >= 0 ? 'critical' : 'high',
          'PROVEN', PROVEN, { file: target.file, line: sinks[s].line, methodName: target.logicalId }, fn));
      }
    }
    collectFindings(target.logicalId, summaries, functions, findings, depth + 1, nextStack, cap);
  }
}

function ruleType(code) {
  const map = {
    'js-command-injection': 'COMMAND_INJECTION',
    'js-code-execution': 'CODE_EXECUTION',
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
  const seen = new Set();
  for (let i = findings.length - 1; i >= 0; i--) {
    const f = findings[i];
    const k = [f.ruleCode, f.file, f.line, f.verdict].join('|');
    if (seen.has(k)) findings.splice(i, 1);
    else seen.add(k);
  }
}

module.exports = {
  analyzeProject,
  confinedResolve,
};
