'use strict';

const crypto = require('crypto');
const { buildQueryConstraints } = require('./prisma-query-constraints');
const { collectValueRelations } = require('./value-relations');

const SCHEMA = 'node-express-prisma-facts/3';
const ADAPTER = 'node-express-prisma/3';
const METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'all']);
const OPERATIONS = new Set(['findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow', 'findMany', 'update', 'updateMany', 'delete', 'deleteMany', 'create', 'createMany', 'upsert', 'count']);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');

class AuthorizationFacts {
  constructor(ts, options) {
    this.ts = ts;
    this.options = options || {};
    this.work = 0;
    this.sourceWork = 0;
    this.resources = new Map();
    this.operations = [];
    this.operationIds = new Set();
    this.routes = [];
    this.debts = new Set(['RUNTIME_INSTANCE_SUBJECT_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED']);
    this.expressFiles = new Set();
    this.queryBudget = { remaining: 20000 };
    this.valueBudget = { remaining: 20000 };
    if (!ts) this.debt('TYPESCRIPT_PARSER_UNAVAILABLE');
  }

  debt(reason) {
    if (this.debts.size < 499) this.debts.add(reason.slice(0, 512));
    else this.debts.add('DEBT_LIMIT');
  }

  charge() {
    this.work++;
    if (this.work > 2000000 || this.options.signal && this.options.signal.aborted) {
      const error = new Error('NODE_AUTHZ_EXTRACTION_LIMIT_OR_CANCELLED');
      error.authorizationBudget = true;
      throw error;
    }
  }

  collect(sf, file, text) {
    if (file.length > 1024) { this.debt('SOURCE_PATH_LIMIT'); return; }
    if (sf.parseDiagnostics.length) {
      this.debt('PARSE_ERROR:' + file);
      return;
    }
    try {
      this.collectFile(sf, file, text);
    } catch (error) {
      if (!error.authorizationBudget) throw error;
      this.debt(this.options.signal && this.options.signal.aborted ? 'CANCELLED' : 'EXTRACTION_WORK_LIMIT');
    }
  }

  collectFile(sf, file, text) {
    const ts = this.ts;
    const sourceDigest = hash(Buffer.from(text, 'utf8'));
    const sourceCache = new Map();
    const source = node => {
      if (sourceCache.has(node)) return sourceCache.get(node);
      this.charge();
      const start = node.getStart(sf);
      this.sourceWork += start + node.end;
      if (this.sourceWork > 64 * 1024 * 1024) {
        const error = new Error('NODE_AUTHZ_COORDINATE_LIMIT');
        error.authorizationBudget = true;
        throw error;
      }
      const begin = sf.getLineAndCharacterOfPosition(start);
      const end = sf.getLineAndCharacterOfPosition(node.end);
      const result = { file, sourceSha256: sourceDigest, byteStart: Buffer.byteLength(text.slice(0, start), 'utf8'), byteEndExclusive: Buffer.byteLength(text.slice(0, node.end), 'utf8'),
        line: begin.line + 1, column: begin.character + 1, endLine: end.line + 1, endColumnExclusive: end.character + 1, nodeKind: ts.SyntaxKind[node.kind] };
      sourceCache.set(node, result);
      return result;
    };
    const walk = (node, action) => {
      this.charge();
      action(node);
      ts.forEachChild(node, child => walk(child, action));
    };
    const names = new Map();
    const mutations = new Set();
    const bind = name => {
      if (ts.isIdentifier(name)) names.set(name.text, (names.get(name.text) || 0) + 1);
      else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) for (const element of name.elements) if (ts.isBindingElement(element)) bind(element.name);
    };
    walk(sf, node => {
      if (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) || ts.isImportClause(node) || ts.isImportSpecifier(node) || ts.isNamespaceImport(node)) {
        if (node.name) bind(node.name);
      }
      if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        if (ts.isIdentifier(node.left)) mutations.add(node.left.text);
      }
      if ((ts.isPostfixUnaryExpression(node) || ts.isPrefixUnaryExpression(node)) && ts.isIdentifier(node.operand)
          && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator)) mutations.add(node.operand.text);
    });
    const stable = name => names.get(name) === 1 && !mutations.has(name);
    const imports = new Map();
    const functions = new Map();
    const variables = [];
    for (const statement of sf.statements) {
      this.charge();
      if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier) && statement.importClause && !statement.importClause.isTypeOnly) {
        const clause = statement.importClause;
        if (clause.name && stable(clause.name.text)) imports.set(clause.name.text, { package: statement.moduleSpecifier.text, imported: 'default', source: source(statement) });
        if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) for (const element of clause.namedBindings.elements) {
          if (!element.isTypeOnly && stable(element.name.text)) imports.set(element.name.text, { package: statement.moduleSpecifier.text, imported: (element.propertyName || element.name).text, source: source(statement) });
        }
      }
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body && stable(statement.name.text)) functions.set(statement.name.text, statement);
      if (ts.isVariableStatement(statement) && statement.declarationList.flags & ts.NodeFlags.Const) for (const declaration of statement.declarationList.declarations) {
        if (declaration.initializer && (ts.isIdentifier(declaration.name) && stable(declaration.name.text) || ts.isObjectBindingPattern(declaration.name))) variables.push(declaration);
      }
    }
    const requireBinding = initializer => {
      if (!ts.isCallExpression(initializer) || !ts.isIdentifier(initializer.expression) || initializer.expression.text !== 'require' || names.has('require') || mutations.has('require')
          || initializer.arguments.length !== 1 || !ts.isStringLiteral(initializer.arguments[0])) return null;
      return initializer.arguments[0].text;
    };
    for (const declaration of variables) {
      const packageName = requireBinding(declaration.initializer);
      if (packageName && ts.isIdentifier(declaration.name)) imports.set(declaration.name.text, { package: packageName, imported: 'default', source: source(declaration) });
      if (packageName && ts.isObjectBindingPattern(declaration.name)) for (const element of declaration.name.elements) {
        if (!element.dotDotDotToken && !element.initializer && ts.isIdentifier(element.name) && stable(element.name.text) && (!element.propertyName || ts.isIdentifier(element.propertyName)))
          imports.set(element.name.text, { package: packageName, imported: (element.propertyName || element.name).text, source: source(declaration) });
      }
      if (ts.isIdentifier(declaration.name) && (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) && declaration.initializer.body) functions.set(declaration.name.text, declaration.initializer);
    }
    const routers = new Map();
    const clients = new Map();
    for (const declaration of variables) {
      if (!ts.isIdentifier(declaration.name)) continue;
      const initializer = declaration.initializer;
      if (ts.isCallExpression(initializer)) {
        const expression = initializer.expression;
        const direct = ts.isIdentifier(expression) ? imports.get(expression.text) : null;
        const member = ts.isPropertyAccessExpression(expression) && ts.isIdentifier(expression.expression) ? imports.get(expression.expression.text) : null;
        if (direct && direct.package === 'express' && ['default', 'Router'].includes(direct.imported) || member && member.package === 'express' && member.imported === 'default' && expression.name.text === 'Router') {
          const imported = direct || member;
          routers.set(declaration.name.text, { node: declaration, source: source(declaration), importSource: imported.source, isApp: !!direct && direct.imported === 'default' });
          this.expressFiles.add(file);
        }
      }
      if (ts.isNewExpression(initializer) && ts.isIdentifier(initializer.expression)) {
        const imported = imports.get(initializer.expression.text);
        if (imported && imported.package === '@prisma/client' && imported.imported === 'PrismaClient') clients.set(declaration.name.text, { source: source(declaration), importSource: imported.source });
      }
    }
    if (!routers.size) return;
    const registrations = [];
    const mounts = [];
    const topLevelCalls = new Set();
    const callback = expression => ts.isIdentifier(expression) ? functions.get(expression.text) : (ts.isArrowFunction(expression) || ts.isFunctionExpression(expression)) ? expression : null;
    for (const statement of sf.statements) {
      this.charge();
      if (!ts.isExpressionStatement(statement) || !ts.isCallExpression(statement.expression)) continue;
      const call = statement.expression;
      if (!ts.isPropertyAccessExpression(call.expression) || !ts.isIdentifier(call.expression.expression)) continue;
      const receiver = call.expression.expression.text;
      if (!routers.has(receiver)) continue;
      topLevelCalls.add(call);
      const method = call.expression.name.text;
      if (method !== 'use' && !METHODS.has(method)) {
        this.debt('REGISTRATION_API_UNRESOLVED:' + file);
        continue;
      }
      const args = Array.from(call.arguments);
      const literal = args.length && ts.isStringLiteral(args[0]);
      const routePath = literal ? args.shift().text : method === 'use' ? '/' : null;
      if (routePath === null || routePath.length > 512 || !routePath.startsWith('/')) {
        this.debt('DYNAMIC_ROUTE_PATH:' + file);
        continue;
      }
      if (args.some(argument => ts.isSpreadElement(argument) || ts.isArrayLiteralExpression(argument))) {
        this.debt('HANDLER_ARRAY_OR_SPREAD_UNRESOLVED:' + file);
        continue;
      }
      const routerArgument = args.find(argument => ts.isIdentifier(argument) && routers.has(argument.text));
      if (method === 'use' && routerArgument) {
        if (args.length !== 1) this.debt('MOUNT_MIDDLEWARE_ORDER_UNRESOLVED:' + file);
        mounts.push({ parent: receiver, child: routerArgument.text, path: routePath, source: source(call), middlewareSources: args.filter(argument => argument !== routerArgument).map(argument => source(callback(argument) || argument)) });
      } else if (method === 'use') {
        registrations.push({ receiver, method, path: routePath, call, args });
      } else if (args.length) registrations.push({ receiver, method, path: routePath, call, args });
      else this.debt('HANDLER_MISSING:' + file);
    }
    if (registrations.length > 5000 || mounts.length > 1000) {
      this.debt('REGISTRATION_COUNT_LIMIT');
      return;
    }
    walk(sf, node => {
      if (ts.isCallExpression(node) && !topLevelCalls.has(node) && ts.isPropertyAccessExpression(node.expression)
          && ts.isIdentifier(node.expression.expression) && routers.has(node.expression.expression.text)
          && (METHODS.has(node.expression.name.text) || node.expression.name.text === 'use')) this.debt('NON_TOP_LEVEL_REGISTRATION_UNRESOLVED:' + file);
    });
    const pathsFor = (receiver, seen) => {
      this.charge();
      if (seen.has(receiver) || seen.size >= 6) {
        this.debt('MOUNT_CYCLE_OR_DEPTH_LIMIT:' + file);
        return [];
      }
      if (routers.get(receiver).isApp) return [{ prefix: '', chain: [], middlewareSources: [] }];
      const next = new Set(seen);
      next.add(receiver);
      const found = [];
      for (const mount of mounts.filter(value => value.child === receiver)) {
        for (const parent of pathsFor(mount.parent, next)) {
          if (found.length >= 64) { this.debt('MOUNT_VARIANT_LIMIT'); return found; }
          const inherited = [];
          for (const registration of registrations) {
            this.charge();
            if (registration.method === 'use' && registration.receiver === mount.parent && source(registration.call).byteStart < mount.source.byteStart)
              inherited.push(source(registration.call), ...registration.args.map(argument => source(callback(argument) || argument)));
          }
          found.push({ prefix: join(parent.prefix, mount.path), chain: parent.chain.concat(mount.source), middlewareSources: parent.middlewareSources.concat(inherited, mount.middlewareSources) });
        }
      }
      if (!found.length) this.debt('MOUNT_ROOT_UNRESOLVED:' + file);
      return found;
    };
    for (const registration of registrations.filter(value => value.method !== 'use')) {
      this.charge();
      const handler = callback(registration.args[registration.args.length - 1]);
      if (!handler || !handler.body) { this.debt('HANDLER_IMPLEMENTATION_UNRESOLVED:' + file); continue; }
      const handlerSource = source(handler);
      const handlerName = ts.isFunctionDeclaration(handler) && handler.name ? handler.name.text : 'file-scope';
      const handlerRef = 'js:' + file + '#' + handlerName + (handlerName === 'file-scope' ? '#' + handlerSource.line : '');
      const ownMiddleware = registration.args.slice(0, -1).map(argument => source(callback(argument) || argument));
      const prior = registrations.filter(value => {
        this.charge();
        return value.method === 'use' && value.receiver === registration.receiver && value.call.pos < registration.call.pos
          && (value.path === '/' || registration.path === value.path || registration.path.startsWith(value.path.replace(/\/$/, '') + '/'));
      });
      const middlewareSources = ownMiddleware.concat(prior.flatMap(value => [source(value.call)].concat(value.args.map(argument => source(callback(argument) || argument)))));
      for (const mount of pathsFor(registration.receiver, new Set())) {
        if (this.routes.length >= 5000) { this.debt('ROUTE_COUNT_LIMIT'); break; }
        const combinedMiddleware = middlewareSources.concat(mount.middlewareSources);
        if (combinedMiddleware.length > 128) this.debt('MIDDLEWARE_SOURCE_LIMIT');
        const mountedPath = join(mount.prefix, registration.path);
        if (mountedPath.length > 2048) { this.debt('MOUNTED_PATH_LIMIT'); continue; }
        const router = routers.get(registration.receiver);
        const route = { routeId: 'node-route:' + hash(file + '|' + registration.call.getStart(sf) + '|' + JSON.stringify(mount.chain)), file, method: registration.method.toUpperCase(), path: mountedPath,
          handlerRef, handlerName, handlerLine: handlerSource.line, source: source(registration.call), handlerSource, routerSource: router.source, expressImportSource: router.importSource,
          mountSources: mount.chain, middlewareSources: combinedMiddleware.slice(0, 128), resolution: 'SOURCE_BOUND_REGISTRATION_CANDIDATE_NOT_CONTROL_PROOF' };
        this.routes.push(route);
      }
      const valueRelations = collectValueRelations(ts, handler, source, () => this.charge());
      const inspect = node => {
        this.charge();
      if (node !== handler.body && (ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node))) {
          this.debt('NESTED_EXECUTION_UNRESOLVED:' + file);
          return;
        }
        if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && ts.isPropertyAccessExpression(node.expression.expression)) {
          const delegate = node.expression.expression;
          const client = ts.isIdentifier(delegate.expression) ? clients.get(delegate.expression.text) : null;
          const api = node.expression.name.text;
          if (client && OPERATIONS.has(api)) {
            if (delegate.name.text.length > 256 || delegate.expression.text.length > 256 || handlerName.length > 256 || handlerRef.length > 2048) { this.debt('OPERATION_IDENTIFIER_LIMIT'); return; }
            if (node.arguments.length !== 1 || !ts.isObjectLiteralExpression(node.arguments[0])) this.debt('OPERATION_ARGUMENT_UNRESOLVED:' + file);
            else if (this.operations.length >= 10000 || this.resources.size >= 4096) this.debt('OPERATION_OR_RESOURCE_LIMIT');
            else {
              const resourceId = 'node-prisma:' + hash(file + '|' + client.source.byteStart + '|' + delegate.name.text);
              this.resources.set(resourceId, { resourceId, clientName: delegate.expression.text, delegate: delegate.name.text, clientSource: client.source, importSource: client.importSource });
              const argument = node.arguments[0];
              const property = name => argument.properties.filter(value => ts.isPropertyAssignment(value) && (ts.isIdentifier(value.name) || ts.isStringLiteral(value.name)) && value.name.text === name);
              const where = property('where');
              const data = property('data');
              if (argument.properties.some(value => !ts.isPropertyAssignment(value)) || where.length > 1 || data.length > 1) this.debt('OPERATION_PROPERTY_OVERRIDE_UNRESOLVED:' + file);
              const operationSource = source(node);
              const operationId = 'node-prisma-op:' + hash(file + '|' + operationSource.byteStart + '|' + handlerRef);
              if (!this.operationIds.has(operationId)) {
                this.operationIds.add(operationId);
                const queryConstraints = buildQueryConstraints(ts, argument, source, () => this.charge(), this.queryBudget);
                this.operations.push({ operationId, resourceId, api, handlerRef, handlerName, handlerLine: handlerSource.line, handlerSource, source: operationSource,
                  argumentSource: source(argument), whereSource: where.length === 1 ? source(where[0].initializer) : null, dataSource: data.length === 1 ? source(data[0].initializer) : null,
                  queryConstraints, valueRelations: valueRelations(node, queryConstraints, this.valueBudget),
                  awaited: ts.isAwaitExpression(node.parent), relationship: 'WORKER_REPORTED_PRISMA_OPERATION_NOT_OBJECT_OR_POLICY_PROOF' });
              }
            }
          }
        }
        ts.forEachChild(node, inspect);
      };
      inspect(handler.body);
    }
  }

  finish() {
    return { schemaVersion: SCHEMA, adapterVersion: ADAPTER, completeness: 'PARTIAL', resources: Array.from(this.resources.values()), operations: this.operations, routes: this.routes, discoveryDebts: Array.from(this.debts).sort() };
  }
}

function join(prefix, suffix) {
  const result = (prefix.replace(/\/$/, '') + '/' + suffix.replace(/^\//, '')).replace(/\/$/, '');
  return result || '/';
}

module.exports = { AuthorizationFacts, SCHEMA, ADAPTER };
