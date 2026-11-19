'use strict';

const VERSION = 'audit-value-relations/1';
const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/;

function collectValueRelations(ts, handler, source, charge) {
  const nodes = [];
  const scopes = new WeakMap();
  const declarations = new WeakMap();
  const reads = new Map();
  let state = new Map();
  let edges = 0;
  let bindings = 0;
  let traversalDepth = 0;
  let failure = null;
  const stop = reason => { const error = new Error(reason); error.valueRelationLimit = true; throw error; };
  const bounded = action => (...arguments_) => {
    charge();
    if (++traversalDepth > 64) stop('VALUE_TRAVERSAL_DEPTH_LIMIT');
    try { return action(...arguments_); } finally { traversalDepth--; }
  };
  const add = (kind, syntax, binding, inputs, path, resolution) => {
    charge();
    edges += inputs.length;
    if (nodes.length >= 256 || edges > 512) stop('VALUE_RELATION_METHOD_LIMIT');
    const row = { nodeId: 'v' + nodes.length, kind, source: source(syntax), symbolRef: binding ? binding.id : null,
      name: binding ? binding.name : null, declarationSource: binding ? source(binding.syntax) : null,
      inputRefs: inputs, path, resolution };
    nodes.push(row);
    return row.nodeId;
  };
  const bind = (name, scope) => {
    if (++bindings > 256) stop('VALUE_BINDING_COUNT_LIMIT');
    if (!ts.isIdentifier(name) || !IDENTIFIER.test(name.text)) stop('VALUE_BINDING_PATTERN_UNSUPPORTED');
    if (scope.names.has(name.text)) stop('VALUE_DUPLICATE_BINDING_UNRESOLVED');
    const binding = {id: 's' + source(name).byteStart, name: name.text, syntax: name};
    scope.names.set(name.text, binding); state.set(binding.id, []);
    return binding;
  };
  const root = {parent: null, names: new Map()};
  const index = bounded((syntax, scope) => {
    if (syntax !== handler && (ts.isFunctionLike(syntax) || ts.isClassDeclaration(syntax) || ts.isClassExpression(syntax))) stop('VALUE_NESTED_EXECUTION_UNSUPPORTED');
    if (ts.isForStatement(syntax) || ts.isForInStatement(syntax) || ts.isForOfStatement(syntax) || ts.isWhileStatement(syntax)
        || ts.isDoStatement(syntax) || ts.isTryStatement(syntax) || ts.isSwitchStatement(syntax) || ts.isWithStatement(syntax)
        || ts.isYieldExpression(syntax)) stop('VALUE_CONTROL_OR_DYNAMIC_SCOPE_UNSUPPORTED');
    if (ts.isCallExpression(syntax) && ts.isIdentifier(syntax.expression) && syntax.expression.text === 'eval') stop('VALUE_DYNAMIC_EVAL_UNSUPPORTED');
    if (ts.isBinaryExpression(syntax) && [ts.SyntaxKind.AmpersandAmpersandEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken].includes(syntax.operatorToken.kind)) stop('VALUE_LOGICAL_ASSIGNMENT_UNSUPPORTED');
    if (ts.isBlock(syntax)) { scope = {parent: scope, names: new Map()}; scopes.set(syntax, scope); }
    if (ts.isVariableDeclaration(syntax)) {
      if (!(syntax.parent.flags & ts.NodeFlags.BlockScoped)) stop('VALUE_VAR_HOISTING_UNSUPPORTED');
      declarations.set(syntax, bind(syntax.name, scope));
    }
    ts.forEachChild(syntax, child => index(child, scope));
  });
  const lookup = (scope, name) => {
    for (let current = scope; current; current = current.parent) if (current.names.has(name)) return current.names.get(name);
    return null;
  };
  const copy = values => new Map(Array.from(values, ([key, refs]) => [key, refs.slice()]));
  const merge = (first, second) => {
    const result = new Map();
    for (const key of new Set([...first.keys(), ...second.keys()])) {
      const left = first.get(key) || []; const right = second.get(key) || [];
      result.set(key, left.length && right.length ? Array.from(new Set([...left, ...right])) : []);
    }
    return result;
  };
  const expression = bounded((syntax, scope) => {
    if (ts.isIdentifier(syntax) || ts.isPropertyAccessExpression(syntax)) {
      let base = syntax; const path = [];
      while (ts.isPropertyAccessExpression(base) && !base.questionDotToken) { path.unshift(base.name.text); base = base.expression; }
      if (ts.isIdentifier(base) && IDENTIFIER.test(base.text) && path.length <= 7 && path.every(part => IDENTIFIER.test(part))) {
        path.unshift(base.text);
        const binding = lookup(scope, base.text); const inputs = binding ? (state.get(binding.id) || []).slice() : [];
        const reference = add('READ', syntax, binding, inputs, path, inputs.length === 1 ? 'WORKER_REPORTED_SINGLE_DEFINITION'
          : inputs.length > 1 ? 'WORKER_REPORTED_CANDIDATE_DEFINITIONS' : 'UNRESOLVED_BINDING_OR_INITIALIZATION');
        reads.set(source(syntax).byteStart + ':' + source(syntax).byteEndExclusive, reference);
        return reference;
      }
    }
    if (ts.isBinaryExpression(syntax) && syntax.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && syntax.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      if (!ts.isIdentifier(syntax.left) && !ts.isPropertyAccessExpression(syntax.left) && !ts.isElementAccessExpression(syntax.left)) stop('VALUE_DESTRUCTURING_WRITE_UNSUPPORTED');
      if (!ts.isIdentifier(syntax.left)) expression(syntax.left, scope);
      const input = expression(syntax.right, scope);
      if (ts.isIdentifier(syntax.left)) {
        const binding = lookup(scope, syntax.left.text);
        if (binding) {
          const simple = syntax.operatorToken.kind === ts.SyntaxKind.EqualsToken;
          const reference = add('ASSIGNMENT', syntax, binding, simple ? [input] : [], [], simple ? 'WORKER_REPORTED_ASSIGNMENT' : 'UNRESOLVED_COMPOUND_WRITE');
          state.set(binding.id, [reference]); return reference;
        }
      }
      return add('EXPRESSION', syntax, null, [], [], 'UNRESOLVED_EXPRESSION_EFFECT');
    }
    if ((ts.isPrefixUnaryExpression(syntax) || ts.isPostfixUnaryExpression(syntax)) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(syntax.operator)) {
      if (ts.isIdentifier(syntax.operand)) {
        const binding = lookup(scope, syntax.operand.text);
        if (binding) {
          const reference = add('ASSIGNMENT', syntax, binding, [], [], 'UNRESOLVED_COMPOUND_WRITE');
          state.set(binding.id, [reference]); return reference;
        }
      }
    }
    if (ts.isConditionalExpression(syntax)) {
      expression(syntax.condition, scope); const before = copy(state);
      expression(syntax.whenTrue, scope); const first = copy(state); state = before;
      expression(syntax.whenFalse, scope); state = merge(first, state);
    } else if (ts.isBinaryExpression(syntax) && [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(syntax.operatorToken.kind)) {
      expression(syntax.left, scope); const before = copy(state); expression(syntax.right, scope); state = merge(before, state);
    } else if (ts.isPropertyAssignment(syntax)) {
      if (ts.isComputedPropertyName(syntax.name)) expression(syntax.name.expression, scope);
      return expression(syntax.initializer, scope);
    } else if (ts.isShorthandPropertyAssignment(syntax)) return expression(syntax.name, scope);
    else ts.forEachChild(syntax, child => { expression(child, scope); });
    return add('EXPRESSION', syntax, null, [], [], 'SOURCE_EXPRESSION_NOT_RUNTIME_VALUE');
  });
  const statement = bounded((syntax, scope) => {
    if (ts.isBlock(syntax)) {
      const childScope = scopes.get(syntax);
      for (const child of syntax.statements) statement(child, childScope);
    } else if (ts.isVariableStatement(syntax)) {
      for (const declaration of syntax.declarationList.declarations) {
        const binding = declarations.get(declaration);
        const input = declaration.initializer ? expression(declaration.initializer, scope) : null;
        const reference = add('DECLARATION', declaration, binding, input === null ? [] : [input], [], input === null ? 'SOURCE_UNINITIALIZED_DECLARATION' : 'WORKER_REPORTED_INITIALIZER');
        state.set(binding.id, [reference]);
      }
    } else if (ts.isIfStatement(syntax)) {
      expression(syntax.expression, scope); const before = copy(state);
      statement(syntax.thenStatement, scope); const first = copy(state); state = before;
      if (syntax.elseStatement) statement(syntax.elseStatement, scope);
      state = merge(first, state);
    } else if (ts.isExpressionStatement(syntax)) expression(syntax.expression, scope);
    else if (ts.isReturnStatement(syntax) || ts.isThrowStatement(syntax)) { if (syntax.expression) expression(syntax.expression, scope); }
    else if (!ts.isEmptyStatement(syntax)) stop('VALUE_STATEMENT_UNSUPPORTED');
  });
  try {
    for (const parameter of handler.parameters) {
      if (parameter.initializer || parameter.dotDotDotToken) stop('VALUE_PARAMETER_EFFECT_UNSUPPORTED');
      const binding = bind(parameter.name, root);
      state.set(binding.id, [add('PARAMETER', parameter, binding, [], [], 'SOURCE_PARAMETER_BINDING_ONLY')]);
    }
    index(handler.body, root);
    if (!ts.isBlock(handler.body)) stop('VALUE_EXPRESSION_HANDLER_UNSUPPORTED');
    statement(handler.body, root);
  } catch (error) {
    if (!error.valueRelationLimit) throw error;
    failure = error.message;
  }
  return (operation, query, budget) => {
    const result = {schemaVersion: VERSION, handlerSource: source(handler), operationSource: source(operation), argumentSource: query.argumentSource,
      resolution: 'WORKER_REPORTED_LEXICAL_CANDIDATES_NOT_RUNTIME_PROOF', nodes: [], queryBindings: [],
      reasonCode: null, policyAndPrincipalTrust: 'UNRESOLVED', heapAndRuntimeValues: 'UNRESOLVED', controlAndReachability: 'UNRESOLVED'};
    const reason = failure || (query.resolution === 'UNRESOLVED' ? 'VALUE_QUERY_STRUCTURE_UNRESOLVED' : null)
      || (nodes.length > budget.remaining ? 'VALUE_RELATION_CUMULATIVE_LIMIT' : null);
    if (reason) return {...result, resolution: 'UNRESOLVED', reasonCode: reason};
    budget.remaining -= nodes.length;
    result.nodes = nodes;
    result.queryBindings = query.nodes.filter(node => node.valueForm === 'SOURCE_PROPERTY_PATH_NOT_VALUE_OR_TRUST_PROOF').map(node => {
      const readRef = reads.get(node.source.byteStart + ':' + node.source.byteEndExclusive) || null;
      return {queryNodeRef: node.nodeId, readRef, resolution: readRef ? 'SOURCE_QUERY_READ_CANDIDATE' : 'UNRESOLVED_QUERY_READ'};
    });
    return result;
  };
}

module.exports = {collectValueRelations, VERSION};
