'use strict';

const VERSION = 'prisma-query-constraints/1';
const ROLES = ['where', 'data', 'create', 'update'];
const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/;
const PATH = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*){0,7}$/;
const LITERAL = /^(?:true|false|null|(?:0|[1-9][0-9]*)(?:\.[0-9]+)?|'[^'\\\r\n]*'|"[^"\\\r\n]*")$/;

function slots(nodes) {
  const indexed = new Map(nodes.map(node => [node.nodeId, node]));
  return ROLES.map(role => {
    const result = { role, propertyRefs: [], effectivePropertyRef: null, resolution: 'NO_LITERAL_PROPERTY_NOT_RUNTIME_ABSENCE_PROOF' };
    for (const reference of nodes[0].children) {
      const node = indexed.get(reference);
      if (node.kind === 'PROPERTY' && node.key === role) {
        result.propertyRefs.push(reference);
        result.effectivePropertyRef = reference;
        result.resolution = 'SOURCE_LAST_LITERAL_PROPERTY';
      } else if (node.kind !== 'PROPERTY') {
        result.effectivePropertyRef = null;
        result.resolution = 'SOURCE_DYNAMIC_OVERRIDE_UNRESOLVED';
      }
    }
    return result;
  });
}

function buildQueryConstraints(ts, argument, source, charge, budget) {
  const result = { schemaVersion: VERSION, argumentSource: source(argument), resolution: 'WORKER_REPORTED_LITERAL_STRUCTURE_NOT_RUNTIME_QUERY_PROOF',
    rootRef: 'q0', nodes: [], slots: [], policyAndPrincipalTrust: 'UNRESOLVED', runtimeQueryEffect: 'UNRESOLVED' };
  const unresolved = reason => ({ ...result, resolution: 'UNRESOLVED', rootRef: null, nodes: [], slots: [], reasonCode: reason });
  if (result.argumentSource.byteEndExclusive - result.argumentSource.byteStart > 65536) return unresolved('QUERY_SOURCE_LIMIT');
  const visit = (syntax, depth) => {
    charge();
    if (ts.isOmittedExpression(syntax)) { const error = new Error('QUERY_OMITTED_ELEMENT'); error.queryLimit = true; throw error; }
    if (depth > 16 || result.nodes.length >= 256 || budget.remaining <= 0) {
      const error = new Error('QUERY_NODE_OR_DEPTH_LIMIT'); error.queryLimit = true; throw error;
    }
    budget.remaining--;
    const node = { nodeId: 'q' + result.nodes.length, kind: 'EXPRESSION', source: source(syntax), children: [] };
    result.nodes.push(node);
    if (ts.isObjectLiteralExpression(syntax) || ts.isArrayLiteralExpression(syntax)) {
      const members = ts.isObjectLiteralExpression(syntax) ? syntax.properties : syntax.elements;
      if (members.length > 64) { const error = new Error('QUERY_MEMBER_LIMIT'); error.queryLimit = true; throw error; }
      node.kind = ts.isObjectLiteralExpression(syntax) ? 'OBJECT' : 'ARRAY';
      for (const member of members) node.children.push(visit(member, depth + 1));
    } else if (ts.isPropertyAssignment(syntax)) {
      const name = syntax.name;
      const key = ts.isIdentifier(name) || ts.isStringLiteral(name) ? name.text : null;
      const raw = name.getText();
      if (key !== null && IDENTIFIER.test(key) && key !== '__proto__' && (raw === key || raw === "'" + key + "'" || raw === '"' + key + '"')) {
        node.kind = 'PROPERTY'; node.key = key; node.keySource = source(name);
        node.children.push(visit(syntax.initializer, depth + 1));
      } else node.kind = 'UNRESOLVED_PROPERTY';
    } else if (ts.isSpreadAssignment(syntax) || ts.isSpreadElement(syntax)) node.kind = 'SPREAD';
    else if (ts.isMethodDeclaration(syntax) || ts.isGetAccessorDeclaration(syntax) || ts.isSetAccessorDeclaration(syntax)
        || ts.isShorthandPropertyAssignment(syntax)) node.kind = 'UNRESOLVED_PROPERTY';
    else {
      const text = syntax.getText();
      if ((ts.isIdentifier(syntax) || ts.isPropertyAccessExpression(syntax)) && PATH.test(text)
          && text.split('.').every(part => IDENTIFIER.test(part.trim()))) {
        node.valueForm = 'SOURCE_PROPERTY_PATH_NOT_VALUE_OR_TRUST_PROOF'; node.path = text.split('.').map(part => part.trim());
      } else node.valueForm = LITERAL.test(text) ? 'LITERAL_SOURCE_ONLY' : 'UNRESOLVED_EXPRESSION';
    }
    return node.nodeId;
  };
  try {
    visit(argument, 0);
    result.slots = slots(result.nodes);
    return result;
  } catch (error) {
    if (!error.queryLimit) throw error;
    return unresolved(error.message);
  }
}

module.exports = { buildQueryConstraints, VERSION };
