import ast
import hashlib
from .value_origins import IDENTIFIER


SCHEMA = 'python-dependency-bindings/1'
RELATIONSHIP = 'WORKER_REPORTED_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_POLICY_OR_CONTROL_PROOF'


class GraphLimit(Exception):
    pass


def parameters(function):
    arguments = function.args.posonlyargs + function.args.args
    defaults = [None] * (len(arguments) - len(function.args.defaults)) + function.args.defaults
    return {argument.arg: (argument, default) for argument, default in zip(arguments + function.args.kwonlyargs, defaults + function.args.kw_defaults)}


class DependencyBindings:
    def __init__(self, handler, imports, functions, source, charge):
        self.handler = handler
        self.imports = imports
        self.functions = functions
        self.source = source
        self.charge = charge
        self.reasons = set()
        self.nodes = {}
        self.roots = []
        self.active = set()
        self.exit_count = 0

    def imported(self, node, names):
        return isinstance(node, ast.Name) and self.imports.get(node.id, (None,))[0] in names

    def factory(self, node):
        return isinstance(node, ast.Call) and self.imported(node.func, {'fastapi.Depends', 'fastapi.Security'})

    def specification(self, parameter, default):
        annotation = parameter.annotation
        base = annotation
        annotation_import = None
        annotated = []
        if isinstance(annotation, ast.Subscript) and self.imported(annotation.value, {'typing.Annotated', 'typing_extensions.Annotated'}):
            annotation_import = self.imports[annotation.value.id][1]
            values = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else []
            if len(values) >= 2:
                base = values[0]
                annotated = [value for value in values[1:] if self.factory(value)]
        default_dependency = default if self.factory(default) else None
        candidates = ([default_dependency] if default_dependency else []) + annotated
        return {'type': base, 'annotation': annotation, 'annotationImport': annotation_import,
                'dependency': candidates[0] if candidates else None,
                'declarationKind': 'DEFAULT' if default_dependency else 'ANNOTATED',
                'conflict': len(candidates) > 1}

    def details(self, parameter, default):
        specification = self.specification(parameter, default)
        call = specification['dependency']
        if call is None:
            return specification, None, None, []
        keywords = {}
        reason = 'CONFLICTING_DEPENDENCY_DECLARATIONS' if specification['conflict'] else None
        for keyword in call.keywords:
            self.charge()
            if keyword.arg is None or keyword.arg in keywords:
                reason = 'DEPENDENCY_OPTIONS_UNRESOLVED'
            keywords[keyword.arg] = keyword.value
        provider = call.args[0] if len(call.args) == 1 else keywords.get('dependency') if not call.args else None
        if len(call.args) > 1 or call.args and 'dependency' in keywords:
            reason = 'DEPENDENCY_OPTIONS_UNRESOLVED'
        api = self.imports[call.func.id][0].split('.')[-1]
        permitted = {'dependency', 'use_cache', 'scopes' if api == 'Security' else 'scope'}
        if any(name not in permitted for name in keywords):
            reason = 'DEPENDENCY_OPTIONS_UNRESOLVED'
        options = [{'name': name, 'source': self.source(value)} for name, value in keywords.items() if name in permitted and name != 'dependency']
        if len(options) > 8:
            reason = 'DEPENDENCY_OPTIONS_UNRESOLVED'
            options = []
        function = self.functions.get(provider.id) if isinstance(provider, ast.Name) and reason is None else None
        if function is None and reason is None:
            reason = 'IMPLICIT_PROVIDER_UNRESOLVED' if provider is None else 'EXTERNAL_OR_DYNAMIC_PROVIDER_UNRESOLVED'
        return specification, provider, function, options, reason

    def route_sources(self, parameter, default):
        details = self.details(parameter, default)
        specification = details[0]
        call = specification['dependency']
        if call is None:
            return []
        result = [self.source(call), self.imports[call.func.id][1]]
        if specification['annotationImport']:
            result.append(specification['annotationImport'])
        if details[2] is not None:
            result.append(self.source(details[2]))
        return result

    def flow(self, function):
        result = {'resolution': 'SOURCE_BOUND_RETURN_RAISE_CANDIDATES', 'reasonCode': None, 'exits': []}
        if function.decorator_list:
            result.update(resolution='UNRESOLVED', reasonCode='PROVIDER_DECORATOR_EFFECT_UNRESOLVED')
            return result

        def statements(body, guards):
            if len(guards) > 8:
                raise GraphLimit()
            for statement in body:
                self.charge()
                if isinstance(statement, (ast.Return, ast.Raise)):
                    if len(result['exits']) >= 32 or self.exit_count >= 128:
                        raise GraphLimit()
                    value = statement.value if isinstance(statement, ast.Return) else statement.exc
                    result['exits'].append({'kind': 'RETURN' if isinstance(statement, ast.Return) else 'RAISE',
                                            'source': self.source(statement), 'valueSource': self.source(value) if value is not None else None,
                                            'guards': list(guards)})
                    self.exit_count += 1
                elif isinstance(statement, ast.If):
                    guard = {'source': self.source(statement), 'testSource': self.source(statement.test)}
                    statements(statement.body, guards + [dict(guard, branch='BODY')])
                    statements(statement.orelse, guards + [dict(guard, branch='ELSE')])
                elif not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Pass)):
                    raise ValueError()
                for node in ast.walk(statement.value if isinstance(statement, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)) and statement.value is not None else ast.Pass()):
                    self.charge()
                    if isinstance(node, (ast.Yield, ast.YieldFrom, ast.Lambda)):
                        raise ValueError()

        try:
            statements(function.body, [])
        except GraphLimit:
            result.update(resolution='UNRESOLVED', reasonCode='PROVIDER_FLOW_LIMIT', exits=[])
        except ValueError:
            result.update(resolution='UNRESOLVED', reasonCode='PROVIDER_CONTROL_SHAPE_UNRESOLVED', exits=[])
        return result

    def provider_imports(self, provider, function):
        found = {}
        for node in ast.walk(function) if function is not None else [provider]:
            self.charge()
            if isinstance(node, ast.Name) and node.id in self.imports:
                imported = self.imports[node.id][1]
                found[(imported['byteStart'], imported['byteEndExclusive'])] = imported
        if len(found) > 32:
            raise GraphLimit()
        return list(found.values())

    def visit(self, owner, parameter, default, depth):
        self.charge()
        details = self.details(parameter, default)
        specification = details[0]
        call = specification['dependency']
        if call is None:
            return None
        parameter_source = self.source(parameter)
        ref = 'python-dependency:' + hashlib.sha256(('%s#%s:%s' % (parameter_source['file'], parameter_source['byteStart'], parameter_source['byteEndExclusive'])).encode()).hexdigest()
        if ref in self.active:
            self.reasons.add('DEPENDENCY_CYCLE_UNRESOLVED')
            return None
        if ref in self.nodes:
            return ref
        if len(self.nodes) >= 64:
            raise GraphLimit()
        provider, function, options, reason = details[1:]
        if not IDENTIFIER.fullmatch(parameter.arg) or function is not None and not IDENTIFIER.fullmatch(function.name):
            raise GraphLimit('DEPENDENCY_GRAPH_IDENTIFIER_UNRESOLVED')
        if depth >= 8:
            reason = 'DEPENDENCY_DEPTH_LIMIT'
        node = {'bindingRef': ref, 'parameterName': parameter.arg, 'parameterSource': parameter_source,
                'ownerSource': self.source(owner), 'declarationKind': specification['declarationKind'],
                'annotationSource': self.source(specification['annotation']) if specification['annotation'] is not None else None,
                'annotationImportSource': specification['annotationImport'],
                'typeSource': self.source(specification['type']) if specification['type'] is not None else None,
                'dependencySource': self.source(call), 'dependencyImportSource': self.imports[call.func.id][1],
                'api': self.imports[call.func.id][0].split('.')[-1],
                'providerExpressionSource': self.source(provider) if provider is not None else None,
                'providerName': function.name if function is not None else None,
                'providerSource': self.source(function) if function is not None else None,
                'providerImportSources': self.provider_imports(provider, function),
                'options': options, 'dependencyRefs': [],
                'providerFlow': self.flow(function) if function is not None else {'resolution': 'UNRESOLVED', 'reasonCode': 'PROVIDER_SOURCE_UNRESOLVED', 'exits': []},
                'resolution': 'LOCAL_PROVIDER_CANDIDATE' if reason is None else 'UNRESOLVED', 'reasonCode': reason}
        self.nodes[ref] = node
        if reason:
            self.reasons.add(reason)
        if node['providerFlow']['reasonCode']:
            self.reasons.add(node['providerFlow']['reasonCode'])
        if function is not None and depth < 8:
            self.active.add(ref)
            for child, child_default in parameters(function).values():
                child_ref = self.visit(function, child, child_default, depth + 1)
                if child_ref is not None:
                    node['dependencyRefs'].append(child_ref)
            self.active.remove(ref)
        return ref

    def build(self):
        try:
            for parameter, default in parameters(self.handler).values():
                ref = self.visit(self.handler, parameter, default, 0)
                if ref is not None:
                    self.roots.append({'parameterName': parameter.arg, 'parameterSource': self.source(parameter), 'bindingRef': ref})
            return {'schemaVersion': SCHEMA, 'resolution': 'PARTIAL' if self.reasons else 'SOURCE_BOUND_DEPENDENCY_CANDIDATES',
                    'reasonCodes': sorted(self.reasons), 'roots': self.roots, 'bindings': list(self.nodes.values()), 'relationship': RELATIONSHIP}
        except GraphLimit as limit:
            return {'schemaVersion': SCHEMA, 'resolution': 'UNRESOLVED', 'reasonCodes': [limit.args[0] if limit.args else 'DEPENDENCY_GRAPH_LIMIT'],
                    'roots': [], 'bindings': [], 'relationship': RELATIONSHIP}


def graph_sources(value):
    if isinstance(value, dict):
        if 'sourceSha256' in value:
            return [value]
        return [source for item in value.values() for source in graph_sources(item)]
    if isinstance(value, list):
        return [source for item in value for source in graph_sources(item)]
    return []
