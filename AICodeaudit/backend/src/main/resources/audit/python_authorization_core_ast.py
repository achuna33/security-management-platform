import ast
import hashlib
import json
import sys


VERSION = 'authorization-verified-semantics/2'


class Unsupported(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Unsupported(reason)


def path(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return path(node.value) + '.' + node.attr
    raise Unsupported('CORE_STATIC_NAME_PATH_REQUIRED')


class CoreVerifier:
    def __init__(self, packet):
        self.packet = packet
        self.rule = packet['rule']
        self.subject = self.rule['subject']
        self.session = self.rule['session']
        self.object = self.rule['object']
        self.route_rule = self.rule['route']
        self.source = packet['source']
        self.encoded = self.source.encode('utf-8')
        require(hashlib.sha256(self.encoded).hexdigest() == packet['sourceSha256'], 'CORE_SOURCE_SHA_MISMATCH')
        require(self.rule['entryKey'] == packet['entryKey'] and self.rule['artifactSha256'] == packet['artifactSha256'],
                'CORE_EXTERNAL_TRUST_ENTRY_OR_ARTIFACT_MISMATCH')
        require(self.rule['policyContract'] == 'OWNER_TENANT_ALLOW_CONJUNCTION', 'CORE_COMPLETE_POLICY_CONJUNCTION_REQUIRED')
        require(self.subject['contract'] == 'FASTAPI_AUTHENTICATED_DEPENDENCY'
                and self.subject['trustOrigin'] == 'APPROVED_EXTERNAL_IDENTITY_CONTRACT'
                and self.subject['credentialValidation'] == 'EXTERNALLY_ATTESTED', 'CORE_APPROVED_EXTERNAL_IDENTITY_PREMISE_REQUIRED')
        require(self.session['contract'] == 'SQLALCHEMY_SESSION_DEPENDENCY', 'CORE_EXPLICIT_SESSION_CONTRACT_REQUIRED')
        require(self.rule['operation']['contract'] == 'SQLALCHEMY_CORE_QUERY', 'CORE_OPERATION_CONTRACT_REQUIRED')
        require(self.rule['operation']['action'] == packet['action'], 'CORE_ACTION_POLICY_MISMATCH')
        self.verify_provider(self.subject, packet['providerSource'])
        self.verify_provider(self.session, packet['sessionProviderSource'])
        self.tree = ast.parse(self.source)
        require(len(list(ast.walk(self.tree))) <= 12000, 'CORE_AST_NODE_BUDGET')
        self.offsets = [0]
        for line in self.encoded.splitlines(keepends=True):
            self.offsets.append(self.offsets[-1] + len(line))
        self.imports = {}
        self.definitions = {}
        self.sources = []
        self.constraints = []
        self.batch_key = False
        self.helper = None
        self.env = {}
        self.query_aliases = {}
        self.parents = {child: parent for parent in ast.walk(self.tree) for child in ast.iter_child_nodes(parent)}
        for statement in self.tree.body:
            if isinstance(statement, ast.ImportFrom):
                require(not statement.level and statement.module, 'CORE_RELATIVE_IMPORT_UNSUPPORTED')
                for alias in statement.names:
                    self.register(alias.asname or alias.name, statement.module + '.' + alias.name)
            elif isinstance(statement, ast.Import):
                for alias in statement.names:
                    self.register(alias.asname or alias.name.split('.')[0], alias.name if alias.asname else alias.name.split('.')[0])
        require(not set(self.imports).intersection({'int', 'str', 'bool', 'float'}), 'CORE_BUILTIN_ANNOTATION_SHADOWED')
        for statement in self.tree.body:
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
                name = statement.targets[0].id
                require(name not in self.definitions and name not in self.imports, 'CORE_MODULE_BINDING_REDEFINED')
                self.definitions[name] = statement
            elif isinstance(statement, ast.FunctionDef):
                if statement.name != packet['function']:
                    args = statement.args
                    require(self.helper is None and not statement.decorator_list and not statement.returns
                            and not getattr(statement, 'type_params', []) and len(args.args) == 1 and not args.args[0].annotation
                            and not (args.posonlyargs or args.defaults or args.kwonlyargs or args.vararg or args.kwarg)
                            and len(statement.body) == 1 and isinstance(statement.body[0], ast.Return),
                            'CORE_OTHER_FUNCTION_SETUP_EFFECT_UNRESOLVED')
                    self.helper = statement
            elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                pass
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                pass
            else:
                raise Unsupported('CORE_MODULE_SETUP_OR_OVERRIDE_UNSUPPORTED:' + type(statement).__name__)
        handlers = [node for node in self.tree.body if isinstance(node, ast.FunctionDef) and node.name == packet['function']]
        require(len(handlers) == 1, 'CORE_UNIQUE_SYNCHRONOUS_HANDLER_REQUIRED')
        self.handler = handlers[0]
        if self.helper:
            require(not any(isinstance(node, ast.Name) and node.id == self.helper.name and isinstance(node.ctx, (ast.Store, ast.Del))
                            for node in ast.walk(self.handler)), 'CORE_LOCAL_HELPER_SHADOWED')
            require(self.helper.name not in self.imports and self.helper.name not in self.definitions
                    and self.helper.name not in ('int', 'list', 'str', 'bool', 'float')
                    and self.helper.args.args[0].arg not in self.definitions
                    and self.helper.args.args[0].arg not in self.imports, 'CORE_HELPER_BINDING_SHADOWED')
        require(self.handler.name not in self.imports and self.handler.name not in self.definitions, 'CORE_HANDLER_BINDING_SHADOWED')
        self.match(self.handler, packet['handlerRange'], decorated=True)
        self.verify_module()
        self.verify_route()
        self.verify_parameters()
        execution = self.select(packet['executionRange'], ast.Call)
        require(isinstance(execution.func, ast.Attribute) and isinstance(execution.func.value, ast.Name)
                and execution.func.value.id == self.session['parameter'] and execution.func.attr in ('execute', 'scalar', 'scalars')
                and len(execution.args) == 1 and not execution.keywords, 'CORE_EXACT_TYPED_SESSION_EXECUTION_REQUIRED')
        self.execution = execution
        self.query = self.select(packet['operationRange'], ast.Call)
        self.sources.extend([self.evidence(self.handler, 'handler', True), self.evidence(execution, 'execution'),
                             self.evidence(self.query, 'query')])

    def register(self, name, canonical):
        require(name != '*' and name not in self.imports, 'CORE_AMBIGUOUS_IMPORT')
        self.imports[name] = canonical

    def canonical(self, node):
        name = path(node)
        first, separator, tail = name.partition('.')
        require(first in self.imports, 'CORE_CALLABLE_NOT_EXPLICITLY_IMPORTED:' + first)
        return self.imports[first] + (separator + tail if separator else '')

    def verify_provider(self, rule, source):
        require(hashlib.sha256(source.encode('utf-8')).hexdigest() == rule['providerSha256'], 'CORE_PROVIDER_SOURCE_SHA_MISMATCH')
        module, separator, name = rule['dependency'].rpartition('.')
        require(separator and module.replace('.', '/') + '.py' == rule['providerFile'], 'CORE_PROVIDER_MODULE_PATH_MISMATCH')
        functions = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == name]
        require(len(functions) == 1, 'CORE_PROVIDER_DEFINITION_UNAVAILABLE')

    def bounds(self, node, decorated=False):
        start = self.offsets[node.lineno - 1] + node.col_offset
        if decorated and node.decorator_list:
            start = self.offsets[node.decorator_list[0].lineno - 1] + node.decorator_list[0].col_offset - 1
        return start, self.offsets[node.end_lineno - 1] + node.end_col_offset

    def evidence(self, node, role, decorated=False):
        start, end = self.bounds(node, decorated)
        return dict(file=self.packet['file'], sourceSha256=self.packet['sourceSha256'], byteStart=start,
                    byteEndExclusive=end, startLine=self.encoded[:start].count(b'\n') + 1, endLine=node.end_lineno, role=role)

    def match(self, node, source, decorated=False):
        require(isinstance(source, dict) and source.get('file') == self.packet['file']
                and source.get('sourceSha256') == self.packet['sourceSha256']
                and self.bounds(node, decorated) == (source.get('byteStart'), source.get('byteEndExclusive')),
                'CORE_EXACT_SOURCE_RANGE_AND_HASH_MISMATCH')

    def select(self, source, kind):
        require(isinstance(source, dict), 'CORE_EXACT_SOURCE_RANGE_UNAVAILABLE')
        candidates = [node for node in ast.walk(self.handler) if isinstance(node, kind)
                      and self.bounds(node) == (source.get('byteStart'), source.get('byteEndExclusive'))]
        require(len(candidates) == 1, 'CORE_UNIQUE_EXACT_OPERATION_SOURCE_REQUIRED')
        self.match(candidates[0], source)
        return candidates[0]

    def literal(self, node):
        require(isinstance(node, ast.Constant) and type(node.value) in (str, int, bool, type(None)), 'CORE_LITERAL_SETUP_VALUE_REQUIRED')
        return node.value

    def verify_module(self):
        require(self.object['table'] in self.definitions and self.route_rule['app'] in self.definitions, 'CORE_TABLE_OR_APP_DECLARATION_MISSING')
        self.columns = {}
        for name, assignment in self.definitions.items():
            call = assignment.value
            require(isinstance(call, ast.Call), 'CORE_MODULE_SETUP_CONSTRUCTOR_REQUIRED')
            constructor = self.canonical(call.func)
            if name == self.route_rule['app']:
                require(constructor == 'fastapi.FastAPI' and not call.args and not call.keywords, 'CORE_LITERAL_FASTAPI_APPLICATION_REQUIRED')
            elif name == self.object['table']:
                require(constructor == 'sqlalchemy.Table' and len(call.args) >= 3 and not call.keywords, 'CORE_SINGLE_STANDARD_TABLE_REQUIRED')
                require(isinstance(self.literal(call.args[0]), str), 'CORE_LITERAL_TABLE_NAME_REQUIRED')
                self.table_name = call.args[0].value
                metadata = call.args[1]
                if isinstance(metadata, ast.Name):
                    require(metadata.id in self.definitions and self.definitions[metadata.id].lineno < assignment.lineno,
                            'CORE_METADATA_DECLARATION_UNAVAILABLE_OR_AFTER_USE')
                    metadata = self.definitions[metadata.id].value
                require(isinstance(metadata, ast.Call) and self.canonical(metadata.func) == 'sqlalchemy.MetaData'
                        and not metadata.args and not metadata.keywords, 'CORE_STANDARD_METADATA_REQUIRED')
                for column in call.args[2:]:
                    require(isinstance(column, ast.Call) and self.canonical(column.func) == 'sqlalchemy.Column'
                            and len(column.args) == 2, 'CORE_STANDARD_TYPED_COLUMN_REQUIRED')
                    column_name = self.literal(column.args[0])
                    require(isinstance(column_name, str) and column_name not in self.columns, 'CORE_UNIQUE_LITERAL_COLUMN_NAME_REQUIRED')
                    datatype = column.args[1]
                    if isinstance(datatype, ast.Call):
                        require(not datatype.keywords and all(type(self.literal(item)) is int for item in datatype.args), 'CORE_COLUMN_TYPE_ARGUMENT_UNSUPPORTED')
                        datatype = datatype.func
                    type_name = self.canonical(datatype)
                    require(type_name in ('sqlalchemy.Integer', 'sqlalchemy.BigInteger', 'sqlalchemy.String'), 'CORE_SCALAR_COLUMN_TYPE_UNSUPPORTED')
                    options = {}
                    for keyword in column.keywords:
                        require(keyword.arg in ('primary_key', 'nullable') and keyword.arg not in options
                                and type(self.literal(keyword.value)) is bool, 'CORE_COLUMN_DEFAULT_OR_HOOK_UNSUPPORTED')
                        options[keyword.arg] = keyword.value.value
                    self.columns[column_name] = dict(type=type_name, primary=options.get('primary_key', False))
                require(self.object['idField'] in self.columns and self.columns[self.object['idField']]['primary'], 'CORE_PRIMARY_OBJECT_ID_COLUMN_REQUIRED')
                require(sum(item['primary'] for item in self.columns.values()) == 1, 'CORE_COMPOSITE_PRIMARY_KEY_UNSUPPORTED')
            elif constructor == 'sqlalchemy.MetaData':
                require(not call.args and not call.keywords, 'CORE_METADATA_SETUP_UNSUPPORTED')
            elif constructor == 'sqlalchemy.create_engine':
                require(len(call.args) == 1 and isinstance(self.literal(call.args[0]), str) and not call.keywords, 'CORE_ENGINE_SETUP_UNSUPPORTED')
            else:
                raise Unsupported('CORE_MODULE_SETUP_CONSTRUCTOR_UNSUPPORTED:' + constructor)
        resource = self.packet['pythonResource']
        require(isinstance(resource, dict) and resource.get('bindingName') == self.object['table']
                and resource.get('tableName') == self.table_name, 'CORE_WORKER_RESOURCE_BINDING_MISMATCH')
        self.match(self.definitions[self.object['table']], resource.get('declarationSource'))
        self.sources.append(self.evidence(self.definitions[self.object['table']], 'table'))

    def verify_route(self):
        require(len(self.handler.decorator_list) == 1, 'CORE_SINGLE_LITERAL_FASTAPI_ROUTE_REQUIRED')
        decorator = self.handler.decorator_list[0]
        require(isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                and isinstance(decorator.func.value, ast.Name) and decorator.func.value.id == self.route_rule['app']
                and decorator.func.attr.upper() == self.route_rule['method'] and len(decorator.args) == 1 and not decorator.keywords,
                'CORE_LITERAL_ROUTE_METHOD_AND_APPLICATION_REQUIRED')
        require(self.literal(decorator.args[0]) == self.route_rule['path'], 'CORE_LITERAL_ROUTE_PATH_MISMATCH')
        route = self.packet['pythonRoute']
        require(isinstance(route, dict) and route.get('handlerName') == self.handler.name
                and route.get('file') == self.packet['file'] and route.get('method') == self.route_rule['method']
                and route.get('path') == self.route_rule['path'] and not route.get('mountSources'), 'CORE_FROZEN_ROUTE_IDENTITY_MISMATCH')
        self.match(decorator, route.get('source'))
        self.match(self.handler, route.get('handlerSource'), True)
        self.match(self.definitions[self.route_rule['app']], route.get('routerSource'))
        self.sources.append(self.evidence(decorator, 'route'))

    def verify_parameters(self):
        args = self.handler.args
        require(not args.vararg and not args.kwarg and not args.posonlyargs, 'CORE_PARAMETER_BINDING_UNSUPPORTED')
        parameters = args.args + args.kwonlyargs
        names = [parameter.arg for parameter in parameters]
        require(len(set(names)) == len(names) and not set(names).intersection(self.imports)
                and not set(names).intersection(self.definitions), 'CORE_PARAMETER_SHADOWS_IMPORT_OR_TABLE')
        defaults = dict(zip([parameter.arg for parameter in args.args[-len(args.defaults):]], args.defaults)) if args.defaults else {}
        defaults.update({parameter.arg: value for parameter, value in zip(args.kwonlyargs, args.kw_defaults) if value is not None})
        for dependency in (self.subject, self.session):
            name = dependency['parameter']
            require(name in names, 'CORE_DEPENDENCY_PARAMETER_MISSING')
            default = defaults.get(name)
            require(isinstance(default, ast.Call) and self.canonical(default.func) == 'fastapi.Depends'
                    and len(default.args) == 1 and not default.keywords
                    and self.canonical(default.args[0]) == dependency['dependency'], 'CORE_DEPENDENCY_DOES_NOT_MATCH_APPROVED_PROVIDER')
            self.sources.append(self.evidence(default, 'dependency-source'))
        session_parameter = next(parameter for parameter in parameters if parameter.arg == self.session['parameter'])
        require(session_parameter.annotation is not None and self.canonical(session_parameter.annotation) == 'sqlalchemy.orm.Session', 'CORE_EXPLICIT_SESSION_PARAMETER_TYPE_REQUIRED')
        require(self.subject['parameter'] != self.session['parameter'], 'CORE_SUBJECT_SESSION_BINDINGS_MUST_DIFFER')
        require(self.object['idParameter'] in names, 'CORE_OBJECT_ID_PARAMETER_MISSING')
        self.batch_parameter = False
        for parameter in parameters:
            if parameter.arg == self.object['idParameter'] and isinstance(parameter.annotation, ast.Subscript):
                annotation = parameter.annotation
                require(isinstance(annotation.value, ast.Name) and annotation.value.id == 'list'
                        and isinstance(annotation.slice, ast.Name) and annotation.slice.id == 'int'
                        and not {'list', 'int'}.intersection(set(self.definitions) | set(self.imports)),
                        'CORE_INTEGER_LIST_PARAMETER_REQUIRED')
                self.batch_parameter = True
            elif parameter.annotation is not None:
                require(isinstance(parameter.annotation, ast.Name), 'CORE_DYNAMIC_ANNOTATION_UNSUPPORTED')
                require(parameter.annotation.id in ('int', 'str', 'bool') or self.canonical(parameter.annotation) == 'sqlalchemy.orm.Session',
                        'CORE_ANNOTATION_RUNTIME_BINDING_UNRESOLVED')
            default = defaults.get(parameter.arg)
            if parameter.arg not in (self.subject['parameter'], self.session['parameter']) and default is not None:
                self.literal(default)
            self.env[parameter.arg] = ('input', parameter.arg)
        self.identity = self.env[self.subject['parameter']]
        require(self.object['idParameter'] not in (self.subject['parameter'], self.session['parameter']), 'CORE_OBJECT_ID_ROLE_COLLISION')
        identifier = next(parameter for parameter in parameters if parameter.arg == self.object['idParameter'])
        require(self.batch_parameter or isinstance(identifier.annotation, ast.Name) and identifier.annotation.id == 'int', 'CORE_INTEGER_OBJECT_ID_PARAMETER_REQUIRED')

    def value(self, node):
        if isinstance(node, ast.Name):
            require(node.id in self.env, 'CORE_VALUE_NOT_A_FINITE_PARAMETER_OR_ALIAS:' + node.id)
            return self.env[node.id]
        if isinstance(node, ast.Attribute):
            base = self.value(node.value)
            require(base[0] != 'literal', 'CORE_NULL_OR_LITERAL_FIELD_ACCESS_MAY_ABORT_PATH')
            require(base == self.identity and self.subject.get('scalarTypes', {}).get(node.attr) == 'INTEGER',
                    'CORE_ATTRIBUTE_NOT_AN_EXTERNALLY_ATTESTED_INTEGER_SUBJECT_FIELD')
            return ('field', base, node.attr)
        if isinstance(node, ast.Constant) and type(node.value) in (str, int, bool, type(None)):
            return ('literal', type(node.value).__name__, node.value)
        raise Unsupported('CORE_VALUE_CALL_OR_SIDE_EFFECT_UNSUPPORTED:' + type(node).__name__)

    def column(self, node):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
            if node.value.value.id == self.object['table'] and node.value.attr == 'c':
                require(node.attr in self.columns, 'CORE_QUERY_COLUMN_NOT_DECLARED')
                return ('column', self.object['table'], node.attr)
        return None

    def helper_predicate(self, call):
        helper = self.helper
        require(helper.name not in self.env and len(call.args) == 1 and not call.keywords
                and self.value(call.args[0]) == self.identity, 'CORE_HELPER_CALL_BINDING_UNRESOLVED')
        observation = self.packet.get('codeObservation') or {}
        span = observation.get('range', {})
        # The first column of a top-level def is 1. Receipt columns count UTF-16 code units.
        last_line = self.encoded.split(b'\n')[helper.end_lineno - 1][:helper.end_col_offset]
        end = (helper.end_lineno, 1 + len(last_line.decode().encode('utf-16-le')) // 2)
        require(observation.get('symbol') == helper.name and observation.get('sourceSha256') == self.packet['sourceSha256']
                and (span.get('startLine', 0), span.get('startColumn', 0)) <= (helper.lineno, 1)
                and (span.get('endLine', 0), span.get('endColumnExclusive', 0)) >= end,
                'CORE_PREDICATE_SOURCE_REQUIRED:' + helper.name)
        self.sources.append(self.evidence(helper, 'delivered-predicate-definition'))
        caller = self.env
        self.env = {helper.args.args[0].arg: self.identity}
        self.helper = None
        try:
            self.predicate(helper.body[0].value)
        finally:
            self.helper = helper
            self.env = caller

    def predicate(self, node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'in_':
            require(self.batch_parameter and self.column(node.func.value) == ('column', self.object['table'], self.object['idField'])
                    and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Name)
                    and self.value(node.args[0]) == ('input', self.object['idParameter']), 'CORE_EXACT_REQUEST_SET_REQUIRED')
            self.batch_key = True
            self.sources.append(self.evidence(node, 'request-set-membership'))
            return
        if self.helper and isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == self.helper.name:
            self.helper_predicate(node)
            return
        if isinstance(node, ast.Call) and self.canonical(node.func) == 'sqlalchemy.and_':
            require(node.args and not node.keywords, 'CORE_AND_PREDICATE_ARGUMENTS_UNSUPPORTED')
            for child in node.args:
                self.predicate(child)
            return
        require(isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq),
                'CORE_ONLY_CONJUNCTIVE_EQUALITY_SUPPORTED_OR_NOT_UNRESOLVED')
        left, right = self.column(node.left), self.column(node.comparators[0])
        require((left is None) != (right is None), 'CORE_PREDICATE_REQUIRES_ONE_TABLE_COLUMN_AND_ONE_VALUE')
        column = left or right
        value = self.value(node.comparators[0] if left else node.left)
        require(not (value[0] == 'literal' and value[-1] is None), 'CORE_SQL_NULL_EQUALITY_SEMANTICS_UNRESOLVED')
        if value[0] == 'literal':
            require(type(value[-1]) is int, 'CORE_NON_INTEGER_SQL_LITERAL_COMPARISON_UNSUPPORTED')
        self.constraints.append((column, value))
        self.sources.append(self.evidence(node, 'sql-equality-condition'))

    def query_semantics(self, query):
        current = query
        predicate_nodes = []
        values = []
        while isinstance(current, ast.Call) and isinstance(current.func, ast.Attribute):
            if current.func.attr in ('where', 'filter'):
                require(current.args and not current.keywords, 'CORE_WHERE_ARGUMENTS_UNSUPPORTED')
                predicate_nodes.extend(current.args)
            elif current.func.attr == 'values':
                require(not current.args and current.keywords, 'CORE_LITERAL_UPDATE_FIELDS_REQUIRED')
                values.extend(current.keywords)
            else:
                raise Unsupported('CORE_QUERY_CHAIN_UNSUPPORTED:' + current.func.attr)
            current = current.func.value
        require(isinstance(current, ast.Call) and len(current.args) == 1 and not current.keywords
                and isinstance(current.args[0], ast.Name) and current.args[0].id == self.object['table'], 'CORE_EXACT_SINGLE_TABLE_QUERY_REQUIRED')
        action = {'sqlalchemy.select': 'READ', 'sqlalchemy.update': 'UPDATE', 'sqlalchemy.delete': 'DELETE'}.get(self.canonical(current.func))
        require(action is not None and action == self.packet['action'], 'CORE_ACTUAL_SQL_ACTION_MISMATCH')
        require(action == 'UPDATE' or not values, 'CORE_VALUES_ON_NON_UPDATE_UNSUPPORTED')
        if action == 'UPDATE':
            require(values, 'CORE_UPDATE_VALUES_UNAVAILABLE')
            for keyword in values:
                require(keyword.arg in self.columns and keyword.arg not in (
                    self.object['idField'], self.object.get('ownerField'), self.object.get('tenantField')),
                    'CORE_UPDATE_AUTHORIZATION_KEY_OR_DYNAMIC_FIELDS_UNSUPPORTED')
                self.value(keyword.value)
        for predicate in predicate_nodes:
            self.predicate(predicate)

    def linear_execution(self):
        assignments = set()
        found = False
        for statement in self.handler.body:
            contains = any(node is self.execution for node in ast.walk(statement))
            if contains:
                value = statement.value if isinstance(statement, (ast.Return, ast.Expr, ast.Assign)) else None
                require(value is self.execution, 'CORE_EXECUTION_CONTROL_OR_RESULT_WRAPPER_UNSUPPORTED')
                actual = self.execution.args[0]
                if isinstance(actual, ast.Name):
                    require(actual.id in self.query_aliases and self.query_aliases[actual.id] is self.query, 'CORE_QUERY_ALIAS_EXECUTION_BINDING_MISMATCH')
                else:
                    require(actual is self.query, 'CORE_EXECUTION_QUERY_RANGE_MISMATCH')
                    self.query_semantics(self.query)
                found = True
                break
            require(not isinstance(statement, ast.Return), 'CORE_EXECUTION_UNREACHABLE_AFTER_RETURN')
            require(isinstance(statement, ast.Assign) and len(statement.targets) == 1
                    and isinstance(statement.targets[0], ast.Name), 'CORE_PRE_EXECUTION_CONTROL_OR_UNKNOWN_CALL_UNSUPPORTED:' + type(statement).__name__)
            name = statement.targets[0].id
            require(name not in self.env and name not in assignments and name not in self.imports
                    and name not in self.definitions, 'CORE_REASSIGNMENT_OR_SHADOWING_UNRESOLVED')
            assignments.add(name)
            if statement.value is self.query:
                self.query_semantics(self.query)
                self.query_aliases[name] = self.query
            else:
                self.env[name] = self.value(statement.value)
        require(found, 'CORE_SELECTED_EXECUTION_NOT_IN_SUPPORTED_LINEAR_HANDLER')

    def equivalent(self, left, right):
        pending = [left]
        seen = set()
        while pending:
            current = pending.pop()
            if current == right:
                return True
            if current in seen:
                continue
            seen.add(current)
            for first, second in self.constraints:
                if first == current:
                    pending.append(second)
                if second == current:
                    pending.append(first)
        return False

    def analyze(self):
        self.linear_execution()
        for column, value in self.constraints:
            require(self.columns[column[-1]]['type'] in ('sqlalchemy.Integer', 'sqlalchemy.BigInteger'),
                    'CORE_EXACT_INTEGER_EQUALITY_ONLY_NO_COLLATION_OR_COERCION_PROOF')
            require(all(other_column != column or other_value == value for other_column, other_value in self.constraints),
                    'CORE_MULTIPLE_VALUE_CONSTRAINTS_ON_COLUMN_UNRESOLVED')
        if self.batch_key:
            require(self.columns[self.object['idField']]['type'] in ('sqlalchemy.Integer', 'sqlalchemy.BigInteger'),
                    'CORE_INTEGER_BATCH_KEY_COLUMN_REQUIRED')
        require(self.batch_key or not self.batch_parameter and self.equivalent(('column', self.object['table'], self.object['idField']),
                                ('input', self.object['idParameter'])), 'CORE_PRIMARY_ID_NOT_BOUND_TO_REQUEST_PARAMETER')
        for dependency, source in ((self.subject, self.packet['providerSource']), (self.session, self.packet['sessionProviderSource'])):
            self.sources.append(dict(file=dependency['providerFile'], sourceSha256=dependency['providerSha256'], byteStart=0,
                                     byteEndExclusive=len(source.encode('utf-8')), startLine=1, endLine=max(1, len(source.splitlines())),
                                     role='externally-attested-provider-not-credential-implementation-proof'))
        refs = ['source:{file}:{sourceSha256}:{byteStart}:{byteEndExclusive}'.format(**item) for item in self.sources]
        conditions = ['policy:' + self.rule['policyStatementId'], 'rule:' + self.rule['version'],
                      'entry:' + self.rule['entryKey'], 'artifact:' + self.rule['artifactSha256'],
                      'trust-origin:APPROVED_EXTERNAL_IDENTITY_CONTRACT',
                      'credential-validation:EXTERNALLY_ATTESTED_NOT_IMPLEMENTATION_VERIFIED',
                      'assumption:SQLALCHEMY_SESSION_DEPENDENCY', 'assumption:IMMUTABLE_RECORD_FIELDS',
                      'assumption:EXTERNALLY_ATTESTED_INTEGER_SUBJECT_FIELDS',
                      'boundary:CONJUNCTIVE_SQL_SOURCE_RELATIONS_NOT_DATABASE_ROW_EXISTENCE_OR_RUNTIME_EFFECT_PROOF']

        def guard(status, counterexample, applicable, reason):
            return dict(relation=status, counterexampleRelation=counterexample, policyApplicable=applicable,
                        reasonCode=reason, sourceRefs=refs, conditionRefs=conditions)

        guards = dict(IDENTITY=guard('SUPPORTED', 'UNRESOLVED', True, 'CORE_SOURCE_BOUND_EXTERNAL_IDENTITY_PREMISE'))
        for dimension, object_field, subject_field in (
                ('OBJECT', self.object.get('ownerField'), self.subject.get('idField')),
                ('TENANT', self.object.get('tenantField'), self.subject.get('tenantField'))):
            if not object_field or not subject_field:
                guards[dimension] = guard('UNRESOLVED', 'UNRESOLVED', False, 'CORE_DIMENSION_FIELD_RULE_UNAVAILABLE')
                continue
            require(object_field in self.columns, 'CORE_POLICY_AUTHORIZATION_COLUMN_NOT_DECLARED')
            require(self.subject.get('scalarTypes', {}).get(subject_field) == 'INTEGER', 'CORE_EXTERNAL_SUBJECT_INTEGER_FIELD_CONTRACT_REQUIRED')
            enforced = self.equivalent(('column', self.object['table'], object_field), ('field', self.identity, subject_field))
            guards[dimension] = guard('SUPPORTED' if enforced else 'REFUTED', 'REFUTED' if enforced else 'SUPPORTED', True,
                                      'CORE_ACTUAL_SQL_WHERE_ENFORCES_TRUSTED_SUBJECT_FIELD' if enforced
                                      else 'CORE_CONJUNCTIVE_SQL_ADMITS_SYMBOLIC_FOREIGN_ROW')
        required = [guards[name] for name in ('OBJECT', 'TENANT') if guards[name]['policyApplicable']]
        effective = bool(required) and all(item['relation'] == 'SUPPORTED' for item in required)
        violated = any(item['counterexampleRelation'] == 'SUPPORTED' for item in required)
        guards['ACTION'] = guard('SUPPORTED' if effective else 'UNRESOLVED', 'UNRESOLVED', True,
                                 'CORE_SQL_ACTION_AND_DECLARED_OBJECT_CONDITIONS_VERIFIED' if effective else 'CORE_ACTION_OBJECT_CONDITIONS_UNRESOLVED')
        for dimension in ('FIELD', 'STATE'):
            guards[dimension] = guard('UNRESOLVED', 'UNRESOLVED', False, 'CORE_DIMENSION_NOT_IN_SUPPORT_DOMAIN')
        relations = []

        def relation(kind, status, reason):
            relations.append(dict(kind=kind, relation=status, reasonCode=reason, sourceRefs=refs, conditionRefs=conditions))

        for kind, dimension in (('IDENTITY_BINDING', 'IDENTITY'), ('OBJECT_BINDING', 'OBJECT'), ('ACTION_FIELD_BINDING', 'ACTION')):
            relation(kind, guards[dimension]['relation'], guards[dimension]['reasonCode'])
        relation('OBJECT_INSTANCE_IDENTITY', 'SUPPORTED', 'CORE_REQUEST_SET_AND_EXECUTION_IDENTICAL' if self.batch_key
                 else 'CORE_SINGLE_PRIMARY_KEY_TABLE_QUERY_AND_EXECUTION_IDENTICAL')
        if self.batch_key or self.packet['action'] in ('UPDATE', 'DELETE'):
            relation('COLLECTION_PER_ITEM_AUTHZ', 'SUPPORTED' if effective else 'REFUTED' if violated else 'UNRESOLVED',
                     'CORE_PER_ROW_POLICY_PREDICATES_BOUND_TO_EXECUTED_QUERY')
        if any(item['role'] == 'delivered-predicate-definition' for item in self.sources):
            conditions.append('receipt:' + self.packet['codeObservation']['receiptId'])
        relation('CONTROL_EFFECT_CANDIDATE_PRESENCE', 'SUPPORTED' if self.constraints else 'REFUTED', 'CORE_ACTUAL_QUERY_EQUALITY_FILTER_ENUMERATED')
        relation('CONTROL_EFFECT_ON_OPERATION', 'SUPPORTED' if effective else 'REFUTED' if violated else 'UNRESOLVED',
                 'CORE_FILTERS_BOUND_TO_EXACT_SESSION_EXECUTED_QUERY')
        relation('COUNTEREXAMPLE_CANDIDATE', 'SUPPORTED' if violated else 'REFUTED' if effective else 'UNRESOLVED',
                 'CORE_SYMBOLIC_SQL_FIELD_MISMATCH_RELATION_NOT_RUNTIME_ROW_EXISTENCE')
        return dict(version=VERSION, status='VERIFIED', reasonCode='CORE_FROZEN_QUERY_SOURCE_SEMANTICS_VERIFIED',
                    relations=relations, dimensionGuards=guards, sourceBindings=self.sources, pathCount=1,
                    supportDomain='python:fastapi/sqlalchemy-core-conjunctive-query/1')


def main(packet):
    try:
        return CoreVerifier(packet).analyze()
    except (Unsupported, SyntaxError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        return dict(version=VERSION, status='UNRESOLVED', reasonCode=str(error)[:256], sourceBindings=[], relations=[])


if __name__ == '__main__':
    print(json.dumps(main(json.load(sys.stdin)), ensure_ascii=False))
