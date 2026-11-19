import ast
from collections import Counter
import hashlib
import json
from .value_origins import ValueOrigins
from .dependency_bindings import DependencyBindings, graph_sources
from .write_bindings import build_write_bindings, write_sources
from .application_assembly import Assembly, Unsupported as AssemblyUnsupported


SCHEMA = 'python-fastapi-sqlalchemy-facts/4'
ADAPTER = 'python-fastapi-sqlalchemy/4'
DISCOVERY_SCHEMA = 'python-fastapi-sqlalchemy-facts/5'
DISCOVERY_ADAPTER = 'python-fastapi-sqlalchemy/5'
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}
QUERIES = {'select': 'SELECT', 'update': 'UPDATE', 'delete': 'DELETE', 'insert': 'INSERT'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


class ExtractionLimit(Exception):
    pass


class AuthorizationFacts:
    def __init__(self, entry_discovery=False):
        self.resources = {}
        self.operations = []
        self.routes = []
        self.fastapi_files = set()
        self.debts = {'RUNTIME_SESSION_SUBJECT_TENANT_POLICY_CONTROL_AND_EXECUTION_UNRESOLVED',
                      'EXCLUDED_DIRECTORIES_NOT_AUDITED'}
        self.work = 0
        self.source_work = 0
        self.predicate_count = 0
        self.references = 0
        self.entry_discovery = entry_discovery
        self.assembly_files = {}
        self.assembly_bytes = 0
        self.assembly_failed = False

    def register_source(self, file, text):
        if not self.entry_discovery or self.assembly_failed:
            return
        length = len(text.encode('utf-8'))
        if len(self.assembly_files) >= 32 or length > 65536 or self.assembly_bytes + length > 262144:
            self.assembly_failed = True
            self.debt('ENTRY_ASSEMBLY_SOURCE_LIMIT')
            return
        self.assembly_files[file] = text
        self.assembly_bytes += length

    def debt(self, reason):
        if len(self.debts) < 499:
            self.debts.add(reason[:512])
        else:
            self.debts.add('DEBT_LIMIT')

    def charge(self):
        self.work += 1
        if self.work > 2000000:
            raise ExtractionLimit()

    def collect(self, file, source, tree, analysis):
        if len(file) > 1024:
            self.debt('SOURCE_PATH_LIMIT')
            return
        try:
            self.collect_file(file, source, tree, analysis)
        except (ExtractionLimit, RecursionError):
            self.debt('EXTRACTION_OR_COORDINATE_LIMIT:' + file)

    def collect_file(self, file, text, tree, analysis):
        encoded = text.encode('utf-8')
        cache = {}

        def source(node):
            if node in cache:
                return cache[node]
            self.charge()
            start = analysis.line_byte_offsets[node.lineno - 1] + node.col_offset
            end = analysis.line_byte_offsets[node.end_lineno - 1] + node.end_col_offset
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                boundary = analysis.method_boundary(node, node.name)
                if boundary is None:
                    raise ExtractionLimit()
                start = boundary['byteStart']
            self.source_work += start + end
            if self.source_work > 64 * 1024 * 1024:
                raise ExtractionLimit()

            def position(offset):
                prefix = encoded[:offset]
                line = prefix.count(b'\n') + 1
                fragment = prefix.rsplit(b'\n', 1)[-1].decode('utf-8')
                return line, len(fragment.encode('utf-16-le')) // 2 + 1

            begin_line, begin_column = position(start)
            end_line, end_column = position(end)
            result = {'file': file, 'sourceSha256': analysis.source_sha256,
                      'byteStart': start, 'byteEndExclusive': end, 'line': begin_line,
                      'column': begin_column, 'endLine': end_line, 'endColumnExclusive': end_column,
                      'nodeKind': type(node).__name__}
            cache[node] = result
            return result

        nodes = []
        names = Counter()
        for node in ast.walk(tree):
            self.charge()
            nodes.append(node)
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                names[node.id] += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names[node.name] += 1
            elif isinstance(node, ast.arg):
                names[node.arg] += 1
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    names[alias.asname or alias.name.split('.')[0]] += 1
        imports = {}
        functions = {}
        assignments = {}
        for statement in tree.body:
            if isinstance(statement, ast.ImportFrom) and not statement.level:
                for alias in statement.names:
                    bound = alias.asname or alias.name
                    if names[bound] == 1 and alias.name != '*':
                        imports[bound] = (statement.module + '.' + alias.name, source(statement))
            elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and names[statement.name] == 1:
                functions[statement.name] = statement
            elif isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
                name = statement.targets[0].id
                if names[name] == 1:
                    assignments[name] = statement

        def imported(node, fullname):
            return isinstance(node, ast.Name) and imports.get(node.id, (None,))[0] == fullname

        def keywords(call):
            values = {}
            for keyword in call.keywords:
                if keyword.arg is None or keyword.arg in values:
                    self.debt('KEYWORD_OVERRIDE_OR_SPREAD:' + file)
                    return None
                values[keyword.arg] = keyword.value
            return values

        def literal(node):
            return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

        def path(node):
            value = literal(node)
            return value if value is not None and value.startswith('/') and len(value) <= 2048 else None

        routers = {}
        tables = {}
        for name, assignment in assignments.items():
            value = assignment.value
            if not isinstance(value, ast.Call):
                continue
            if imported(value.func, 'fastapi.FastAPI') or imported(value.func, 'fastapi.APIRouter'):
                self.fastapi_files.add(file)
                options = keywords(value)
                if options is None or value.args:
                    self.debt('ROUTER_CONSTRUCTION_UNRESOLVED:' + file)
                    continue
                prefix = literal(options['prefix']) if 'prefix' in options else ''
                if prefix is None or prefix and not prefix.startswith('/'):
                    self.debt('ROUTER_PREFIX_UNRESOLVED:' + file)
                    continue
                routers[name] = {'source': source(assignment), 'import': imports[value.func.id][1],
                                 'prefix': prefix, 'application': imported(value.func, 'fastapi.FastAPI'),
                                 'dependencies': options.get('dependencies')}
            elif imported(value.func, 'sqlalchemy.Table') and value.args and literal(value.args[0]):
                table_name = literal(value.args[0])
                if len(table_name) > 256 or len(name) > 256:
                    self.debt('TABLE_NAME_LIMIT:' + file)
                    continue
                tables[name] = {'resourceId': 'python-sa:' + digest([file, name, assignment.lineno]),
                                'bindingName': name, 'tableName': table_name,
                                'declarationSource': source(assignment), 'importSource': imports[value.func.id][1]}

        def dependencies(node):
            result = []
            if node is None:
                return result
            candidates = node.elts if isinstance(node, (ast.List, ast.Tuple)) else [node]
            for candidate in candidates:
                self.charge()
                if not isinstance(candidate, ast.Call) or not (imported(candidate.func, 'fastapi.Depends') or imported(candidate.func, 'fastapi.Security')):
                    self.debt('DEPENDENCY_BINDING_UNRESOLVED:' + file)
                    continue
                result.extend([source(candidate), imports[candidate.func.id][1]])
                provider = candidate.args[0] if len(candidate.args) == 1 else next((keyword.value for keyword in candidate.keywords if keyword.arg == 'dependency'), None) if not candidate.args else None
                if isinstance(provider, ast.Name) and provider.id in functions:
                    result.append(source(functions[provider.id]))
                else:
                    self.debt('DEPENDENCY_PROVIDER_UNRESOLVED:' + file)
            return result

        mounts = []
        top_expressions = {statement.value for statement in tree.body if isinstance(statement, ast.Expr)}
        for node in nodes:
            if isinstance(node, ast.Attribute) and node.attr in {'dependency_overrides', 'dependency_overrides_provider', 'router', 'routes'} and isinstance(node.ctx, ast.Store):
                self.debt('ROUTER_OR_DEPENDENCY_RUNTIME_MUTATION:' + file)
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Attribute) and node.value.attr == 'dependency_overrides':
                self.debt('ROUTER_OR_DEPENDENCY_RUNTIME_MUTATION:' + file)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == 'dependency_overrides':
                self.debt('DEPENDENCY_OVERRIDE_METHOD_EFFECT_UNRESOLVED:' + file)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {'add_api_route', 'mount', 'add_middleware', 'middleware'}:
                self.debt('ALTERNATE_REGISTRATION_OR_MIDDLEWARE_UNRESOLVED:' + file)
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != 'include_router':
                continue
            if node not in top_expressions or not isinstance(node.func.value, ast.Name) or node.func.value.id not in routers:
                self.debt('DYNAMIC_ROUTER_MOUNT:' + file)
                continue
            options = keywords(node)
            if len(node.args) != 1 or not isinstance(node.args[0], ast.Name) or node.args[0].id not in routers or options is None:
                self.debt('ROUTER_MOUNT_UNRESOLVED:' + file)
                continue
            prefix = literal(options['prefix']) if 'prefix' in options else ''
            if prefix is None or prefix and not prefix.startswith('/'):
                self.debt('DYNAMIC_MOUNT_PREFIX:' + file)
                continue
            mounts.append((node.func.value.id, node.args[0].id, prefix, source(node), dependencies(options.get('dependencies'))))

        def exposures(name, visited=()):
            self.charge()
            if name in visited or len(visited) >= 6:
                self.debt('ROUTER_CYCLE_OR_DEPTH_LIMIT:' + file)
                return []
            router = routers[name]
            result = [('', [], dependencies(router['dependencies']))] if router['application'] else []
            for parent, child, prefix, mount_source, extra in mounts:
                self.charge()
                if child == name:
                    for ancestor, sources, inherited in exposures(parent, visited + (name,)):
                        if len(result) >= 64:
                            self.debt('MOUNT_VARIANT_LIMIT:' + file)
                            return result
                        result.append((ancestor.rstrip('/') + prefix.rstrip('/') + router['prefix'].rstrip('/'),
                                       sources + [mount_source], inherited + dependencies(router['dependencies']) + extra))
            return result

        for handler in functions.values():
            self.charge()
            if len(handler.name) > 256:
                self.debt('HANDLER_NAME_LIMIT:' + file)
                continue
            handler_routes = []
            parameters = handler.args.posonlyargs + handler.args.args
            defaults = [None] * (len(parameters) - len(handler.args.defaults)) + handler.args.defaults
            parameters += handler.args.kwonlyargs
            defaults += handler.args.kw_defaults
            parameter_map = {parameter.arg: (parameter, default) for parameter, default in zip(parameters, defaults)}
            dependency_reader = DependencyBindings(handler, imports, functions, source, self.charge)
            dependency_graph = dependency_reader.build()
            for reason in dependency_graph['reasonCodes']:
                self.debt(reason + ':' + file)
                if reason.endswith('PROVIDER_UNRESOLVED'):
                    self.debt('DEPENDENCY_PROVIDER_UNRESOLVED:' + file)
            parameter_dependencies = [item for parameter, default in parameter_map.values()
                                      for item in dependency_reader.route_sources(parameter, default)]
            if len(parameter_dependencies) > 128:
                self.debt('PARAMETER_DEPENDENCY_SOURCE_LIMIT:' + file)
                parameter_dependencies = []
            for decorator in handler.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute) or not isinstance(decorator.func.value, ast.Name) or decorator.func.value.id not in routers:
                    self.debt('HANDLER_DECORATOR_EFFECT_UNRESOLVED:' + file)
                    continue
                receiver = decorator.func.value.id
                options = keywords(decorator)
                route_path = path(decorator.args[0]) if decorator.args else path(options.get('path')) if options else None
                method = decorator.func.attr.upper()
                methods = [method] if method in METHODS else []
                if method == 'API_ROUTE' and options and isinstance(options.get('methods'), (ast.List, ast.Tuple)):
                    methods = [literal(item) for item in options['methods'].elts]
                if options is None or route_path is None or not methods or any(item not in METHODS for item in methods):
                    self.debt('ROUTE_REGISTRATION_UNRESOLVED:' + file)
                    continue
                variants = exposures(receiver)
                if not variants:
                    self.debt('ROUTER_APPLICATION_BINDING_UNRESOLVED:' + file)
                if self.entry_discovery:
                    variants = [(routers[receiver]['prefix'], [], dependencies(routers[receiver]['dependencies']))]
                for prefix, mount_sources, inherited in variants:
                    for method in methods:
                        if len(self.routes) >= 5000:
                            self.debt('ROUTE_LIMIT')
                            break
                        full_path = prefix.rstrip('/') + route_path
                        dependent = inherited + parameter_dependencies + dependencies(options.get('dependencies'))
                        if len(full_path) > 2048 or len(dependent) > 128:
                            self.debt('ROUTE_PATH_OR_DEPENDENCY_LIMIT:' + file)
                            continue
                        cost = len(mount_sources) + len(dependent) + 4
                        if self.references + cost > 100000:
                            self.debt('FACT_SOURCE_REFERENCE_LIMIT')
                            continue
                        self.references += cost
                        route = {'routeId': 'python-route:' + digest([file, decorator.lineno, decorator.col_offset, method, full_path, mount_sources]),
                                 'file': file, 'method': method, 'path': full_path,
                                 'handlerRef': 'python:%s#%s' % (file, handler.name), 'handlerName': handler.name,
                                 'handlerLine': handler.lineno, 'source': source(decorator), 'handlerSource': source(handler),
                                 'routerSource': routers[receiver]['source'], 'fastapiImportSource': routers[receiver]['import'],
                                 'mountSources': mount_sources, 'dependencySources': dependent,
                                 'resolution': 'SOURCE_BOUND_REGISTRATION_CANDIDATE_NOT_CONTROL_PROOF'}
                        self.routes.append(route)
                        handler_routes.append(route)
            if handler_routes:
                self.operations_for(handler, parameter_map, tables, imports, functions, source, imported, dependencies, file, dependency_reader, dependency_graph)

    def operations_for(self, handler, parameters, tables, imports, functions, source, imported, dependencies, file, dependency_reader, dependency_graph):
        origins = ValueOrigins(handler, parameters, source, self.charge)
        local_counts = Counter(node.id for node in ast.walk(handler) if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)))
        assignments = {statement.targets[0].id: statement for statement in handler.body
                       if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name)
                       and local_counts[statement.targets[0].id] == 1}
        stack = list(reversed(handler.body))
        while stack:
            node = stack.pop()
            self.charge()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                self.debt('NESTED_EXECUTION_SCOPE_UNRESOLVED:' + file)
                continue
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr not in {'execute', 'scalar', 'scalars'}:
                continue
            if not isinstance(node.func.value, ast.Name) or node.func.value.id not in parameters:
                self.debt('SESSION_RECEIVER_UNRESOLVED:' + file)
                continue
            parameter, default = parameters[node.func.value.id]
            session_type = dependency_reader.specification(parameter, default)['type']
            if not (imported(session_type, 'sqlalchemy.orm.Session') or imported(session_type, 'sqlalchemy.ext.asyncio.AsyncSession')) or origins.writes[node.func.value.id] or len(node.args) != 1 or node.keywords:
                self.debt('SESSION_TYPE_OR_ARGUMENT_UNRESOLVED:' + file)
                continue
            support = [source(parameter), imports[session_type.id][1]]
            support.extend(dependency_reader.route_sources(parameter, default))
            if default is not None:
                support.append(source(default))
                support.extend(dependencies(default))
            query = node.args[0]
            if isinstance(query, ast.Name) and query.id in assignments and assignments[query.id].lineno < node.lineno:
                support.append(source(assignments[query.id]))
                query = assignments[query.id].value
            current = query
            predicates = []
            values = None
            value_calls = []
            where = None
            while isinstance(current, ast.Call) and isinstance(current.func, ast.Attribute):
                self.charge()
                if current.keywords and any(keyword.arg is None for keyword in current.keywords):
                    self.debt('QUERY_KEYWORD_SPREAD:' + file)
                if current.func.attr in {'where', 'filter'}:
                    where = where or current
                    predicates.extend(current.args)
                    if current.keywords:
                        self.debt('PREDICATE_KEYWORDS_UNRESOLVED:' + file)
                elif current.func.attr == 'values':
                    values = current
                    value_calls.append(current)
                elif current.func.attr not in {'returning', 'order_by', 'limit', 'offset', 'with_for_update'}:
                    self.debt('QUERY_CHAIN_UNSUPPORTED:' + file)
                    current = None
                    break
                current = current.func.value
            if not isinstance(current, ast.Call) or not isinstance(current.func, ast.Name) or not current.args or not isinstance(current.args[0], ast.Name):
                self.debt('QUERY_ROOT_UNRESOLVED:' + file)
                continue
            imported_query = imports.get(current.func.id, (None,))[0]
            api = next((value for key, value in QUERIES.items() if imported_query == 'sqlalchemy.' + key), None)
            table = tables.get(current.args[0].id)
            if api is None or table is None or len(current.args) != 1 or current.keywords:
                self.debt('QUERY_RESOURCE_OR_IMPORT_UNRESOLVED:' + file)
                continue
            if len(self.operations) >= 10000 or len(self.resources) >= 4096:
                self.debt('RESOURCE_OR_OPERATION_LIMIT')
                return
            support.append(imports[current.func.id][1])
            predicate_nodes = []
            value_uses = []

            def use(value):
                if len(value_uses) >= 256:
                    self.debt('VALUE_USE_LIMIT:' + file)
                    return None
                origin, binding = origins.resolve(value)
                if origin['resolution'] == 'UNRESOLVED' and origin['reasonCode'] != 'NON_PARAMETER_ROOT':
                    self.debt(origin['reasonCode'] + ':' + file)
                parameter_source = source(binding[0]) if binding else None
                details = dependency_reader.details(binding[0], binding[1]) if binding else None
                dependency = details[0]['dependency'] if details else None
                provider = details[2] if details else None
                value_uses.append({'source': source(value), 'parameterSource': parameter_source,
                                   'dependencySource': source(dependency) if dependency else None,
                                   'providerSource': source(provider) if provider else None,
                                   'resolution': 'DEPENDENCY_RESULT' if dependency else 'PARAMETER' if binding else 'UNRESOLVED',
                                   'valueOrigin': origin})
                return len(value_uses) - 1

            def predicate(expression, depth=0):
                self.charge()
                if len(predicate_nodes) >= 128 or self.predicate_count >= 20000 or depth >= 24:
                    raise ExtractionLimit()
                kind, operator, left, right, children = 'UNKNOWN', None, None, None, []
                if isinstance(expression, ast.Compare) and len(expression.ops) == 1:
                    kind, operator = 'COMPARE', type(expression.ops[0]).__name__
                    left, right = source(expression.left), source(expression.comparators[0])
                    use(expression.left)
                    use(expression.comparators[0])
                elif isinstance(expression, ast.BoolOp):
                    kind = 'AND' if isinstance(expression.op, ast.And) else 'OR'
                    children = [predicate(value, depth + 1) for value in expression.values]
                elif isinstance(expression, ast.BinOp) and isinstance(expression.op, (ast.BitAnd, ast.BitOr)):
                    kind = 'AND' if isinstance(expression.op, ast.BitAnd) else 'OR'
                    children = [predicate(expression.left, depth + 1), predicate(expression.right, depth + 1)]
                elif isinstance(expression, ast.UnaryOp) and isinstance(expression.op, (ast.Not, ast.Invert)):
                    kind, children = 'NOT', [predicate(expression.operand, depth + 1)]
                elif isinstance(expression, ast.Call) and not expression.keywords:
                    for function, candidate in (('and_', 'AND'), ('or_', 'OR'), ('not_', 'NOT')):
                        if imported(expression.func, 'sqlalchemy.' + function):
                            if expression.args and (candidate != 'NOT' or len(expression.args) == 1):
                                support.append(imports[expression.func.id][1])
                                kind = candidate
                                children = [predicate(value, depth + 1) for value in expression.args]
                if kind == 'UNKNOWN':
                    self.debt('PREDICATE_SEMANTICS_UNRESOLVED:' + file)
                if len(predicate_nodes) >= 128 or self.predicate_count >= 20000:
                    raise ExtractionLimit()
                index = len(predicate_nodes)
                predicate_nodes.append({'kind': kind, 'operator': operator, 'source': source(expression),
                                        'leftSource': left, 'rightSource': right, 'children': children})
                self.predicate_count += 1
                return index

            roots = [predicate(expression) for expression in predicates]
            writes = build_write_bindings(api, value_calls, source, use, self.charge)
            for reason in writes['reasonCodes']:
                self.debt(reason + ':' + file)
            support = list({json.dumps(item, sort_keys=True): item for item in support}.values())
            cost = len(support) + 3 * len(predicate_nodes) + 4 * len(value_uses) + 5
            cost += sum(3 * len(value['valueOrigin']['bindings']) for value in value_uses)
            cost += len(graph_sources(dependency_graph))
            cost += len(write_sources(writes))
            if len(support) > 128 or self.references + cost > 100000:
                self.debt('FACT_SOURCE_REFERENCE_LIMIT')
                continue
            self.references += cost
            self.resources[table['resourceId']] = table
            self.operations.append({'operationId': 'python-sa-op:' + digest([file, node.lineno, node.col_offset]),
                                    'resourceId': table['resourceId'], 'api': api,
                                    'handlerRef': 'python:%s#%s' % (file, handler.name), 'handlerName': handler.name,
                                    'handlerLine': handler.lineno, 'handlerSource': source(handler), 'source': source(node),
                                    'querySource': source(query), 'whereSource': source(where) if where else None,
                                    'dataSource': source(values) if values else None, 'supportSources': support,
                                    'predicates': predicate_nodes, 'predicateRoots': roots, 'valueUses': value_uses,
                                    'dependencyGraph': dependency_graph,
                                    'writeBindings': writes,
                                    'relationship': 'WORKER_REPORTED_SQLALCHEMY_OPERATION_NOT_OBJECT_OR_POLICY_PROOF'})

    def discover_entries(self):
        assembly = None
        if not self.assembly_failed:
            try:
                assembly = Assembly(dict(files=self.assembly_files))
            except (AssemblyUnsupported, SyntaxError, ValueError, TypeError, RecursionError) as invalid:
                self.debt('ENTRY_ASSEMBLY_CATALOGUE_UNRESOLVED:' + (str(invalid) if isinstance(invalid, AssemblyUnsupported) else type(invalid).__name__))
        seeds = list(self.routes)
        self.routes = []
        by_handler = {}
        for seed in seeds:
            by_handler.setdefault(seed['handlerRef'], []).append(seed)
        for handler_seeds in by_handler.values():
            seed = handler_seeds[0]
            parsed = None
            if assembly is not None:
                try:
                    source = seed['handlerSource']
                    parsed = assembly.analyze(dict(rootFile=source['file'], handler=[source['byteStart'], source['byteEndExclusive']]))
                except (AssemblyUnsupported, SyntaxError, ValueError, KeyError, TypeError, RecursionError) as invalid:
                    self.debt('ENTRY_ASSEMBLY_HANDLER_UNRESOLVED:' + (str(invalid) if isinstance(invalid, AssemblyUnsupported) else type(invalid).__name__))
            if parsed is not None:
                for reason in parsed['reasonCodes']:
                    self.debt(reason)
            for declaration in handler_seeds:
                candidates = [row for row in parsed['routeExposures'] if row['registrationSource'] == declaration['source'] and declaration['method'] in row['methods']
                              and row['sourceOrderCompatibility'] != 'INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE'] if parsed is not None else []
                if not candidates:
                    self.append_entry(declaration, dict(kind='HANDLER_DECLARATION', applicationSource=None, mountSources=[], orderRelations=[],
                                                       sourceOrderCompatibility='EXPOSURE_UNRESOLVED', executionConditionsUnresolved=True), declaration['path'])
                    self.debt('ENTRY_HANDLER_DECLARATION_NOT_EFFECTIVE_EXPOSURE:' + declaration['handlerRef'])
                for candidate in candidates:
                    binding = dict(kind='MOUNT_CANDIDATE', applicationSource=candidate['application']['source'], mountSources=candidate['mountSources'],
                                   orderRelations=candidate['orderRelations'], sourceOrderCompatibility=candidate['sourceOrderCompatibility'],
                                   executionConditionsUnresolved=candidate['executionConditionsUnresolved'])
                    self.append_entry(declaration, binding, candidate['path'])
        self.debt('ENTRY_ASSEMBLY_CANDIDATES_AND_DECLARATIONS_NOT_COMPLETE_DEPLOYED_ENTRY_SET')
        self.debt('ENTRY_ASSEMBLY_INHERITED_DEPENDENCY_EFFECT_AND_PROVIDER_UNRESOLVED')

    def append_entry(self, seed, binding, path):
        self.charge()
        if len(self.routes) >= 5000:
            self.debt('ENTRY_ASSEMBLY_ROUTE_LIMIT')
            return
        route = dict(seed, path=path, mountSources=binding['mountSources'], assemblyBinding=binding,
                     resolution='SOURCE_BOUND_ASSEMBLY_ENTRY_CANDIDATE_NOT_EFFECTIVE_EXPOSURE')
        route['routeId'] = 'python-route:' + digest([seed['source'], seed['method'], path, binding])
        self.routes.append(route)

    def finish(self):
        if self.entry_discovery:
            try:
                self.discover_entries()
            except (ExtractionLimit, RecursionError):
                self.debt('ENTRY_ASSEMBLY_DISCOVERY_WORK_LIMIT')
        return {'schemaVersion': DISCOVERY_SCHEMA if self.entry_discovery else SCHEMA,
                'adapterVersion': DISCOVERY_ADAPTER if self.entry_discovery else ADAPTER, 'completeness': 'PARTIAL',
                'resources': list(self.resources.values()), 'operations': self.operations,
                'routes': self.routes, 'discoveryDebts': sorted(self.debts)}
