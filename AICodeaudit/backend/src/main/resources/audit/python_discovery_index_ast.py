import ast
from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath
import sys
import warnings


VERSION = 'python-frozen-discovery-index/1'
BOUNDARY = 'FROZEN_CANDIDATE_ENUMERATION_NOT_DEPLOYED_ENTRIES_SQL_SEMANTICS_SUBJECT_RESOURCE_OR_POLICY_PROOF'
METHODS = {'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE'}


class Unsupported(Exception):
    pass


class Assembly:
    def __init__(self, packet):
        self.files = packet['files']
        if not isinstance(self.files, dict) or not self.files or len(self.files) > 32:
            raise Unsupported('ASSEMBLY_SOURCE_SET_INVALID_OR_LIMIT')
        if any(not isinstance(text, str) for text in self.files.values()) or sum(len(text.encode('utf-8')) for text in self.files.values()) > 262144:
            raise Unsupported('ASSEMBLY_SOURCE_BYTES_LIMIT')
        self.modules = {}
        self.work = 0
        self.nodes = 0
        self.reasons = {'ASSEMBLY_LAUNCH_IMPORT_ORDER_RUNTIME_INSTANCE_AND_PROVIDER_UNRESOLVED', 'ASSEMBLY_EXTERNAL_MUTATIONS_AND_FRAMEWORK_IMPLEMENTATION_UNRESOLVED'}
        for filename in sorted(self.files):
            self.module(filename)

    def charge(self):
        self.work += 1
        if self.work > 16384:
            raise Unsupported('ASSEMBLY_RELATION_WORK_LIMIT')

    def module(self, filename):
        self.charge()
        if filename in self.modules:
            return self.modules[filename]
        if not isinstance(filename, str) or not filename.endswith('.py') or len(filename.encode('utf-8')) > 512 or str(PurePosixPath(filename)) != filename or PurePosixPath(filename).is_absolute() or '..' in PurePosixPath(filename).parts or any(character in filename for character in ('\\', ':', '\x00')):
            raise Unsupported('ASSEMBLY_PATH_INVALID')
        raw = self.files[filename].encode('utf-8')
        if len(raw) > 65536:
            raise Unsupported('ASSEMBLY_SINGLE_SOURCE_LIMIT')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            tree = ast.parse(raw.decode('utf-8'), filename='<frozen-assembly-source>')
        nodes = list(ast.walk(tree))
        self.nodes += len(nodes)
        if self.nodes > 20000:
            raise Unsupported('ASSEMBLY_AST_NODE_LIMIT')
        offsets = [0]
        for line in raw.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))

        def source(node):
            self.charge()
            if isinstance(node, ast.Module):
                start, end = 0, len(raw)
            else:
                start = offsets[node.lineno - 1] + node.col_offset
                end = offsets[node.end_lineno - 1] + node.end_col_offset
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.decorator_list:
                    first = node.decorator_list[0]
                    line_start = offsets[first.lineno - 1]
                    line = raw[line_start:offsets[first.lineno]]
                    start = line_start + len(line) - len(line.lstrip(b' \t'))
                    if raw[start:start + 1] != b'@':
                        raise Unsupported('ASSEMBLY_DECORATOR_ANCHOR_UNRESOLVED')

            def position(offset):
                prefix = raw[:offset].decode('utf-8')
                return prefix.count('\n') + 1, len(prefix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2 + 1

            line, column = position(start)
            end_line, end_column = position(end)
            return dict(file=filename, sourceSha256=hashlib.sha256(raw).hexdigest(), byteStart=start, byteEndExclusive=end,
                        line=line, column=column, endLine=end_line, endColumnExclusive=end_column, nodeKind=type(node).__name__)

        counts = Counter()

        def bound(node):
            self.charge()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                counts[node.name] += 1
                expressions = list(node.decorator_list)
                if isinstance(node, ast.ClassDef):
                    expressions += node.bases + [keyword.value for keyword in node.keywords]
                else:
                    arguments = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                    expressions += list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]
                    expressions += [argument.annotation for argument in arguments + [argument for argument in (node.args.vararg, node.args.kwarg) if argument is not None] if argument.annotation is not None]
                    if node.returns is not None:
                        expressions.append(node.returns)
                for child in ast.walk(node):
                    if isinstance(child, ast.Global):
                        for name in child.names:
                            counts[name] += 1
                for expression in expressions:
                    bound(expression)
                return
            if isinstance(node, ast.Lambda):
                for default in list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]:
                    bound(default)
                return
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                for child in ast.walk(node):
                    if isinstance(child, ast.NamedExpr):
                        bound(child.target)
                return
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    counts[alias.asname or (alias.name.split('.')[0] if isinstance(node, ast.Import) else alias.name)] += 1
                return
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                counts[node.id] += 1
            if isinstance(node, ast.ExceptHandler) and node.name:
                counts[node.name] += 1
            if type(node).__name__ in {'MatchAs', 'MatchStar'} and node.name:
                counts[node.name] += 1
            if type(node).__name__ == 'MatchMapping' and node.rest:
                counts[node.rest] += 1
            for child in ast.iter_child_nodes(node):
                bound(child)

        for statement in tree.body:
            bound(statement)
        imports, assignments = {}, {}
        for statement in tree.body:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                for alias in statement.names:
                    name = alias.asname or (alias.name.split('.')[0] if isinstance(statement, ast.Import) else alias.name)
                    if counts[name] == 1 and alias.name != '*':
                        imports[name] = (statement, alias)
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                if len(targets) == 1 and isinstance(targets[0], ast.Name) and counts[targets[0].id] == 1 and statement.value is not None:
                    assignments[targets[0].id] = statement
        if counts['*']:
            imports.clear()
            assignments.clear()
            self.reasons.add('ASSEMBLY_STAR_IMPORT_BINDINGS_UNRESOLVED')
        result = dict(file=filename, raw=raw, tree=tree, nodes=nodes, source=source, imports=imports, assignments=assignments,
                      parents={child: parent for parent in nodes for child in ast.iter_child_nodes(parent)})
        self.modules[filename] = result
        return result

    def target(self, owner, statement, alias):
        parts = (statement.module or '').split('.') if isinstance(statement, ast.ImportFrom) and statement.module else alias.name.split('.') if isinstance(statement, ast.Import) else []
        if isinstance(statement, ast.ImportFrom) and statement.level:
            package = list(PurePosixPath(owner['file']).parent.parts)
            if statement.level > len(package):
                raise Unsupported('ASSEMBLY_RELATIVE_IMPORT_ROOT_UNRESOLVED')
            parts = package[:len(package) - statement.level + 1] + parts
        if not parts or any(not part.isidentifier() for part in parts):
            raise Unsupported('ASSEMBLY_MODULE_NAME_UNRESOLVED')
        candidates = [path for path in ('/'.join(parts) + '.py', '/'.join(parts) + '/__init__.py') if path in self.files]
        if len(candidates) != 1:
            raise Unsupported('ASSEMBLY_MODULE_MISSING_OR_AMBIGUOUS')
        if any('/'.join(parts[:index]) + '/__init__.py' not in self.files for index in range(1, len(parts))):
            raise Unsupported('ASSEMBLY_NAMESPACE_OR_IMPORT_ROOT_UNRESOLVED')
        return self.module(candidates[0])

    def known(self, owner, expression):
        if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
            imported = owner['imports'].get(expression.value.id)
            if imported and isinstance(imported[0], ast.Import) and (imported[1].asname or '.' not in imported[1].name):
                return imported[1].name + '.' + expression.attr
        if isinstance(expression, ast.Name) and expression.id in owner['imports']:
            statement, alias = owner['imports'][expression.id]
            if isinstance(statement, ast.ImportFrom) and not statement.level:
                return (statement.module or '') + '.' + alias.name
        return None

    def resolve(self, owner, expression, trail=()):
        self.charge()
        if len(trail) >= 8:
            raise Unsupported('ASSEMBLY_BINDING_DEPTH_LIMIT')
        if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
            imported = owner['imports'].get(expression.value.id)
            if imported is None or not isinstance(imported[0], ast.Import) or not imported[1].asname and '.' in imported[1].name:
                raise Unsupported('ASSEMBLY_MODULE_ATTRIBUTE_UNRESOLVED')
            destination = self.target(owner, *imported)
            key = (owner['file'], expression.value.id, expression.attr)
            if key in trail:
                raise Unsupported('ASSEMBLY_IMPORT_OR_ALIAS_CYCLE_UNRESOLVED')
            declaration, hops = self.resolve(destination, ast.Name(id=expression.attr, ctx=ast.Load()), trail + (key,))
            return declaration, [owner['source'](imported[0])] + hops
        if not isinstance(expression, ast.Name):
            raise Unsupported('ASSEMBLY_FACTORY_OR_DYNAMIC_RECEIVER_UNRESOLVED')
        key = (owner['file'], expression.id)
        if key in trail:
            raise Unsupported('ASSEMBLY_IMPORT_OR_ALIAS_CYCLE_UNRESOLVED')
        if expression.id in owner['assignments']:
            assignment = owner['assignments'][expression.id]
            value = assignment.value
            factory = self.known(owner, value.func) if isinstance(value, ast.Call) else None
            if factory in {'fastapi.FastAPI', 'fastapi.APIRouter'}:
                if 'fastapi.py' in self.files or 'fastapi/__init__.py' in self.files:
                    raise Unsupported('ASSEMBLY_FRAMEWORK_SHADOW_UNRESOLVED')
                options = self.options(value)
                if value.args:
                    raise Unsupported('ASSEMBLY_CONSTRUCTOR_ARGUMENTS_UNRESOLVED')
                prefix = self.prefix(options.get('prefix')) if factory == 'fastapi.APIRouter' else ''
                return dict(kind='APPLICATION_DECLARATION' if factory == 'fastapi.FastAPI' else 'ROUTER_DECLARATION', name=expression.id,
                            source=owner['source'](assignment), prefix=prefix, constructorOptionSources=[owner['source'](item.value) for item in value.keywords],
                            resolution='FROZEN_CONSTRUCTOR_DECLARATION_NOT_RUNTIME_IDENTITY'), []
            declaration, hops = self.resolve(owner, value, trail + (key,))
            return declaration, [owner['source'](assignment)] + hops
        imported = owner['imports'].get(expression.id)
        if imported is None or not isinstance(imported[0], ast.ImportFrom):
            raise Unsupported('ASSEMBLY_BINDING_MISSING_REBOUND_OR_DYNAMIC')
        declaration, hops = self.resolve(self.target(owner, *imported), ast.Name(id=imported[1].name, ctx=ast.Load()), trail + (key,))
        return declaration, [owner['source'](imported[0])] + hops

    @staticmethod
    def options(call):
        if any(keyword.arg is None for keyword in call.keywords) or len({keyword.arg for keyword in call.keywords}) != len(call.keywords):
            raise Unsupported('ASSEMBLY_DYNAMIC_OR_DUPLICATE_OPTIONS_UNRESOLVED')
        return {keyword.arg: keyword.value for keyword in call.keywords}

    @staticmethod
    def prefix(node):
        if node is None:
            return ''
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str) or len(node.value) > 2048 or node.value and (not node.value.startswith('/') or node.value.endswith('/')):
            raise Unsupported('ASSEMBLY_PREFIX_UNRESOLVED')
        return node.value

    @staticmethod
    def identity(declaration):
        source = declaration['source']
        return source['file'], source['sourceSha256'], source['byteStart'], source['byteEndExclusive']

    def analyze(self, packet):
        if not isinstance(packet.get('handler'), list) or len(packet['handler']) != 2 or any(type(value) is not int for value in packet['handler']) or not 0 <= packet['handler'][0] < packet['handler'][1]:
            raise Unsupported('ASSEMBLY_HANDLER_ANCHOR_INVALID')
        root = self.modules.get(packet['rootFile'])
        if root is None:
            raise Unsupported('ASSEMBLY_HANDLER_OUTSIDE_CATALOGUE')
        handlers = [node for node in root['tree'].body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and [root['source'](node)['byteStart'], root['source'](node)['byteEndExclusive']] == packet['handler']]
        if len(handlers) != 1:
            raise Unsupported('ASSEMBLY_HANDLER_ANCHOR_MISMATCH')
        handler = handlers[0]
        mounts, mutations, routes, exposures = [], [], [], []
        for filename in sorted(self.modules):
            owner = self.modules[filename]
            calls = sorted((node for node in owner['nodes'] if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'include_router'), key=lambda node: (node.lineno, node.col_offset))
            for call in calls:
                self.charge()
                if len(mounts) >= 128:
                    raise Unsupported('ASSEMBLY_MOUNT_REFERENCE_LIMIT')
                direct = any(isinstance(statement, ast.Expr) and statement.value is call for statement in owner['tree'].body)
                row = dict(source=owner['source'](call), executionContext='TOP_LEVEL_LEXICAL' if direct else 'DEFERRED_OR_CONDITIONAL', resolution='UNRESOLVED')
                mounts.append(row)
                try:
                    options = self.options(call)
                    if len(call.args) != 1:
                        raise Unsupported('ASSEMBLY_INCLUDE_ARGUMENTS_UNRESOLVED')
                    parent, parent_hops = self.resolve(owner, call.func.value)
                    child, child_hops = self.resolve(owner, call.args[0])
                    if child['kind'] != 'ROUTER_DECLARATION':
                        raise Unsupported('ASSEMBLY_INCLUDE_CHILD_NOT_ROUTER')
                    row.update(parent=parent, child=child, prefix=self.prefix(options.get('prefix')), bindingSources=parent_hops + child_hops,
                               optionSources=[owner['source'](item.value) for item in call.keywords], resolution='FROZEN_INCLUDE_DECLARATION_CANDIDATE')
                    if not direct:
                        self.reasons.add('ASSEMBLY_INCLUDE_EXECUTION_CONDITION_UNRESOLVED')
                except Unsupported as invalid:
                    row['reasonCode'] = str(invalid)
                    self.reasons.add(str(invalid))
            for node in owner['nodes']:
                if isinstance(node, ast.Attribute) and node.attr in {'mount', 'add_api_route', 'add_middleware', 'middleware', 'dependency_overrides', 'dependency_overrides_provider', 'routes', 'router'}:
                    if len(mutations) >= 128:
                        raise Unsupported('ASSEMBLY_INFLUENCE_REFERENCE_LIMIT')
                    mutations.append(owner['source'](node))
        if mutations:
            self.reasons.add('ASSEMBLY_RUNTIME_ROUTE_PROVIDER_OR_MIDDLEWARE_EFFECT_UNRESOLVED')
        for decorator in handler.decorator_list:
            self.charge()
            row = dict(source=root['source'](decorator), handlerSource=root['source'](handler), resolution='UNRESOLVED')
            routes.append(row)
            try:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    raise Unsupported('ASSEMBLY_HANDLER_DECORATOR_EFFECT_UNRESOLVED')
                method = decorator.func.attr.upper()
                options = self.options(decorator)
                if len(decorator.args) > 1 or decorator.args and 'path' in options:
                    raise Unsupported('ASSEMBLY_ROUTE_ARGUMENTS_UNRESOLVED')
                path = decorator.args[0] if decorator.args else options.get('path')
                if not isinstance(path, ast.Constant) or not isinstance(path.value, str) or not path.value.startswith('/') or len(path.value) > 2048:
                    raise Unsupported('ASSEMBLY_ROUTE_PATH_UNRESOLVED')
                methods = [method] if method in METHODS else []
                if method == 'API_ROUTE' and isinstance(options.get('methods'), (ast.List, ast.Tuple)):
                    methods = [node.value if isinstance(node, ast.Constant) else None for node in options['methods'].elts]
                if not methods or len(methods) > 8 or any(value not in METHODS for value in methods):
                    raise Unsupported('ASSEMBLY_ROUTE_METHODS_UNRESOLVED')
                receiver, hops = self.resolve(root, decorator.func.value)
                row.update(receiver=receiver, path=receiver['prefix'] + path.value, methods=methods, bindingSources=hops,
                           optionSources=[root['source'](item.value) for item in decorator.keywords], resolution='FROZEN_HANDLER_ROUTE_DECLARATION_CANDIDATE')
                self.expand(receiver, row['path'], row, mounts, exposures, [], [], (), row['source'], True)
            except Unsupported as invalid:
                row['reasonCode'] = str(invalid)
                self.reasons.add(str(invalid))
        if not routes:
            self.reasons.add('ASSEMBLY_HANDLER_ROUTE_DECLARATION_UNRESOLVED')
        if routes and not exposures:
            self.reasons.add('ASSEMBLY_NO_APPLICATION_MOUNT_CANDIDATE_NOT_RUNTIME_UNREACHABILITY_PROOF')
        return dict(status='PARTIAL', handlerRoutes=routes, mountCandidates=mounts, routeExposures=exposures,
                    influenceSources=mutations, moduleSources=[owner['source'](owner['tree']) for filename, owner in sorted(self.modules.items()) if owner['raw']],
                    reasonCodes=sorted(self.reasons), assumptions=['FROZEN_ROOT_IMPORT_LAYOUT_AND_STANDARD_FRAMEWORK_FACTORY_NAMES', 'INCLUDE_AND_DECORATOR_EVENTS_ARE_CANDIDATES_NOT_PROVEN_EXECUTED', 'SAME_MODULE_ORDER_RELATIONS_ASSUME_SUCCESSFUL_LEXICAL_EXECUTION'],
                    entryInventoryQualification='SUPPLEMENTAL_HANDLER_EXPOSURES_NOT_ENTRY_SNAPSHOT_DISCOVERY')

    def expand(self, receiver, path, route, mounts, exposures, chain, order, visited, available, available_lexical):
        self.charge()
        identity = self.identity(receiver)
        if identity in visited or len(visited) >= 8:
            self.reasons.add('ASSEMBLY_MOUNT_CYCLE_OR_DEPTH_LIMIT')
            return
        if len(exposures) >= 64:
            raise Unsupported('ASSEMBLY_EXPOSURE_VARIANT_LIMIT')
        if receiver['kind'] == 'APPLICATION_DECLARATION':
            exposures.append(dict(application=receiver, path=path, methods=route['methods'], registrationSource=route['source'], mountSources=[row['source'] for row in chain],
                                  orderRelations=order, executionConditionsUnresolved=any(row['executionContext'] != 'TOP_LEVEL_LEXICAL' for row in chain),
                                  resolution='DECLARATION_MOUNT_CANDIDATE_NOT_EFFECTIVE_EXPOSURE',
                                  sourceOrderCompatibility='INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE' if 'REGISTRATION_AFTER_SAME_MODULE_INCLUDE' in order else 'CROSS_MODULE_OR_RUNTIME_ORDER_UNRESOLVED' if any(value.endswith('UNRESOLVED') for value in order) else 'FINITE_SAME_MODULE_ORDER_ONLY'))
            return
        for mount in mounts:
            self.charge()
            if mount['resolution'] != 'FROZEN_INCLUDE_DECLARATION_CANDIDATE' or self.identity(mount['child']) != identity:
                continue
            anchor = mount['source']
            lexical = mount['executionContext'] == 'TOP_LEVEL_LEXICAL'
            relation = 'DEFERRED_OR_CONDITIONAL_ORDER_UNRESOLVED' if not lexical or not available_lexical else 'CROSS_MODULE_INITIALIZATION_ORDER_UNRESOLVED' if anchor['file'] != available['file'] else 'REGISTRATION_BEFORE_SAME_MODULE_INCLUDE' if available['byteStart'] < anchor['byteStart'] else 'REGISTRATION_AFTER_SAME_MODULE_INCLUDE'
            full_path = mount['parent']['prefix'] + mount['prefix'] + path
            if len(full_path) > 2048:
                raise Unsupported('ASSEMBLY_EXPOSURE_PATH_LIMIT')
            self.expand(mount['parent'], full_path, route, mounts, exposures, chain + [mount], order + [relation], visited + (identity,), anchor, lexical)


def identity(value):
    return 'python-route:' + hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


def entries(parsed):
    result = []
    for declaration in parsed['handlerRoutes']:
        if declaration['resolution'] != 'FROZEN_HANDLER_ROUTE_DECLARATION_CANDIDATE':
            continue
        for method in declaration['methods']:
            candidates = [row for row in parsed['routeExposures'] if row['registrationSource'] == declaration['source'] and method in row['methods']
                          and row['sourceOrderCompatibility'] != 'INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE']
            if not candidates:
                binding = dict(kind='HANDLER_DECLARATION', applicationSource=None, mountSources=[], orderRelations=[], sourceOrderCompatibility='EXPOSURE_UNRESOLVED', executionConditionsUnresolved=True)
                path = declaration['path']
                result.append(dict(routeId=identity([declaration['source'], method, path, binding]), source=declaration['source'], method=method, path=path, assemblyBinding=binding))
            for candidate in candidates:
                binding = dict(kind='MOUNT_CANDIDATE', applicationSource=candidate['application']['source'], mountSources=candidate['mountSources'],
                               orderRelations=candidate['orderRelations'], sourceOrderCompatibility=candidate['sourceOrderCompatibility'], executionConditionsUnresolved=candidate['executionConditionsUnresolved'])
                path = candidate['path']
                result.append(dict(routeId=identity([declaration['source'], method, path, binding]), source=declaration['source'], method=method, path=path, assemblyBinding=binding))
    return result


def analyze(packet):
    assembly = Assembly(packet)
    handlers, candidates, calls, unresolved = [], [], [], []
    for filename, owner in sorted(assembly.modules.items()):
        source = owner['source']
        for handler in owner['nodes']:
            if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorators = [node for node in handler.decorator_list if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                          and node.func.attr.upper() in METHODS | {'API_ROUTE', 'ROUTE', 'WEBSOCKET', 'WEBSOCKET_ROUTE'}]
            if not decorators:
                continue
            if len(handlers) >= 64:
                raise Unsupported('COVERAGE_HANDLER_LIMIT')
            handler_source = source(handler)
            row = dict(handlerSource=handler_source, methodName=handler.name, handlerLine=handler.lineno)
            handlers.append(row)
            if handler not in owner['tree'].body:
                unresolved.append(dict(source=handler_source, reasonCode='COVERAGE_NESTED_OR_CLASS_ROUTE_UNRESOLVED'))
                continue
            parsed = assembly.analyze(dict(rootFile=filename, handler=[handler_source['byteStart'], handler_source['byteEndExclusive']]))
            for declaration in parsed['handlerRoutes']:
                if declaration['resolution'] != 'FROZEN_HANDLER_ROUTE_DECLARATION_CANDIDATE':
                    unresolved.append(dict(source=declaration['source'], reasonCode=declaration.get('reasonCode', 'COVERAGE_ROUTE_UNRESOLVED')))
            for candidate in entries(parsed):
                candidates.append(dict(candidate, handlerSource=handler_source, handlerName=handler.name, handlerLine=handler.lineno))
                if len(candidates) > 128:
                    raise Unsupported('COVERAGE_ROUTE_LIMIT')
        class Calls(ast.NodeVisitor):
            def __init__(self):
                self.owners = []

            def visit_FunctionDef(self, node):
                self.owners.append(source(node))
                for statement in node.body:
                    self.visit(statement)
                self.owners.pop()

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_Lambda(self, node):
                unresolved.append(dict(source=source(node), reasonCode='COVERAGE_LAMBDA_CALL_CONTEXT_UNRESOLVED'))

            def visit_Call(self, node):
                if isinstance(node.func, ast.Attribute) and node.func.attr in {'execute', 'scalar', 'scalars'}:
                    if len(calls) >= 128:
                        raise Unsupported('COVERAGE_OPERATION_CANDIDATE_LIMIT')
                    calls.append(dict(source=source(node), handlerSource=self.owners[-1] if self.owners else None,
                                      method=node.func.attr, resolution='METHOD_NAME_CANDIDATE_NOT_SQL_OR_EXECUTION_PROOF'))
                self.generic_visit(node)
        Calls().visit(owner['tree'])
    if len(unresolved) > 128:
        raise Unsupported('COVERAGE_UNRESOLVED_POSITION_LIMIT')
    return dict(status='PARTIAL', enumerationDomain='FROZEN_FASTAPI_ROUTE_DECLARATIONS_AND_EXECUTE_NAME_CANDIDATES_ONLY',
                handlers=handlers, routeCandidates=candidates, operationCandidates=calls, unresolvedPositions=unresolved,
                moduleSources=[owner['source'](owner['tree']) for filename, owner in sorted(assembly.modules.items()) if owner['raw']],
                reasonCodes=['COVERAGE_CANDIDATE_SET_NOT_COMPLETE_LANGUAGE_RUNTIME_ENTRY_SQL_RESOURCE_OR_POLICY_PROOF'])


def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass
    result = dict(version=VERSION, parserVersion='.'.join(str(part) for part in sys.version_info[:3]), boundary=BOUNDARY, status='UNRESOLVED', reasonCode=None)
    try:
        raw = sys.stdin.buffer.read(524289)
        if len(raw) > 524288:
            raise Unsupported('ASSEMBLY_PACKET_BYTES_LIMIT')
        result.update(analyze(json.loads(raw)))
    except Unsupported as unsupported:
        result['reasonCode'] = str(unsupported)
    except (KeyError, TypeError, ValueError, SyntaxError, RecursionError, UnicodeError):
        result['reasonCode'] = 'ASSEMBLY_AST_PARSE_OR_PACKET_UNSUPPORTED'
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
