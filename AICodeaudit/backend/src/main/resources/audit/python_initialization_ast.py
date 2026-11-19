import ast
import hashlib
import json
import math
from pathlib import PurePosixPath
import sys
import warnings


VERSION = 'python-source-initialization-events/1'
BOUNDARY = 'CONDITIONAL_SOURCE_EVENT_ORDER_NOT_EFFECTIVE_DEPLOYMENT_INSTANCE_PROVIDER_IDENTITY_OR_POLICY_PROOF'


class Unsupported(Exception):
    pass


class Returned(Exception):
    def __init__(self, value):
        self.value = value


class Initialization:
    def __init__(self, packet):
        self.files = packet['files']
        if not isinstance(self.files, dict) or not self.files or len(self.files) > 32:
            raise Unsupported('INITIALIZATION_SOURCE_SET_INVALID_OR_LIMIT')
        self.modules = {}
        self.work = 0
        self.total_events = 0
        self.event_bytes = 0
        total_bytes = 0
        total_nodes = 0
        for filename, text in sorted(self.files.items()):
            path = PurePosixPath(filename)
            if not isinstance(text, str) or not filename.endswith('.py') or str(path) != filename or path.is_absolute() or '..' in path.parts or any(character in filename for character in ('\\', ':', '\x00')) or len(filename.encode('utf-8')) > 512:
                raise Unsupported('INITIALIZATION_PATH_OR_SOURCE_INVALID')
            raw = text.encode('utf-8')
            total_bytes += len(raw)
            if len(raw) > 65536 or total_bytes > 262144:
                raise Unsupported('INITIALIZATION_SOURCE_BYTES_LIMIT')
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', SyntaxWarning)
                tree = ast.parse(text, filename='<frozen-initialization-source>')
            total_nodes += sum(1 for _ in ast.walk(tree))
            if total_nodes > 20000:
                raise Unsupported('INITIALIZATION_AST_NODE_LIMIT')
            offsets = [0]
            for line in raw.splitlines(keepends=True):
                offsets.append(offsets[-1] + len(line))
            self.modules[filename] = dict(tree=tree, raw=raw, offsets=offsets)
        handler_file = packet['rootFile']
        if handler_file not in self.modules:
            raise Unsupported('INITIALIZATION_HANDLER_MODULE_MISSING')
        anchors = [node for node in ast.walk(self.modules[handler_file]['tree'])
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and [self.source(handler_file, node)['byteStart'], self.source(handler_file, node)['byteEndExclusive']] == packet['handler']]
        if len(anchors) != 1:
            raise Unsupported('INITIALIZATION_HANDLER_ANCHOR_MISMATCH')

    def charge(self):
        self.work += 1
        if self.work > 32768:
            raise Unsupported('INITIALIZATION_WORK_LIMIT')

    def source(self, filename, node=None):
        module = self.modules[filename]
        raw = module['raw']
        if node is None:
            lines = raw.split(b'\n')
            return dict(file=filename, sourceSha256=hashlib.sha256(raw).hexdigest(), byteStart=0,
                        byteEndExclusive=len(raw), line=1, column=1, endLine=len(lines),
                        endColumnExclusive=len(lines[-1].decode('utf-8').encode('utf-16-le')) // 2 + 1, nodeKind='Module')
        start = module['offsets'][node.lineno - 1] + node.col_offset
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.decorator_list:
            first = node.decorator_list[0]
            line_start = module['offsets'][first.lineno - 1]
            line = raw[line_start:module['offsets'][first.lineno]]
            start = line_start + len(line) - len(line.lstrip(b' \t'))
            if raw[start:start + 1] != b'@':
                raise Unsupported('INITIALIZATION_DECORATOR_ANCHOR_UNRESOLVED')
        end = module['offsets'][node.end_lineno - 1] + node.end_col_offset
        prefix = raw[:start].decode('utf-8')
        suffix = raw[:end].decode('utf-8')
        return dict(file=filename, sourceSha256=hashlib.sha256(raw).hexdigest(),
                    byteStart=start, byteEndExclusive=end,
                    line=prefix.count('\n') + 1, column=len(prefix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2 + 1,
                    endLine=suffix.count('\n') + 1, endColumnExclusive=len(suffix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2 + 1,
                    nodeKind=type(node).__name__)

    def emit(self, kind, filename, node=None, **values):
        self.charge()
        if len(self.events) >= 512 or self.total_events >= 4096:
            raise Unsupported('INITIALIZATION_EVENT_LIMIT')
        row = dict(sequence=len(self.events), kind=kind, activationId=self.activation,
                   source=self.source(filename, node))
        row.update(values)
        size = len(json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8'))
        if size > 8192 or self.event_bytes + size > 131072:
            raise Unsupported('INITIALIZATION_EVENT_BYTES_LIMIT')
        self.events.append(row)
        self.total_events += 1
        self.event_bytes += size

    def candidate(self, kind, filename, node, **values):
        result = dict(kind=kind, file=filename, byteStart=self.source(filename, node)['byteStart'], activationId=self.activation)
        result.update(values)
        return result

    def module_path(self, parts):
        if not parts or any(not part.isidentifier() for part in parts):
            raise Unsupported('INITIALIZATION_IMPORT_NAME_UNRESOLVED')
        paths = [path for path in ('/'.join(parts) + '.py', '/'.join(parts) + '/__init__.py') if path in self.modules]
        if len(paths) > 1:
            raise Unsupported('INITIALIZATION_IMPORT_MODULE_AMBIGUOUS')
        if not paths:
            if parts[0] + '.py' in self.modules or any(name.startswith(parts[0] + '/') for name in self.modules):
                raise Unsupported('INITIALIZATION_LOCAL_IMPORT_MISSING_OR_NAMESPACE')
            return None
        if any('/'.join(parts[:index]) + '/__init__.py' not in self.modules for index in range(1, len(parts))):
            raise Unsupported('INITIALIZATION_PACKAGE_INITIALIZER_MISSING')
        return paths[0]

    def load(self, parts, filename, node):
        target = self.module_path(parts)
        if target is None:
            self.reasons.add('INITIALIZATION_EXTERNAL_IMPORT_EFFECTS_UNRESOLVED')
            self.emit('EXTERNAL_IMPORT_ASSUMPTION', filename, node, module='.'.join(parts))
            return dict(kind='EXTERNAL_MODULE', name='.'.join(parts))
        for index in range(1, len(parts)):
            self.enter('/'.join(parts[:index]) + '/__init__.py')
        self.enter(target)
        if len(parts) > 1:
            parent = '/'.join(parts[:-1]) + '/__init__.py'
            self.environments[parent][parts[-1]] = dict(kind='MODULE', file=target)
        return dict(kind='MODULE', file=target)

    def enter(self, filename):
        state = self.states.get(filename)
        if state is not None:
            self.emit('IMPORT_CACHE_REFERENCE', filename, state=state)
            if state == 'INITIALIZING':
                self.reasons.add('INITIALIZATION_CIRCULAR_PARTIAL_MODULE')
            return
        self.states[filename] = 'INITIALIZING'
        environment = self.environments.setdefault(filename, {})
        previous = self.activation
        self.activation = 'module:' + filename
        self.emit('MODULE_ENTER', filename)
        try:
            self.statements(filename, self.modules[filename]['tree'].body, environment, False)
            self.states[filename] = 'INITIALIZED_UNDER_ASSUMPTIONS'
            self.emit('MODULE_EXIT', filename)
        finally:
            self.activation = previous

    def resolve(self, filename, expression, environment):
        self.charge()
        if isinstance(expression, ast.Name):
            if expression.id not in environment:
                raise Unsupported('INITIALIZATION_NAME_BINDING_UNRESOLVED')
            return environment[expression.id]
        if isinstance(expression, ast.Attribute):
            owner = self.resolve(filename, expression.value, environment)
            if owner['kind'] == 'MODULE':
                found = self.environments[owner['file']].get(expression.attr)
                if found is None:
                    raise Unsupported('INITIALIZATION_MODULE_ATTRIBUTE_UNRESOLVED')
                return found
            return dict(kind='ATTRIBUTE_CANDIDATE', owner=owner, name=expression.attr)
        if isinstance(expression, ast.Constant):
            if isinstance(expression.value, float) and not math.isfinite(expression.value):
                raise Unsupported('INITIALIZATION_NONFINITE_LITERAL_UNRESOLVED')
            if not isinstance(expression.value, (str, int, float, bool, type(None))):
                raise Unsupported('INITIALIZATION_LITERAL_TYPE_UNRESOLVED')
            return dict(kind='LITERAL', value=expression.value)
        if isinstance(expression, ast.Dict):
            for key, value in zip(expression.keys, expression.values):
                if key is None:
                    raise Unsupported('INITIALIZATION_DICTIONARY_UNPACKING_UNRESOLVED')
                self.resolve(filename, key, environment)
                self.resolve(filename, value, environment)
            return self.candidate('CONTAINER_CANDIDATE', filename, expression)
        if isinstance(expression, (ast.List, ast.Tuple, ast.Set)):
            children = list(ast.iter_child_nodes(expression))
            for child in children:
                if not isinstance(child, ast.expr_context):
                    self.resolve(filename, child, environment)
            return self.candidate('CONTAINER_CANDIDATE', filename, expression)
        if isinstance(expression, ast.Call):
            if any(isinstance(argument, ast.Starred) for argument in expression.args) or any(keyword.arg is None for keyword in expression.keywords):
                raise Unsupported('INITIALIZATION_DYNAMIC_ARGUMENTS_UNRESOLVED')
            function = self.resolve(filename, expression.func, environment)
            arguments = [self.resolve(filename, argument, environment) for argument in expression.args]
            keywords = {keyword.arg: self.resolve(filename, keyword.value, environment) for keyword in expression.keywords}
            self.emit('CALL_CANDIDATE', filename, expression, callee=function, arguments=arguments, keywords=keywords)
            external = function
            while external.get('kind') == 'ATTRIBUTE_CANDIDATE':
                external = external['owner']
            if external.get('kind') in {'EXTERNAL_MODULE', 'EXTERNAL_SYMBOL'} and external.get('module', external.get('name')) in {'sys', 'importlib', 'builtins'}:
                raise Unsupported('INITIALIZATION_DYNAMIC_IMPORT_OR_RUNTIME_MUTATION_UNRESOLVED')
            if function['kind'] == 'FUNCTION':
                return self.invoke(filename, expression, function, arguments, keywords)
            self.reasons.add('INITIALIZATION_OPAQUE_CALL_EFFECTS_UNRESOLVED')
            return self.candidate('CALL_RESULT_CANDIDATE', filename, expression, callee=function)
        raise Unsupported('INITIALIZATION_EXPRESSION_UNRESOLVED:' + type(expression).__name__)

    def invoke(self, filename, node, function, arguments, keywords):
        owner = function['file']
        declaration = self.functions[(owner, function['byteStart'])]
        if isinstance(declaration, ast.AsyncFunctionDef):
            self.reasons.add('INITIALIZATION_ASYNC_CALL_BODY_NOT_EXECUTED')
            return self.candidate('COROUTINE_CANDIDATE', filename, node)
        if len(self.stack) >= 8 or (owner, declaration.name) in self.stack:
            raise Unsupported('INITIALIZATION_RECURSIVE_OR_CALL_DEPTH_LIMIT')
        parameters = list(declaration.args.posonlyargs) + list(declaration.args.args)
        if declaration.args.vararg or declaration.args.kwarg or declaration.args.kwonlyargs or len(arguments) > len(parameters):
            raise Unsupported('INITIALIZATION_FUNCTION_PARAMETERS_UNRESOLVED')
        local = dict(self.environments[owner])
        for statement in declaration.body:
            for child in ast.walk(statement):
                if isinstance(child, (ast.Global, ast.Nonlocal, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    raise Unsupported('INITIALIZATION_NONLOCAL_OR_NESTED_SCOPE_UNRESOLVED')
                if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                    local.pop(child.id, None)
                if isinstance(child, (ast.Import, ast.ImportFrom)):
                    for alias in child.names:
                        local.pop(alias.asname or (alias.name.split('.')[0] if isinstance(child, ast.Import) else alias.name), None)
        assigned = set()
        for parameter, value in zip(parameters, arguments):
            assigned.add(parameter.arg)
            local[parameter.arg] = value
        for name, value in keywords.items():
            if name in assigned or name not in [parameter.arg for parameter in declaration.args.args]:
                raise Unsupported('INITIALIZATION_FUNCTION_ARGUMENT_BINDING_UNRESOLVED')
            assigned.add(name)
            local[name] = value
        defaults = self.defaults[(owner, function['byteStart'])]
        for parameter in parameters:
            if parameter.arg not in assigned:
                if parameter.arg not in defaults:
                    raise Unsupported('INITIALIZATION_REQUIRED_ARGUMENT_UNRESOLVED')
                local[parameter.arg] = defaults[parameter.arg]
        previous = self.activation
        self.activation = self.root + ':call:' + str(self.calls)
        self.calls += 1
        self.stack.append((owner, declaration.name))
        self.emit('FUNCTION_CALL_ENTER', owner, declaration, callerSource=self.source(filename, node))
        result = dict(kind='LITERAL', value=None)
        try:
            self.statements(owner, declaration.body, local, True)
        except Returned as returned:
            result = returned.value
        finally:
            self.stack.pop()
            self.activation = previous
        self.emit('FUNCTION_CALL_RETURN', filename, node, returned=result)
        return result

    def imports(self, filename, node, environment):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split('.')
                value = self.load(parts, filename, node)
                if not alias.asname and len(parts) > 1:
                    value = dict(kind='MODULE', file=self.module_path(parts[:1])) if value['kind'] == 'MODULE' else dict(kind='EXTERNAL_MODULE', name=parts[0])
                environment[alias.asname or parts[0]] = value
            return
        parts = node.module.split('.') if node.module else []
        if node.level:
            package = list(PurePosixPath(filename).parent.parts)
            if node.level > len(package):
                raise Unsupported('INITIALIZATION_RELATIVE_IMPORT_ROOT_UNRESOLVED')
            parts = package[:len(package) - node.level + 1] + parts
        module = self.load(parts, filename, node)
        for alias in node.names:
            if alias.name == '*':
                raise Unsupported('INITIALIZATION_STAR_IMPORT_UNRESOLVED')
            if module['kind'] == 'MODULE':
                value = self.environments[module['file']].get(alias.name)
                if value is None:
                    if '__getattr__' in self.environments[module['file']]:
                        raise Unsupported('INITIALIZATION_DYNAMIC_MODULE_ATTRIBUTE_UNRESOLVED')
                    value = self.load(parts + [alias.name], filename, node)
                    if value['kind'] != 'MODULE':
                        raise Unsupported('INITIALIZATION_FROM_IMPORT_BINDING_UNRESOLVED')
            else:
                value = dict(kind='EXTERNAL_SYMBOL', module=module['name'], name=alias.name)
            environment[alias.asname or alias.name] = value

    def statements(self, filename, statements, environment, in_function):
        for node in statements:
            self.charge()
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.emit('IMPORT_REQUEST', filename, node)
                self.imports(filename, node, environment)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if in_function:
                    raise Unsupported('INITIALIZATION_CLOSURE_DEFINITION_UNRESOLVED')
                self.emit('FUNCTION_DEFINITION', filename, node, name=node.name)
                if node.decorator_list or node.returns is not None or any(parameter.annotation is not None for parameter in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)):
                    self.reasons.add('INITIALIZATION_DEFINITION_TIME_EFFECTS_UNRESOLVED')
                function = self.candidate('FUNCTION', filename, node, name=node.name)
                self.functions[(filename, function['byteStart'])] = node
                parameters = list(node.args.posonlyargs) + list(node.args.args)
                defaults = {}
                for parameter, default in zip(parameters[len(parameters) - len(node.args.defaults):], node.args.defaults):
                    defaults[parameter.arg] = self.resolve(filename, default, environment)
                for default in node.args.kw_defaults:
                    if default is not None:
                        self.resolve(filename, default, environment)
                self.defaults[(filename, function['byteStart'])] = defaults
                if node.decorator_list:
                    function = dict(function, kind='DECORATED_FUNCTION_CANDIDATE')
                environment[node.name] = function
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                if isinstance(node, ast.AnnAssign):
                    self.reasons.add('INITIALIZATION_ANNOTATION_EVALUATION_MODE_AND_EFFECTS_UNRESOLVED')
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if node.value is None:
                    raise Unsupported('INITIALIZATION_ANNOTATION_ONLY_BINDING_UNRESOLVED')
                value = self.resolve(filename, node.value, environment)
                for target in targets:
                    if isinstance(target, ast.Name):
                        environment[target.id] = value
                        self.emit('BINDING_WRITE', filename, node, name=target.id, value=value)
                    elif isinstance(target, ast.Subscript):
                        key = target.slice.value if type(target.slice).__name__ == 'Index' else target.slice
                        receiver = self.resolve(filename, target.value, environment)
                        external = receiver
                        while external.get('kind') == 'ATTRIBUTE_CANDIDATE':
                            external = external['owner']
                        if external.get('kind') in {'EXTERNAL_MODULE', 'EXTERNAL_SYMBOL'} and external.get('module', external.get('name')) in {'sys', 'importlib', 'builtins'}:
                            raise Unsupported('INITIALIZATION_DYNAMIC_IMPORT_OR_RUNTIME_MUTATION_UNRESOLVED')
                        self.emit('SUBSCRIPT_WRITE', filename, node, receiver=receiver,
                                  key=self.resolve(filename, key, environment), value=value)
                    else:
                        raise Unsupported('INITIALIZATION_ASSIGNMENT_TARGET_UNRESOLVED')
            elif isinstance(node, ast.Expr):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    continue
                self.resolve(filename, node.value, environment)
            elif isinstance(node, ast.Return) and in_function:
                value = self.resolve(filename, node.value, environment) if node.value else dict(kind='LITERAL', value=None)
                self.emit('RETURN_VALUE', filename, node, value=value)
                raise Returned(value)
            elif isinstance(node, ast.Pass):
                continue
            else:
                self.emit('UNRESOLVED_STATEMENT', filename, node, statementKind=type(node).__name__)
                raise Unsupported('INITIALIZATION_CONTROL_OR_EFFECT_UNRESOLVED:' + type(node).__name__)

    def analyze(self):
        scenarios = []
        for root in sorted(self.modules):
            self.root = root
            self.activation = 'module:' + root
            self.states, self.environments, self.functions, self.defaults = {}, {}, {}, {}
            self.events, self.stack, self.calls = [], [], 0
            self.reasons = {'INITIALIZATION_ROOT_IS_IMPORT_HYPOTHESIS_NOT_DEPLOYMENT_EVIDENCE',
                            'INITIALIZATION_ASSUMES_NORMAL_RETURNS_NO_HIDDEN_BINDING_MUTATIONS'}
            completed = False
            try:
                parts = list(PurePosixPath(root).with_suffix('').parts)
                if parts[-1] == '__init__':
                    parts.pop()
                if parts:
                    self.load(parts, root, self.modules[root]['tree'].body[0] if self.modules[root]['tree'].body else None)
                else:
                    raise Unsupported('INITIALIZATION_IMPORT_ROOT_UNRESOLVED')
                completed = True
            except Unsupported as unsupported:
                self.reasons.add(str(unsupported))
            scenarios.append(dict(rootFile=root, rootMode='IMPORT_MODULE_HYPOTHESIS', events=self.events,
                                  prefixOnly=not completed, reasonCodes=sorted(self.reasons)))
        sources = [self.source(filename) for filename, module in sorted(self.modules.items()) if module['raw']]
        return dict(status='PARTIAL', moduleSources=sources, scenarios=scenarios,
                    reasonCodes=['INITIALIZATION_EFFECTIVE_STARTUP_EXTERNAL_MUTATIONS_AND_POLICY_UNRESOLVED'],
                    emptyModuleFiles=[filename for filename, module in sorted(self.modules.items()) if not module['raw']])


def analyze(packet):
    return Initialization(packet).analyze()


def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass
    result = dict(version=VERSION, boundary=BOUNDARY, parserVersion='.'.join(str(part) for part in sys.version_info[:3]), status='UNRESOLVED')
    try:
        raw = sys.stdin.buffer.read(524289)
        if len(raw) > 524288:
            raise Unsupported('INITIALIZATION_PACKET_BYTES_LIMIT')
        result.update(analyze(json.loads(raw)))
    except Unsupported as unsupported:
        result['reasonCode'] = str(unsupported)
    except (KeyError, TypeError, ValueError, SyntaxError, RecursionError, UnicodeError):
        result['reasonCode'] = 'INITIALIZATION_AST_PARSE_OR_PACKET_UNSUPPORTED'
    print(json.dumps(result, sort_keys=True, separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    main()
