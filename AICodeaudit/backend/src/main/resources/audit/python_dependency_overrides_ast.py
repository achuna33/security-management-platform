import ast
from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath
import sys
import warnings


VERSION = 'python-source-dependency-overrides/1'
BOUNDARY = 'FINITE_SOURCE_ORDER_DICTIONARY_TRANSFORMS_NOT_EFFECTIVE_APPLICATION_IMPORT_ORDER_PROVIDER_IDENTITY_SUBJECT_OR_POLICY_PROOF'


class Unsupported(Exception):
    pass


def analyze(packet):
    files = packet['files']
    if not isinstance(files, dict) or not files or len(files) > 32:
        raise Unsupported('OVERRIDE_SOURCE_SET_INVALID_OR_LIMIT')
    if sum(len(text.encode('utf-8')) for text in files.values()) > 262144:
        raise Unsupported('OVERRIDE_SOURCE_BYTES_LIMIT')
    modules = {}
    reasons = {'EFFECTIVE_IMPORT_ORDER_APPLICATION_INITIALIZATION_EXTERNAL_OVERRIDE_AND_PROVIDER_IDENTITY_UNRESOLVED'}
    work = 0
    node_count = 0

    def charge():
        nonlocal work
        work += 1
        if work > 8192:
            raise Unsupported('OVERRIDE_RELATION_WORK_LIMIT')

    def module(filename):
        nonlocal node_count
        charge()
        if filename in modules:
            return modules[filename]
        if filename not in files:
            raise Unsupported('OVERRIDE_MODULE_OUTSIDE_FROZEN_SOURCE_SET')
        if not isinstance(filename, str) or not filename.endswith('.py') or len(filename.encode()) > 512 or str(PurePosixPath(filename)) != filename or PurePosixPath(filename).is_absolute() or '..' in PurePosixPath(filename).parts or any(character in filename for character in ('\\', ':', '\x00')):
            raise Unsupported('OVERRIDE_PATH_INVALID')
        raw = files[filename].encode('utf-8')
        if len(raw) > 65536:
            raise Unsupported('OVERRIDE_SINGLE_SOURCE_LIMIT')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            tree = ast.parse(raw.decode('utf-8'), filename='<frozen-override-source>')
        nodes = list(ast.walk(tree))
        node_count += len(nodes)
        if node_count > 20000:
            raise Unsupported('OVERRIDE_AST_WORK_LIMIT')
        offsets = [0]
        for line in raw.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))

        def source(node):
            charge()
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
                        raise Unsupported('OVERRIDE_DECORATOR_ANCHOR_UNRESOLVED')

            def position(offset):
                prefix = raw[:offset].decode('utf-8')
                return prefix.count('\n') + 1, len(prefix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2 + 1

            line, column = position(start)
            end_line, end_column = position(end)
            return dict(file=filename, sourceSha256=hashlib.sha256(raw).hexdigest(), byteStart=start, byteEndExclusive=end,
                        line=line, column=column, endLine=end_line, endColumnExclusive=end_column, nodeKind=type(node).__name__)

        counts = Counter()

        def bound_names(node):
            charge()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                counts[node.name] += 1
                expressions = list(node.decorator_list)
                if isinstance(node, ast.ClassDef):
                    expressions += node.bases + [keyword.value for keyword in node.keywords]
                    for statement in node.body:
                        for child in ast.walk(statement):
                            if isinstance(child, ast.Global):
                                for name in child.names:
                                    counts[name] += 1
                else:
                    arguments = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                    expressions += list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]
                    expressions += [argument.annotation for argument in arguments + [argument for argument in (node.args.vararg, node.args.kwarg) if argument is not None] if argument.annotation is not None]
                    if node.returns is not None:
                        expressions.append(node.returns)
                for expression in expressions:
                    bound_names(expression)
                return
            if isinstance(node, ast.Lambda):
                for default in list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]:
                    bound_names(default)
                return
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                for child in ast.walk(node):
                    if isinstance(child, ast.NamedExpr):
                        bound_names(child.target)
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
                bound_names(child)

        for statement in tree.body:
            bound_names(statement)
        imports = {}
        definitions = {}
        assignments = {}
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and counts[statement.name] == 1:
                definitions[statement.name] = statement
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name) and counts[statement.targets[0].id] == 1:
                assignments[statement.targets[0].id] = statement
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                for alias in statement.names:
                    name = alias.asname or (alias.name.split('.')[0] if isinstance(statement, ast.Import) else alias.name)
                    if counts[name] == 1 and alias.name != '*':
                        imports[name] = (statement, alias)
        if counts['*']:
            imports.clear()
            definitions.clear()
            assignments.clear()
            reasons.add('OVERRIDE_STAR_IMPORT_BINDINGS_UNRESOLVED')
        result = dict(file=filename, raw=raw, tree=tree, nodes=nodes, source=source, imports=imports, definitions=definitions, assignments=assignments,
                      parents={child: parent for parent in nodes for child in ast.iter_child_nodes(parent)})
        modules[filename] = result
        return result

    def target(owner, statement, alias):
        parts = (statement.module or '').split('.') if isinstance(statement, ast.ImportFrom) and statement.module else alias.name.split('.') if isinstance(statement, ast.Import) else []
        if isinstance(statement, ast.ImportFrom) and statement.level:
            package = list(PurePosixPath(owner['file']).parent.parts)
            if statement.level > len(package):
                raise Unsupported('OVERRIDE_RELATIVE_IMPORT_ROOT_UNRESOLVED')
            parts = package[:len(package) - statement.level + 1] + parts
        if not parts or any(not part.isidentifier() for part in parts):
            raise Unsupported('OVERRIDE_MODULE_NAME_UNRESOLVED')
        candidates = [path for path in ('/'.join(parts) + '.py', '/'.join(parts) + '/__init__.py') if path in files]
        if len(candidates) != 1:
            raise Unsupported('OVERRIDE_MODULE_MISSING_OR_AMBIGUOUS')
        for index in range(1, len(parts)):
            if '/'.join(parts[:index]) + '/__init__.py' not in files:
                raise Unsupported('OVERRIDE_NAMESPACE_OR_IMPORT_ROOT_UNRESOLVED')
        return module(candidates[0])

    def known_name(owner, expression):
        if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
            imported = owner['imports'].get(expression.value.id)
            if imported is not None and isinstance(imported[0], ast.Import) and (imported[1].asname or '.' not in imported[1].name):
                return imported[1].name + '.' + expression.attr
        if isinstance(expression, ast.Name) and expression.id in owner['imports']:
            statement, alias = owner['imports'][expression.id]
            if isinstance(statement, ast.ImportFrom) and not statement.level:
                return (statement.module or '') + '.' + alias.name
        return None

    def resolve(owner, expression, trail=(), depth=0):
        charge()
        if depth >= 8:
            raise Unsupported('OVERRIDE_BINDING_DEPTH_LIMIT')
        if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
            imported = owner['imports'].get(expression.value.id)
            if imported is None or not isinstance(imported[0], ast.Import) or not imported[1].asname and '.' in imported[1].name:
                raise Unsupported('OVERRIDE_MODULE_ATTRIBUTE_UNRESOLVED')
            destination = target(owner, *imported)
            return resolve(destination, ast.Name(id=expression.attr, ctx=ast.Load()), trail, depth + 1)
        if not isinstance(expression, ast.Name):
            raise Unsupported('OVERRIDE_DYNAMIC_DECLARATION_EXPRESSION_UNRESOLVED')
        key = (owner['file'], expression.id)
        if key in trail:
            raise Unsupported('OVERRIDE_IMPORT_OR_ALIAS_CYCLE_UNRESOLVED')
        if expression.id in owner['definitions']:
            function = owner['definitions'][expression.id]
            return dict(kind='FUNCTION_DECLARATION', name=function.name, source=owner['source'](function),
                        resolution='DECLARATION_WITH_DECORATOR_EFFECT_UNRESOLVED' if function.decorator_list else 'FROZEN_DECLARATION_RELATION'), owner, function
        if expression.id in owner['assignments']:
            assignment = owner['assignments'][expression.id]
            value = assignment.value
            if isinstance(value, ast.Call) and known_name(owner, value.func) in {'fastapi.FastAPI', 'fastapi.APIRouter'}:
                if 'fastapi.py' in files or 'fastapi/__init__.py' in files:
                    raise Unsupported('OVERRIDE_APPLICATION_FACTORY_SHADOW_UNRESOLVED')
                return dict(kind='APPLICATION_DECLARATION' if known_name(owner, value.func) == 'fastapi.FastAPI' else 'ROUTER_DECLARATION', name=expression.id,
                            source=owner['source'](assignment), resolution='FROZEN_CONSTRUCTOR_DECLARATION_NOT_RUNTIME_IDENTITY'), owner, assignment
            return resolve(owner, value, trail + (key,), depth + 1)
        imported = owner['imports'].get(expression.id)
        if imported is None or not isinstance(imported[0], ast.ImportFrom):
            raise Unsupported('OVERRIDE_BINDING_MISSING_REBOUND_OR_DYNAMIC')
        statement, alias = imported
        return resolve(target(owner, statement, alias), ast.Name(id=alias.name, ctx=ast.Load()), trail + (key,), depth + 1)

    def identity(declaration):
        source = declaration['source']
        return (source['file'], source['sourceSha256'], source['byteStart'], source['byteEndExclusive'])

    for filename in sorted(files):
        module(filename)
    root = module(packet['rootFile'])
    handlers = [node for node in root['tree'].body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and [root['source'](node)['byteStart'], root['source'](node)['byteEndExclusive']] == packet['handler']]
    if len(handlers) != 1:
        raise Unsupported('OVERRIDE_HANDLER_ANCHOR_MISMATCH')
    handler_receivers = []
    for decorator in handlers[0].decorator_list:
        if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) and decorator.func.attr in {'get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'api_route'}:
            try:
                declaration, _, _ = resolve(root, decorator.func.value)
                handler_receivers.append(declaration)
            except Unsupported as unsupported:
                reasons.add(str(unsupported))

    replacement_dependencies = []
    visited = set()
    active_dependencies = set()

    def dependencies(owner, function, depth=0):
        key = (owner['file'], function.name, owner['source'](function)['byteStart'])
        if key in active_dependencies:
            reasons.add('OVERRIDE_REPLACEMENT_DEPENDENCY_CYCLE_UNRESOLVED')
            return
        if key in visited:
            return
        visited.add(key)
        if depth >= 8:
            reasons.add('OVERRIDE_REPLACEMENT_DEPENDENCY_DEPTH_LIMIT')
            return
        active_dependencies.add(key)
        positional = function.args.posonlyargs + function.args.args
        defaults = [None] * (len(positional) - len(function.args.defaults)) + function.args.defaults
        for parameter, default in zip(positional + function.args.kwonlyargs, defaults + function.args.kw_defaults):
            candidates = [default] if default is not None else []
            annotation = parameter.annotation
            if isinstance(annotation, ast.Subscript) and known_name(owner, annotation.value) in {'typing.Annotated', 'typing_extensions.Annotated'} and isinstance(annotation.slice, ast.Tuple):
                candidates += annotation.slice.elts[1:]
            for call in candidates:
                if not isinstance(call, ast.Call) or known_name(owner, call.func) not in {'fastapi.Depends', 'fastapi.Security'}:
                    continue
                if len(replacement_dependencies) >= 64:
                    raise Unsupported('OVERRIDE_REPLACEMENT_DEPENDENCY_LIMIT')
                row = dict(ownerSource=owner['source'](function), dependencySource=owner['source'](call), provider=None, resolution='UNRESOLVED', reasonCode=None)
                replacement_dependencies.append(row)
                try:
                    keywords = {keyword.arg: keyword.value for keyword in call.keywords}
                    provider = call.args[0] if len(call.args) == 1 and 'dependency' not in keywords else keywords.get('dependency') if not call.args else None
                    if len(keywords) != len(call.keywords) or None in keywords or any(name not in {'dependency', 'use_cache', 'scope', 'scopes'} for name in keywords):
                        raise Unsupported('OVERRIDE_REPLACEMENT_DEPENDENCY_OPTIONS_UNRESOLVED')
                    declaration, destination, nested = resolve(owner, provider)
                    row['provider'] = declaration
                    if declaration['kind'] != 'FUNCTION_DECLARATION' or declaration['resolution'] != 'FROZEN_DECLARATION_RELATION':
                        raise Unsupported('OVERRIDE_REPLACEMENT_PROVIDER_KIND_OR_DECORATOR_UNRESOLVED')
                    row['resolution'] = 'FROZEN_DEPENDENCY_DECLARATION_RELATION'
                    dependencies(destination, nested, depth + 1)
                except Unsupported as unsupported:
                    row['reasonCode'] = str(unsupported)
                    reasons.add(str(unsupported))
        active_dependencies.remove(key)

    rows = []
    states = {}
    unknown_receiver_files = set()
    for owner in [modules[filename] for filename in sorted(modules)]:
        references = [node for node in owner['nodes'] if isinstance(node, ast.Attribute) and node.attr == 'dependency_overrides']
        references += [node for node in owner['nodes'] if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {'getattr', 'setattr', 'delattr'} and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'dependency_overrides']
        references.sort(key=lambda node: (node.lineno, node.col_offset))
        for reference in references:
            charge()
            if len(rows) >= 128:
                raise Unsupported('OVERRIDE_REFERENCE_LIMIT')
            parent = owner['parents'].get(reference)
            receiver_expression = reference.value if isinstance(reference, ast.Attribute) else reference.args[0]
            row = dict(file=owner['file'], referenceSource=owner['source'](reference), statementSource=None,
                       receiverExpressionSource=owner['source'](receiver_expression), receiver=None, handlerReceiverRelation='UNRESOLVED',
                       operation='UNSUPPORTED_REFERENCE', executionContext='DEFERRED_OR_CONDITIONAL', bindings=[], resolution='UNRESOLVED', reasonCode=None)
            enclosing = reference
            while enclosing in owner['parents'] and not isinstance(enclosing, ast.stmt):
                enclosing = owner['parents'][enclosing]
            row['statementSource'] = owner['source'](enclosing)
            row['executionContext'] = 'TOP_LEVEL_LEXICAL' if enclosing in owner['tree'].body else 'DEFERRED_OR_CONDITIONAL'
            rows.append(row)
            state = None
            try:
                receiver, _, _ = resolve(owner, receiver_expression)
                row['receiver'] = receiver
                if receiver['kind'] not in {'APPLICATION_DECLARATION', 'ROUTER_DECLARATION'}:
                    raise Unsupported('OVERRIDE_RECEIVER_NOT_APPLICATION_DECLARATION')
                row['handlerReceiverRelation'] = 'SAME_FROZEN_CONSTRUCTOR_DECLARATION' if any(identity(receiver) == identity(candidate) for candidate in handler_receivers) else 'OTHER_OR_UNMOUNTED_DECLARED_RECEIVER'
                state_key = (owner['file'], identity(receiver))
                state = states.setdefault(state_key, dict(file=owner['file'], receiver=receiver, entries={}, absent={}, remainingKeysUnknown=True, unresolved=False, rowIndices=[]))
                state['rowIndices'].append(len(rows) - 1)
                if not isinstance(reference, ast.Attribute):
                    raise Unsupported('OVERRIDE_DYNAMIC_ATTRIBUTE_ACCESS_UNRESOLVED')
                statement = parent
                pairs = []
                if isinstance(parent, ast.Subscript) and parent.value is reference:
                    statement = owner['parents'].get(parent)
                    if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and statement.targets[0] is parent:
                        row['operation'] = 'SET_KEY'
                        pairs = [(parent.slice, statement.value)]
                    elif isinstance(statement, ast.Delete) and len(statement.targets) == 1 and statement.targets[0] is parent:
                        row['operation'] = 'DELETE_KEY'
                        pairs = [(parent.slice, None)]
                elif isinstance(parent, ast.Assign) and len(parent.targets) == 1 and parent.targets[0] is reference:
                    row['operation'] = 'RESET_MAPPING'
                    if not isinstance(parent.value, ast.Dict):
                        raise Unsupported('OVERRIDE_DYNAMIC_MAPPING_UNRESOLVED')
                    pairs = list(zip(parent.value.keys, parent.value.values))
                elif isinstance(parent, ast.Attribute) and parent.value is reference:
                    call = owner['parents'].get(parent)
                    statement = owner['parents'].get(call)
                    if isinstance(call, ast.Call) and call.func is parent and isinstance(statement, ast.Expr) and statement.value is call:
                        if parent.attr == 'clear' and not call.args and not call.keywords:
                            row['operation'] = 'CLEAR_MAPPING'
                        elif parent.attr == 'update' and len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Dict):
                            row['operation'] = 'UPDATE_MAPPING'
                            pairs = list(zip(call.args[0].keys, call.args[0].values))
                if not isinstance(statement, ast.stmt):
                    statement = reference
                    while statement in owner['parents'] and not isinstance(statement, ast.stmt):
                        statement = owner['parents'][statement]
                row['statementSource'] = owner['source'](statement)
                direct = statement in owner['tree'].body
                row['executionContext'] = 'TOP_LEVEL_LEXICAL' if direct else 'DEFERRED_OR_CONDITIONAL'
                if row['operation'] == 'UNSUPPORTED_REFERENCE':
                    raise Unsupported('OVERRIDE_DYNAMIC_ALIAS_METHOD_OR_REFERENCE_UNRESOLVED')
                if len(pairs) > 32:
                    raise Unsupported('OVERRIDE_MAPPING_ENTRY_LIMIT')
                for original, replacement in pairs:
                    original_declaration, _, _ = resolve(owner, original)
                    replacement_declaration, destination, function = resolve(owner, replacement) if replacement is not None else (None, None, None)
                    binding = dict(original=original_declaration, replacement=replacement_declaration)
                    row['bindings'].append(binding)
                    if original_declaration['kind'] != 'FUNCTION_DECLARATION' or original_declaration['resolution'] != 'FROZEN_DECLARATION_RELATION' or replacement_declaration is not None and (replacement_declaration['kind'] != 'FUNCTION_DECLARATION' or replacement_declaration['resolution'] != 'FROZEN_DECLARATION_RELATION'):
                        raise Unsupported('OVERRIDE_PROVIDER_KIND_OR_DECORATOR_UNRESOLVED')
                    if replacement_declaration is not None:
                        dependencies(destination, function)
                if not direct:
                    raise Unsupported('OVERRIDE_DEFERRED_OR_CONDITIONAL_EXECUTION_UNRESOLVED')
                if row['operation'] in {'RESET_MAPPING', 'CLEAR_MAPPING'}:
                    state['entries'].clear()
                    state['absent'].clear()
                    state['remainingKeysUnknown'] = False
                for binding in row['bindings']:
                    key = identity(binding['original'])
                    if row['operation'] == 'DELETE_KEY':
                        state['entries'].pop(key, None)
                        state['absent'][key] = binding['original']
                    else:
                        state['entries'][key] = binding
                        state['absent'].pop(key, None)
                row['resolution'] = 'FINITE_SOURCE_ORDER_DICTIONARY_MUTATION'
            except Unsupported as unsupported:
                row['reasonCode'] = str(unsupported)
                reasons.add(str(unsupported))
                if state is not None:
                    state['unresolved'] = True
                else:
                    unknown_receiver_files.add(owner['file'])
    summaries = []
    for key in sorted(states):
        state = states[key]
        if state['file'] in unknown_receiver_files:
            state['unresolved'] = True
        summaries.append(dict(file=state['file'], receiver=state['receiver'], rowIndices=state['rowIndices'],
                              resolution='UNRESOLVED' if state['unresolved'] else 'FINITE_SOURCE_ORDER_DICTIONARY_TRANSFORM',
                              remainingKeysUnknown=state['remainingKeysUnknown'] or state['unresolved'],
                              entries=[] if state['unresolved'] else [state['entries'][key] for key in sorted(state['entries'])],
                              knownAbsentKeys=[] if state['unresolved'] else [state['absent'][key] for key in sorted(state['absent'])]))
    return dict(status='PARTIAL' if rows else 'NO_STATIC_OVERRIDE_REFERENCE', handlerReceivers=handler_receivers,
                mutations=rows, sourceOrderTransforms=summaries, replacementDependencies=replacement_dependencies,
                moduleSources=[modules[filename]['source'](modules[filename]['tree']) for filename in sorted(modules) if modules[filename]['raw']] if rows else [],
                reasonCodes=sorted(reasons) if rows else [],
                assumptions=['FINITE_ENUMERATED_MUTATIONS_EXECUTE_SUCCESSFULLY_IN_EACH_SOURCE_MODULE_LEXICAL_ORDER', 'RECEIVER_ATTRIBUTE_IS_A_STANDARD_DICTIONARY_WITH_STABLE_DECLARED_FUNCTION_KEYS', 'NO_UNENUMERATED_INITIALIZATION_CALLBACK_ALIAS_OR_EXTERNAL_MUTATION_EFFECTS'])


def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass
    result = dict(version=VERSION, parserVersion='.'.join(str(part) for part in sys.version_info[:3]), boundary=BOUNDARY, status='UNRESOLVED', reasonCode=None)
    try:
        raw = sys.stdin.buffer.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            raise Unsupported('OVERRIDE_INPUT_LIMIT')
        result.update(analyze(json.loads(raw)))
    except Unsupported as unsupported:
        result['reasonCode'] = str(unsupported)
    except (SyntaxError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, MemoryError, AttributeError):
        result['reasonCode'] = 'OVERRIDE_AST_PARSE_OR_PACKET_UNSUPPORTED'
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
