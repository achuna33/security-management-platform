import ast
from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath
import sys
import warnings


VERSION = 'python-frozen-module-dependencies/1'
BOUNDARY = 'EXPLICIT_FROZEN_IMPORT_DECLARATION_RELATIONS_NOT_RUNTIME_MODULE_PROVIDER_IDENTITY_OVERRIDE_OR_POLICY_PROOF'


class Unsupported(Exception):
    pass


class Missing(Exception):
    pass


def analyze(packet):
    catalogue = packet['catalogue']
    if not isinstance(catalogue, list) or len(catalogue) > 512 or len(set(catalogue)) != len(catalogue):
        raise Unsupported('MODULE_CATALOGUE_INVALID_OR_LIMIT')
    for name in catalogue:
        if not isinstance(name, str) or not name.endswith('.py') or len(name.encode()) > 512 or str(PurePosixPath(name)) != name or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts or '\\' in name or ':' in name or '\x00' in name:
            raise Unsupported('MODULE_PATH_INVALID')
    if len(json.dumps(catalogue).encode()) > 65536:
        raise Unsupported('MODULE_CATALOGUE_LIMIT')
    files = packet['files']
    if not isinstance(files, dict) or len(files) > 32 or any(name not in catalogue for name in files):
        raise Unsupported('MODULE_SOURCE_SET_INVALID')
    if sum(len(text.encode()) for text in files.values()) > 262144:
        raise Unsupported('MODULE_SOURCE_BYTES_LIMIT')
    modules = {}
    sources = {}
    reasons = set()
    edges = []
    bindings = []
    active = set()
    visited = set()
    crossed = False
    nodes_work = 0
    work = 0

    def charge():
        nonlocal work
        work += 1
        if work > 4096:
            raise Unsupported('MODULE_RELATION_WORK_LIMIT')

    def module(filename):
        nonlocal nodes_work
        charge()
        if filename in modules:
            return modules[filename]
        if filename not in catalogue:
            raise Unsupported('MODULE_SOURCE_OUTSIDE_CATALOGUE')
        if filename not in files:
            raise Missing(filename)
        raw = files[filename].encode('utf-8')
        if (not raw and PurePosixPath(filename).name != '__init__.py') or len(raw) > 65536:
            raise Unsupported('MODULE_SOURCE_EMPTY_OR_LIMIT')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            tree = ast.parse(raw.decode('utf-8'), filename='<frozen-module>')
        nodes_work += sum(1 for node in ast.walk(tree))
        if nodes_work > 20000:
            raise Unsupported('MODULE_AST_WORK_LIMIT')
        offsets = [0]
        for line in raw.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))

        def source(node):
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
                        raise Unsupported('MODULE_DECORATOR_ANCHOR_UNRESOLVED')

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
                    expressions += list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]
                    expressions += [argument.annotation for argument in node.args.posonlyargs + node.args.args + node.args.kwonlyargs if argument.annotation is not None]
                    expressions += [argument.annotation for argument in (node.args.vararg, node.args.kwarg) if argument is not None and argument.annotation is not None]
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
        definitions = {}
        imports = {}
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and counts[statement.name] == 1:
                definitions[statement.name] = statement
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                for alias in statement.names:
                    name = alias.asname or (alias.name.split('.')[0] if isinstance(statement, ast.Import) else alias.name)
                    if counts[name] == 1 and alias.name != '*':
                        imports[name] = (statement, alias)
                    if alias.name == '*':
                        reasons.add('MODULE_STAR_IMPORT_BINDINGS_UNRESOLVED')
        if counts['*']:
            reasons.add('MODULE_STAR_IMPORT_BINDINGS_UNRESOLVED')
            imports.clear()
            definitions.clear()
        result = dict(file=filename, tree=tree, source=source, definitions=definitions, imports=imports, counts=counts)
        modules[filename] = result
        if raw:
            sources[filename] = source(tree)
        else:
            reasons.add('MODULE_EMPTY_PACKAGE_INITIALIZER_HAS_NO_NONEMPTY_SOURCE_RANGE')
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in {'dependency_overrides', 'dependency_overrides_provider', 'sys_path', 'meta_path', 'path_hooks'}:
                reasons.add('MODULE_RUNTIME_CONFIGURATION_REFERENCE_UNRESOLVED')
        return result

    def target_file(parts):
        if not parts or any(not part.isidentifier() for part in parts):
            raise Unsupported('MODULE_NAME_UNRESOLVED')
        stem = '/'.join(parts)
        candidates = [name for name in [stem + '.py', stem + '/__init__.py'] if name in catalogue]
        if len(candidates) != 1:
            raise Unsupported('MODULE_NOT_FOUND_AT_FROZEN_ROOT' if not candidates else 'MODULE_FILE_PACKAGE_AMBIGUOUS')
        for index in range(1, len(parts)):
            initializer = '/'.join(parts[:index]) + '/__init__.py'
            if initializer not in catalogue:
                raise Unsupported('NAMESPACE_OR_IMPORT_ROOT_UNRESOLVED')
            module(initializer)
        return candidates[0]

    def import_parts(owner, statement):
        parts = statement.module.split('.') if isinstance(statement, ast.ImportFrom) and statement.module else []
        if isinstance(statement, ast.ImportFrom) and statement.level:
            package = list(PurePosixPath(owner['file']).parent.parts)
            if statement.level > len(package):
                raise Unsupported('RELATIVE_IMPORT_PACKAGE_UNRESOLVED')
            parts = package[:len(package) - statement.level + 1] + parts
        return parts

    def known_name(owner, expression):
        if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
            imported = owner['imports'].get(expression.value.id)
            if imported is not None:
                statement, alias = imported
                if isinstance(statement, ast.Import) and (alias.asname or '.' not in alias.name):
                    return alias.name + '.' + expression.attr
        if not isinstance(expression, ast.Name) or expression.id not in owner['imports']:
            return None
        statement, alias = owner['imports'][expression.id]
        if isinstance(statement, ast.ImportFrom) and not statement.level:
            return (statement.module or '') + '.' + alias.name
        return None

    def resolve(owner, expression, trail=(), depth=0):
        nonlocal crossed
        charge()
        if depth >= 8:
            raise Unsupported('MODULE_IMPORT_DEPTH_LIMIT')
        if isinstance(expression, ast.Name):
            name = expression.id
            key = (owner['file'], name)
            if key in trail:
                raise Unsupported('MODULE_IMPORT_CYCLE_UNRESOLVED')
            if name in owner['definitions']:
                return owner, owner['definitions'][name], []
            imported = owner['imports'].get(name)
            if imported is None:
                raise Unsupported('PROVIDER_BINDING_MISSING_REBOUND_OR_DYNAMIC')
            statement, alias = imported
            if not isinstance(statement, ast.ImportFrom):
                raise Unsupported('PROVIDER_MODULE_OBJECT_NOT_CALLABLE_DECLARATION')
            crossed = True
            target = module(target_file(import_parts(owner, statement)))
            resolved, function, chain = resolve(target, ast.Name(id=alias.name, ctx=ast.Load()), trail + (key,), depth + 1)
            hop = dict(importSource=owner['source'](statement), importedName=alias.name, localName=name, targetFile=target['file'])
            return resolved, function, [hop] + chain
        if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
            imported = owner['imports'].get(expression.value.id)
            if imported is None:
                raise Unsupported('PROVIDER_ATTRIBUTE_BINDING_UNRESOLVED')
            statement, alias = imported
            if not isinstance(statement, ast.Import) or not alias.asname and '.' in alias.name:
                raise Unsupported('PROVIDER_ATTRIBUTE_IMPORT_SHAPE_UNRESOLVED')
            crossed = True
            target = module(target_file(alias.name.split('.')))
            resolved, function, chain = resolve(target, ast.Name(id=expression.attr, ctx=ast.Load()), trail, depth + 1)
            hop = dict(importSource=owner['source'](statement), importedName=expression.attr, localName=expression.value.id, targetFile=target['file'])
            return resolved, function, [hop] + chain
        raise Unsupported('DYNAMIC_PROVIDER_EXPRESSION_UNRESOLVED')

    def parameters(function):
        positional = function.args.posonlyargs + function.args.args
        defaults = [None] * (len(positional) - len(function.args.defaults)) + function.args.defaults
        return list(zip(positional + function.args.kwonlyargs, defaults + function.args.kw_defaults))

    def visit(owner, function, depth=0):
        if depth >= 8:
            reasons.add('MODULE_DEPENDENCY_DEPTH_LIMIT')
            return
        identity = (owner['file'], function.name, owner['source'](function)['byteStart'])
        if identity in active:
            reasons.add('MODULE_DEPENDENCY_CYCLE_UNRESOLVED')
            return
        if identity in visited:
            return
        active.add(identity)
        visited.add(identity)
        for parameter, default in parameters(function):
            candidates = []
            metadata = parameter.annotation
            if isinstance(metadata, ast.Subscript) and known_name(owner, metadata.value) in {'typing.Annotated', 'typing_extensions.Annotated'}:
                if isinstance(metadata.slice, ast.Tuple):
                    candidates.extend(metadata.slice.elts[1:])
            if default is not None:
                candidates.append(default)
            calls = [value for value in candidates if isinstance(value, ast.Call) and known_name(owner, value.func) in {'fastapi.Depends', 'fastapi.Security'}]
            if not calls:
                if any(isinstance(value, ast.Call) for value in candidates):
                    reasons.add('MODULE_PARAMETER_CALL_FACTORY_UNRESOLVED')
                continue
            if len(bindings) >= 64:
                raise Unsupported('MODULE_DEPENDENCY_BINDING_LIMIT')
            call = calls[0]
            row = dict(parameterSource=owner['source'](parameter), ownerSource=owner['source'](function), dependencySource=owner['source'](call),
                       providerExpressionSource=None, providerSource=None, providerName=None, importChain=[], resolution='UNRESOLVED', reasonCode=None)
            bindings.append(row)
            keywords = {keyword.arg: keyword.value for keyword in call.keywords}
            provider = call.args[0] if len(call.args) == 1 else keywords.get('dependency') if not call.args else None
            if provider is not None:
                row['providerExpressionSource'] = owner['source'](provider)
            try:
                if len(calls) != 1 or len(call.args) > 1 or len(keywords) != len(call.keywords) or None in keywords or call.args and 'dependency' in keywords:
                    raise Unsupported('MODULE_DEPENDENCY_DECLARATION_CONFLICT')
                if any(name not in {'dependency', 'use_cache', 'scopes', 'scope'} for name in keywords):
                    raise Unsupported('MODULE_DEPENDENCY_OPTIONS_UNRESOLVED')
                if 'fastapi.py' in catalogue or 'fastapi/__init__.py' in catalogue:
                    raise Unsupported('MODULE_FACTORY_IMPORT_SHADOW_UNRESOLVED')
                target, declaration, chain = resolve(owner, provider)
                row.update(providerSource=target['source'](declaration), providerName=declaration.name, importChain=chain)
                edges.extend(chain)
                if declaration.decorator_list:
                    raise Unsupported('MODULE_PROVIDER_DECORATOR_EFFECT_UNRESOLVED')
                row.update(resolution='FROZEN_EXPLICIT_IMPORT_DECLARATION_RELATION' if chain else 'FROZEN_LOCAL_DECLARATION_RELATION', reasonCode=None)
                visit(target, declaration, depth + 1)
            except Unsupported as unsupported:
                row['reasonCode'] = str(unsupported)
                reasons.add(str(unsupported))
        active.remove(identity)

    root = module(packet['rootFile'])
    matches = [function for function in root['tree'].body if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
               and [root['source'](function)['byteStart'], root['source'](function)['byteEndExclusive']] == packet['handler']]
    if len(matches) != 1:
        raise Unsupported('MODULE_HANDLER_ANCHOR_MISMATCH')
    visit(root, matches[0])
    if not crossed:
        return dict(status='NO_IMPORTED_PROVIDER_RELATION', bindings=[], importEdges=[], moduleSources=[], reasonCodes=sorted(reasons))
    reasons.add('MODULE_INITIALIZATION_IMPORT_ROOT_OVERRIDE_AND_PROVIDER_IDENTITY_UNRESOLVED')
    return dict(status='PARTIAL', bindings=bindings, importEdges=edges, moduleSources=[sources[name] for name in sorted(sources)], reasonCodes=sorted(reasons))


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
            raise Unsupported('MODULE_INPUT_LIMIT')
        result.update(analyze(json.loads(raw)))
    except Missing as missing:
        result.update(status='FROZEN_FILES_REQUIRED', requestedFiles=[str(missing)])
    except Unsupported as unsupported:
        result['reasonCode'] = str(unsupported)
    except (SyntaxError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, MemoryError, AttributeError):
        result['reasonCode'] = 'MODULE_AST_PARSE_OR_PACKET_UNSUPPORTED'
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
