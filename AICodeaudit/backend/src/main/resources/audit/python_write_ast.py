import ast
import json
import sys


VERSION = 'python-independent-write-ast/1'
MAX_SOURCE = 65536
MAX_NODES = 12000


def limits():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass


class Unsupported(Exception):
    pass


class Rejected(Exception):
    pass


def analyze(packet):
    source = packet['source'].encode('utf-8')
    if len(source) > MAX_SOURCE:
        raise Unsupported('SOURCE_LIMIT')
    module = ast.parse(source.decode('utf-8'), filename='<frozen-source>', mode='exec')
    nodes = list(ast.walk(module))
    if len(nodes) > MAX_NODES:
        raise Unsupported('AST_NODE_LIMIT')
    lines = source.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    def span(node):
        start = offsets[node.lineno - 1] + node.col_offset
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.decorator_list:
            decorator = node.decorator_list[0]
            start = offsets[decorator.lineno - 1] + decorator.col_offset - 1
        return {'start': start,
                'end': offsets[node.end_lineno - 1] + node.end_col_offset,
                'kind': type(node).__name__}

    def locate(kind, expected):
        matches = [node for node in nodes if isinstance(node, kind)
                   and span(node)['start'] == expected[0] and span(node)['end'] == expected[1]]
        if len(matches) != 1:
            raise Rejected('AST_ANCHOR_NOT_UNIQUE')
        return matches[0]

    query = locate(ast.Call, packet['query'])
    handler = locate((ast.FunctionDef, ast.AsyncFunctionDef), packet['handler'])
    if not (span(handler)['start'] <= span(query)['start'] < span(query)['end'] <= span(handler)['end']):
        raise Rejected('QUERY_OUTSIDE_HANDLER')
    owners = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
              and span(node)['start'] <= span(query)['start'] < span(query)['end'] <= span(node)['end']]
    if min(owners, key=lambda node: span(node)['end'] - span(node)['start']) is not handler:
        raise Rejected('QUERY_NESTED_SCOPE')
    execution = locate(ast.Call, packet['execution'])
    if not isinstance(execution.func, ast.Attribute) or execution.func.attr != 'execute' or len(execution.args) != 1 or execution.keywords:
        raise Unsupported('EXECUTION_BINDING_UNSUPPORTED')
    if not (span(handler)['start'] <= span(execution)['start'] < span(execution)['end'] <= span(handler)['end']):
        raise Rejected('EXECUTION_OUTSIDE_HANDLER')
    argument = execution.args[0]
    if isinstance(argument, ast.Name):
        assignments = [statement for statement in handler.body if isinstance(statement, ast.Assign)
                       and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name)
                       and statement.targets[0].id == argument.id]
        if len(assignments) != 1 or span(assignments[0])['end'] >= span(argument)['start']:
            raise Unsupported('EXECUTION_QUERY_ALIAS_UNRESOLVED')
        argument = assignments[0].value
    if argument is not query:
        raise Rejected('EXECUTION_QUERY_ANCHOR_MISMATCH')
    chain = []
    current = query
    for depth in range(64):
        if not isinstance(current, ast.Call):
            raise Unsupported('QUERY_CHAIN_UNSUPPORTED')
        if isinstance(current.func, ast.Name):
            root = current
            break
        if not isinstance(current.func, ast.Attribute) or current.func.attr not in {'where', 'values', 'returning'}:
            raise Unsupported('QUERY_METHOD_UNSUPPORTED')
        if current.func.attr == 'values':
            chain.append(current)
        current = current.func.value
    else:
        raise Unsupported('QUERY_CHAIN_LIMIT')
    imports = [alias.asname or alias.name for statement in module.body
               if isinstance(statement, ast.ImportFrom) and statement.module == 'sqlalchemy' and statement.level == 0
               for alias in statement.names if alias.name == packet['api'].lower()]
    if root.func.id not in imports or len(imports) != 1:
        raise Unsupported('QUERY_ROOT_IMPORT_UNRESOLVED')
    if len(chain) > 16:
        raise Unsupported('WRITE_CALL_LIMIT')
    if not chain:
        raise Unsupported('WRITE_DEFAULTS_UNRESOLVED')

    parameters = {argument.arg for argument in handler.args.posonlyargs + handler.args.args + handler.args.kwonlyargs}
    definitions = {}
    scope_unsupported = False
    for statement in handler.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            definitions.setdefault(statement.targets[0].id, []).append(statement)
        elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            definitions.setdefault(statement.target.id, []).append(statement)
        elif not isinstance(statement, (ast.Expr, ast.Return, ast.Raise, ast.Pass)):
            scope_unsupported = True
    forbidden = (ast.NamedExpr, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                 ast.Yield, ast.YieldFrom, ast.Await)
    if any(isinstance(node, forbidden) for statement in handler.body for node in ast.walk(statement)):
        scope_unsupported = True

    def origin(value):
        result = {'resolution': 'UNRESOLVED', 'reasonCode': None, 'parameterName': None,
                  'path': [], 'bindings': []}
        if scope_unsupported:
            result['reasonCode'] = 'ORIGIN_SCOPE_UNSUPPORTED'
            return result
        current_value = value
        read_start = span(value)['start']
        seen = set()
        for depth in range(17):
            components = []
            while isinstance(current_value, ast.Attribute):
                components.insert(0, current_value.attr)
                current_value = current_value.value
            if not isinstance(current_value, ast.Name) or len(components) + len(result['path']) > 16:
                result['reasonCode'] = 'VALUE_EXPRESSION_UNSUPPORTED'
                return result
            result['path'] = components + result['path']
            name = current_value.id
            assigned = definitions.get(name, [])
            if name in parameters:
                if assigned:
                    result['reasonCode'] = 'PARAMETER_REASSIGNED'
                    return result
                result['resolution'] = 'PARAMETER_SYNTAX_ORIGIN'
                result['parameterName'] = name
                return result
            if name in seen:
                result['reasonCode'] = 'ALIAS_CYCLE'
                return result
            seen.add(name)
            if len(assigned) != 1:
                result['reasonCode'] = 'MULTIPLE_DEFINITIONS' if assigned else 'UNBOUND_NAME'
                return result
            definition = assigned[0]
            if definition.value is None or span(definition)['end'] >= read_start:
                result['reasonCode'] = 'DEFINITION_NOT_BEFORE_READ'
                return result
            if len(result['bindings']) >= 16:
                result['reasonCode'] = 'ALIAS_LIMIT'
                return result
            result['bindings'].append({'name': name, 'source': span(definition), 'valueSource': span(definition.value)})
            read_start = span(definition.value)['start']
            current_value = definition.value
        result['reasonCode'] = 'ALIAS_LIMIT'
        return result

    calls = []
    writes = []
    for call in reversed(chain):
        arguments = call.args + [keyword.value for keyword in call.keywords]
        if len(arguments) > 128:
            raise Unsupported('WRITE_ARGUMENT_LIMIT')
        call_index = len(calls)
        calls.append({'source': span(call), 'arguments': [span(argument) for argument in arguments]})
        fields = []
        if call.args:
            if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Dict):
                raise Unsupported('POSITIONAL_BULK_OR_MIXED_UNSUPPORTED')
            for key, value in zip(call.args[0].keys, call.args[0].values):
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    raise Unsupported('DYNAMIC_OR_SPREAD_FIELD_UNSUPPORTED')
                fields.append((key.value, key, value))
        else:
            names = [keyword.arg for keyword in call.keywords]
            if None in names or len(set(names)) != len(names):
                raise Unsupported('SPREAD_OR_DUPLICATE_KEYWORD_UNSUPPORTED')
            fields.extend((keyword.arg, keyword, keyword.value) for keyword in call.keywords)
        for name, field, value in fields:
            if not name.isascii() or not name.isidentifier() or len(name) > 256:
                raise Unsupported('FIELD_NAME_UNSUPPORTED')
            if len(writes) >= 64:
                raise Unsupported('WRITE_FIELD_LIMIT')
            writes.append({'callIndex': call_index, 'fieldName': name, 'fieldSource': span(field),
                           'valueSource': span(value), 'origin': origin(value)})
        if not fields:
            raise Unsupported('EMPTY_VALUES_DEFAULTS_UNRESOLVED')
    effective = {}
    for index, write in enumerate(writes):
        effective[write['fieldName']] = index
    return {'calls': calls, 'writes': writes,
            'effectiveLiteralWrites': [{'fieldName': name, 'writeIndex': index} for name, index in sorted(effective.items())]}


def main():
    limits()
    result = {'version': VERSION, 'parserVersion': '.'.join(str(part) for part in sys.version_info[:3]),
              'status': 'UNRESOLVED', 'reasonCode': None}
    try:
        raw = sys.stdin.buffer.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            raise Unsupported('INPUT_LIMIT')
        packet = json.loads(raw)
        if packet['api'] not in {'UPDATE', 'INSERT'}:
            raise Unsupported('NOT_FIELD_WRITE_API')
        result.update(analyze(packet))
        result['status'] = 'AST_ENUMERATED'
    except Unsupported as unsupported:
        result['reasonCode'] = str(unsupported)
    except Rejected as rejected:
        result['status'] = 'AST_BINDING_MISMATCH'
        result['reasonCode'] = str(rejected)
    except (SyntaxError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, MemoryError, AttributeError):
        result['reasonCode'] = 'AST_PARSE_OR_INPUT_UNSUPPORTED'
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
