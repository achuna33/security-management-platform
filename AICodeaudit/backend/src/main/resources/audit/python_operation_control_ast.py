import ast
import copy
import json
import sys


VERSION = 'python-operation-control-ast/1'


class Unsupported(Exception):
    pass


class Rejected(Exception):
    pass


def analyze(packet):
    source = packet['source'].encode('utf-8')
    if len(source) > 65536:
        raise Unsupported('SOURCE_LIMIT')
    module = ast.parse(source.decode('utf-8'), filename='<frozen-source>')
    nodes = list(ast.walk(module))
    if len(nodes) > 12000:
        raise Unsupported('AST_NODE_LIMIT')
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))

    def span(node):
        start = offsets[node.lineno - 1] + node.col_offset
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.decorator_list:
            decorator = node.decorator_list[0]
            start = offsets[decorator.lineno - 1] + decorator.col_offset - 1
            if source[start:start + 1] != b'@':
                raise Unsupported('DECORATOR_ANCHOR_UNSUPPORTED')
        return {'start': start, 'end': offsets[node.end_lineno - 1] + node.end_col_offset, 'kind': type(node).__name__}

    def contains(outer, inner):
        outer_span = span(outer)
        inner_span = span(inner)
        return outer_span['start'] <= inner_span['start'] < inner_span['end'] <= outer_span['end']

    def locate(kinds, expected):
        matches = [node for node in nodes if isinstance(node, kinds)
                   and [span(node)['start'], span(node)['end']] == expected]
        if len(matches) != 1:
            raise Rejected('AST_ANCHOR_NOT_UNIQUE')
        return matches[0]

    handler = locate((ast.FunctionDef, ast.AsyncFunctionDef), packet['handler'])
    execution = locate(ast.Call, packet['execution'])
    query = locate(ast.Call, packet['query'])
    if not contains(handler, execution) or not contains(handler, query):
        raise Rejected('OPERATION_OUTSIDE_HANDLER')
    for target in (execution, query):
        owners = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and contains(node, target)]
        if min(owners, key=lambda node: span(node)['end'] - span(node)['start']) is not handler:
            raise Rejected('OPERATION_NESTED_SCOPE')
    if not isinstance(execution.func, ast.Attribute) or execution.func.attr not in {'execute', 'scalar', 'scalars'} or len(execution.args) != 1 or execution.keywords:
        raise Unsupported('EXECUTION_SHAPE_UNSUPPORTED')
    debts = set()
    events = []
    captures = {}
    visits = 0
    parameters = handler.args.posonlyargs + handler.args.args + handler.args.kwonlyargs
    state = {argument.arg: {'definitionRef': 'parameter:' + str(span(argument)['start']),
                            'origin': {'resolution': 'PARAMETER_PATH_SYNTAX', 'parameterName': argument.arg, 'path': [], 'definitions': []},
                            'expression': None} for argument in parameters}

    def unresolved(reason):
        return {'resolution': 'UNRESOLVED', 'reasonCode': reason, 'parameterName': None, 'path': [], 'definitions': []}

    def origin(value, current):
        path = []
        node = value
        while isinstance(node, ast.Attribute):
            path.insert(0, node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return unresolved('VALUE_EXPRESSION_UNSUPPORTED')
        binding = current.get(node.id)
        if binding is None:
            return unresolved('UNBOUND_OR_EXTERNAL_NAME')
        result = copy.deepcopy(binding['origin'])
        result['definitionRef'] = binding['definitionRef']
        if result['resolution'] == 'PARAMETER_PATH_SYNTAX':
            result['path'] += path
            if len(result['path']) > 16 or len(result['definitions']) > 16:
                return unresolved('ORIGIN_LIMIT')
        return result

    def inputs(expression, current):
        result = []

        def visit(node):
            if len(result) >= 64:
                debts.add('EXPRESSION_INPUT_LIMIT')
                return
            if isinstance(node, (ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
                debts.add('DEFERRED_OR_COMPREHENSION_READS_UNRESOLVED')
                return
            if isinstance(node, (ast.BoolOp, ast.IfExp)):
                debts.add('SHORT_CIRCUIT_READ_EVALUATION_UNRESOLVED')
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                result.append({'source': span(node), 'origin': origin(node, current)})
            elif isinstance(node, ast.Call):
                for argument in node.args + [keyword.value for keyword in node.keywords]:
                    visit(argument)
            else:
                for child in ast.iter_child_nodes(node):
                    visit(child)

        visit(expression)
        return result

    def invalidate(statement, current, reason):
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                current[node.id] = {'definitionRef': 'unknown:' + str(span(node)['start']), 'origin': unresolved(reason), 'expression': None}

    def capture(statement, current, conditions, reachability):
        for name, target in [('query', query), ('execution', execution)]:
            if contains(statement, target):
                captures[name] = {'state': dict(current), 'conditions': copy.deepcopy(conditions), 'reachability': reachability}

    def join(left, right, anchor):
        result = {}
        for name in sorted(set(left) | set(right)):
            first = left.get(name)
            second = right.get(name)
            if first is not None and second is not None and first['definitionRef'] == second['definitionRef']:
                result[name] = first
            else:
                result[name] = {'definitionRef': 'merge:' + str(span(anchor)['start']) + ':' + name,
                                'origin': unresolved('BRANCH_DEFINITIONS_MERGED'), 'expression': None}
        return result

    def common(left, right):
        return [condition for condition in left if condition in right]

    def walk(statements, current, conditions, depth=0, normal=True):
        nonlocal visits
        current = dict(current)
        conditions = copy.deepcopy(conditions)
        if depth > 12:
            raise Unsupported('CONTROL_DEPTH_LIMIT')
        for statement in statements:
            visits += 1
            if visits > 1024:
                raise Unsupported('CONTROL_WORK_LIMIT')
            if not normal:
                capture(statement, current, conditions, 'UNREACHABLE_IN_FINITE_HANDLER_FLOW')
                continue
            if isinstance(statement, ast.If):
                if contains(statement.test, query) or contains(statement.test, execution):
                    debts.add('OPERATION_IN_CONDITION_UNSUPPORTED')
                    capture(statement, current, conditions, 'UNRESOLVED')
                    invalidate(statement, current, 'UNSUPPORTED_CONTROL_WRITES')
                    continue
                if len(conditions) >= 64:
                    raise Unsupported('NECESSARY_CONDITION_LIMIT')
                guard = {'source': span(statement.test), 'expressionKind': type(statement.test).__name__, 'inputs': inputs(statement.test, current)}
                if any(isinstance(node, ast.Call) for node in ast.walk(statement.test)):
                    debts.add('PREDICATE_CALL_SEMANTICS_UNRESOLVED')
                if any(isinstance(node, (ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)) for node in ast.walk(statement.test)):
                    debts.add('CONDITION_BINDING_OR_SUSPENSION_UNSUPPORTED')
                    invalidate(statement.test, current, 'CONDITION_SIDE_EFFECT')
                    guard['inputs'] = inputs(statement.test, current)
                literal = statement.test.value if isinstance(statement.test, ast.Constant) and isinstance(statement.test.value, bool) else None
                branches = []
                for outcome, body in [(True, statement.body), (False, statement.orelse)]:
                    if contains(statement, execution) and not any(contains(child, execution) for child in body):
                        continue
                    branch_guard = dict(guard, requiredOutcome=outcome)
                    previous_debts = set(debts)
                    previous_events = len(events)
                    branch = walk(body, current, conditions + [branch_guard], depth + 1, normal=literal is None or literal == outcome)
                    if contains(statement, execution):
                        return branch
                    if branch[2]:
                        branches.append(branch)
                    else:
                        debts.clear()
                        debts.update(previous_debts)
                        del events[previous_events:]
                if not branches:
                    normal = False
                elif len(branches) == 1:
                    current, conditions, normal = branches[0]
                else:
                    current = join(branches[0][0], branches[1][0], statement)
                    conditions = common(branches[0][1], branches[1][1])
                    if any(len(branch[1]) > len(conditions) + 1 for branch in branches):
                        debts.add('DISJUNCTIVE_CONTROL_JOIN_NOT_FLATTENED')
                continue
            if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return, ast.Raise, ast.Pass)):
                debts.add('CONTROL_OR_STATEMENT_UNSUPPORTED:' + type(statement).__name__)
                invalidate(statement, current, 'UNSUPPORTED_CONTROL_WRITES')
                capture(statement, current, conditions, 'UNRESOLVED')
                if contains(statement, execution):
                    return current, conditions, True
                continue
            if any(isinstance(node, (ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)) for node in ast.walk(statement)):
                debts.add('EXPRESSION_BINDING_OR_SUSPENSION_UNSUPPORTED')
                invalidate(statement, current, 'EXPRESSION_SIDE_EFFECT')
            capture(statement, current, conditions, 'CONDITIONAL_HANDLER_PATH')
            if contains(statement, execution):
                return current, conditions, True
            if span(statement)['end'] < span(execution)['start'] and not contains(statement, query):
                for node in ast.walk(statement):
                    if isinstance(node, ast.Call):
                        if len(events) >= 64:
                            debts.add('PRE_OPERATION_CALL_LIMIT')
                            continue
                        events.append({'source': span(node), 'conditions': copy.deepcopy(conditions), 'resultUse': 'IGNORED_EXPRESSION' if isinstance(statement, ast.Expr) else 'ASSIGNMENT_OR_EXIT_EXPRESSION'})
                        debts.add('PRE_OPERATION_CALL_EFFECT_UNRESOLVED')
                        if isinstance(node.func, ast.Name) and node.func.id in {'exec', 'eval'}:
                            for name in list(current):
                                current[name] = {'definitionRef': 'dynamic:' + str(span(node)['start']), 'origin': unresolved('DYNAMIC_EXECUTION'), 'expression': None}
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                if len(targets) == 1 and isinstance(targets[0], ast.Name) and statement.value is not None:
                    resolved = origin(statement.value, current)
                    resolved['definitions'] = [span(statement)] + resolved['definitions']
                    current[targets[0].id] = {'definitionRef': 'definition:' + str(span(targets[0])['start']), 'origin': resolved, 'expression': statement.value}
                else:
                    debts.add('ASSIGNMENT_TARGET_UNSUPPORTED')
                    invalidate(statement, current, 'ASSIGNMENT_TARGET_UNSUPPORTED')
            if isinstance(statement, (ast.Return, ast.Raise)):
                normal = False
        return current, conditions, normal

    walk(handler.body, state, [])
    if 'execution' not in captures or 'query' not in captures:
        raise Unsupported('OPERATION_FLOW_CAPTURE_UNRESOLVED')
    execution_snapshot = captures['execution']
    construction = captures['query']
    argument = execution.args[0]
    if isinstance(argument, ast.Name):
        binding = execution_snapshot['state'].get(argument.id)
        argument = binding['expression'] if binding is not None else None
    if argument is not query:
        if execution_snapshot['reachability'] == 'UNRESOLVED' or isinstance(execution.args[0], ast.Name) and (argument is None):
            debts.add('EXECUTION_QUERY_BINDING_UNRESOLVED')
        else:
            raise Rejected('EXECUTION_QUERY_ANCHOR_MISMATCH')
    operation_inputs = []
    current = query
    for depth in range(64):
        if not isinstance(current, ast.Call):
            debts.add('QUERY_CHAIN_UNSUPPORTED')
            break
        if isinstance(current.func, ast.Name):
            break
        if not isinstance(current.func, ast.Attribute):
            debts.add('QUERY_CHAIN_UNSUPPORTED')
            break
        method = current.func.attr
        if method in {'where', 'filter'}:
            for expression in current.args:
                operation_inputs.extend(dict(item, role='SELECTOR', fieldName=None, expressionSource=span(expression)) for item in inputs(expression, construction['state']))
        elif method == 'values':
            for keyword in current.keywords:
                if keyword.arg is None:
                    debts.add('DYNAMIC_WRITE_FIELD_UNRESOLVED')
                operation_inputs.extend(dict(item, role='WRITE', fieldName=keyword.arg, expressionSource=span(keyword.value)) for item in inputs(keyword.value, construction['state']))
            for expression in current.args:
                if isinstance(expression, ast.Dict):
                    for key, value in zip(expression.keys, expression.values):
                        name = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None
                        if name is None:
                            debts.add('DYNAMIC_WRITE_FIELD_UNRESOLVED')
                        operation_inputs.extend(dict(item, role='WRITE', fieldName=name, expressionSource=span(value)) for item in inputs(value, construction['state']))
                else:
                    debts.add('BULK_OR_POSITIONAL_WRITE_UNRESOLVED')
        elif method not in {'returning', 'order_by', 'limit', 'offset', 'with_for_update'}:
            debts.add('QUERY_METHOD_UNSUPPORTED:' + method)
        current = current.func.value
    else:
        raise Unsupported('QUERY_CHAIN_LIMIT')
    if len(operation_inputs) > 64:
        operation_inputs = operation_inputs[:64]
        debts.add('OPERATION_INPUT_LIMIT')
    relations = []
    for condition_index, condition in enumerate(execution_snapshot['conditions']):
        for guard_index, guard_input in enumerate(condition['inputs']):
            for input_index, operation_input in enumerate(operation_inputs):
                if len(relations) >= 2048:
                    debts.add('CHECK_USE_RELATION_LIMIT')
                    break
                left = guard_input['origin']
                right = operation_input['origin']
                if left['resolution'] != 'PARAMETER_PATH_SYNTAX' or right['resolution'] != 'PARAMETER_PATH_SYNTAX':
                    continue
                same_path = left['parameterName'] == right['parameterName'] and left['path'] == right['path']
                relation = 'DIFFERENT_PARAMETER_PATH_SYNTAX'
                if same_path:
                    relation = 'SAME_BINDING_AND_PARAMETER_PATH_SYNTAX' if left.get('definitionRef') == right.get('definitionRef') else 'SAME_PARAMETER_PATH_DIFFERENT_DEFINITION'
                relations.append({'conditionIndex': condition_index, 'guardInputIndex': guard_index, 'operationInputIndex': input_index, 'relation': relation})
    return {'pathStatus': execution_snapshot['reachability'], 'constructionStatus': construction['reachability'], 'necessaryConditions': execution_snapshot['conditions'],
            'inputBoundary': 'SYNTAX_READ_CANDIDATES_NOT_MUST_EVALUATE_STABLE_HEAP_OR_WHOLE_SELECTOR_WRITE_VALUE_EQUALITY',
            'constructionConditions': construction['conditions'], 'operationInputs': operation_inputs,
            'executionReceiver': {'source': span(execution.func.value), 'origin': origin(execution.func.value, execution_snapshot['state'])},
            'checkUseRelations': relations, 'preOperationCalls': events,
            'reasonCodes': sorted(debts), 'status': 'PARTIAL' if debts or execution_snapshot['reachability'] == 'UNRESOLVED' else 'FINITE_HANDLER_PATH_RELATIONS'}


def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass
    result = {'version': VERSION, 'parserVersion': '.'.join(str(part) for part in sys.version_info[:3]), 'status': 'UNRESOLVED', 'reasonCode': None}
    try:
        raw = sys.stdin.buffer.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            raise Unsupported('INPUT_LIMIT')
        result.update(analyze(json.loads(raw)))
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
