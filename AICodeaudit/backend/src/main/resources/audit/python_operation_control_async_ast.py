import ast
import copy
import json
import sys
import warnings


VERSION = 'python-operation-control-ast/3'


class Unsupported(Exception):
    pass


class Rejected(Exception):
    pass


def analyze(packet):
    source = packet['source'].encode('utf-8')
    if len(source) > 65536:
        raise Unsupported('SOURCE_LIMIT')
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', SyntaxWarning)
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
    direct_awaits = [node for node in nodes if isinstance(node, ast.Await) and node.value is execution]
    execution_evaluation = {'kind': 'DIRECT_AWAIT_SYNTAX' if direct_awaits else 'CALL_WITHOUT_DIRECT_AWAIT_SYNTAX',
                            'awaitSource': span(direct_awaits[0]) if direct_awaits else None,
                            'handlerKind': type(handler).__name__,
                            'boundary': 'CALL_REACHED_NOT_COROUTINE_SCHEDULED_AWAIT_COMPLETED_OR_SQL_EFFECT_PROOF'}
    if not direct_awaits and isinstance(handler, ast.AsyncFunctionDef):
        debts_for_unawaited = True
    else:
        debts_for_unawaited = False
    if not contains(handler, execution) or not contains(handler, query):
        raise Rejected('OPERATION_OUTSIDE_HANDLER')
    for target in (execution, query):
        owners = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and contains(node, target)]
        if min(owners, key=lambda node: span(node)['end'] - span(node)['start']) is not handler:
            raise Rejected('OPERATION_NESTED_SCOPE')
    if not isinstance(execution.func, ast.Attribute) or execution.func.attr not in {'execute', 'scalar', 'scalars'} or len(execution.args) != 1 or execution.keywords:
        raise Unsupported('EXECUTION_SHAPE_UNSUPPORTED')
    debts = set()
    if debts_for_unawaited:
        debts.add('ASYNC_HANDLER_CALL_WITHOUT_DIRECT_AWAIT_SCHEDULING_UNRESOLVED')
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

    captures = []
    constructions = []
    edges = []
    local_names = {argument.arg for argument in parameters}

    def locals_in(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if hasattr(node, 'name'):
                local_names.add(node.name)
            return
        if isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
            for child in ast.walk(node):
                if isinstance(child, ast.NamedExpr):
                    locals_in(child.target)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            local_names.add(node.id)
        if isinstance(node, ast.ExceptHandler) and node.name:
            local_names.add(node.name)
        for child in ast.iter_child_nodes(node):
            locals_in(child)

    for statement in handler.body:
        locals_in(statement)

    def clone(flow, **changes):
        result = dict(flow, state=dict(flow['state']), conditions=list(flow['conditions']), calls=list(flow['calls']))
        result.update(changes)
        return result

    def bound(flows):
        def bindings(current):
            return [(name, value['definitionRef'], value['origin'], None if value['expression'] is None else span(value['expression']))
                    for name, value in sorted(current.items())]

        unique = {}
        for flow in flows:
            construction = flow.get('construction')
            construction_key = None if construction is None else [
                bindings(construction['state']), construction['conditions']]
            identity = json.dumps([bindings(flow['state']), flow['conditions'], flow['completion'], construction_key, flow['calls'], flow.get('finallyContext', [])], sort_keys=True)
            unique[identity] = flow
        if len(unique) > 128:
            raise Unsupported('EXCEPTION_FLOW_PATH_LIMIT')
        return list(unique.values())

    def edge(node, kind):
        item = {'source': span(node), 'kind': kind}
        if item not in edges:
            if len(edges) >= 128:
                raise Unsupported('EXCEPTION_EDGE_LIMIT')
            edges.append(item)

    def may_raise(node, flows):
        edge(node, 'MAY_RAISE_NOT_RUNTIME_EXCEPTION_TYPE_PROOF')
        return bound(flows + [clone(flow, completion='RAISE') for flow in flows if flow['completion'] == 'NORMAL'])

    def invalidate(statement, current, reason):
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                current[node.id] = {'definitionRef': 'unknown:' + str(span(node)['start']), 'origin': unresolved(reason), 'expression': None}

    def evaluate(node, flows, result_use='NESTED_EXPRESSION'):
        nonlocal visits
        if node is None:
            return flows
        visits += len(flows)
        if visits > 8192:
            raise Unsupported('EXCEPTION_FLOW_WORK_LIMIT')
        waiting = [flow for flow in flows if flow['completion'] != 'NORMAL']
        active = [clone(flow) for flow in flows if flow['completion'] == 'NORMAL']
        if not active:
            return waiting
        if isinstance(node, ast.Name):
            if node.id in local_names:
                missing = [flow for flow in active if node.id not in flow['state']]
                active = [flow for flow in active if node.id in flow['state']]
                if missing:
                    edge(node, 'UNBOUND_LOCAL_RAISE')
                    waiting.extend(clone(flow, completion='RAISE') for flow in missing)
                return bound(waiting + active)
            return bound(waiting + may_raise(node, active))
        if isinstance(node, ast.Constant):
            return bound(waiting + active)
        if isinstance(node, ast.Lambda):
            debts.add('DEFERRED_OR_COMPREHENSION_READS_UNRESOLVED')
            for default in node.args.defaults + node.args.kw_defaults:
                active = evaluate(default, active)
            return bound(waiting + active)
        if isinstance(node, ast.Await):
            debts.add('AWAIT_SUSPENSION_OR_CANCELLATION_UNRESOLVED')
            active = evaluate(node.value, active)
            edge(node, 'AWAIT_SUSPENSION_OR_CANCELLATION_MAY_INTERRUPT')
            normal = [flow for flow in active if flow['completion'] == 'NORMAL']
            waiting.extend(flow for flow in active if flow['completion'] != 'NORMAL')
            return bound(waiting + normal + [clone(flow, completion='RAISE') for flow in normal])
        opaque = (ast.BoolOp, ast.IfExp, ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)
        if isinstance(node, opaque) or isinstance(node, ast.Compare) and len(node.ops) > 1:
            if contains(node, execution) or contains(node, query):
                raise Unsupported('SELECTED_OPERATION_IN_OPAQUE_EXPRESSION')
            debts.add('EXPRESSION_EVALUATION_OR_SUSPENSION_UNRESOLVED:' + type(node).__name__)
            for flow in active:
                invalidate(node, flow['state'], 'OPAQUE_EXPRESSION_WRITES')
            return bound(waiting + may_raise(node, active))
        if isinstance(node, ast.Call):
            active = evaluate(node.func, active)
            for argument in node.args + [keyword.value for keyword in node.keywords]:
                active = evaluate(argument, active)
            normal = [flow for flow in active if flow['completion'] == 'NORMAL']
            waiting.extend(flow for flow in active if flow['completion'] != 'NORMAL')
            if node is execution:
                captures.extend(clone(flow) for flow in normal)
                return bound(waiting + [clone(flow, completion='SELECTED') for flow in normal])
            if node is query:
                for flow in normal:
                    construction = {'state': dict(flow['state']), 'conditions': list(flow['conditions'])}
                    constructions.append(construction)
                    flow['construction'] = construction
            elif not contains(query, node):
                for flow in normal:
                    if len(flow['calls']) >= 64:
                        raise Unsupported('PRE_OPERATION_CALL_LIMIT')
                    flow['calls'].append({'source': span(node), 'conditions': list(flow['conditions']), 'resultUse': result_use})
                    if isinstance(node.func, ast.Name) and node.func.id in {'exec', 'eval'}:
                        for name in list(flow['state']):
                            flow['state'][name] = {'definitionRef': 'dynamic:' + str(span(node)['start']), 'origin': unresolved('DYNAMIC_EXECUTION'), 'expression': None}
            return bound(waiting + may_raise(node, normal))
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                active = evaluate(key, active)
                active = evaluate(value, active)
            return bound(waiting + may_raise(node, active))
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                active = evaluate(child, active)
            elif isinstance(child, ast.keyword):
                active = evaluate(child.value, active)
        return bound(waiting + may_raise(node, active))

    def assign(statement, flow):
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        if len(targets) != 1 or not isinstance(targets[0], ast.Name) or statement.value is None:
            debts.add('ASSIGNMENT_TARGET_UNSUPPORTED')
            invalidate(statement, flow['state'], 'ASSIGNMENT_TARGET_UNSUPPORTED')
            return
        target = targets[0]
        value_origin = origin(statement.value, flow['state'])
        if value_origin['resolution'] == 'PARAMETER_PATH_SYNTAX':
            value_origin['definitions'].append(span(statement))
        flow['state'][target.id] = {'definitionRef': 'assignment:' + str(span(statement)['start']), 'origin': value_origin, 'expression': statement.value}

    def walk(statements, flows, depth=0):
        nonlocal visits
        if depth > 12:
            raise Unsupported('CONTROL_DEPTH_LIMIT')
        for statement in statements:
            active = [clone(flow) for flow in flows if flow['completion'] == 'NORMAL']
            waiting = [flow for flow in flows if flow['completion'] != 'NORMAL']
            if not active:
                break
            visits += len(active)
            if visits > 8192:
                raise Unsupported('EXCEPTION_FLOW_WORK_LIMIT')
            produced = []
            if isinstance(statement, ast.If):
                for incoming in active:
                    guard = {'source': span(statement.test), 'expressionKind': type(statement.test).__name__, 'inputs': inputs(statement.test, incoming['state'])}
                    if any(isinstance(node, ast.Call) for node in ast.walk(statement.test)):
                        debts.add('PREDICATE_CALL_SEMANTICS_UNRESOLVED')
                    evaluated = evaluate(statement.test, [incoming])
                    if not isinstance(statement.test, ast.Constant):
                        evaluated = may_raise(statement.test, evaluated)
                    produced.extend(flow for flow in evaluated if flow['completion'] != 'NORMAL')
                    for flow in evaluated:
                        if flow['completion'] != 'NORMAL':
                            continue
                        if any(isinstance(node, ast.NamedExpr) for node in ast.walk(statement.test)):
                            guard = dict(guard, inputs=inputs(statement.test, flow['state']))
                        literal = statement.test.value if isinstance(statement.test, ast.Constant) and isinstance(statement.test.value, bool) else None
                        for outcome, body in [(True, statement.body), (False, statement.orelse)]:
                            if literal is not None and literal != outcome:
                                continue
                            if len(flow['conditions']) >= 64:
                                raise Unsupported('NECESSARY_CONDITION_LIMIT')
                            branch = clone(flow, conditions=flow['conditions'] + [dict(guard, requiredOutcome=outcome)])
                            produced.extend(walk(body, [branch], depth + 1))
            elif isinstance(statement, ast.Try):
                for incoming in active:
                    body_results = walk(statement.body, [incoming], depth + 1)
                    handled = []
                    for flow in body_results:
                        if flow['completion'] == 'NORMAL':
                            handled.extend(walk(statement.orelse, [flow], depth + 1))
                        elif flow['completion'] == 'RAISE' and statement.handlers:
                            catches_all = False
                            for handler_node in statement.handlers:
                                debts.add('EXCEPTION_HANDLER_MATCHING_MAY_ONLY_NOT_TYPE_IDENTITY_PROOF')
                                edge(handler_node, 'CATCH_CANDIDATE')
                                candidates = evaluate(handler_node.type, [clone(flow, completion='NORMAL')])
                                handled.extend(candidate for candidate in candidates if candidate['completion'] != 'NORMAL')
                                for candidate in candidates:
                                    if candidate['completion'] != 'NORMAL':
                                        continue
                                    if handler_node.name:
                                        candidate['state'][handler_node.name] = {'definitionRef': 'exception:' + str(span(handler_node)['start']), 'origin': unresolved('EXCEPTION_OBJECT'), 'expression': None}
                                    outcomes = walk(handler_node.body, [candidate], depth + 1)
                                    if handler_node.name:
                                        for outcome in outcomes:
                                            outcome['state'].pop(handler_node.name, None)
                                    handled.extend(outcomes)
                                if handler_node.type is None:
                                    catches_all = True
                                    break
                            if not catches_all:
                                handled.append(flow)
                        else:
                            handled.append(flow)
                    for flow in bound(handled):
                        if not statement.finalbody or flow['completion'] == 'SELECTED':
                            produced.append(flow)
                            continue
                        pending = flow['completion']
                        edge(statement, 'FINALLY_PENDING_' + pending)
                        context = flow.get('finallyContext', [])
                        entered = clone(flow, completion='NORMAL', finallyContext=context + [{'source': span(statement), 'pendingCompletion': pending}])
                        outcomes = walk(statement.finalbody, [entered], depth + 1)
                        for outcome in outcomes:
                            if outcome['completion'] == 'NORMAL':
                                outcome = clone(outcome, completion=pending)
                            if outcome['completion'] != 'SELECTED':
                                outcome = clone(outcome, finallyContext=context)
                            produced.append(outcome)
            elif isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return, ast.Raise)):
                if isinstance(statement, ast.Raise):
                    produced = evaluate(statement.exc, active, 'ASSIGNMENT_OR_EXIT_EXPRESSION')
                    produced = evaluate(statement.cause, produced, 'ASSIGNMENT_OR_EXIT_EXPRESSION')
                    edge(statement, 'EXPLICIT_RAISE')
                else:
                    produced = evaluate(statement.value, active, 'IGNORED_EXPRESSION' if isinstance(statement, ast.Expr) else 'ASSIGNMENT_OR_EXIT_EXPRESSION')
                for flow in produced:
                    if flow['completion'] == 'NORMAL':
                        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                            assign(statement, flow)
                        elif isinstance(statement, ast.Return):
                            flow['completion'] = 'RETURN'
                        elif isinstance(statement, ast.Raise):
                            flow['completion'] = 'RAISE'
                if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                    targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                    if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                        produced = may_raise(statement, produced)
            elif isinstance(statement, ast.Pass):
                produced = active
            else:
                if isinstance(statement, (ast.Global, ast.Nonlocal)):
                    raise Unsupported('GLOBAL_OR_NONLOCAL_BINDING_UNSUPPORTED')
                if contains(statement, execution) or contains(statement, query):
                    raise Unsupported('SELECTED_OPERATION_IN_UNSUPPORTED_CONTROL:' + type(statement).__name__)
                debts.add('CONTROL_OR_STATEMENT_UNSUPPORTED:' + type(statement).__name__)
                for flow in active:
                    invalidate(statement, flow['state'], 'UNSUPPORTED_CONTROL_WRITES')
                    implicit = [statement.name] if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else []
                    if isinstance(statement, (ast.Import, ast.ImportFrom)):
                        implicit = [alias.asname or alias.name.split('.')[0] for alias in statement.names]
                    for name in implicit:
                        flow['state'][name] = {'definitionRef': 'implicit:' + str(span(statement)['start']), 'origin': unresolved('UNSUPPORTED_DECLARATION_BINDING'), 'expression': None}
                produced = may_raise(statement, active) + [clone(flow, completion='RETURN') for flow in active]
            flows = bound(waiting + produced)
        return flows

    walk(handler.body, [{'state': state, 'conditions': [], 'calls': [], 'completion': 'NORMAL', 'construction': None}])

    def aggregate(snapshots):
        if not snapshots:
            return {'state': {}, 'conditions': [], 'reachability': 'UNREACHABLE_IN_FINITE_HANDLER_FLOW'}
        current = dict(snapshots[0]['state'])
        conditions = list(snapshots[0]['conditions'])
        for snapshot in snapshots[1:]:
            for name in set(current) | set(snapshot['state']):
                first = current.get(name)
                second = snapshot['state'].get(name)
                if first is None or second is None or first['definitionRef'] != second['definitionRef'] or first['origin'] != second['origin']:
                    current[name] = {'definitionRef': 'merge:' + str(span(execution)['start']) + ':' + name, 'origin': unresolved('EXCEPTION_OR_BRANCH_DEFINITIONS_MERGED'), 'expression': None}
            conditions = [condition for condition in conditions if condition in snapshot['conditions']]
        return {'state': current, 'conditions': conditions, 'reachability': 'CONDITIONAL_HANDLER_PATH'}

    for snapshot in captures:
        argument = execution.args[0]
        if isinstance(argument, ast.Name):
            binding = snapshot['state'].get(argument.id)
            argument = binding['expression'] if binding is not None else None
            if isinstance(argument, ast.Await):
                raise Unsupported('AWAITED_QUERY_RESULT_BINDING_UNRESOLVED')
        if argument is not query:
            if argument is None:
                debts.add('EXECUTION_QUERY_BINDING_UNRESOLVED')
            else:
                raise Rejected('EXECUTION_QUERY_ANCHOR_MISMATCH')
    execution_snapshot = aggregate(captures)
    if not captures and any(reason.startswith(('CONTROL_OR_STATEMENT_UNSUPPORTED:', 'EXPRESSION_EVALUATION_OR_SUSPENSION_UNRESOLVED:')) for reason in debts):
        execution_snapshot['reachability'] = 'UNRESOLVED'
    paired_constructions = [snapshot['construction'] for snapshot in captures if snapshot['construction'] is not None]
    if captures and len(paired_constructions) != len(captures):
        debts.add('EXECUTION_QUERY_CONSTRUCTION_UNRESOLVED')
    construction = aggregate(paired_constructions if captures else constructions)
    if not paired_constructions and captures:
        construction['state'] = {}
    events = []
    for snapshot in captures:
        for item in snapshot['calls']:
            if item not in events:
                events.append(item)
    if events:
        debts.add('PRE_OPERATION_CALL_EFFECT_UNRESOLVED')
    def operation_reads(current_state):
        operation_inputs = []
        current = query
        for depth in range(64):
            if current is None:
                break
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
                    operation_inputs.extend(dict(item, role='SELECTOR', fieldName=None, expressionSource=span(expression)) for item in inputs(expression, current_state))
            elif method == 'values':
                for keyword in current.keywords:
                    if keyword.arg is None:
                        debts.add('DYNAMIC_WRITE_FIELD_UNRESOLVED')
                    operation_inputs.extend(dict(item, role='WRITE', fieldName=keyword.arg, expressionSource=span(keyword.value)) for item in inputs(keyword.value, current_state))
                for expression in current.args:
                    if isinstance(expression, ast.Dict):
                        for key, value in zip(expression.keys, expression.values):
                            name = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None
                            if name is None:
                                debts.add('DYNAMIC_WRITE_FIELD_UNRESOLVED')
                            operation_inputs.extend(dict(item, role='WRITE', fieldName=name, expressionSource=span(value)) for item in inputs(value, current_state))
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
        return operation_inputs

    operation_inputs = operation_reads(construction['state']) if captures else []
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
    execution_paths = []
    detail_bytes = 0
    for snapshot in captures:
        constructed = snapshot.get('construction')
        detail = {'conditions': snapshot['conditions'], 'finallyContext': snapshot.get('finallyContext', []),
                  'constructionConditions': [] if constructed is None else constructed['conditions'],
                  'operationInputs': operation_reads({} if constructed is None else constructed['state']),
                  'executionReceiver': {'source': span(execution.func.value), 'origin': origin(execution.func.value, snapshot['state'])}}
        size = len(json.dumps(detail, ensure_ascii=True).encode('utf-8'))
        if len(execution_paths) >= 16 or detail_bytes + size > 131072:
            debts.add('EXCEPTION_PATH_DETAILS_OUTPUT_LIMIT')
            break
        execution_paths.append(detail)
        detail_bytes += size
    return {'executionEvaluation': execution_evaluation, 'pathStatus': execution_snapshot['reachability'], 'constructionStatus': construction['reachability'], 'necessaryConditions': execution_snapshot['conditions'],
            'inputBoundary': 'SYNTAX_READ_CANDIDATES_NOT_MUST_EVALUATE_STABLE_HEAP_OR_WHOLE_SELECTOR_WRITE_VALUE_EQUALITY',
            'constructionConditions': construction['conditions'], 'operationInputs': operation_inputs,
            'executionReceiver': {'source': span(execution.func.value), 'origin': origin(execution.func.value, execution_snapshot['state'])},
            'checkUseRelations': relations, 'preOperationCalls': events,
            'executionPaths': execution_paths, 'executionPathsTruncated': len(execution_paths) != len(captures), 'executionPathAlternatives': len(captures), 'constructionPathAlternatives': len(paired_constructions),
            'exceptionalEdges': edges, 'exceptionFlowBoundary': 'BOUNDED_MAY_EXCEPTION_PATHS_NOT_TYPE_MATCH_RUNTIME_EFFECT_OR_POLICY_PROOF',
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
