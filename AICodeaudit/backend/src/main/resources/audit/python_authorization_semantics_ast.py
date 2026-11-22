import ast
import copy
import hashlib
import json
import sys


VERSION = 'authorization-verified-semantics/2'
MAX_PATHS = 64


class Unsupported(Exception):
    pass


def syntax(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return syntax(node.value) + '.' + node.attr
    raise Unsupported('EXPRESSION_NOT_A_STATIC_PARAMETER_OR_FIELD_PATH')


def consistent(constraints):
    parents = {}

    def root(token):
        parents.setdefault(token, token)
        while parents[token] != token:
            token = parents[token]
        return token

    for left, right, equal in constraints:
        if equal:
            parents[root(left)] = root(right)
    literals = {}
    for token in parents:
        if token[0] == 'literal':
            key = root(token)
            if key in literals and literals[key] != token:
                return False
            literals[key] = token
    return all(root(left) != root(right) for left, right, equal in constraints if not equal)


class Verifier:
    def __init__(self, packet):
        self.packet = packet
        self.rule = packet['rule']
        self.source = packet['source']
        self.encoded = self.source.encode('utf-8')
        self.tree = ast.parse(self.source)
        if len(list(ast.walk(self.tree))) > 12000:
            raise Unsupported('AST_NODE_BUDGET')
        self.offsets = [0]
        for line in self.encoded.splitlines(keepends=True):
            self.offsets.append(self.offsets[-1] + len(line))
        if hashlib.sha256(self.encoded).hexdigest() != packet['sourceSha256']:
            raise Unsupported('SOURCE_SHA_MISMATCH')
        handlers = [node for node in self.tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == packet['function']]
        if len(handlers) != 1:
            raise Unsupported('UNIQUE_TOP_LEVEL_SYNCHRONOUS_FUNCTION_REQUIRED')
        self.handler = handlers[0]
        self.imports = {}
        for node in self.tree.body:
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for alias in node.names:
                    self.add_import(alias.asname or alias.name, node.module + '.' + alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self.add_import(alias.asname or alias.name.split('.')[0],
                                    alias.name if alias.asname else alias.name.split('.')[0])
        self.check_binding_integrity()
        subject = self.rule.get('subject', {})
        if subject.get('trustOrigin') != 'APPROVED_EXTERNAL_IDENTITY_CONTRACT' or subject.get('credentialValidation') != 'EXTERNALLY_ATTESTED':
            raise Unsupported('APPROVED_EXTERNAL_CREDENTIAL_TRUST_PREMISE_REQUIRED')
        if self.rule.get('entryKey') != packet.get('entryKey') or self.rule.get('artifactSha256') != packet.get('artifactSha256'):
            raise Unsupported('EXTERNAL_TRUST_ENTRY_OR_APPLICATION_ARTIFACT_BINDING_MISMATCH')
        provider_source = packet.get('providerSource', '')
        if hashlib.sha256(provider_source.encode('utf-8')).hexdigest() != subject.get('providerSha256'):
            raise Unsupported('EXTERNAL_TRUST_PROVIDER_SOURCE_SHA_MISMATCH')
        dependency_module, separator, dependency_name = subject.get('dependency', '').rpartition('.')
        if not separator or subject.get('providerFile') != dependency_module.replace('.', '/') + '.py':
            raise Unsupported('EXTERNAL_TRUST_PROVIDER_MODULE_PATH_UNRESOLVED')
        provider_functions = [node for node in ast.parse(provider_source).body
                              if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == dependency_name]
        if len(provider_functions) != 1:
            raise Unsupported('EXTERNAL_TRUST_PROVIDER_DEFINITION_UNRESOLVED')
        self.subject = subject.get('parameter')
        self.subject_id = subject.get('idField')
        self.subject_tenant = subject.get('tenantField')
        self.object_rule = self.rule.get('object', {})
        self.operation_rule = self.rule.get('operation', {})
        if self.rule.get('policyContract') != 'OWNER_TENANT_ALLOW_CONJUNCTION':
            raise Unsupported('EXPLICIT_COMPLETE_POLICY_CONJUNCTION_CONTRACT_REQUIRED')
        if self.rule.get('valueContract') != 'BUILTIN_SCALAR_FIELDS':
            raise Unsupported('EXPLICIT_BUILTIN_SCALAR_FIELD_VALUE_CONTRACT_REQUIRED')
        if not self.object_rule.get('ownerField') and not self.object_rule.get('tenantField'):
            raise Unsupported('EXPLICIT_OWNER_OR_TENANT_OBLIGATION_REQUIRED')
        if subject.get('contract') != 'FASTAPI_AUTHENTICATED_DEPENDENCY':
            raise Unsupported('EXPLICIT_AUTHENTICATED_DEPENDENCY_CONTRACT_REQUIRED')
        if self.object_rule.get('fieldContract') != 'IMMUTABLE_RECORD_FIELDS':
            raise Unsupported('EXPLICIT_IMMUTABLE_RECORD_FIELD_CONTRACT_REQUIRED')
        if self.operation_rule.get('contract') != 'SINGLE_OBJECT_OPERATION':
            raise Unsupported('EXPLICIT_SINGLE_OBJECT_OPERATION_CONTRACT_REQUIRED')
        if self.operation_rule.get('action') != packet['action'] or packet['action'] == 'UNKNOWN':
            raise Unsupported('ACTUAL_OPERATION_ACTION_RULE_MISMATCH')
        if self.operation_rule.get('kind') not in ('CALL', 'RETURN'):
            raise Unsupported('OPERATION_FORM_NOT_IN_FINITE_SUPPORT_DOMAIN')
        arguments = self.handler.args
        if arguments.vararg or arguments.kwarg or arguments.posonlyargs:
            raise Unsupported('VARIADIC_OR_POSITIONAL_ONLY_PARAMETER_BINDING_UNRESOLVED')
        self.parameters = [parameter.arg for parameter in arguments.args + arguments.kwonlyargs]
        defaults = dict(zip([parameter.arg for parameter in arguments.args[-len(arguments.defaults):]],
                            arguments.defaults)) if arguments.defaults else {}
        defaults.update({parameter.arg: value for parameter, value in zip(arguments.kwonlyargs, arguments.kw_defaults)})
        dependency = defaults.get(self.subject)
        if self.subject not in self.parameters or not isinstance(dependency, ast.Call):
            raise Unsupported('SUBJECT_NOT_BOUND_TO_A_FRAMEWORK_DEPENDENCY')
        if self.canonical(dependency.func) != 'fastapi.Depends' or len(dependency.args) != 1 or dependency.keywords:
            raise Unsupported('SUBJECT_DEPENDENCY_FRAMEWORK_BINDING_UNRESOLVED')
        if self.canonical(dependency.args[0]) != subject.get('dependency'):
            raise Unsupported('SUBJECT_DEPENDENCY_DOES_NOT_MATCH_APPROVED_MACHINE_RULE')
        for parameter, default in defaults.items():
            if parameter != self.subject and default is not None and not isinstance(default, ast.Constant):
                raise Unsupported('OTHER_PARAMETER_DEFAULT_EFFECT_UNRESOLVED')
        if self.subject in self.imports:
            raise Unsupported('SUBJECT_PARAMETER_SHADOWS_IMPORT')
        self.identity = ('input', self.subject)
        self.operation = self.select_operation()
        self.reached = []
        self.presence = []
        self.refs = [self.evidence(self.handler, 'handler'), self.evidence(dependency, 'subject-source'),
                     self.evidence(self.operation, 'operation')]
        self.refs.append(dict(file=subject['providerFile'], sourceSha256=subject['providerSha256'],
                              role='externally-attested-provider-not-credential-implementation-proof',
                              startLine=1, endLine=max(1, len(provider_source.splitlines())), byteStart=0,
                              byteEndExclusive=len(provider_source.encode('utf-8'))))
        self.steps = 0

    def add_import(self, name, canonical):
        if name in self.imports or name == '*':
            raise Unsupported('AMBIGUOUS_IMPORT_BINDING')
        self.imports[name] = canonical

    def check_binding_integrity(self):
        for node in self.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name in self.imports:
                    raise Unsupported('MODULE_IMPORT_REDEFINED')
                if node is not self.handler or node.decorator_list:
                    raise Unsupported('OTHER_MODULE_DEFINITION_OR_ENTRY_DECORATOR_EFFECT_UNRESOLVED')
                annotations = [parameter.annotation for parameter in node.args.args + node.args.kwonlyargs]
                annotations.append(node.returns)
                if any(annotation is not None and not isinstance(annotation, (ast.Name, ast.Attribute, ast.Constant))
                       for annotation in annotations):
                    raise Unsupported('ANNOTATION_EVALUATION_EFFECT_UNRESOLVED')
                continue
            if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                raise Unsupported('MODULE_INITIALIZATION_OR_DEPENDENCY_OVERRIDES_UNRESOLVED')
        local_names = {node.id for node in ast.walk(self.handler) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
        local_names.update(parameter.arg for parameter in self.handler.args.args + self.handler.args.kwonlyargs)
        if local_names.intersection(self.imports):
            raise Unsupported('LOCAL_IMPORT_SHADOWING')
        if local_names.intersection({'Exception', 'BaseException', 'PermissionError'}) or set(self.imports).intersection(
                {'Exception', 'BaseException', 'PermissionError'}):
            raise Unsupported('EXCEPTION_BUILTIN_SHADOWED')
        for node in ast.walk(self.handler):
            if isinstance(node, (ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom)):
                raise Unsupported('NONLOCAL_OR_GENERATOR_EXECUTION_UNRESOLVED')

    def canonical(self, node):
        path = syntax(node)
        head, separator, tail = path.partition('.')
        if head not in self.imports:
            raise Unsupported('TRUSTED_CALLABLE_NOT_EXPLICITLY_IMPORTED')
        return self.imports[head] + (separator + tail if separator else '')

    def select_operation(self):
        line = self.packet['operationLine']
        expected = self.packet.get('operationRange', {})
        if type(expected.get('byteStart')) is not int or type(expected.get('byteEndExclusive')) is not int:
            raise Unsupported('EXACT_OPERATION_SOURCE_RANGE_UNAVAILABLE')
        selected = []
        for statement in ast.walk(self.handler):
            if not isinstance(statement, (ast.Expr, ast.Assign, ast.Return)):
                continue
            value = statement.value
            if self.operation_rule['kind'] == 'RETURN' and isinstance(statement, ast.Return):
                if statement.lineno == line:
                    syntax(value)
                    selected.append(statement)
            elif self.operation_rule['kind'] == 'CALL' and isinstance(value, ast.Call):
                if value.lineno <= line <= value.end_lineno and syntax(value.func) == self.operation_rule.get('callee'):
                    selected.append(value)
        selected = [node for node in selected if self.evidence(node, 'operation')['byteStart'] == expected['byteStart']
                    and self.evidence(node, 'operation')['byteEndExclusive'] == expected['byteEndExclusive']]
        if len(selected) != 1:
            raise Unsupported('EXACT_UNIQUE_OPERATION_SOURCE_RANGE_AND_CALL_BINDING_REQUIRED')
        return selected[0]

    def evidence(self, node, role):
        return dict(file=self.packet['file'], sourceSha256=self.packet['sourceSha256'], role=role,
                    startLine=node.lineno, endLine=node.end_lineno,
                    byteStart=self.offsets[node.lineno - 1] + node.col_offset,
                    byteEndExclusive=self.offsets[node.end_lineno - 1] + node.end_col_offset)

    def value(self, node, state):
        if isinstance(node, ast.Name):
            if node.id not in state['env']:
                raise Unsupported('VALUE_NOT_BOUND_TO_FINITE_PARAMETER_OR_ALIAS:' + node.id)
            return state['env'][node.id]
        if isinstance(node, ast.Attribute):
            base = self.value(node.value, state)
            if base[0] == 'literal':
                raise Unsupported('LITERAL_OR_NULL_FIELD_ACCESS_MAY_ABORT_PATH')
            return ('field', base, node.attr)
        if isinstance(node, ast.Constant) and type(node.value) in (str, int, bool, type(None)):
            if type(node.value) is bool:
                return ('literal', 'int', int(node.value))
            return ('literal', type(node.value).__name__, node.value)
        raise Unsupported('VALUE_EXPRESSION_NOT_IN_FINITE_SUPPORT_DOMAIN:' + type(node).__name__)

    def pure_check(self, node, state):
        callee = self.canonical(node.func)
        matches = [check for check in self.rule.get('checks', []) if check.get('callee') == callee]
        if len(matches) != 1 or matches[0].get('contract') != 'BOOLEAN_FIELD_EQUALITY':
            raise Unsupported('CALL_EFFECT_OR_BOOLEAN_CONTRACT_UNRESOLVED:' + callee)
        check = matches[0]
        if node.keywords:
            raise Unsupported('CHECK_KEYWORD_ARGUMENT_BINDING_UNRESOLVED')
        object_index = check.get('objectArgument')
        subject_index = check.get('subjectArgument')
        if type(object_index) is not int or type(subject_index) is not int or min(object_index, subject_index) < 0:
            raise Unsupported('CHECK_ARGUMENT_INDEX_INVALID')
        if max(object_index, subject_index) >= len(node.args):
            raise Unsupported('CHECK_ARGUMENT_BINDING_UNRESOLVED')
        if object_index == subject_index or len(node.args) != max(object_index, subject_index) + 1 or len(node.args) != 2:
            raise Unsupported('CHECK_EXACT_ARITY_CONTRACT_UNRESOLVED')
        for argument in node.args:
            self.value(argument, state)
        if not isinstance(check.get('objectField'), str) or not isinstance(check.get('subjectField'), str):
            raise Unsupported('CHECK_FIELD_RULE_REQUIRED')
        return (('field', self.value(node.args[object_index], state), check['objectField']),
                ('field', self.value(node.args[subject_index], state), check['subjectField']))

    def condition(self, node, state, outcome):
        if isinstance(node, ast.Constant) and type(node.value) is bool:
            return [copy.deepcopy(state)] if node.value == outcome else []
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self.condition(node.operand, state, not outcome)
        if isinstance(node, ast.BoolOp):
            conjunction = isinstance(node.op, ast.And)
            if outcome == conjunction:
                states = [state]
                for value in node.values:
                    states = [child for parent in states for child in self.condition(value, parent, outcome)]
                    self.budget(states)
                return states
            states = []
            prefix = [state]
            for value in node.values:
                states.extend(child for parent in prefix for child in self.condition(value, parent, outcome))
                prefix = [child for parent in prefix for child in self.condition(value, parent, not outcome)]
                self.budget(states + prefix)
            return states
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left, right = self.value(node.left, state), self.value(node.comparators[0], state)
            equal = outcome == isinstance(node.ops[0], ast.Eq)
        elif isinstance(node, ast.Call):
            left, right = self.pure_check(node, state)
            equal = outcome
        elif isinstance(node, ast.Name) and state['env'].get(node.id, (None,))[0] == 'boolean-result':
            _, left, right = state['env'][node.id]
            equal = outcome
        else:
            raise Unsupported('PREDICATE_NOT_IN_FINITE_EQUALITY_SUPPORT_DOMAIN:' + type(node).__name__)
        child = copy.deepcopy(state)
        child['constraints'].append((left, right, equal))
        child['guards'].append(self.evidence(node, 'path-condition'))
        self.presence.append(self.evidence(node, 'control-candidate'))
        return [child] if consistent(child['constraints']) else []

    def budget(self, states):
        self.steps += 1
        if len(states) > MAX_PATHS or len(self.reached) > MAX_PATHS or self.steps > 2000:
            raise Unsupported('FINITE_PATH_BUDGET_EXHAUSTED')

    def unknown(self, state, reason):
        child = copy.deepcopy(state)
        child['unknown'].append(reason)
        return child

    def run_block(self, statements, states):
        for statement in statements:
            following = []
            for state in states:
                if state['flow'] != 'live':
                    following.append(state)
                    continue
                try:
                    following.extend(self.run_statement(statement, state))
                except Unsupported as unsupported:
                    following.append(self.unknown(state, str(unsupported)))
                    if any(node is self.operation for node in ast.walk(statement)):
                        self.reached.append(self.unknown(state, str(unsupported)))
            states = following
            self.budget(states)
        return states

    def run_statement(self, statement, state):
        value = getattr(statement, 'value', None)
        if statement is self.operation or value is self.operation:
            child = copy.deepcopy(state)
            if isinstance(self.operation, ast.Return):
                target = self.value(self.operation.value, child)
            else:
                index = self.operation_rule.get('targetArgument')
                if type(index) is not int or index < 0 or index >= len(self.operation.args) or self.operation.keywords:
                    raise Unsupported('OPERATION_TARGET_ARGUMENT_UNRESOLVED')
                for argument in self.operation.args:
                    self.value(argument, child)
                target = self.value(self.operation.args[index], child)
                root_name = syntax(self.operation.func).split('.')[0]
                if any(isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == root_name
                       for node in ast.walk(self.handler)):
                    raise Unsupported('OPERATION_RECEIVER_REPLACED_OR_SHADOWED')
            if target[0] not in ('input', 'field'):
                raise Unsupported('OPERATION_TARGET_NOT_A_RECORD_BINDING')
            child['target'] = target
            self.reached.append(child)
            child['flow'] = 'operation'
            return [child]
        if isinstance(statement, ast.If):
            positive = self.condition(statement.test, state, True)
            negative = self.condition(statement.test, state, False)
            return self.run_block(statement.body, positive) + self.run_block(statement.orelse, negative)
        if isinstance(statement, ast.Try):
            if statement.finalbody or statement.orelse:
                raise Unsupported('TRY_FINALLY_OR_ELSE_NOT_IN_SUPPORT_DOMAIN')
            outcomes = self.run_block(statement.body, [copy.deepcopy(state)])
            result = []
            for child in outcomes:
                if child['flow'] != 'raise':
                    result.append(child)
                    continue
                handled = False
                for handler in statement.handlers:
                    if handler.name:
                        raise Unsupported('EXCEPTION_ALIAS_NOT_IN_SUPPORT_DOMAIN')
                    caught = handler.type is None or isinstance(handler.type, ast.Name) and handler.type.id in (
                        child['exception'], 'Exception', 'BaseException')
                    if caught:
                        resumed = copy.deepcopy(child)
                        resumed['flow'] = 'live'
                        result.extend(self.run_block(handler.body, [resumed]))
                        handled = True
                        break
                    if not isinstance(handler.type, ast.Name):
                        raise Unsupported('EXCEPTION_MATCHING_UNRESOLVED')
                if not handled:
                    result.append(child)
            return result
        if isinstance(statement, ast.Raise):
            child = copy.deepcopy(state)
            child['flow'] = 'raise'
            exception = statement.exc
            if isinstance(exception, ast.Call) and isinstance(exception.func, ast.Name) and exception.func.id == 'PermissionError':
                if exception.args or exception.keywords or statement.cause:
                    raise Unsupported('EXCEPTION_CONSTRUCTION_EFFECT_UNRESOLVED')
                if 'PermissionError' in self.parameters or 'PermissionError' in self.imports or any(
                        isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == 'PermissionError'
                        or isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == 'PermissionError'
                        for node in ast.walk(self.tree)):
                    raise Unsupported('EXCEPTION_BUILTIN_SHADOWED')
                child['exception'] = 'PermissionError'
            else:
                raise Unsupported('EXCEPTION_TYPE_NOT_IN_SUPPORT_DOMAIN')
            return [child]
        if isinstance(statement, ast.Return):
            if statement.value is not None:
                if not isinstance(statement.value, (ast.Name, ast.Constant)):
                    raise Unsupported('RETURN_EXPRESSION_EXCEPTION_OR_EFFECT_UNRESOLVED')
                self.value(statement.value, state)
            child = copy.deepcopy(state)
            child['flow'] = 'return'
            return [child]
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                raise Unsupported('FIELD_WRITE_OR_DESTRUCTURING_BEFORE_OPERATION_UNRESOLVED')
            child = copy.deepcopy(state)
            if isinstance(value, ast.Call):
                left, right = self.pure_check(value, child)
                self.presence.append(self.evidence(value, 'unused-check-result'))
                child['env'][targets[0].id] = ('boolean-result', left, right)
            else:
                child['env'][targets[0].id] = self.value(value, child)
            return [child]
        if isinstance(statement, ast.Expr) and isinstance(value, ast.Call):
            self.pure_check(value, state)
            self.presence.append(self.evidence(value, 'ignored-check-result'))
            return [copy.deepcopy(state)]
        if isinstance(statement, ast.Pass) or isinstance(statement, ast.Expr) and isinstance(value, ast.Constant):
            return [copy.deepcopy(state)]
        raise Unsupported('STATEMENT_NOT_IN_FINITE_SUPPORT_DOMAIN:' + type(statement).__name__)

    def analyze(self):
        state = dict(env={name: ('input', name) for name in self.parameters}, constraints=[], guards=[], unknown=[], flow='live')
        self.run_block(self.handler.body, [state])
        refs = list(self.refs)
        for evidence in self.presence:
            if evidence not in refs:
                refs.append(evidence)
        source_refs = ['source:' + item['file'] + ':' + item['sourceSha256'] + ':'
                       + str(item['byteStart']) + ':' + str(item['byteEndExclusive']) for item in refs]
        conditions = ['policy:' + self.rule['policyStatementId'], 'rule:' + self.rule['version'],
                      'trust-origin:APPROVED_EXTERNAL_IDENTITY_CONTRACT',
                      'credential-validation:EXTERNALLY_ATTESTED_NOT_IMPLEMENTATION_VERIFIED',
                      'entry:' + self.rule['entryKey'], 'artifact:' + self.rule['artifactSha256'],
                      'assumption:FASTAPI_AUTHENTICATED_DEPENDENCY', 'assumption:IMMUTABLE_RECORD_FIELDS',
                      'assumption:SINGLE_OBJECT_OPERATION', 'boundary:FINITE_SOURCE_SEMANTICS_NOT_RUNTIME_COMPLETENESS']
        conditions.append('assumption:COMPARED_RECORD_FIELDS_ARE_IMMUTABLE_BUILTIN_SCALARS_WITHOUT_CUSTOM_PROPERTIES_OR_EQUALITY')
        guards = {}
        relations = []

        def relation(kind, status, reason):
            relations.append(dict(kind=kind, relation=status, reasonCode=reason, sourceRefs=source_refs, conditionRefs=conditions))

        def guard(status='UNRESOLVED', counterexample='UNRESOLVED', reason='DIMENSION_NOT_IN_SUPPORT_DOMAIN', applicable=True):
            return dict(relation=status, counterexampleRelation=counterexample, reasonCode=reason,
                        policyApplicable=applicable, sourceRefs=source_refs, conditionRefs=conditions)

        guards['IDENTITY'] = guard('SUPPORTED', reason='SOURCE_BOUND_APPROVED_EXTERNAL_IDENTITY_PREMISE')
        relation('IDENTITY_BINDING', 'SUPPORTED', guards['IDENTITY']['reasonCode'])
        known = [path for path in self.reached if not path['unknown'] and 'target' in path]
        complete = bool(self.reached) and len(known) == len(self.reached)
        for dimension, object_field, subject_field in (
                ('OBJECT', self.object_rule.get('ownerField'), self.subject_id),
                ('TENANT', self.object_rule.get('tenantField'), self.subject_tenant)):
            if not isinstance(object_field, str) or not isinstance(subject_field, str):
                guards[dimension] = guard(reason='EXPLICIT_DIMENSION_FIELD_RULE_UNAVAILABLE', applicable=False)
                continue
            mismatches = []
            for path in known:
                left = ('field', path['target'], object_field)
                right = ('field', self.identity, subject_field)
                mismatches.append(consistent(path['constraints'] + [(left, right, False)]))
            if any(mismatches):
                guards[dimension] = guard('REFUTED', 'SUPPORTED', 'FEASIBLE_SAME_OPERATION_FIELD_MISMATCH_PATH')
            elif complete:
                guards[dimension] = guard('SUPPORTED', 'REFUTED', 'ALL_FINITE_OPERATION_PATHS_ENFORCE_SAME_RECORD_FIELD_EQUALITY')
            else:
                reason = 'OPERATION_UNREACHABLE_IN_FINITE_PATHS' if not self.reached else 'PATH_OR_CALL_SEMANTICS_UNRESOLVED'
                guards[dimension] = guard(reason=reason)
        business = [guards[name] for name in ('OBJECT', 'TENANT') if guards[name]['policyApplicable']]
        effective = bool(business) and all(item['relation'] == 'SUPPORTED' for item in business)
        violated = any(item['counterexampleRelation'] == 'SUPPORTED' for item in business)
        guards['ACTION'] = guard('SUPPORTED' if effective else 'UNRESOLVED', reason=(
            'ACTUAL_OPERATION_ACTION_AND_ALL_DECLARED_OBJECT_CONDITIONS_VERIFIED' if effective
            else 'ACTION_ENTITLEMENT_REQUIRES_VERIFIED_OBJECT_AND_TENANT_CONDITIONS'))
        guards['FIELD'] = guard(applicable=False)
        guards['STATE'] = guard(applicable=False)
        relation('OBJECT_BINDING', guards['OBJECT']['relation'], guards['OBJECT']['reasonCode'])
        relation('OBJECT_INSTANCE_IDENTITY', guards['OBJECT']['relation'], guards['OBJECT']['reasonCode'])
        relation('ACTION_FIELD_BINDING', guards['ACTION']['relation'], guards['ACTION']['reasonCode'])
        relation('CONTROL_EFFECT_CANDIDATE_PRESENCE', 'SUPPORTED' if self.presence else 'REFUTED',
                 'FINITE_SOURCE_CONTROL_CANDIDATES_PRESENT' if self.presence else 'NO_CONTROL_CANDIDATE_IN_SUPPORTED_FINITE_PATHS')
        relation('CONTROL_EFFECT_ON_OPERATION', 'SUPPORTED' if effective else 'REFUTED' if violated else 'UNRESOLVED',
                 'SAME_OBJECT_FAILURE_PATH_BLOCKS_OPERATION' if effective else
                 'FIELD_MISMATCH_PATH_REACHES_ACTUAL_OPERATION' if violated else 'CONTROL_EFFECT_SUPPORT_DOMAIN_GAP')
        relation('COUNTEREXAMPLE_CANDIDATE', 'SUPPORTED' if violated else 'REFUTED' if effective else 'UNRESOLVED',
                 'SOURCE_BOUND_POLICY_FIELD_MISMATCH_WITNESS' if violated else
                 'NO_FIELD_MISMATCH_WITNESS_IN_FINITE_SUPPORTED_PATHS' if effective else 'COUNTEREXAMPLE_PATH_UNRESOLVED')
        unresolved = sorted({reason for path in self.reached for reason in path['unknown']})
        return dict(version=VERSION, status='VERIFIED', reasonCode='FINITE_SOURCE_RELATIONS_VERIFIED',
                    sourceBindings=refs, relations=relations, dimensionGuards=guards,
                    pathCount=len(self.reached), unresolvedReasons=unresolved,
                    supportDomain='python:fastapi/finite-single-object-guards/1')


def main(packet):
    try:
        return Verifier(packet).analyze()
    except (Unsupported, SyntaxError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        return dict(version=VERSION, status='UNRESOLVED', reasonCode=str(error)[:256], relations=[], sourceBindings=[])


if __name__ == '__main__':
    print(json.dumps(main(json.load(sys.stdin)), ensure_ascii=False))
