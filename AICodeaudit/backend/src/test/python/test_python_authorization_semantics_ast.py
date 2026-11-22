import ast
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_authorization_semantics_ast.py'


class AuthorizationSemanticsAstTest(unittest.TestCase):
    def packet(self, body):
        source = ('from fastapi import Depends\nfrom security import authenticated, allowed\n'
                  'def endpoint(order, other, repository, principal=Depends(authenticated)):\n' + body)
        operation = next(node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Attribute) and node.func.attr == 'delete')
        offsets = [0]
        for line in source.encode().splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))
        return dict(source=source, sourceSha256=hashlib.sha256(source.encode()).hexdigest(), file='app.py',
                    function='endpoint', operationLine=operation.lineno, action='DELETE', entryKey='entry-1',
                    operationRange=dict(byteStart=offsets[operation.lineno - 1] + operation.col_offset,
                                        byteEndExclusive=offsets[operation.end_lineno - 1] + operation.end_col_offset),
                    artifactSha256='a' * 64, providerSource='def authenticated():\n    pass\n', rule=dict(
                        version='authorization-semantic-rule/1', policyStatementId='owner-delete',
                        entryKey='entry-1', artifactSha256='a' * 64,
                        policyContract='OWNER_TENANT_ALLOW_CONJUNCTION', language='python', file='app.py', function='endpoint',
                        valueContract='BUILTIN_SCALAR_FIELDS',
                        subject=dict(parameter='principal', dependency='security.authenticated',
                                     trustOrigin='APPROVED_EXTERNAL_IDENTITY_CONTRACT', credentialValidation='EXTERNALLY_ATTESTED',
                                     providerFile='security.py', providerSha256=hashlib.sha256(b'def authenticated():\n    pass\n').hexdigest(),
                                     contract='FASTAPI_AUTHENTICATED_DEPENDENCY', idField='id', tenantField='tenant_id'),
                        object=dict(expression='order', ownerField='owner_id', tenantField='tenant_id',
                                    fieldContract='IMMUTABLE_RECORD_FIELDS'),
                        operation=dict(kind='CALL', callee='repository.delete', targetArgument=0,
                                       action='DELETE', contract='SINGLE_OBJECT_OPERATION'),
                        checks=[dict(callee='security.allowed', contract='BOOLEAN_FIELD_EQUALITY',
                                     objectArgument=0, subjectArgument=1, objectField='owner_id', subjectField='id')]))

    def run_packet(self, packet):
        response = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', SCRIPT.read_text()],
                                  input=json.dumps(packet), text=True, capture_output=True, timeout=5)
        self.assertEqual(0, response.returncode, response.stderr)
        return json.loads(response.stdout)

    def analyze(self, body):
        return self.run_packet(self.packet(body))

    def dimension(self, body, name='OBJECT'):
        result = self.analyze(body)
        self.assertEqual('VERIFIED', result['status'], result)
        return result['dimensionGuards'][name]

    def test_owner_vulnerability_and_fixed_exit_guard_pair(self):
        vulnerable = self.dimension('    repository.delete(order)\n')
        fixed = self.dimension('    if order.owner_id != principal.id:\n        raise PermissionError()\n    repository.delete(order)\n')
        self.assertEqual(('REFUTED', 'SUPPORTED'), (vulnerable['relation'], vulnerable['counterexampleRelation']))
        self.assertEqual(('SUPPORTED', 'REFUTED'), (fixed['relation'], fixed['counterexampleRelation']))

    def test_owner_and_tenant_are_independent_obligations(self):
        body = '    if order.owner_id != principal.id:\n        return\n    repository.delete(order)\n'
        self.assertEqual('SUPPORTED', self.dimension(body, 'OBJECT')['relation'])
        self.assertEqual('REFUTED', self.dimension(body, 'TENANT')['relation'])
        self.assertEqual('UNRESOLVED', self.dimension(body, 'ACTION')['relation'])

    def test_two_required_checks_support_action_without_filling_other_dimensions(self):
        result = self.analyze('    if order.owner_id != principal.id or order.tenant_id != principal.tenant_id:\n'
                              '        raise PermissionError()\n    repository.delete(order)\n')
        for dimension in ('IDENTITY', 'OBJECT', 'TENANT', 'ACTION'):
            self.assertEqual('SUPPORTED', result['dimensionGuards'][dimension]['relation'])
        for dimension in ('FIELD', 'STATE'):
            self.assertEqual('UNRESOLVED', result['dimensionGuards'][dimension]['relation'])

    def test_positive_branch_and_return_guard_are_effective(self):
        for body in ('    if order.owner_id == principal.id:\n        repository.delete(order)\n',
                     '    if order.owner_id != principal.id:\n        return None\n    repository.delete(order)\n'):
            self.assertEqual('SUPPORTED', self.dimension(body)['relation'])

    def test_ignored_boolean_and_checked_boolean_pair(self):
        ignored = self.dimension('    allowed(order, principal)\n    repository.delete(order)\n')
        checked = self.dimension('    if not allowed(order, principal):\n        return\n    repository.delete(order)\n')
        self.assertEqual('REFUTED', ignored['relation'])
        self.assertEqual('SUPPORTED', checked['relation'])

    def test_assigned_check_result_must_be_consumed(self):
        unused = self.dimension('    permitted = allowed(order, principal)\n    repository.delete(order)\n')
        used = self.dimension('    permitted = allowed(order, principal)\n    if not permitted:\n'
                              '        return\n    repository.delete(order)\n')
        self.assertEqual('REFUTED', unused['relation'])
        self.assertEqual('SUPPORTED', used['relation'])

    def test_check_extra_walrus_argument_cannot_replace_the_operation_target(self):
        result = self.analyze('    if not allowed(order, principal, (order := other)):\n'
                              '        return\n    repository.delete(order)\n')
        self.assertEqual('UNRESOLVED', result['dimensionGuards']['OBJECT']['relation'])
        self.assertEqual('UNRESOLVED', result['dimensionGuards']['OBJECT']['counterexampleRelation'])
        self.assertIn('CHECK_EXACT_ARITY_CONTRACT_UNRESOLVED', result['unresolvedReasons'])

    def test_none_field_access_is_not_a_reachable_counterexample(self):
        result = self.analyze('    order = None\n    if order.owner_id != principal.id:\n'
                              '        return\n    repository.delete(other)\n')
        self.assertEqual('UNRESOLVED', result['dimensionGuards']['OBJECT']['counterexampleRelation'])
        self.assertIn('LITERAL_OR_NULL_FIELD_ACCESS_MAY_ABORT_PATH', result['unresolvedReasons'])

    def test_swallowed_exception_and_propagated_exception_pair(self):
        swallowed = self.dimension('    try:\n        if order.owner_id != principal.id:\n'
                                   '            raise PermissionError()\n    except PermissionError:\n'
                                   '        pass\n    repository.delete(order)\n')
        propagated = self.dimension('    try:\n        if order.owner_id != principal.id:\n'
                                    '            raise PermissionError()\n    except PermissionError:\n'
                                    '        return\n    repository.delete(order)\n')
        self.assertEqual('SUPPORTED', swallowed['counterexampleRelation'])
        self.assertEqual('SUPPORTED', propagated['relation'])

    def test_checked_object_and_replaced_target_pair(self):
        prefix = '    if order.owner_id != principal.id:\n        return\n'
        replaced = self.dimension(prefix + '    order = other\n    repository.delete(order)\n')
        preserved = self.dimension(prefix + '    alias = order\n    repository.delete(alias)\n')
        self.assertEqual('SUPPORTED', replaced['counterexampleRelation'])
        self.assertEqual('SUPPORTED', preserved['relation'])

    def test_checked_subject_replacement_does_not_prove_trusted_owner(self):
        result = self.dimension('    principal = other\n    if order.owner_id != principal.id:\n'
                                '        return\n    repository.delete(order)\n')
        self.assertEqual('SUPPORTED', result['counterexampleRelation'])

    def test_unreachable_operation_has_no_counterexample_or_vacuous_success(self):
        for body in ('    return\n    repository.delete(order)\n',
                     '    if False:\n        repository.delete(order)\n'):
            guard = self.dimension(body)
            self.assertEqual('UNRESOLVED', guard['relation'])
            self.assertEqual('UNRESOLVED', guard['counterexampleRelation'])

    def test_unknown_calls_and_loops_keep_specific_gaps(self):
        for body in ('    repository.authorize(order)\n    repository.delete(order)\n',
                     '    for order in other:\n        repository.delete(order)\n',
                     '    order.owner_id = principal.id\n    repository.delete(order)\n'):
            result = self.analyze(body)
            self.assertEqual('UNRESOLVED', result['dimensionGuards']['OBJECT']['relation'])
            self.assertEqual('UNRESOLVED', result['dimensionGuards']['OBJECT']['counterexampleRelation'])
            self.assertTrue(result['unresolvedReasons'])

    def test_trust_requires_machine_rule_framework_and_import_binding(self):
        baseline = self.packet('    repository.delete(order)\n')
        for change in ('dependency', 'contract', 'shadow', 'forged-source', 'policy-contract'):
            packet = copy.deepcopy(baseline)
            if change == 'dependency':
                packet['rule']['subject']['dependency'] = 'security.similar_name'
            elif change == 'contract':
                packet['rule']['subject']['contract'] = 'NAME_LOOKS_AUTHENTICATED'
            elif change == 'policy-contract':
                packet['rule'].pop('policyContract')
            elif change == 'shadow':
                packet['source'] += '\nDepends = lambda value: value\n'
                packet['sourceSha256'] = hashlib.sha256(packet['source'].encode()).hexdigest()
            else:
                packet['sourceSha256'] = '0' * 64
            result = self.run_packet(packet)
            self.assertEqual('UNRESOLVED', result['status'], change)

    def test_finally_and_decorators_are_explicitly_outside_support_domain(self):
        result = self.analyze('    try:\n        return\n    finally:\n        repository.delete(order)\n')
        self.assertEqual('UNRESOLVED', result['dimensionGuards']['OBJECT']['relation'])
        self.assertIn('TRY_FINALLY_OR_ELSE_NOT_IN_SUPPORT_DOMAIN', result['unresolvedReasons'])
        packet = self.packet('    repository.delete(order)\n')
        packet['source'] = packet['source'].replace('def endpoint', '@allowed\ndef endpoint')
        packet['sourceSha256'] = hashlib.sha256(packet['source'].encode()).hexdigest()
        packet['operationLine'] += 1
        self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'])

    def test_external_credential_attestation_requires_provider_hash_entry_and_application(self):
        baseline = self.packet('    repository.delete(order)\n')
        for field in ('trustOrigin', 'credentialValidation', 'providerSha256'):
            packet = copy.deepcopy(baseline)
            packet['rule']['subject'].pop(field)
            self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'])
        for field in ('entryKey', 'artifactSha256'):
            packet = copy.deepcopy(baseline)
            packet[field] = 'other'
            self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'])
        packet = copy.deepcopy(baseline)
        packet['providerSource'] = 'def authenticated():\n    return 1\n'
        self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'])
        result = self.run_packet(baseline)
        self.assertIn('credential-validation:EXTERNALLY_ATTESTED_NOT_IMPLEMENTATION_VERIFIED',
                      result['dimensionGuards']['IDENTITY']['conditionRefs'])

    def test_immutable_record_without_builtin_scalar_contract_cannot_promote_custom_equality(self):
        packet = self.packet('    if order.owner_id != principal.id:\n        return\n    repository.delete(order)\n')
        packet['rule'].pop('valueContract')
        result = self.run_packet(packet)
        self.assertEqual('UNRESOLVED', result['status'])
        self.assertEqual('EXPLICIT_BUILTIN_SCALAR_FIELD_VALUE_CONTRACT_REQUIRED', result['reasonCode'])

    def test_unicode_byte_ranges_bind_actual_source_and_operation(self):
        packet = self.packet('    label = "中文😀"\n    if order.owner_id != principal.id:\n'
                             '        return\n    repository.delete(order)\n')
        result = self.run_packet(packet)
        encoded = packet['source'].encode()
        operation = next(item for item in result['sourceBindings'] if item['role'] == 'operation')
        self.assertEqual(b'repository.delete(order)', encoded[operation['byteStart']:operation['byteEndExclusive']])
        expected = {'app.py': packet['sourceSha256'], 'security.py': packet['rule']['subject']['providerSha256']}
        self.assertTrue(all(item['sourceSha256'] == expected[item['file']] for item in result['sourceBindings']))

    def test_same_line_operations_require_exact_selected_byte_range(self):
        packet = self.packet('    if order.owner_id != principal.id:\n        return\n'
                             '    repository.delete(order); repository.delete(other)\n')
        first = self.run_packet(packet)
        self.assertEqual('SUPPORTED', first['dimensionGuards']['OBJECT']['relation'])
        packet['operationRange']['byteStart'] += len('repository.delete(order); ')
        packet['operationRange']['byteEndExclusive'] = packet['operationRange']['byteStart'] + len('repository.delete(other)')
        second = self.run_packet(packet)
        self.assertEqual('UNRESOLVED', second['dimensionGuards']['OBJECT']['relation'])
        binding = next(item for item in second['sourceBindings'] if item['role'] == 'operation')
        self.assertEqual(packet['operationRange']['byteStart'], binding['byteStart'])
        packet['operationRange']['byteStart'] += 1
        self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'])

    def test_script_uses_only_ast_and_standard_library_and_stays_in_runner_budget(self):
        self.assertLessEqual(len(SCRIPT.read_bytes()), 32768)
        tree = ast.parse(SCRIPT.read_text())
        forbidden = {'eval', 'exec', 'compile', '__import__'}
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                             and node.func.id in forbidden for node in ast.walk(tree)))


if __name__ == '__main__':
    unittest.main()
