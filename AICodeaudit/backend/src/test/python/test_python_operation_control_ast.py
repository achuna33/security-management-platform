import ast
import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_operation_control_ast.py'
QUERY = 'update(orders).where(orders.c.id == owner).values(owner_id=user.id)'


class OperationControlAstTest(unittest.TestCase):
    def packet(self, body, prefix=''):
        text = 'from sqlalchemy import update\n' + prefix + "@route('/orders')\ndef change(owner, other, user, db, flag):\n" + body
        encoded = text.encode('utf-8')
        offsets = [0]
        for line in encoded.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))
        module = ast.parse(text)
        handler = next(node for node in module.body if isinstance(node, ast.FunctionDef))
        execution = next(node for node in ast.walk(handler) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {'execute', 'scalar', 'scalars'})
        query = next(node for node in ast.walk(handler) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'values')

        def bounds(node):
            return [offsets[node.lineno - 1] + node.col_offset, offsets[node.end_lineno - 1] + node.end_col_offset]

        return dict(source=text, api='UPDATE', query=bounds(query), execution=bounds(execution),
                    handler=[offsets[handler.decorator_list[0].lineno - 1], bounds(handler)[1]])

    def analyze(self, body, prefix=''):
        packet = self.packet(body, prefix)
        response = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', SCRIPT.read_text()],
                                  input=json.dumps(packet), text=True, capture_output=True, timeout=5)
        self.assertEqual(0, response.returncode, response.stderr)
        return json.loads(response.stdout)

    def test_exit_guard_is_necessary_but_not_a_policy_verdict(self):
        result = self.analyze('    if owner != user.id:\n        raise PermissionError()\n    db.execute(' + QUERY + ')\n')
        self.assertEqual('FINITE_HANDLER_PATH_RELATIONS', result['status'])
        self.assertEqual([False], [condition['requiredOutcome'] for condition in result['necessaryConditions']])
        self.assertTrue(any(relation['relation'] == 'SAME_BINDING_AND_PARAMETER_PATH_SYNTAX' for relation in result['checkUseRelations']))
        self.assertNotIn('authorized', result)

    def test_return_and_positive_branch_constraints_are_distinguished(self):
        returned = self.analyze('    if owner != user.id:\n        return None\n    db.execute(' + QUERY + ')\n')
        branch = self.analyze('    if flag:\n        db.execute(' + QUERY + ')\n')
        self.assertFalse(returned['necessaryConditions'][0]['requiredOutcome'])
        self.assertTrue(branch['necessaryConditions'][0]['requiredOutcome'])

    def test_ignored_and_assigned_call_results_are_not_necessary_guards(self):
        for statement, use in [('allowed(owner, user)', 'IGNORED_EXPRESSION'), ('permitted = allowed(owner, user)', 'ASSIGNMENT_OR_EXIT_EXPRESSION')]:
            with self.subTest(statement=statement):
                result = self.analyze('    ' + statement + '\n    db.execute(' + QUERY + ')\n')
                self.assertEqual([], result['necessaryConditions'])
                self.assertEqual(use, result['preOperationCalls'][0]['resultUse'])
                self.assertEqual('PARTIAL', result['status'])

    def test_swallowed_exception_is_not_promoted_to_an_exit_guard(self):
        result = self.analyze('    try:\n        if owner != user.id:\n            raise PermissionError()\n    except PermissionError:\n        pass\n    db.execute(' + QUERY + ')\n')
        self.assertEqual([], result['necessaryConditions'])
        self.assertIn('CONTROL_OR_STATEMENT_UNSUPPORTED:Try', result['reasonCodes'])

    def test_finally_side_effect_does_not_inherit_a_try_return_guard(self):
        result = self.analyze('    try:\n        if owner != user.id:\n            return\n    finally:\n        db.execute(' + QUERY + ')\n')
        self.assertEqual('UNRESOLVED', result['pathStatus'])
        self.assertEqual([], result['necessaryConditions'])

    def test_checked_definition_and_later_operation_definition_are_separate(self):
        query = QUERY.replace('== owner', '== selected')
        result = self.analyze('    selected = owner\n    if selected != user.id:\n        raise PermissionError()\n    selected = other\n    db.execute(' + query + ')\n')
        self.assertEqual('owner', result['necessaryConditions'][0]['inputs'][0]['origin']['parameterName'])
        selector = next(value for value in result['operationInputs'] if value['role'] == 'SELECTOR' and value['origin'].get('parameterName') == 'other')
        self.assertEqual('other', selector['origin']['parameterName'])
        self.assertTrue(any(relation['conditionIndex'] == 0 and relation['guardInputIndex'] == 0 and relation['relation'] == 'DIFFERENT_PARAMETER_PATH_SYNTAX' for relation in result['checkUseRelations']))

    def test_query_reads_are_bound_at_construction_not_execute(self):
        query = QUERY.replace('== owner', '== selected')
        result = self.analyze('    selected = owner\n    statement = ' + query + '\n    if selected != user.id:\n        raise PermissionError()\n    selected = other\n    db.execute(statement)\n')
        selector = next(value for value in result['operationInputs'] if value['role'] == 'SELECTOR' and value['origin'].get('parameterName') == 'owner')
        self.assertEqual('owner', selector['origin']['parameterName'])
        self.assertTrue(any(relation['relation'] == 'SAME_BINDING_AND_PARAMETER_PATH_SYNTAX' and relation['guardInputIndex'] == 0 for relation in result['checkUseRelations']))

    def test_branch_definition_merge_never_picks_a_favorable_alias(self):
        query = QUERY.replace('== owner', '== selected')
        result = self.analyze('    if flag:\n        selected = owner\n    else:\n        selected = other\n    db.execute(' + query + ')\n')
        self.assertTrue(any(value['origin'].get('reasonCode') == 'BRANCH_DEFINITIONS_MERGED' for value in result['operationInputs']))
        self.assertEqual([], result['necessaryConditions'])

    def test_both_exit_and_literal_dead_branch_do_not_become_reachable_witnesses(self):
        for prefix in ['    if flag:\n        return\n    else:\n        raise PermissionError()\n', '    if True:\n        return\n']:
            with self.subTest(prefix=prefix):
                result = self.analyze(prefix + '    db.execute(' + QUERY + ')\n')
                self.assertEqual('UNREACHABLE_IN_FINITE_HANDLER_FLOW', result['pathStatus'])
        result = self.analyze('    if False:\n        db.execute(' + QUERY + ')\n')
        self.assertEqual('UNREACHABLE_IN_FINITE_HANDLER_FLOW', result['pathStatus'])

    def test_loops_and_predicate_calls_remain_explicitly_partial(self):
        loop = self.analyze('    for owner in [other]:\n        db.execute(' + QUERY + ')\n')
        self.assertEqual('UNRESOLVED', loop['pathStatus'])
        self.assertTrue(any(value['origin'].get('reasonCode') == 'UNSUPPORTED_CONTROL_WRITES' for value in loop['operationInputs']))
        called = self.analyze('    if allowed(owner, user):\n        db.execute(' + QUERY + ')\n')
        self.assertEqual('PARTIAL', called['status'])
        self.assertIn('PREDICATE_CALL_SEMANTICS_UNRESOLVED', called['reasonCodes'])

    def test_unrelated_code_after_selected_effect_cannot_contaminate_its_path(self):
        result = self.analyze('    db.execute(' + QUERY + ')\n    for owner in other:\n        unknown(owner)\n')
        self.assertEqual('FINITE_HANDLER_PATH_RELATIONS', result['status'])
        self.assertEqual([], result['preOperationCalls'])

    def test_same_parameter_after_new_definition_is_not_same_binding(self):
        query = QUERY.replace('== owner', '== selected')
        result = self.analyze('    selected = owner\n    if selected != user.id:\n        return\n    selected = owner\n    db.execute(' + query + ')\n')
        self.assertTrue(any(relation['relation'] == 'SAME_PARAMETER_PATH_DIFFERENT_DEFINITION' and relation['guardInputIndex'] == 0 for relation in result['checkUseRelations']))

    def test_unicode_offsets_and_nonexecution(self):
        result = self.analyze('    db.execute(' + QUERY + ')\n', prefix="label = '中文😀'\nraise RuntimeError('do not execute')\n")
        self.assertEqual('FINITE_HANDLER_PATH_RELATIONS', result['status'])
        self.assertEqual('db', result['executionReceiver']['origin']['parameterName'])

    def test_short_circuit_and_deferred_reads_never_gain_eager_value_qualification(self):
        result = self.analyze('    if flag or owner == user.id:\n        db.execute(' + QUERY + ')\n')
        self.assertEqual('PARTIAL', result['status'])
        self.assertIn('SHORT_CIRCUIT_READ_EVALUATION_UNRESOLVED', result['reasonCodes'])
        self.assertIn('NOT_MUST_EVALUATE', result['inputBoundary'])
        deferred = self.analyze('    db.execute(update(orders).values(owner_id=lambda: user.id))\n')
        self.assertEqual('PARTIAL', deferred['status'])
        self.assertIn('DEFERRED_OR_COMPREHENSION_READS_UNRESOLVED', deferred['reasonCodes'])
        self.assertEqual([], deferred['operationInputs'])


if __name__ == '__main__':
    unittest.main()
