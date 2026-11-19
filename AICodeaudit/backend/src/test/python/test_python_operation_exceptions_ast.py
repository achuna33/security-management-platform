import json
from pathlib import Path
import subprocess
import sys
import unittest

import test_python_operation_control_ast as control_test_support


SCRIPT = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_operation_control_exceptions_ast.py'
QUERY = 'update(orders).where(orders.c.id == owner).values(owner_id=user.id)'
EXECUTE = '    db.execute(' + QUERY + ')\n'


class OperationExceptionAstTest(unittest.TestCase):
    def analyze(self, body):
        packet = control_test_support.OperationControlAstTest().packet(body)
        response = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', SCRIPT.read_text()],
                                  input=json.dumps(packet), text=True, capture_output=True, timeout=5)
        self.assertEqual(0, response.returncode, response.stderr)
        result = json.loads(response.stdout)
        self.assertEqual('python-operation-control-ast/2', result['version'])
        return result

    def test_swallowed_raise_has_no_necessary_boolean_guard(self):
        result = self.analyze('    try:\n        if owner != other:\n            raise PermissionError()\n    except Exception:\n        pass\n' + EXECUTE)
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual('CONDITIONAL_HANDLER_PATH', result['pathStatus'])
        self.assertEqual([], result['necessaryConditions'])
        self.assertGreater(result['executionPathAlternatives'], 1)
        self.assertTrue(any(edge['kind'] == 'CATCH_CANDIDATE' for edge in result['exceptionalEdges']))

    def test_bare_except_return_blocks_all_exceptional_continuations(self):
        result = self.analyze('    try:\n        if owner != other:\n            raise PermissionError()\n    except:\n        return\n' + EXECUTE)
        self.assertEqual([False], [value['requiredOutcome'] for value in result['necessaryConditions']])

    def test_reraise_never_turns_rejection_into_normal_continuation(self):
        result = self.analyze('    try:\n        if owner != other:\n            raise PermissionError()\n    except Exception:\n        raise\n' + EXECUTE)
        self.assertEqual([False], [value['requiredOutcome'] for value in result['necessaryConditions']])

    def test_finally_executes_for_return_raise_and_normal_paths(self):
        for exit_statement in ['return', 'raise PermissionError()']:
            with self.subTest(exit_statement=exit_statement):
                result = self.analyze('    try:\n        if owner != other:\n            ' + exit_statement + '\n    finally:\n    ' + EXECUTE)
                self.assertEqual('CONDITIONAL_HANDLER_PATH', result['pathStatus'])
                self.assertEqual([], result['necessaryConditions'])
                self.assertGreater(result['executionPathAlternatives'], 1)
                self.assertTrue(any(path['finallyContext'][-1]['pendingCompletion'] == ('RETURN' if exit_statement == 'return' else 'RAISE')
                                    for path in result['executionPaths']))

    def test_finally_return_suppresses_pending_raise_but_skips_later_operation(self):
        result = self.analyze('    try:\n        raise PermissionError()\n    finally:\n        return\n' + EXECUTE)
        self.assertEqual('UNREACHABLE_IN_FINITE_HANDLER_FLOW', result['pathStatus'])
        self.assertEqual(0, result['executionPathAlternatives'])

    def test_finally_guard_blocks_even_exceptional_entry(self):
        result = self.analyze('    try:\n        may_fail()\n    finally:\n        if owner != other:\n            return\n    ' + EXECUTE)
        self.assertEqual([False], [value['requiredOutcome'] for value in result['necessaryConditions']])

    def test_finally_rebinding_is_used_by_later_operation(self):
        result = self.analyze('    selected = owner\n    try:\n        pass\n    finally:\n        selected = other\n' + EXECUTE.replace('== owner', '== selected'))
        selector = next(value for value in result['operationInputs'] if value['role'] == 'SELECTOR' and value['origin']['resolution'] == 'PARAMETER_PATH_SYNTAX')
        self.assertEqual('other', selector['origin']['parameterName'])

    def test_query_built_before_rebinding_retains_earlier_definition(self):
        result = self.analyze('    selected = owner\n    statement = ' + QUERY.replace('== owner', '== selected') + '\n    try:\n        pass\n    finally:\n        selected = other\n    db.execute(statement)\n')
        selector = next(value for value in result['operationInputs'] if value['role'] == 'SELECTOR' and value['origin']['resolution'] == 'PARAMETER_PATH_SYNTAX')
        self.assertEqual('owner', selector['origin']['parameterName'])

    def test_else_only_receives_normal_try_completion(self):
        result = self.analyze('    try:\n        if owner != other:\n            raise PermissionError()\n    except:\n        pass\n    else:\n    ' + EXECUTE)
        self.assertEqual([False], [value['requiredOutcome'] for value in result['necessaryConditions']])

    def test_else_exception_is_not_caught_by_its_own_try_handlers(self):
        result = self.analyze('    try:\n        pass\n    except:\n    ' + EXECUTE + '    else:\n        raise PermissionError()\n')
        self.assertEqual('UNREACHABLE_IN_FINITE_HANDLER_FLOW', result['pathStatus'])

    def test_call_failure_before_guard_can_bypass_it_through_catch(self):
        result = self.analyze('    try:\n        may_fail()\n        if owner != other:\n            return\n    except:\n        pass\n' + EXECUTE)
        self.assertEqual([], result['necessaryConditions'])

    def test_exception_variable_is_deleted_after_handler(self):
        result = self.analyze('    selected = owner\n    try:\n        raise PermissionError()\n    except Exception as selected:\n        pass\n' + EXECUTE.replace('== owner', '== selected'))
        self.assertEqual('UNREACHABLE_IN_FINITE_HANDLER_FLOW', result['pathStatus'])

    def test_catch_and_normal_definitions_are_merged_not_cherry_picked(self):
        result = self.analyze('    selected = owner\n    try:\n        may_fail()\n    except:\n        selected = other\n' + EXECUTE.replace('== owner', '== selected'))
        self.assertTrue(any(value['origin']['resolution'] == 'UNRESOLVED' for value in result['operationInputs'] if value['role'] == 'SELECTOR'))
        self.assertEqual('PARTIAL', result['status'])

    def test_loop_selected_is_unresolved_not_finitely_proven(self):
        result = self.analyze('    for owner in [other]:\n    ' + EXECUTE)
        self.assertEqual('UNRESOLVED', result['status'])
        self.assertIn('UNSUPPORTED_CONTROL', result['reasonCode'])

    def test_selected_operation_stops_before_unrelated_later_flow(self):
        result = self.analyze(EXECUTE + '    while flag:\n        may_fail()\n')
        self.assertEqual('FINITE_HANDLER_PATH_RELATIONS', result['status'])
        self.assertEqual([], result['preOperationCalls'])

    def test_branch_paths_preserve_alternatives_even_when_no_common_guard(self):
        result = self.analyze('    if flag:\n        selected = owner\n    else:\n        selected = other\n' + EXECUTE.replace('== owner', '== selected'))
        self.assertEqual([], result['necessaryConditions'])
        alternatives = {next(value['origin']['parameterName'] for value in path['operationInputs']
                             if value['role'] == 'SELECTOR' and value['origin']['resolution'] == 'PARAMETER_PATH_SYNTAX')
                        for path in result['executionPaths']}
        self.assertEqual({'owner', 'other'}, alternatives)

    def test_lambda_default_is_eager_even_though_body_is_deferred(self):
        result = self.analyze('    selected = owner\n    factory = lambda value=(selected := other): value\n' + EXECUTE.replace('== owner', '== selected'))
        self.assertEqual('PARTIAL', result['status'])
        self.assertFalse(any(value['origin'].get('parameterName') == 'owner' for value in result['operationInputs'] if value['role'] == 'SELECTOR'))

    def test_path_budget_exhaustion_does_not_select_favorable_paths(self):
        body = ''.join('    if flag:\n        choice_' + str(index) + ' = owner\n    else:\n        choice_' + str(index) + ' = other\n' for index in range(9))
        result = self.analyze(body + EXECUTE)
        self.assertEqual('UNRESOLVED', result['status'])
        self.assertIn(result['reasonCode'], {'EXCEPTION_FLOW_PATH_LIMIT', 'EXCEPTION_FLOW_WORK_LIMIT'})
        self.assertNotIn('necessaryConditions', result)

    def test_unsupported_function_declaration_is_not_an_unbound_local_proof(self):
        result = self.analyze('    def selected():\n        return owner\n' + EXECUTE.replace('== owner', '== selected'))
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual('CONDITIONAL_HANDLER_PATH', result['pathStatus'])

    def test_comprehension_target_does_not_make_outer_global_a_local(self):
        result = self.analyze('    if False:\n        items = [global_value for global_value in []]\n' + EXECUTE.replace('== owner', '== global_value'))
        self.assertEqual('CONDITIONAL_HANDLER_PATH', result['pathStatus'])


if __name__ == '__main__':
    unittest.main()
