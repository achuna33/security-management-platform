import ast
import json
from pathlib import Path
import subprocess
import sys
import unittest

import test_python_operation_control_ast as control_support


SCRIPT = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_operation_control_async_ast.py'
QUERY = 'update(orders).where(orders.c.id == owner).values(owner_id=user.id)'


class OperationAsyncAstTest(unittest.TestCase):
    def analyze(self, body):
        packet = control_support.OperationControlAstTest().packet(body)
        source = packet['source'].replace('def change(', 'async def change(', 1)
        encoded = source.encode('utf-8')
        offsets = [0]
        for line in encoded.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))
        module = ast.parse(source)
        handler = next(node for node in module.body if isinstance(node, ast.AsyncFunctionDef))
        execution = next(node for node in ast.walk(handler) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {'execute', 'scalar', 'scalars'})
        query = next(node for node in ast.walk(handler) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'values')

        def bounds(node):
            return [offsets[node.lineno - 1] + node.col_offset, offsets[node.end_lineno - 1] + node.end_col_offset]

        packet.update(source=source, handler=[offsets[handler.decorator_list[0].lineno - 1], bounds(handler)[1]], execution=bounds(execution), query=bounds(query))
        response = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', SCRIPT.read_text()], input=json.dumps(packet), text=True, capture_output=True, timeout=5)
        self.assertEqual(0, response.returncode, response.stderr)
        result = json.loads(response.stdout)
        self.assertEqual('python-operation-control-ast/3', result['version'])
        return result

    def test_direct_await_retains_guard_without_claiming_completion(self):
        result = self.analyze('    if owner != other:\n        raise PermissionError()\n    await db.execute(' + QUERY + ')\n')
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual([False], [item['requiredOutcome'] for item in result['necessaryConditions']])
        self.assertEqual('DIRECT_AWAIT_SYNTAX', result['executionEvaluation']['kind'])
        self.assertIn('AWAIT_SUSPENSION_OR_CANCELLATION_UNRESOLVED', result['reasonCodes'])

    def test_unawaited_call_is_not_mislabeled_awaited(self):
        result = self.analyze('    db.execute(' + QUERY + ')\n')
        self.assertEqual('CALL_WITHOUT_DIRECT_AWAIT_SYNTAX', result['executionEvaluation']['kind'])
        self.assertIn('ASYNC_HANDLER_CALL_WITHOUT_DIRECT_AWAIT_SCHEDULING_UNRESOLVED', result['reasonCodes'])

    def test_returned_coroutine_is_not_await_completion(self):
        result = self.analyze('    return db.execute(' + QUERY + ')\n')
        self.assertEqual('CALL_WITHOUT_DIRECT_AWAIT_SYNTAX', result['executionEvaluation']['kind'])

    def test_scheduled_call_is_not_promoted_to_direct_await(self):
        result = self.analyze('    await schedule(db.execute(' + QUERY + '))\n')
        self.assertEqual('CALL_WITHOUT_DIRECT_AWAIT_SYNTAX', result['executionEvaluation']['kind'])
        self.assertEqual('PARTIAL', result['status'])

    def test_query_construction_remains_before_later_rebind(self):
        result = self.analyze('    selected = owner\n    statement = ' + QUERY.replace('== owner', '== selected') + '\n    await checkpoint()\n    selected = other\n    await db.execute(statement)\n')
        self.assertTrue(any(item['origin'].get('parameterName') == 'owner' for item in result['operationInputs'] if item['role'] == 'SELECTOR'))

    def test_awaited_query_result_cannot_borrow_awaitable_input_identity(self):
        result = self.analyze('    selected = owner\n    statement = await ' + QUERY.replace('== owner', '== selected') + '\n    selected = other\n    await db.execute(statement)\n')
        self.assertEqual('UNRESOLVED', result['status'])
        self.assertEqual('AWAITED_QUERY_RESULT_BINDING_UNRESOLVED', result['reasonCode'])
        self.assertNotIn('operationInputs', result)

    def test_caught_await_failure_can_bypass_later_check(self):
        result = self.analyze('    try:\n        await checkpoint()\n        if owner != other:\n            return\n    except:\n        pass\n    await db.execute(' + QUERY + ')\n')
        self.assertEqual([], result['necessaryConditions'])

    def test_finally_await_effect_keeps_pending_return(self):
        result = self.analyze('    try:\n        return\n    finally:\n        await db.execute(' + QUERY + ')\n')
        self.assertTrue(any(any(context['pendingCompletion'] == 'RETURN' for context in path['finallyContext']) for path in result['executionPaths']))

    def test_comprehension_operation_stays_unsupported(self):
        result = self.analyze('    values = [await db.execute(' + QUERY + ') for item in []]\n')
        self.assertEqual('UNRESOLVED', result['status'])

    def test_await_condition_is_partial_and_not_ignored(self):
        result = self.analyze('    if await allowed(owner):\n        await db.execute(' + QUERY + ')\n')
        self.assertEqual('PARTIAL', result['status'])
        self.assertTrue(result['necessaryConditions'][0]['requiredOutcome'])


if __name__ == '__main__':
    unittest.main()
