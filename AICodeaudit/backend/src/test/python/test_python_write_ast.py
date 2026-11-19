import ast
import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_write_ast.py'


class IndependentWriteAstTest(unittest.TestCase):
    def packet(self, body, prefix='', query_index=-1):
        text = 'from sqlalchemy import update, insert\n' + prefix + "@route('/orders')\ndef change(owner, user, db):\n" + body
        encoded = text.encode('utf-8')
        lines = encoded.splitlines(keepends=True)
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line))
        module = ast.parse(text)
        handler = next(node for node in module.body if isinstance(node, ast.FunctionDef))
        execution = next(node for node in ast.walk(handler) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'execute')
        queries = [node for node in ast.walk(handler) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'values']
        query = queries[0] if query_index == -1 else queries[query_index]

        def bounds(node):
            return [offsets[node.lineno - 1] + node.col_offset, offsets[node.end_lineno - 1] + node.end_col_offset]

        return dict(source=text, api='UPDATE', query=bounds(query), execution=bounds(execution),
                    handler=[offsets[handler.decorator_list[0].lineno - 1], bounds(handler)[1]])

    def run_packet(self, packet):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', SCRIPT.read_text()],
                                input=json.dumps(packet), text=True, capture_output=True, timeout=5)
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def test_all_literal_dict_writes_and_final_duplicate_are_preserved(self):
        result = self.run_packet(self.packet("    db.execute(update(orders).values({'owner_id': user.id, 'owner_id': owner}).values(status='done'))\n"))
        self.assertEqual('AST_ENUMERATED', result['status'])
        self.assertEqual(2, len(result['calls']))
        self.assertEqual(['owner_id', 'owner_id', 'status'], [write['fieldName'] for write in result['writes']])
        self.assertEqual([{'fieldName': 'owner_id', 'writeIndex': 1}, {'fieldName': 'status', 'writeIndex': 2}], result['effectiveLiteralWrites'])

    def test_multibyte_prefix_uses_utf8_offsets(self):
        packet = self.packet('    db.execute(update(orders).values(owner_id=owner))\n', prefix="label = '中文😀'\n")
        result = self.run_packet(packet)
        self.assertEqual('AST_ENUMERATED', result['status'])
        self.assertEqual(packet['query'][0], result['calls'][0]['source']['start'])

    def test_alias_parameter_path_is_rebuilt_without_worker_graph(self):
        result = self.run_packet(self.packet('    chosen = user.id\n    copied = chosen\n    db.execute(update(orders).values(owner_id=copied))\n'))
        origin = result['writes'][0]['origin']
        self.assertEqual('PARAMETER_SYNTAX_ORIGIN', origin['resolution'])
        self.assertEqual('user', origin['parameterName'])
        self.assertEqual(['id'], origin['path'])
        self.assertEqual(['copied', 'chosen'], [binding['name'] for binding in origin['bindings']])

    def test_late_definition_remains_unresolved_at_query_construction(self):
        packet = self.packet('    statement = update(orders).values(owner_id=chosen)\n    chosen = user.id\n    db.execute(statement)\n')
        origin = self.run_packet(packet)['writes'][0]['origin']
        self.assertEqual('DEFINITION_NOT_BEFORE_READ', origin['reasonCode'])
        self.assertEqual('UNRESOLVED', origin['resolution'])

    def test_reassignment_and_scope_control_are_not_accepted_as_single_definitions(self):
        for body, reason in [
            ('    chosen = user.id\n    chosen = owner\n    db.execute(update(orders).values(owner_id=chosen))\n', 'MULTIPLE_DEFINITIONS'),
            ('    if owner:\n        chosen = user.id\n    db.execute(update(orders).values(owner_id=chosen))\n', 'ORIGIN_SCOPE_UNSUPPORTED'),
            ('    user = owner\n    db.execute(update(orders).values(owner_id=user))\n', 'PARAMETER_REASSIGNED'),
        ]:
            with self.subTest(reason=reason):
                self.assertEqual(reason, self.run_packet(self.packet(body))['writes'][0]['origin']['reasonCode'])

    def test_spread_dynamic_bulk_mixed_and_defaults_cannot_attest_final_writes(self):
        for data in ["{'owner_id': owner, **other}", '{field: owner}', "[{'owner_id': owner}]", "{'owner_id': owner}, status='done'", '**other', '']:
            with self.subTest(data=data):
                result = self.run_packet(self.packet('    db.execute(update(orders).values(' + data + '))\n'))
                self.assertEqual('UNRESOLVED', result['status'])
                self.assertNotIn('effectiveLiteralWrites', result)

    def test_inner_query_anchor_cannot_hide_outer_write(self):
        packet = self.packet('    db.execute(update(orders).values(owner_id=user.id).values(owner_id=owner))\n', query_index=1)
        result = self.run_packet(packet)
        self.assertEqual('AST_BINDING_MISMATCH', result['status'])
        self.assertEqual('EXECUTION_QUERY_ANCHOR_MISMATCH', result['reasonCode'])

    def test_source_is_parsed_not_executed(self):
        packet = self.packet('    db.execute(update(orders).values(owner_id=owner))\n', prefix="raise RuntimeError('must not execute')\n")
        self.assertEqual('AST_ENUMERATED', self.run_packet(packet)['status'])

    def test_bad_source_bad_offsets_and_limits_do_not_emit_proofs(self):
        packet = self.packet('    db.execute(update(orders).values(owner_id=owner))\n')
        packet['query'][0] += 1
        self.assertEqual('AST_BINDING_MISMATCH', self.run_packet(packet)['status'])
        packet['source'] = 'invalid python !'
        self.assertEqual('AST_PARSE_OR_INPUT_UNSUPPORTED', self.run_packet(packet)['reasonCode'])
        packet['source'] = '#' * 65537
        self.assertEqual('SOURCE_LIMIT', self.run_packet(packet)['reasonCode'])


if __name__ == '__main__':
    unittest.main()
