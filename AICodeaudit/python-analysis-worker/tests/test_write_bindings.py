import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.pipeline import analyze_project

specification = importlib.util.spec_from_file_location('python_write_fixtures', Path(__file__).resolve().parents[2] / 'eval/generate-python-write-fixtures.py')
fixture_generator = importlib.util.module_from_spec(specification)
specification.loader.exec_module(fixture_generator)


class WriteBindingsTest(unittest.TestCase):
    def analyze(self, name):
        text = fixture_generator.sources()[name]
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'orders.py').write_bytes(text.encode())
            facts = analyze_project(directory)['businessRelationFacts']
        self.assertEqual('python-fastapi-sqlalchemy-facts/5', facts['schemaVersion'])
        self.assertEqual(1, len(facts['operations']), (name, facts['discoveryDebts']))
        return facts['operations'][0], text

    def test_each_fixture_preserves_operation_and_all_produced_source_ranges(self):
        from src.write_bindings import write_sources
        for name in fixture_generator.sources():
            with self.subTest(name=name):
                operation, text = self.analyze(name)
                graph = operation['writeBindings']
                self.assertEqual('python-write-bindings/1', graph['schemaVersion'])
                for source in write_sources(graph):
                    self.assertTrue(text.encode()[source['byteStart']:source['byteEndExclusive']])
                for write in graph['writes']:
                    if write['valueUseIndex'] is not None:
                        self.assertEqual(write['valueSource'], operation['valueUses'][write['valueUseIndex']]['source'])

    def test_subject_and_request_writes_remain_distinct_parameter_origins(self):
        for name, expected in [('subject-write', ['user', 'user']), ('request-write', ['owner_id', 'tenant_id'])]:
            operation, _ = self.analyze(name)
            writes = operation['writeBindings']['writes']
            self.assertEqual(expected, [operation['valueUses'][write['valueUseIndex']]['valueOrigin']['parameterName'] for write in writes])

    def test_all_values_calls_and_duplicate_dictionary_keys_keep_evaluation_order(self):
        operation, _ = self.analyze('overwritten-write')
        graph = operation['writeBindings']
        self.assertEqual(2, len(graph['calls']))
        self.assertEqual([0, 1], [write['callIndex'] for write in graph['writes']])
        self.assertEqual(['owner_id', 'owner_id'], [write['fieldName'] for write in graph['writes']])
        operation, _ = self.analyze('dict-duplicate')
        self.assertEqual(2, len(operation['writeBindings']['writes']))

    def test_bulk_spread_dynamic_and_limits_are_partial_not_effective_writes(self):
        cases = {'bulk-write': 'POSITIONAL_BULK_OR_MIXED_WRITE_UNRESOLVED', 'keyword-spread': 'WRITE_KEYWORD_SPREAD_UNRESOLVED',
                 'dict-spread': 'WRITE_DICTIONARY_SPREAD_UNRESOLVED', 'dynamic-key': 'WRITE_FIELD_KEY_UNRESOLVED',
                 'mixed-write': 'POSITIONAL_BULK_OR_MIXED_WRITE_UNRESOLVED', 'no-values': 'WRITE_VALUES_OR_EXECUTION_DEFAULTS_UNRESOLVED',
                 'field-limit': 'WRITE_FIELD_LIMIT', 'call-limit': 'WRITE_CALL_LIMIT', 'argument-limit': 'WRITE_ARGUMENT_LIMIT',
                 'unicode-field': 'WRITE_FIELD_KEY_UNRESOLVED'}
        for name, reason in cases.items():
            with self.subTest(name=name):
                operation, _ = self.analyze(name)
                self.assertEqual('PARTIAL', operation['writeBindings']['resolution'])
                self.assertIn(reason, operation['writeBindings']['reasonCodes'])

    def test_alias_uses_build_time_and_arithmetic_remains_an_expression(self):
        operation, _ = self.analyze('alias-write')
        write = operation['writeBindings']['writes'][0]
        self.assertEqual('LOCAL_ALIAS_CHAIN', operation['valueUses'][write['valueUseIndex']]['valueOrigin']['resolution'])
        operation, _ = self.analyze('late-alias')
        write = operation['writeBindings']['writes'][0]
        self.assertEqual('DEFINITION_NOT_BEFORE_READ', operation['valueUses'][write['valueUseIndex']]['valueOrigin']['reasonCode'])
        operation, _ = self.analyze('expression-write')
        self.assertEqual('BinOp', operation['writeBindings']['writes'][0]['valueSource']['nodeKind'])

    def test_read_and_delete_are_not_field_assignment_apis(self):
        for name in ['select-api', 'delete-api']:
            operation, _ = self.analyze(name)
            self.assertEqual('NOT_A_WRITE_API', operation['writeBindings']['resolution'])
            self.assertEqual([], operation['writeBindings']['writes'])
