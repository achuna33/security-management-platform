import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.pipeline import analyze_project

specification = importlib.util.spec_from_file_location('python_value_origin_fixtures', Path(__file__).resolve().parents[2] / 'eval/generate-python-value-origin-fixtures.py')
fixture_generator = importlib.util.module_from_spec(specification)
specification.loader.exec_module(fixture_generator)


class ValueOriginsTest(unittest.TestCase):
    def analyze(self, variant):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'orders.py').write_bytes(fixture_generator.sources()[variant].encode('utf-8'))
            facts = analyze_project(directory)['businessRelationFacts']
        self.assertEqual('python-fastapi-sqlalchemy-facts/5', facts['schemaVersion'])
        self.assertEqual(1, len(facts['operations']), variant)
        return facts

    def owner(self, facts):
        return facts['operations'][0]['valueUses'][-1]

    def test_parameters_and_aliases_have_complete_ordered_source_chains(self):
        for variant, count in [('direct', 0), ('alias', 1), ('chain', 2), ('local-query', 2), ('commented-group', 2), ('continuation', 2), ('coordinates', 2)]:
            with self.subTest(variant=variant):
                use = self.owner(self.analyze(variant))
                self.assertEqual('DEPENDENCY_RESULT', use['resolution'])
                self.assertIsNotNone(use['providerSource'])
                origin = use['valueOrigin']
                self.assertEqual(count, len(origin['bindings']))
                self.assertEqual('user', origin['parameterName'])
                self.assertEqual(['id'], origin['parameterPath'])
                previous = use['source']
                for binding in origin['bindings']:
                    self.assertLessEqual(binding['source']['byteEndExclusive'], previous['byteStart'])
                    previous = binding['valueSource']

    def test_composed_fields_and_plain_request_parameter_alias_are_not_identity_proof(self):
        use = self.owner(self.analyze('composed-path'))
        self.assertEqual(['profile', 'id'], use['valueOrigin']['parameterPath'])
        self.assertEqual('WORKER_REPORTED_BINDINGS_NOT_IDENTITY_OBJECT_OR_POLICY_PROOF', use['valueOrigin']['relationship'])
        operation = self.analyze('parameter-alias')['operations'][0]
        request = operation['valueUses'][1]
        self.assertEqual('PARAMETER', request['resolution'])
        self.assertEqual('order_id', request['valueOrigin']['parameterName'])
        self.assertIsNone(request['providerSource'])

    def test_source_gaps_keep_operations_and_never_keep_a_partial_binding_chain(self):
        expected = {'after-query': 'DEFINITION_NOT_BEFORE_READ', 'definition-after-read': 'DEFINITION_NOT_BEFORE_READ',
                    'alias-reassigned': 'ALIAS_VALUE_REASSIGNED', 'parameter-reassigned': 'PARAMETER_VALUE_REASSIGNED',
                    'branch-definition': 'LOCAL_DEFINITION_NOT_SUPPORTED', 'loop-definition': 'LOCAL_DEFINITION_NOT_SUPPORTED',
                    'call-input': 'ALIAS_INPUT_NOT_NAME_ATTRIBUTE_PATH', 'subscript-input': 'ALIAS_INPUT_NOT_NAME_ATTRIBUTE_PATH',
                    'depth-limit': 'ALIAS_DEPTH_LIMIT', 'dynamic-scope': 'DYNAMIC_SCOPE_EFFECT_UNRESOLVED',
                    'exception-binding': 'PARAMETER_VALUE_REASSIGNED', 'function-binding': 'ALIAS_VALUE_REASSIGNED',
                    'declaration-limit': 'ALIAS_DECLARATION_SOURCE_LIMIT'}
        for variant, reason in expected.items():
            with self.subTest(variant=variant):
                origin = self.owner(self.analyze(variant))['valueOrigin']
                self.assertEqual('UNRESOLVED', origin['resolution'])
                self.assertEqual(reason, origin['reasonCode'])
                self.assertEqual([], origin['bindings'])
                self.assertIsNone(origin['parameterName'])

    def test_actual_object_condition_and_disjunction_are_not_erased_by_origins(self):
        self.assertEqual(1, len(self.analyze('object-before')['operations'][0]['predicates']))
        self.assertEqual(2, len(self.analyze('object-after')['operations'][0]['predicates']))
        self.assertEqual('OR', self.analyze('or-predicate')['operations'][0]['predicates'][-1]['kind'])
        facts = self.analyze('dependency-override')
        self.assertTrue(any('DEPENDENCY' in debt and 'MUTATION' in debt for debt in facts['discoveryDebts']))

    def test_alias_source_coordinates_bind_the_original_utf8_and_utf16_text(self):
        text = fixture_generator.sources()['coordinates']
        encoded = text.encode('utf-8')
        use = self.owner(self.analyze('coordinates'))
        for binding in use['valueOrigin']['bindings']:
            for key in ('source', 'targetSource', 'valueSource'):
                source = binding[key]
                prefix = encoded[:source['byteStart']]
                self.assertEqual(prefix.count(b'\n') + 1, source['line'])
                self.assertEqual(len(prefix.rsplit(b'\n', 1)[-1].decode().encode('utf-16-le')) // 2 + 1, source['column'])
                self.assertTrue(encoded[source['byteStart']:source['byteEndExclusive']])

    def test_every_real_variant_has_a_value_origin_or_an_explicit_reason(self):
        for variant in fixture_generator.sources():
            with self.subTest(variant=variant):
                facts = self.analyze(variant)
                for use in facts['operations'][0]['valueUses']:
                    origin = use['valueOrigin']
                    if origin['resolution'] == 'UNRESOLVED':
                        self.assertTrue(origin['reasonCode'])
                    else:
                        self.assertIsNone(origin['reasonCode'])
                        self.assertTrue(use['parameterSource'])

    def test_alias_references_are_counted_even_when_cached_sources_are_reused(self):
        from src.authorization import AuthorizationFacts
        from src.taint.engine import analyze_file
        direct = AuthorizationFacts()
        analyze_file('orders.py', fixture_generator.sources()['direct'], {}, direct)
        chain = AuthorizationFacts()
        analyze_file('orders.py', fixture_generator.sources()['chain'], {}, chain)
        self.assertEqual(direct.references + 6, chain.references)
        limited = AuthorizationFacts()
        limited.references = 100000 - chain.references + 1
        analyze_file('orders.py', fixture_generator.sources()['chain'], {}, limited)
        self.assertEqual([], limited.finish()['operations'])
        self.assertIn('FACT_SOURCE_REFERENCE_LIMIT', limited.finish()['discoveryDebts'])

    def test_sixteen_alias_hops_are_supported_but_the_seventeenth_is_explicitly_unresolved(self):
        source = fixture_generator.sources()['depth-limit'].replace('    alias16 = alias15\n', '').replace('== alias16.id', '== alias15.id')
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'orders.py').write_text(source, encoding='utf-8')
            facts = analyze_project(directory)['businessRelationFacts']
        origin = self.owner(facts)['valueOrigin']
        self.assertEqual('LOCAL_ALIAS_CHAIN', origin['resolution'])
        self.assertEqual(16, len(origin['bindings']))
        self.assertEqual('user', origin['parameterName'])
        self.assertEqual('ALIAS_DEPTH_LIMIT', self.owner(self.analyze('depth-limit'))['valueOrigin']['reasonCode'])


if __name__ == '__main__':
    unittest.main()
