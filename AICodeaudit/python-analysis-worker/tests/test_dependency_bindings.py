import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.pipeline import analyze_project
from src.dependency_bindings import graph_sources

specification = importlib.util.spec_from_file_location('python_dependency_fixtures', Path(__file__).resolve().parents[2] / 'eval/generate-python-dependency-fixtures.py')
fixture_generator = importlib.util.module_from_spec(specification)
specification.loader.exec_module(fixture_generator)


class DependencyBindingsTest(unittest.TestCase):
    def analyze(self, variant):
        source = fixture_generator.sources()[variant]
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'orders.py').write_bytes(source.encode())
            facts = analyze_project(directory)['businessRelationFacts']
        self.assertEqual('python-fastapi-sqlalchemy-facts/5', facts['schemaVersion'])
        self.assertEqual(1, len(facts['operations']), variant)
        return facts, facts['operations'][0]['dependencyGraph'], source

    def test_real_query_depends_on_annotated_security_provider_and_nested_token_provider(self):
        facts, graph, source = self.analyze('annotated-security')
        self.assertEqual('SOURCE_BOUND_DEPENDENCY_CANDIDATES', graph['resolution'])
        self.assertEqual(2, len(graph['roots']))
        self.assertEqual(3, len(graph['bindings']))
        nodes = {binding['bindingRef']: binding for binding in graph['bindings']}
        root = next(root for root in graph['roots'] if root['parameterName'] == 'user')
        binding = nodes[root['bindingRef']]
        self.assertEqual('Security', binding['api'])
        self.assertEqual('ANNOTATED', binding['declarationKind'])
        self.assertEqual('get_subject', binding['providerName'])
        token = nodes[binding['dependencyRefs'][0]]
        self.assertEqual('token', token['parameterName'])
        self.assertEqual('get_token', token['providerName'])
        self.assertEqual(binding['providerSource'], token['ownerSource'])
        use = facts['operations'][0]['valueUses'][-1]
        self.assertEqual('DEPENDENCY_RESULT', use['resolution'])
        self.assertEqual(root['parameterSource'], use['parameterSource'])
        self.assertEqual(binding['dependencySource'], use['dependencySource'])
        self.assertEqual(binding['providerSource'], use['providerSource'])

    def test_annotation_default_import_alias_keyword_and_options_keep_real_sources(self):
        for variant in ['annotated-security', 'default-security', 'keyword-provider', 'typing-extensions', 'alias-imports', 'noncached', 'async-provider']:
            with self.subTest(variant=variant):
                facts, graph, text = self.analyze(variant)
                self.assertEqual('SOURCE_BOUND_DEPENDENCY_CANDIDATES', graph['resolution'])
                user = next(binding for binding in graph['bindings'] if binding['parameterName'] == 'user')
                option = next(option for option in user['options'] if option['name'] == 'scopes')
                encoded = text.encode()
                self.assertEqual(b"['orders:read']", encoded[option['source']['byteStart']:option['source']['byteEndExclusive']])
                self.assertEqual('DEFAULT' if variant == 'default-security' else 'ANNOTATED', user['declarationKind'])
                self.assertEqual('WORKER_REPORTED_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_POLICY_OR_CONTROL_PROOF', graph['relationship'])

    def test_return_raise_and_if_guards_are_source_candidates_not_control_proof(self):
        facts, graph, text = self.analyze('annotated-security')
        bindings = {binding['providerName']: binding for binding in graph['bindings']}
        for provider in ['get_subject', 'get_token']:
            exits = bindings[provider]['providerFlow']['exits']
            self.assertEqual(['RAISE', 'RETURN'], [exit['kind'] for exit in exits])
            self.assertEqual('BODY', exits[0]['guards'][0]['branch'])
            self.assertEqual([], exits[1]['guards'])
            self.assertEqual('If', exits[0]['guards'][0]['source']['nodeKind'])
        _, ignored, _ = self.analyze('scope-ignored')
        subject = next(binding for binding in ignored['bindings'] if binding['providerName'] == 'get_subject')
        self.assertEqual(['RETURN'], [exit['kind'] for exit in subject['providerFlow']['exits']])

    def test_complex_or_unknown_providers_keep_operations_and_explicit_gaps(self):
        expected = {'provider-try': 'PROVIDER_CONTROL_SHAPE_UNRESOLVED', 'provider-yield': 'PROVIDER_CONTROL_SHAPE_UNRESOLVED',
                    'provider-decorated': 'PROVIDER_DECORATOR_EFFECT_UNRESOLVED', 'provider-dynamic': 'EXTERNAL_OR_DYNAMIC_PROVIDER_UNRESOLVED',
                    'provider-external': 'EXTERNAL_OR_DYNAMIC_PROVIDER_UNRESOLVED', 'implicit-provider': 'IMPLICIT_PROVIDER_UNRESOLVED',
                    'conflicting-declarations': 'CONFLICTING_DEPENDENCY_DECLARATIONS', 'multiple-metadata': 'CONFLICTING_DEPENDENCY_DECLARATIONS',
                    'cycle': 'DEPENDENCY_CYCLE_UNRESOLVED', 'depth-limit': 'DEPENDENCY_DEPTH_LIMIT', 'swallowed-token-rejection': 'PROVIDER_CONTROL_SHAPE_UNRESOLVED',
                    'unknown-option': 'DEPENDENCY_OPTIONS_UNRESOLVED', 'spread-options': 'DEPENDENCY_OPTIONS_UNRESOLVED'}
        for variant, reason in expected.items():
            with self.subTest(variant=variant):
                facts, graph, text = self.analyze(variant)
                self.assertEqual('PARTIAL', graph['resolution'])
                self.assertIn(reason, graph['reasonCodes'])
                for binding in graph['bindings']:
                    if binding['providerFlow']['resolution'] == 'UNRESOLVED':
                        self.assertEqual([], binding['providerFlow']['exits'])
                        self.assertTrue(binding['providerFlow']['reasonCode'])

    def test_graph_limits_and_unicode_names_never_emit_invalid_partial_proofs(self):
        for variant, reason in [('graph-limit', 'DEPENDENCY_GRAPH_LIMIT'), ('unicode-parameter', 'DEPENDENCY_GRAPH_IDENTIFIER_UNRESOLVED')]:
            facts, graph, text = self.analyze(variant)
            self.assertEqual('UNRESOLVED', graph['resolution'])
            self.assertEqual([reason], graph['reasonCodes'])
            self.assertEqual([], graph['bindings'])
            self.assertEqual([], graph['roots'])

    def test_all_source_coordinates_are_frozen_utf8_and_utf16_ranges(self):
        facts, graph, text = self.analyze('coordinates')
        encoded = text.encode()
        for source in graph_sources(graph):
            prefix = encoded[:source['byteStart']]
            self.assertEqual(prefix.count(b'\n') + 1, source['line'])
            self.assertEqual(len(prefix.rsplit(b'\n', 1)[-1].decode().encode('utf-16-le')) // 2 + 1, source['column'])
            self.assertTrue(encoded[source['byteStart']:source['byteEndExclusive']])

    def test_unknown_security_factory_is_not_promoted_to_a_known_identity_dependency(self):
        facts, graph, text = self.analyze('wrong-security-import')
        self.assertFalse(any(root['parameterName'] == 'user' for root in graph['roots']))
        self.assertEqual('PARAMETER', facts['operations'][0]['valueUses'][-1]['resolution'])

    def test_every_variant_runs_the_real_worker_and_preserves_the_sql_operation(self):
        for variant in fixture_generator.sources():
            with self.subTest(variant=variant):
                self.analyze(variant)

    def test_repeated_dependency_graph_sources_are_counted_against_the_global_reference_limit(self):
        from src.authorization import AuthorizationFacts
        from src.taint.engine import analyze_file
        text = fixture_generator.sources()['annotated-security']
        baseline = AuthorizationFacts()
        analyze_file('orders.py', text, {}, baseline)
        graph = baseline.finish()['operations'][0]['dependencyGraph']
        self.assertGreater(len(graph_sources(graph)), 20)
        limited = AuthorizationFacts()
        limited.references = 100000 - baseline.references + 1
        analyze_file('orders.py', text, {}, limited)
        self.assertEqual([], limited.finish()['operations'])
        self.assertIn('FACT_SOURCE_REFERENCE_LIMIT', limited.finish()['discoveryDebts'])

    def test_provider_exit_limits_emit_full_source_with_empty_explicitly_unresolved_exit_list(self):
        text = fixture_generator.sources()['annotated-security'].replace('    return subject', ''.join('    if subject.id == %r:\n        return subject\n' % str(index) for index in range(33)) + '    return subject')
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'orders.py').write_text(text, encoding='utf-8')
            facts = analyze_project(directory)['businessRelationFacts']
        self.assertEqual(1, len(facts['operations']))
        graph = facts['operations'][0]['dependencyGraph']
        self.assertIn('PROVIDER_FLOW_LIMIT', graph['reasonCodes'])
        provider = next(binding for binding in graph['bindings'] if binding['providerName'] == 'get_subject')
        self.assertTrue(provider['providerSource'])
        self.assertEqual([], provider['providerFlow']['exits'])


if __name__ == '__main__':
    unittest.main()
