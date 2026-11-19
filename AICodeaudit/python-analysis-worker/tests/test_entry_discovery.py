import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.pipeline import analyze_project, parse_args

SPECIFICATION = importlib.util.spec_from_file_location('entry_discovery_fixtures', Path(__file__).resolve().parents[2] / 'eval/generate-python-entry-discovery-fixtures.py')
GENERATOR = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(GENERATOR)


class EntryDiscoveryTest(unittest.TestCase):
    def analyze(self, variant, version=5):
        files = GENERATOR.sources()[variant]
        with tempfile.TemporaryDirectory() as directory:
            for filename, text in files.items():
                path = Path(directory, filename)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            return analyze_project(directory, dict(authorizationFactsVersion=version))

    def test_router_only_cross_file_handler_becomes_a_real_entry_and_operation(self):
        facts = self.analyze('router-only-cross-file')
        self.assertEqual('python-fastapi-sqlalchemy-facts/5', facts['businessRelationFacts']['schemaVersion'])
        self.assertEqual(1, len(facts['businessRelationFacts']['operations']))
        self.assertEqual(['/external/copies/{order_id}'], [route['path'] for route in facts['routes']])
        self.assertEqual('PYTHON_MOUNT_CANDIDATE', facts['routes'][0]['discoveryKind'])
        self.assertEqual('PYTHON_ASSEMBLY_ENTRY', facts['routes'][0]['mountChain'][0]['kind'])
        binding = facts['businessRelationFacts']['routes'][0]['assemblyBinding']
        self.assertEqual('bootstrap.py', binding['applicationSource']['file'])
        self.assertEqual('CROSS_MODULE_OR_RUNTIME_ORDER_UNRESOLVED', binding['sourceOrderCompatibility'])

    def test_historical_v4_explicitly_retains_its_original_discovery_gap(self):
        facts = self.analyze('router-only-cross-file', version=4)
        self.assertEqual('python-fastapi-sqlalchemy-facts/4', facts['businessRelationFacts']['schemaVersion'])
        self.assertEqual([], facts['businessRelationFacts']['operations'])
        self.assertEqual([], facts['routes'])

    def test_unmounted_declaration_is_not_given_an_http_transport(self):
        facts = self.analyze('router-only-unmounted')
        self.assertEqual(1, len(facts['businessRelationFacts']['operations']))
        route = facts['routes'][0]
        self.assertEqual('PYTHON_HANDLER_DECLARATION', route['discoveryKind'])
        self.assertIsNone(route['method'])
        self.assertIsNone(route['path'])
        self.assertEqual('HANDLER_DECLARATION', route['assemblyBinding']['kind'])

    def test_two_applications_with_same_handler_have_distinct_entry_contexts(self):
        facts = self.analyze('router-only-two-applications')
        self.assertEqual(2, len(facts['routes']))
        self.assertEqual(2, len({route['sourceDeclarationRouteId'] for route in facts['routes']}))
        self.assertEqual({'/external/copies/{order_id}', '/other/copies/{order_id}'}, {route['path'] for route in facts['routes']})

    def test_duplicate_include_candidates_keep_distinct_mount_anchors(self):
        facts = self.analyze('duplicate-include')
        duplicates = [route for route in facts['routes'] if route['path'] == '/external/copies/{order_id}']
        self.assertEqual(2, len(duplicates))
        self.assertNotEqual(duplicates[0]['sourceDeclarationRouteId'], duplicates[1]['sourceDeclarationRouteId'])

    def test_same_module_late_registration_is_a_declaration_not_a_fabricated_route(self):
        facts = self.analyze('registration-after-include')
        self.assertNotIn('/local/copies/{order_id}', {route['path'] for route in facts['routes']})
        self.assertTrue(any(route['discoveryKind'] == 'PYTHON_HANDLER_DECLARATION' for route in facts['routes']))
        before = self.analyze('registration-before-include')
        self.assertIn('/local/copies/{order_id}', {route['path'] for route in before['routes']})

    def test_conditionals_are_candidates_not_executed_boolean_evaluation(self):
        for variant in ('router-only-conditional-false', 'router-only-conditional-true'):
            facts = self.analyze(variant)
            self.assertEqual('PYTHON_MOUNT_CANDIDATE', facts['routes'][0]['discoveryKind'])
            self.assertTrue(facts['routes'][0]['assemblyBinding']['executionConditionsUnresolved'])

    def test_factory_ambiguity_keeps_declaration_and_operation_instead_of_disappearing(self):
        facts = self.analyze('router-only-factory-two-calls')
        self.assertEqual(1, len(facts['businessRelationFacts']['operations']))
        self.assertEqual('PYTHON_HANDLER_DECLARATION', facts['routes'][0]['discoveryKind'])
        self.assertTrue(any('ASSEMBLY_BINDING_MISSING_REBOUND_OR_DYNAMIC' in debt for debt in facts['businessRelationFacts']['discoveryDebts']))

    def test_all_controlled_cases_preserve_operations_and_versioned_bindings(self):
        for variant in GENERATOR.sources():
            with self.subTest(variant=variant):
                facts = self.analyze(variant)
                self.assertEqual(1, len(facts['businessRelationFacts']['operations']))
                self.assertTrue(facts['routes'])
                self.assertTrue(all('assemblyBinding' in route for route in facts['businessRelationFacts']['routes']))

    def test_cli_version_selection_is_explicit_and_rejects_unknown_versions(self):
        self.assertEqual(5, parse_args([])['authorizationFactsVersion'])
        self.assertEqual(4, parse_args(['--authorization-facts-version', '4'])['authorizationFactsVersion'])
        with self.assertRaisesRegex(ValueError, 'UNSUPPORTED_AUTHORIZATION_FACTS_VERSION'):
            parse_args(['--authorization-facts-version', '6'])


if __name__ == '__main__':
    unittest.main()
