import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.authorization import AuthorizationFacts
from src.pipeline import analyze_project

specification = importlib.util.spec_from_file_location('python_authz_fixtures', Path(__file__).resolve().parents[2] / 'eval/generate-python-authorization-fixtures.py')
fixture_generator = importlib.util.module_from_spec(specification)
specification.loader.exec_module(fixture_generator)


class AuthorizationTest(unittest.TestCase):
    def analyze(self, variant='base', text=None, options=None):
        source = fixture_generator.sources()[variant] if text is None else text
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'orders.py').write_bytes(source.encode('utf-8'))
            return analyze_project(directory, options or {}), source

    def test_real_static_mounts_queries_predicates_and_dependency_origins(self):
        facts, source = self.analyze()
        business = facts['businessRelationFacts']
        self.assertEqual(4, len(facts['routes']))
        self.assertEqual({'GET', 'POST'}, {route['method'] for route in facts['routes']})
        self.assertEqual(1, len(business['resources']))
        self.assertEqual(2, len(business['operations']))
        self.assertEqual({'/v1/orders/{order_id}', '/v2/orders/{order_id}'}, {route['path'] for route in business['routes']})
        write = next(operation for operation in business['operations'] if operation['api'] == 'UPDATE')
        self.assertEqual(2, len(write['predicates']))
        self.assertTrue(any(value['resolution'] == 'DEPENDENCY_RESULT' and value['providerSource'] for value in write['valueUses']))
        for operation in business['operations']:
            self.assertEqual(hashlib.sha256(source.encode()).hexdigest(), operation['source']['sourceSha256'])
        self.assertEqual('PARTIAL', business['completeness'])

    def test_or_branch_and_object_pair_remain_explicit_candidates(self):
        before, _ = self.analyze()
        after, _ = self.analyze('object-fixed')
        disjunction, _ = self.analyze('or-predicate')
        self.assertEqual(1, len(before['businessRelationFacts']['operations'][0]['predicates']))
        self.assertEqual(2, len(after['businessRelationFacts']['operations'][0]['predicates']))
        operation = disjunction['businessRelationFacts']['operations'][0]
        self.assertEqual('OR', operation['predicates'][-1]['kind'])
        self.assertEqual([0, 1], operation['predicates'][-1]['children'])
        self.assertIn('RUNTIME_SESSION_SUBJECT_TENANT_POLICY_CONTROL_AND_EXECUTION_UNRESOLVED', disjunction['businessRelationFacts']['discoveryDebts'])

    def test_wrong_import_shadowing_reassignment_and_dynamic_routes_are_not_promoted(self):
        for variant in ('wrong-import', 'shadowed', 'rewritten', 'dynamic', 'nested-execution'):
            with self.subTest(variant=variant):
                facts, _ = self.analyze(variant)
                self.assertEqual([], facts['businessRelationFacts']['operations'])
        replaced, _ = self.analyze('query-replaced')
        self.assertEqual(['SELECT'], [operation['api'] for operation in replaced['businessRelationFacts']['operations']])

    def test_unicode_crlf_sources_match_original_bytes_and_utf16_positions(self):
        facts, text = self.analyze('coordinates')
        encoded = text.encode('utf-8')
        operation = facts['businessRelationFacts']['operations'][0]
        for source in [operation['handlerSource'], operation['querySource'], operation['source']]:
            prefix = encoded[:source['byteStart']]
            self.assertEqual(prefix.count(b'\n') + 1, source['line'])
            self.assertEqual(len(prefix.rsplit(b'\n', 1)[-1].decode().encode('utf-16-le')) // 2 + 1, source['column'])
        self.assertTrue(encoded[operation['handlerSource']['byteStart']:operation['handlerSource']['byteEndExclusive']].startswith(b'@router.get'))

    def test_dynamic_dependency_multi_table_async_and_discovery_debts_survive(self):
        dynamic, _ = self.analyze('dependency-dynamic')
        self.assertTrue(any('DEPENDENCY_PROVIDER_UNRESOLVED' in debt for debt in dynamic['businessRelationFacts']['discoveryDebts']))
        multiple, _ = self.analyze('multiple-tables')
        self.assertEqual(2, len(multiple['businessRelationFacts']['resources']))
        asynchronous, _ = self.analyze('async')
        self.assertEqual('AsyncFunctionDef', asynchronous['businessRelationFacts']['operations'][0]['handlerSource']['nodeKind'])
        incremental, _ = self.analyze(options={'changedFiles': ['orders.py']})
        self.assertIn('CHANGED_FILES_REQUESTED', incremental['businessRelationFacts']['discoveryDebts'])

    def test_parse_encoding_size_and_budget_gaps_cannot_disappear(self):
        broken, _ = self.analyze(text='def broken(:\n')
        self.assertTrue(any('PARSE_ERROR' in debt for debt in broken['businessRelationFacts']['discoveryDebts']))
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'broken.py').write_bytes(b'\xff')
            Path(directory, 'large.py').write_bytes(b' ' * (2 * 1024 * 1024 + 1))
            facts = analyze_project(directory)
            debts = facts['businessRelationFacts']['discoveryDebts']
            self.assertTrue(any('SOURCE_READ_OR_ENCODING' in debt for debt in debts))
            self.assertTrue(any('SOURCE_FILE_TOO_LARGE' in debt for debt in debts))
        collector = AuthorizationFacts()
        collector.work = 2000000
        from src.taint.engine import analyze_file
        analyze_file('orders.py', fixture_generator.sources()['base'], {}, collector)
        self.assertTrue(any('EXTRACTION_OR_COORDINATE_LIMIT' in debt for debt in collector.finish()['discoveryDebts']))

    def test_reassigned_dependency_value_is_not_reported_as_its_original_provider(self):
        source = fixture_generator.sources()['object-fixed'].replace('    return session.execute(select', '    user = replacement\n    return session.execute(select')
        facts, _ = self.analyze(text=source)
        operation = facts['businessRelationFacts']['operations'][0]
        self.assertTrue(any('PARAMETER_VALUE_REASSIGNED' in debt for debt in facts['businessRelationFacts']['discoveryDebts']))
        self.assertFalse(any(value['resolution'] == 'DEPENDENCY_RESULT' for value in operation['valueUses']))

    def test_reference_and_predicate_limits_do_not_emit_invalid_partial_trees(self):
        from src.taint.engine import analyze_file
        collector = AuthorizationFacts()
        collector.references = 100000
        analyze_file('orders.py', fixture_generator.sources()['base'], {}, collector)
        self.assertEqual([], collector.finish()['routes'])
        self.assertIn('FACT_SOURCE_REFERENCE_LIMIT', collector.finish()['discoveryDebts'])
        expression = 'or_(' + ', '.join('orders.c.id == order_id' for index in range(129)) + ')'
        source = fixture_generator.sources()['base'].replace('orders.c.id == order_id', expression, 1)
        facts, _ = self.analyze(text=source)
        self.assertTrue(any('EXTRACTION_OR_COORDINATE_LIMIT' in debt for debt in facts['businessRelationFacts']['discoveryDebts']))
        self.assertEqual([], facts['businessRelationFacts']['operations'])

    def test_alternate_registration_and_overrides_remain_explicitly_unresolved(self):
        source = fixture_generator.sources()['base'] + '\napp.dependency_overrides = overrides\napp.add_middleware(custom)\n'
        facts, _ = self.analyze(text=source)
        debts = facts['businessRelationFacts']['discoveryDebts']
        self.assertTrue(any('ROUTER_OR_DEPENDENCY_RUNTIME_MUTATION' in debt for debt in debts))
        self.assertTrue(any('ALTERNATE_REGISTRATION_OR_MIDDLEWARE' in debt for debt in debts))
        for expression in ('app.dependency_overrides[get_user] = replacement', 'app.dependency_overrides.update(replacements)'):
            overridden, _ = self.analyze(text=fixture_generator.sources()['base'] + '\n' + expression + '\n')
            self.assertTrue(any('DEPENDENCY' in debt and ('MUTATION' in debt or 'METHOD_EFFECT' in debt)
                                for debt in overridden['businessRelationFacts']['discoveryDebts']))
