import importlib.util
from pathlib import Path
import unittest


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_discovery_index_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('frozen_discovery_index', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(PARSER)


def files():
    return {'orders.py': 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/orders")\ndef read(session):\n    return session.execute(query)\n',
            'bootstrap.py': 'from fastapi import FastAPI\nfrom orders import router\napp = FastAPI()\napp.include_router(router)\n'}


class DiscoveryIndexAstTest(unittest.TestCase):
    def test_frozen_sources_alone_discover_handlers_routes_and_operation_candidates(self):
        result = PARSER.analyze(dict(files=files()))
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual(1, len(result['handlers']))
        self.assertEqual('/orders', result['routeCandidates'][0]['path'])
        self.assertEqual('execute', result['operationCandidates'][0]['method'])
        self.assertEqual(result['handlers'][0]['handlerSource'], result['operationCandidates'][0]['handlerSource'])

    def test_worker_lists_and_anchors_do_not_seed_expected_enumeration(self):
        packet = dict(files=files(), handlers=[], routes=[], operations=[], businessRelationFacts=None)
        result = PARSER.analyze(packet)
        self.assertEqual(1, len(result['routeCandidates']))
        self.assertEqual(1, len(result['operationCandidates']))

    def test_two_applications_same_url_retain_two_source_bound_routes(self):
        source = files()
        source['bootstrap.py'] += 'other = FastAPI()\nother.include_router(router)\n'
        candidates = PARSER.analyze(dict(files=source))['routeCandidates']
        self.assertEqual(['/orders', '/orders'], [row['path'] for row in candidates])
        self.assertEqual(2, len({row['routeId'] for row in candidates}))

    def test_unmounted_declaration_is_not_discarded(self):
        source = files()
        del source['bootstrap.py']
        candidate = PARSER.analyze(dict(files=source))['routeCandidates'][0]
        self.assertEqual('HANDLER_DECLARATION', candidate['assemblyBinding']['kind'])

    def test_imported_router_decorator_is_discovered_even_without_worker_support(self):
        source = files()
        source['router.py'] = 'from fastapi import APIRouter\nrouter = APIRouter()\n'
        source['orders.py'] = source['orders.py'].replace('from fastapi import APIRouter\nrouter = APIRouter()', 'from router import router')
        source['bootstrap.py'] = source['bootstrap.py'].replace('from orders import router', 'from router import router')
        self.assertEqual(1, len(PARSER.analyze(dict(files=source))['routeCandidates']))

    def test_candidate_method_name_is_not_sql_identity_or_runtime_proof(self):
        source = {'plain.py': 'def first(client):\n    return client.scalar(value)\ndef second(client):\n    return client.execute(value)\n'}
        result = PARSER.analyze(dict(files=source))
        self.assertEqual([], result['routeCandidates'])
        self.assertEqual(2, len(result['operationCandidates']))
        self.assertTrue(all(row['resolution'] == 'METHOD_NAME_CANDIDATE_NOT_SQL_OR_EXECUTION_PROOF' for row in result['operationCandidates']))

    def test_nested_handler_is_explicit_unresolved_not_an_empty_supported_domain(self):
        source = files()
        source['orders.py'] = 'def factory():\n    @router.get("/orders")\n    def read(session):\n        return session.execute(query)\n'
        result = PARSER.analyze(dict(files=source))
        self.assertEqual([], result['routeCandidates'])
        self.assertEqual('COVERAGE_NESTED_OR_CLASS_ROUTE_UNRESOLVED', result['unresolvedPositions'][0]['reasonCode'])
        self.assertEqual(1, len(result['operationCandidates']))

    def test_outer_and_nested_operations_keep_their_actual_function_owners(self):
        source = {'plain.py': 'def outer(client):\n    client.execute(first)\n    def inner(client):\n        client.execute(second)\n    client.execute(third)\n'}
        calls = PARSER.analyze(dict(files=source))['operationCandidates']
        self.assertEqual(calls[0]['handlerSource'], calls[2]['handlerSource'])
        self.assertNotEqual(calls[0]['handlerSource'], calls[1]['handlerSource'])

    def test_parse_failure_cannot_return_an_empty_success(self):
        source = files()
        source['bad.py'] = 'not valid Python !'
        with self.assertRaises(SyntaxError):
            PARSER.analyze(dict(files=source))

    def test_catalogue_and_candidate_limits_fail_explicitly(self):
        with self.assertRaisesRegex(PARSER.Unsupported, 'ASSEMBLY_SOURCE_SET_INVALID_OR_LIMIT'):
            PARSER.analyze(dict(files={'file%d.py' % index: '' for index in range(33)}))
        source = {'plain.py': 'def read(client):\n' + '    client.execute(query)\n' * 129}
        with self.assertRaisesRegex(PARSER.Unsupported, 'COVERAGE_OPERATION_CANDIDATE_LIMIT'):
            PARSER.analyze(dict(files=source))


if __name__ == '__main__':
    unittest.main()
