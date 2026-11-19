import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

import test_python_module_dependencies_ast as support


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_entry_discovery_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('frozen_entry_discovery', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(PARSER)


def sample(mount='app.include_router(router, prefix="/api")\n'):
    return {'orders.py': 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/orders")\n@router.get("/{order_id}")\ndef handler(order_id):\n    return order_id\n',
            'bootstrap.py': 'from fastapi import FastAPI\nfrom orders import router\napp = FastAPI()\n' + mount}


def analyze(files):
    return PARSER.analyze(support.packet(files, 'orders.py'))


class EntryDiscoveryAstTest(unittest.TestCase):
    def test_cross_file_mount_has_source_bound_identity_not_effective_exposure(self):
        result = analyze(sample())
        candidate = result['entryCandidates'][0]
        self.assertEqual('/api/orders/{order_id}', candidate['path'])
        self.assertEqual('MOUNT_CANDIDATE', candidate['assemblyBinding']['kind'])
        self.assertEqual('CROSS_MODULE_OR_RUNTIME_ORDER_UNRESOLVED', candidate['assemblyBinding']['sourceOrderCompatibility'])
        payload = [candidate['source'], candidate['method'], candidate['path'], candidate['assemblyBinding']]
        expected = 'python-route:' + hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        self.assertEqual(expected, candidate['routeId'])
        self.assertEqual('PARTIAL', result['status'])

    def test_unmounted_route_is_a_non_http_declaration_candidate(self):
        result = analyze(sample(''))
        self.assertEqual([], result['routeExposures'])
        candidate = result['entryCandidates'][0]
        self.assertEqual('HANDLER_DECLARATION', candidate['assemblyBinding']['kind'])
        self.assertIsNone(candidate['assemblyBinding']['applicationSource'])
        self.assertEqual([], candidate['assemblyBinding']['mountSources'])
        self.assertEqual('EXPOSURE_UNRESOLVED', candidate['assemblyBinding']['sourceOrderCompatibility'])

    def test_two_applications_and_repeated_calls_retain_distinct_candidates(self):
        result = analyze(sample('other = FastAPI()\napp.include_router(router, prefix="/a")\nother.include_router(router, prefix="/b")\napp.include_router(router, prefix="/a")\n'))
        candidates = result['entryCandidates']
        self.assertEqual(3, len(candidates))
        self.assertEqual(3, len({candidate['routeId'] for candidate in candidates}))
        self.assertEqual(['/a/orders/{order_id}', '/a/orders/{order_id}', '/b/orders/{order_id}'], sorted(candidate['path'] for candidate in candidates))

    def test_late_registration_does_not_become_a_copied_http_mount(self):
        files = {'orders.py': 'from fastapi import FastAPI, APIRouter\napp = FastAPI()\nrouter = APIRouter()\napp.include_router(router)\n@router.get("/orders")\ndef handler():\n    return 1\n'}
        candidates = analyze(files)['entryCandidates']
        self.assertEqual(1, len(candidates))
        self.assertEqual('HANDLER_DECLARATION', candidates[0]['assemblyBinding']['kind'])

    def test_conditional_mount_is_not_folded_into_a_runtime_reachability_conclusion(self):
        for condition in ('True', 'False'):
            candidate = analyze(sample('if ' + condition + ':\n    app.include_router(router)\n'))['entryCandidates'][0]
            self.assertEqual('MOUNT_CANDIDATE', candidate['assemblyBinding']['kind'])
            self.assertTrue(candidate['assemblyBinding']['executionConditionsUnresolved'])

    def test_factory_call_does_not_fabricate_an_application_instance(self):
        files = sample('')
        files['bootstrap.py'] = 'from fastapi import FastAPI\nfrom orders import router\ndef create_app(prefix):\n    app = FastAPI()\n    app.include_router(router, prefix=prefix)\n    return app\napp = create_app("/api")\n'
        self.assertEqual('HANDLER_DECLARATION', analyze(files)['entryCandidates'][0]['assemblyBinding']['kind'])

    def test_utf8_raw_source_digest_participates_in_entry_identity(self):
        files = sample()
        original = analyze(files)['entryCandidates'][0]['routeId']
        files['orders.py'] = 'label = "😀"\n' + files['orders.py']
        candidate = analyze(files)['entryCandidates'][0]
        self.assertNotEqual(original, candidate['routeId'])
        source = candidate['source']
        self.assertEqual(hashlib.sha256(files['orders.py'].encode()).hexdigest(), source['sourceSha256'])

    def test_parse_failure_and_wrong_anchor_cannot_become_empty_success(self):
        files = sample()
        files['broken.py'] = 'not valid Python !'
        with self.assertRaises(SyntaxError):
            analyze(files)
        packet = support.packet(sample(), 'orders.py')
        packet['handler'][0] += 1
        with self.assertRaisesRegex(PARSER.Unsupported, 'ASSEMBLY_HANDLER_ANCHOR_MISMATCH'):
            PARSER.analyze(packet)


if __name__ == '__main__':
    unittest.main()
