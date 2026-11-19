import importlib.util
from pathlib import Path
import unittest

import test_python_module_dependencies_ast as support


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_application_assembly_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('frozen_application_assembly', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(PARSER)


def sample(bootstrap='app.include_router(router, prefix="/api")\n'):
    return {'orders.py': 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/orders")\n@router.get("/{order_id}")\ndef handler(order_id):\n    return order_id\n',
            'bootstrap.py': 'from fastapi import FastAPI\nfrom orders import router\napp = FastAPI()\n' + bootstrap}


def analyze(files, root='orders.py'):
    return PARSER.analyze(support.packet(files, root))


class ApplicationAssemblyAstTest(unittest.TestCase):
    def test_cross_file_include_keeps_exact_receiver_import_and_source_candidates(self):
        result = analyze(sample())
        self.assertEqual('PARTIAL', result['status'])
        exposure = result['routeExposures'][0]
        self.assertEqual('/api/orders/{order_id}', exposure['path'])
        self.assertEqual(['GET'], exposure['methods'])
        self.assertEqual('bootstrap.py', exposure['application']['source']['file'])
        self.assertEqual('orders.py', result['mountCandidates'][0]['child']['source']['file'])
        self.assertEqual('DECLARATION_MOUNT_CANDIDATE_NOT_EFFECTIVE_EXPOSURE', exposure['resolution'])
        self.assertEqual(['CROSS_MODULE_INITIALIZATION_ORDER_UNRESOLVED'], exposure['orderRelations'])
        self.assertEqual('SUPPLEMENTAL_HANDLER_EXPOSURES_NOT_ENTRY_SNAPSHOT_DISCOVERY', result['entryInventoryQualification'])

    def test_unmounted_handler_does_not_acquire_runtime_unreachability_qualification(self):
        result = analyze(sample(''))
        self.assertEqual([], result['routeExposures'])
        self.assertEqual('FROZEN_HANDLER_ROUTE_DECLARATION_CANDIDATE', result['handlerRoutes'][0]['resolution'])
        self.assertIn('ASSEMBLY_NO_APPLICATION_MOUNT_CANDIDATE_NOT_RUNTIME_UNREACHABILITY_PROOF', result['reasonCodes'])

    def test_two_applications_and_two_include_calls_are_not_merged(self):
        result = analyze(sample('other = FastAPI()\napp.include_router(router, prefix="/a")\nother.include_router(router, prefix="/b")\napp.include_router(router, prefix="/again")\n'))
        self.assertEqual({'/a/orders/{order_id}', '/b/orders/{order_id}', '/again/orders/{order_id}'}, {row['path'] for row in result['routeExposures']})
        self.assertEqual(2, len({row['application']['source']['byteStart'] for row in result['routeExposures']}))

    def test_nested_prefixes_and_reexport_chain_preserve_mount_order(self):
        files = sample('app.include_router(parent, prefix="/api")\n')
        files['facade.py'] = 'from orders import router as selected\n'
        files['parent.py'] = 'from fastapi import APIRouter\nfrom facade import selected\nparent = APIRouter(prefix="/parent")\nparent.include_router(selected, prefix="/child")\n'
        files['bootstrap.py'] = files['bootstrap.py'].replace('from orders import router', 'from parent import parent')
        result = analyze(files)
        row = result['routeExposures'][0]
        self.assertEqual('/api/parent/child/orders/{order_id}', row['path'])
        self.assertEqual(['parent.py', 'bootstrap.py'], [source['file'] for source in row['mountSources']])

    def test_explicit_module_alias_resolves_router_and_application_declarations(self):
        files = sample()
        files['bootstrap.py'] = 'import fastapi as framework\nimport orders as endpoint\napp = framework.FastAPI()\napp.include_router(endpoint.router)\n'
        self.assertEqual('/orders/{order_id}', analyze(files)['routeExposures'][0]['path'])

    def test_relative_package_with_empty_initializer_does_not_invent_empty_source_range(self):
        files = sample()
        files = {'pkg/' + name: text for name, text in files.items()}
        files['pkg/__init__.py'] = ''
        files['pkg/bootstrap.py'] = files['pkg/bootstrap.py'].replace('from orders', 'from .orders')
        result = analyze(files, 'pkg/orders.py')
        self.assertEqual(1, len(result['routeExposures']))
        self.assertNotIn('pkg/__init__.py', {source['file'] for source in result['moduleSources']})

    def test_missing_package_initializer_remains_unresolved(self):
        files = {'pkg/' + name: text for name, text in sample().items()}
        files['pkg/bootstrap.py'] = files['pkg/bootstrap.py'].replace('from orders', 'from .orders')
        self.assertEqual([], analyze(files, 'pkg/orders.py')['routeExposures'])

    def test_same_module_registration_before_and_after_include_are_distinguished(self):
        imports = 'from fastapi import FastAPI, APIRouter\napp = FastAPI()\nrouter = APIRouter()\n'
        route = '@router.get("/orders")\ndef handler():\n    return 1\n'
        before = analyze({'orders.py': imports + route + 'app.include_router(router)\n'})
        after = analyze({'orders.py': imports + 'app.include_router(router)\n' + route})
        self.assertEqual('FINITE_SAME_MODULE_ORDER_ONLY', before['routeExposures'][0]['sourceOrderCompatibility'])
        self.assertEqual('INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE', after['routeExposures'][0]['sourceOrderCompatibility'])

    def test_conditional_and_deferred_include_are_not_promoted_to_executed(self):
        for statement in ('if False:\n    app.include_router(router)\n', 'def install():\n    app.include_router(router)\n'):
            result = analyze(sample(statement))
            self.assertTrue(result['routeExposures'][0]['executionConditionsUnresolved'])
            self.assertIn('ASSEMBLY_INCLUDE_EXECUTION_CONDITION_UNRESOLVED', result['reasonCodes'])

    def test_factory_calls_cannot_share_constructor_declaration_identity(self):
        files = sample()
        files['bootstrap.py'] = 'from fastapi import FastAPI\nfrom orders import router\ndef create_app():\n    return FastAPI()\napp = create_app()\nother = create_app()\napp.include_router(router)\nother.include_router(router)\n'
        result = analyze(files)
        self.assertEqual([], result['routeExposures'])
        self.assertIn('ASSEMBLY_FACTORY_OR_DYNAMIC_RECEIVER_UNRESOLVED', result['reasonCodes'])

    def test_deferred_include_source_position_does_not_prove_actual_registration_order(self):
        files = {'orders.py': 'from fastapi import FastAPI, APIRouter\napp = FastAPI()\nrouter = APIRouter()\ndef install():\n    app.include_router(router)\n@router.get("/orders")\ndef handler():\n    return 1\ninstall()\n'}
        row = analyze(files)['routeExposures'][0]
        self.assertEqual(['DEFERRED_OR_CONDITIONAL_ORDER_UNRESOLVED'], row['orderRelations'])
        self.assertEqual('CROSS_MODULE_OR_RUNTIME_ORDER_UNRESOLVED', row['sourceOrderCompatibility'])

    def test_unknown_receiver_and_dynamic_mount_do_not_disappear_from_influence_debts(self):
        result = analyze(sample('app.include_router(router)\nunknown().include_router(router)\napp.mount("/other", app)\n'))
        self.assertEqual(2, len(result['mountCandidates']))
        self.assertEqual('UNRESOLVED', result['mountCandidates'][1]['resolution'])
        self.assertTrue(result['influenceSources'])
        self.assertIn('ASSEMBLY_RUNTIME_ROUTE_PROVIDER_OR_MIDDLEWARE_EFFECT_UNRESOLVED', result['reasonCodes'])

    def test_rebound_router_and_star_import_do_not_keep_a_stable_receiver(self):
        for suffix in ('router = other\n', 'from unknown import *\n', 'def mutate():\n    global router\n    router = other\n'):
            files = sample()
            files['orders.py'] += suffix
            self.assertEqual([], analyze(files)['routeExposures'])

    def test_default_annotation_and_comprehension_walrus_rebindings_invalidate_receiver(self):
        for suffix in ('def later(value=(router := None)):\n    pass\n', 'def later(value: (router := None)):\n    pass\n', 'values = [(router := value) for value in []]\n'):
            files = sample()
            files['orders.py'] += suffix
            self.assertEqual([], analyze(files)['routeExposures'])

    def test_comprehension_local_variable_is_not_a_module_rebinding(self):
        files = sample()
        files['orders.py'] += 'values = [router for router in []]\n'
        self.assertEqual(1, len(analyze(files)['routeExposures']))

    def test_ambiguous_file_package_and_import_alias_cycle_are_unresolved(self):
        files = sample()
        files['orders/__init__.py'] = files['orders.py']
        self.assertEqual([], analyze(files)['routeExposures'])
        files = sample()
        files['facade.py'] = 'from bootstrap import router\n'
        files['bootstrap.py'] = files['bootstrap.py'].replace('from orders import router', 'from facade import router')
        self.assertEqual([], analyze(files)['routeExposures'])

    def test_framework_shadow_is_not_accepted_as_fastapi_constructor(self):
        files = sample()
        files['fastapi.py'] = 'class APIRouter:\n    pass\n'
        self.assertEqual([], analyze(files)['routeExposures'])

    def test_dynamic_prefix_keyword_expansion_and_invalid_trailing_slash_remain_unresolved(self):
        for call in ('app.include_router(router, prefix=runtime)', 'app.include_router(router, **options)', 'app.include_router(router, prefix="/api/")'):
            self.assertEqual([], analyze(sample(call + '\n'))['routeExposures'])

    def test_api_route_methods_and_duplicate_mounts_keep_all_candidate_rows(self):
        files = sample('app.include_router(router)\napp.include_router(router)\n')
        files['orders.py'] = files['orders.py'].replace('@router.get("/{order_id}")', '@router.api_route("/{order_id}", methods=["GET", "POST"])')
        rows = analyze(files)['routeExposures']
        self.assertEqual(2, len(rows))
        self.assertEqual(['GET', 'POST'], rows[0]['methods'])
        self.assertNotEqual(rows[0]['mountSources'], rows[1]['mountSources'])

    def test_invalid_route_methods_and_unknown_decorator_preserve_debts(self):
        files = sample()
        files['orders.py'] = files['orders.py'].replace('@router.get("/{order_id}")', '@custom\n@router.api_route("/{order_id}", methods=[method])')
        result = analyze(files)
        self.assertEqual([], result['routeExposures'])
        self.assertIn('ASSEMBLY_HANDLER_DECORATOR_EFFECT_UNRESOLVED', result['reasonCodes'])
        self.assertIn('ASSEMBLY_ROUTE_METHODS_UNRESOLVED', result['reasonCodes'])

    def test_mount_cycle_is_bounded_without_implying_no_runtime_route(self):
        files = sample()
        files['bootstrap.py'] += 'from fastapi import APIRouter\nparent = APIRouter()\nrouter.include_router(parent)\nparent.include_router(router)\n'
        result = analyze(files)
        self.assertIn('ASSEMBLY_MOUNT_CYCLE_OR_DEPTH_LIMIT', result['reasonCodes'])
        self.assertTrue(result['routeExposures'])

    def test_unicode_crlf_sources_match_raw_byte_digest_and_utf16_positions(self):
        files = sample()
        files['orders.py'] = ('label = "😀"\n' + files['orders.py']).replace('\n', '\r\n')
        result = analyze(files)
        for source in result['moduleSources']:
            raw = files[source['file']].encode()
            self.assertEqual(len(raw), source['byteEndExclusive'])
            self.assertEqual(PARSER.hashlib.sha256(raw).hexdigest(), source['sourceSha256'])
        source = result['handlerRoutes'][0]['source']
        self.assertEqual('router.get("/{order_id}")', files['orders.py'].encode()[source['byteStart']:source['byteEndExclusive']].decode())

    def test_handler_anchor_and_catalogue_limits_fail_without_candidates(self):
        packet = support.packet(sample())
        packet['handler'][0] += 1
        with self.assertRaisesRegex(PARSER.Unsupported, 'ASSEMBLY_HANDLER_ANCHOR_MISMATCH'):
            PARSER.analyze(packet)
        files = sample()
        files.update({'extra%d.py' % index: '' for index in range(31)})
        with self.assertRaisesRegex(PARSER.Unsupported, 'ASSEMBLY_SOURCE_SET_INVALID_OR_LIMIT'):
            analyze(files)

    def test_scanned_unrelated_modules_are_not_omitted_from_source_obligations(self):
        files = sample()
        files['unrelated.py'] = 'def install():\n    return 1\n'
        result = analyze(files)
        self.assertEqual(set(files), {source['file'] for source in result['moduleSources']})
        files['broken.py'] = 'not valid Python !'
        with self.assertRaises(SyntaxError):
            analyze(files)

    def test_non_integer_and_reversed_handler_ranges_cannot_borrow_an_anchor(self):
        for anchor in ([1.0, 2], [True, 2], [2, 1], [0, 0], 'range'):
            packet = support.packet(sample())
            packet['handler'] = anchor
            with self.assertRaisesRegex(PARSER.Unsupported, 'ASSEMBLY_HANDLER_ANCHOR_INVALID'):
                PARSER.analyze(packet)


if __name__ == '__main__':
    unittest.main()
