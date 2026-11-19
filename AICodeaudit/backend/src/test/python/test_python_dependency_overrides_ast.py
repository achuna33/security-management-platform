import importlib.util
from pathlib import Path
import unittest

import test_python_module_dependencies_ast as support


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_dependency_overrides_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('frozen_dependency_overrides', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(PARSER)


def sample(mutations='', external=None):
    files = {
        'orders.py': 'from fastapi import FastAPI, Depends\nfrom identity import subject\nfrom alternate import replacement, second\napp = FastAPI()\nother = FastAPI()\n@app.get("/orders")\ndef handler(user=Depends(subject)):\n    return user\n' + mutations,
        'identity.py': 'def subject():\n    return "alpha"\n',
        'alternate.py': 'def replacement():\n    return "beta"\ndef second():\n    return "second"\n',
    }
    if external is not None:
        files['bootstrap.py'] = 'from orders import app, other\nfrom identity import subject\nfrom alternate import replacement, second\n' + external
    return files


def analyze(files, root='orders.py'):
    return PARSER.analyze(support.packet(files, root))


class DependencyOverridesAstTest(unittest.TestCase):
    def test_direct_set_maps_exact_handler_receiver_and_original_and_replacement_sources(self):
        files = sample('app.dependency_overrides[subject] = replacement\n')
        result = analyze(files)
        self.assertEqual('PARTIAL', result['status'])
        row = result['mutations'][0]
        self.assertEqual('SET_KEY', row['operation'])
        self.assertEqual('TOP_LEVEL_LEXICAL', row['executionContext'])
        self.assertEqual('SAME_FROZEN_CONSTRUCTOR_DECLARATION', row['handlerReceiverRelation'])
        self.assertEqual('identity.py', row['bindings'][0]['original']['source']['file'])
        self.assertEqual('alternate.py', row['bindings'][0]['replacement']['source']['file'])
        self.assertEqual('replacement', result['sourceOrderTransforms'][0]['entries'][0]['replacement']['name'])
        self.assertTrue(result['sourceOrderTransforms'][0]['remainingKeysUnknown'])

    def test_last_same_key_assignment_wins_only_within_its_source_module(self):
        result = analyze(sample('app.dependency_overrides[subject] = replacement\napp.dependency_overrides[subject] = second\n'))
        self.assertEqual(2, len(result['mutations']))
        self.assertEqual('second', result['sourceOrderTransforms'][0]['entries'][0]['replacement']['name'])
        self.assertEqual([0, 1], result['sourceOrderTransforms'][0]['rowIndices'])

    def test_clear_and_delete_do_not_preserve_earlier_override_entry(self):
        for suffix, operation in [('app.dependency_overrides.clear()\n', 'CLEAR_MAPPING'), ('del app.dependency_overrides[subject]\n', 'DELETE_KEY')]:
            result = analyze(sample('app.dependency_overrides[subject] = replacement\n' + suffix))
            state = result['sourceOrderTransforms'][0]
            self.assertEqual([], state['entries'])
            self.assertEqual(operation, result['mutations'][1]['operation'])
            self.assertEqual(operation != 'CLEAR_MAPPING', state['remainingKeysUnknown'])
            self.assertEqual(1 if operation == 'DELETE_KEY' else 0, len(state['knownAbsentKeys']))

    def test_reset_and_update_enumerate_duplicates_and_apply_literal_key_order(self):
        result = analyze(sample('app.dependency_overrides = {subject: replacement, subject: second}\napp.dependency_overrides.update({subject: replacement})\n'))
        state = result['sourceOrderTransforms'][0]
        self.assertFalse(state['remainingKeysUnknown'])
        self.assertEqual('replacement', state['entries'][0]['replacement']['name'])
        self.assertEqual(2, len(result['mutations'][0]['bindings']))

    def test_reset_empty_mapping_overrides_all_prior_entries(self):
        result = analyze(sample('app.dependency_overrides[subject] = replacement\napp.dependency_overrides = {}\n'))
        self.assertEqual([], result['sourceOrderTransforms'][0]['entries'])
        self.assertFalse(result['sourceOrderTransforms'][0]['remainingKeysUnknown'])

    def test_bootstrap_file_outside_provider_import_chain_is_scanned_and_delivered(self):
        result = analyze(sample(external='app.dependency_overrides[subject] = replacement\n'))
        row = result['mutations'][0]
        self.assertEqual('bootstrap.py', row['file'])
        self.assertEqual('SAME_FROZEN_CONSTRUCTOR_DECLARATION', row['handlerReceiverRelation'])
        self.assertIn('bootstrap.py', {source['file'] for source in result['moduleSources']})

    def test_imported_module_aliases_and_provider_reexports_have_same_declaration_keys(self):
        files = sample(external='app.dependency_overrides[subject] = replacement\n')
        files['bootstrap.py'] = 'import orders as service\nimport identity as identities\nfrom facade import selected\nservice.app.dependency_overrides[identities.subject] = selected\n'
        files['facade.py'] = 'from alternate import replacement as selected\n'
        row = analyze(files)['mutations'][0]
        self.assertEqual('SAME_FROZEN_CONSTRUCTOR_DECLARATION', row['handlerReceiverRelation'])
        self.assertEqual('replacement', row['bindings'][0]['replacement']['name'])

    def test_distinct_application_receiver_does_not_borrow_handler_binding(self):
        result = analyze(sample('other.dependency_overrides[subject] = replacement\n'))
        self.assertEqual('OTHER_OR_UNMOUNTED_DECLARED_RECEIVER', result['mutations'][0]['handlerReceiverRelation'])

    def test_module_order_is_not_fabricated_from_sorted_archive_paths(self):
        result = analyze(sample('app.dependency_overrides[subject] = second\n', external='app.dependency_overrides[subject] = replacement\n'))
        self.assertEqual(2, len(result['sourceOrderTransforms']))
        self.assertEqual({'orders.py', 'bootstrap.py'}, {state['file'] for state in result['sourceOrderTransforms']})
        self.assertEqual({'second', 'replacement'}, {state['entries'][0]['replacement']['name'] for state in result['sourceOrderTransforms']})

    def test_conditional_deferred_and_class_body_mutations_are_not_top_level_effects(self):
        for statement in ['if enabled:\n    app.dependency_overrides[subject] = replacement\n',
                          'def configure():\n    app.dependency_overrides[subject] = replacement\n',
                          'class Configuration:\n    app.dependency_overrides[subject] = replacement\n',
                          'try:\n    app.dependency_overrides[subject] = replacement\nexcept Exception:\n    pass\n']:
            result = analyze(sample(statement))
            self.assertEqual('DEFERRED_OR_CONDITIONAL', result['mutations'][0]['executionContext'])
            self.assertEqual('UNRESOLVED', result['sourceOrderTransforms'][0]['resolution'])
            self.assertEqual([], result['sourceOrderTransforms'][0]['entries'])

    def test_unknown_mapping_calls_aliases_and_dynamic_keys_invalidate_summary(self):
        for statement in ['app.dependency_overrides = configured\n', 'app.dependency_overrides.update(configured)\n',
                          'overrides = app.dependency_overrides\noverrides[subject] = second\n',
                          'app.dependency_overrides[provider_factory()] = replacement\n',
                          'app.dependency_overrides.update({**configured})\n',
                          'getattr(app, "dependency_overrides")[subject] = replacement\n',
                          'setattr(app, "dependency_overrides", {})\n']:
            result = analyze(sample('app.dependency_overrides[subject] = replacement\n' + statement))
            self.assertEqual('UNRESOLVED', result['sourceOrderTransforms'][0]['resolution'], statement)
            self.assertEqual([], result['sourceOrderTransforms'][0]['entries'], statement)

    def test_decorated_replacement_keeps_source_but_no_transform_qualification(self):
        files = sample('app.dependency_overrides[subject] = replacement\n')
        files['alternate.py'] = '@decorate\n' + files['alternate.py']
        result = analyze(files)
        self.assertEqual('UNRESOLVED', result['mutations'][0]['resolution'])
        self.assertEqual('alternate.py', result['mutations'][0]['bindings'][0]['replacement']['source']['file'])
        self.assertEqual([], result['sourceOrderTransforms'][0]['entries'])

    def test_unknown_receiver_cannot_leave_an_apparently_known_application_transform(self):
        result = analyze(sample('app.dependency_overrides[subject] = replacement\nalias = app\nalias = choose_application()\nalias.dependency_overrides[subject] = second\n'))
        self.assertEqual('UNRESOLVED', result['sourceOrderTransforms'][0]['resolution'])
        self.assertEqual([], result['sourceOrderTransforms'][0]['entries'])

    def test_replacement_dependencies_use_replacement_signature_not_original_credentials(self):
        files = sample('app.dependency_overrides[subject] = replacement\n')
        self.assertEqual([], analyze(files)['replacementDependencies'])
        files['alternate.py'] = 'from fastapi import Depends\nfrom tokens import credential\ndef replacement(value=Depends(credential)):\n    return value\ndef second():\n    return "second"\n'
        files['tokens.py'] = 'def credential():\n    return "alternate-token"\n'
        result = analyze(files)
        self.assertEqual('tokens.py', result['replacementDependencies'][0]['provider']['source']['file'])
        self.assertEqual('FROZEN_DEPENDENCY_DECLARATION_RELATION', result['replacementDependencies'][0]['resolution'])

    def test_app_and_provider_rebinding_and_star_import_do_not_borrow_unique_declarations(self):
        for statement in ['app = replacement\n', 'subject = replacement\n', 'from alternate import *\n',
                          'def other(value=(subject := replacement)):\n    pass\n']:
            files = sample('app.dependency_overrides[subject] = replacement\n' + statement)
            result = analyze(files)
            self.assertEqual('UNRESOLVED', result['mutations'][0]['resolution'], statement)

    def test_module_cycles_ambiguous_packages_and_namespace_roots_stay_unresolved(self):
        files = sample('app.dependency_overrides[subject] = replacement\n')
        files['alternate.py'] = 'from facade import replacement\n'
        files['facade.py'] = 'from alternate import replacement\n'
        self.assertIn('OVERRIDE_IMPORT_OR_ALIAS_CYCLE_UNRESOLVED', analyze(files)['reasonCodes'])
        files = sample('app.dependency_overrides[subject] = replacement\n')
        files['identity/__init__.py'] = files['identity.py']
        self.assertIn('OVERRIDE_MODULE_MISSING_OR_AMBIGUOUS', analyze(files)['reasonCodes'])

    def test_recursive_replacement_dependency_does_not_silently_claim_complete_graph(self):
        files = sample('app.dependency_overrides[subject] = replacement\n')
        files['alternate.py'] = 'from fastapi import Depends\ndef replacement(value=Depends(replacement)):\n    return value\ndef second():\n    return None\n'
        result = analyze(files)
        self.assertIn('OVERRIDE_REPLACEMENT_DEPENDENCY_CYCLE_UNRESOLVED', result['reasonCodes'])

    def test_relative_package_unicode_and_empty_initializer_preserve_byte_and_column_ranges(self):
        files = sample('app.dependency_overrides[subject] = replacement\n')
        files = {'app/' + name: text.replace('from identity import', 'from .identity import').replace('from alternate import', 'from .alternate import') for name, text in files.items()}
        files['app/__init__.py'] = ''
        files['app/orders.py'] = '# 中文😀\r\n' + files['app/orders.py'].replace('\n', '\r\n')
        result = analyze(files, 'app/orders.py')
        self.assertEqual(3, len(result['moduleSources']))
        row = result['mutations'][0]
        raw = files['app/orders.py'].encode()
        source = row['statementSource']
        self.assertEqual(b'app.dependency_overrides[subject] = replacement', raw[source['byteStart']:source['byteEndExclusive']])

    def test_no_static_reference_does_not_create_extra_sources_or_claim_no_runtime_override(self):
        result = analyze(sample())
        self.assertEqual('NO_STATIC_OVERRIDE_REFERENCE', result['status'])
        self.assertEqual([], result['moduleSources'])
        self.assertEqual([], result['sourceOrderTransforms'])
        self.assertTrue(result['assumptions'])

    def test_catalogue_source_bytes_and_handler_work_limits_are_explicit(self):
        request = support.packet(sample())
        request['files']['../host.py'] = 'secret = True\n'
        with self.assertRaisesRegex(PARSER.Unsupported, 'OVERRIDE_PATH_INVALID'):
            PARSER.analyze(request)
        request = support.packet(sample())
        request['handler'][1] -= 1
        with self.assertRaisesRegex(PARSER.Unsupported, 'OVERRIDE_HANDLER_ANCHOR_MISMATCH'):
            PARSER.analyze(request)
        request = support.packet(sample())
        request['files']['alternate.py'] += '#' * 65536
        with self.assertRaisesRegex(PARSER.Unsupported, 'OVERRIDE_SINGLE_SOURCE_LIMIT'):
            PARSER.analyze(request)
        request = support.packet(sample())
        for index in range(33):
            request['files'][str(index) + '.py'] = ''
        with self.assertRaisesRegex(PARSER.Unsupported, 'OVERRIDE_SOURCE_SET_INVALID_OR_LIMIT'):
            PARSER.analyze(request)


if __name__ == '__main__':
    unittest.main()
