import ast
import importlib.util
from pathlib import Path
import unittest


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_module_dependencies_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('frozen_module_dependencies', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(PARSER)


def packet(files, root='orders.py'):
    raw = files[root].encode()
    tree = ast.parse(files[root])
    handler = next(node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == 'handler')
    offsets = [0]
    for line in raw.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    start = offsets[handler.lineno - 1] + handler.col_offset
    if handler.decorator_list:
        first = handler.decorator_list[0]
        start = offsets[first.lineno - 1] + first.col_offset - 1
    return dict(catalogue=sorted(files), files=dict(files), rootFile=root,
                handler=[start, offsets[handler.end_lineno - 1] + handler.end_col_offset])


def sample(import_text='from identity import subject as selected', expression='selected'):
    return {'orders.py': 'from fastapi import Depends\n' + import_text + '\ndef handler(user=Depends(' + expression + ')):\n    return user\n',
            'identity.py': 'TOKENS = {"alpha": "tenant-a"}\ndef subject():\n    return TOKENS\n'}


class FrozenModuleDependenciesTest(unittest.TestCase):
    def test_absolute_alias_has_full_module_and_exact_import_declaration_anchors(self):
        files = sample()
        result = PARSER.analyze(packet(files))
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual('subject', result['bindings'][0]['providerName'])
        self.assertEqual('FROZEN_EXPLICIT_IMPORT_DECLARATION_RELATION', result['bindings'][0]['resolution'])
        self.assertEqual({'identity.py', 'orders.py'}, {source['file'] for source in result['moduleSources']})
        for source in result['moduleSources']:
            self.assertEqual(0, source['byteStart'])
            self.assertEqual(len(files[source['file']].encode()), source['byteEndExclusive'])
        self.assertEqual('identity.py', result['importEdges'][0]['targetFile'])
        self.assertIn('MODULE_INITIALIZATION_IMPORT_ROOT_OVERRIDE_AND_PROVIDER_IDENTITY_UNRESOLVED', result['reasonCodes'])

    def test_module_alias_and_factory_alias_are_explicit_relations(self):
        files = sample('import identity as external', 'external.subject')
        files['orders.py'] = files['orders.py'].replace('from fastapi import Depends', 'import fastapi as framework').replace('Depends(', 'framework.Depends(')
        self.assertEqual('subject', PARSER.analyze(packet(files))['bindings'][0]['providerName'])

    def test_relative_import_requires_package_initializer_and_delivers_it(self):
        files = sample('from .identity import subject as selected')
        files = {'app/' + name: value for name, value in files.items()}
        files['app/__init__.py'] = 'CONFIG = True\n'
        result = PARSER.analyze(packet(files, 'app/orders.py'))
        self.assertEqual(3, len(result['moduleSources']))
        del files['app/__init__.py']
        result = PARSER.analyze(packet(files, 'app/orders.py'))
        self.assertIn('NAMESPACE_OR_IMPORT_ROOT_UNRESOLVED', result['reasonCodes'])

    def test_reexport_chain_and_nested_dependency_preserve_all_module_sources(self):
        files = sample('from facade import selected')
        files['facade.py'] = 'from identity import subject as selected\n'
        files['identity.py'] = 'from fastapi import Depends\nfrom tokens import token\ndef subject(value=Depends(token)):\n    return value\n'
        files['tokens.py'] = 'def token():\n    return "alpha"\n'
        result = PARSER.analyze(packet(files))
        self.assertEqual(4, len(result['moduleSources']))
        self.assertEqual(['subject', 'token'], [row['providerName'] for row in result['bindings']])
        self.assertEqual(3, len(result['importEdges']))

    def test_empty_initializer_retains_digest_input_without_forged_nonempty_range(self):
        files = {'app/' + name: content for name, content in sample('from .identity import subject as selected').items()}
        files['app/__init__.py'] = ''
        result = PARSER.analyze(packet(files, 'app/orders.py'))
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual(2, len(result['moduleSources']))
        self.assertIn('MODULE_EMPTY_PACKAGE_INITIALIZER_HAS_NO_NONEMPTY_SOURCE_RANGE', result['reasonCodes'])

    def test_local_provider_can_lead_to_external_nested_provider(self):
        files = sample()
        files['orders.py'] = files['orders.py'].replace('def handler(', 'def local(value=Depends(selected)):\n    return value\ndef handler(').replace('user=Depends(selected)', 'user=Depends(local)')
        result = PARSER.analyze(packet(files))
        self.assertEqual(['local', 'subject'], [row['providerName'] for row in result['bindings']])

    def test_same_file_relation_does_not_add_new_source_obligations(self):
        files = {'orders.py': 'from fastapi import Depends\ndef subject():\n    return "alpha"\ndef handler(user=Depends(subject)):\n    return user\n'}
        result = PARSER.analyze(packet(files))
        self.assertEqual('NO_IMPORTED_PROVIDER_RELATION', result['status'])
        self.assertEqual([], result['moduleSources'])

    def test_missing_files_are_requested_not_read_from_host(self):
        request = packet(sample())
        del request['files']['identity.py']
        with self.assertRaises(PARSER.Missing) as caught:
            PARSER.analyze(request)
        self.assertEqual('identity.py', str(caught.exception))

    def test_missing_and_ambiguous_modules_keep_unresolved_reason(self):
        for extra, expected in [(None, 'MODULE_NOT_FOUND_AT_FROZEN_ROOT'), ('package', 'MODULE_FILE_PACKAGE_AMBIGUOUS')]:
            files = sample()
            if extra:
                files['identity/__init__.py'] = 'def subject():\n    return None\n'
            else:
                del files['identity.py']
            result = PARSER.analyze(packet(files))
            self.assertIn(expected, result['reasonCodes'])
            self.assertIsNone(result['bindings'][0]['providerSource'])

    def test_cycles_and_decorators_cannot_gain_resolved_qualification(self):
        for text, reason in [('from orders import selected\nsubject = selected\n', 'PROVIDER_BINDING_MISSING_REBOUND_OR_DYNAMIC'),
                             ('from facade import subject\n', 'MODULE_IMPORT_CYCLE_UNRESOLVED'),
                             ('@decorate\ndef subject():\n    return None\n', 'MODULE_PROVIDER_DECORATOR_EFFECT_UNRESOLVED')]:
            files = sample()
            files['identity.py'] = text
            files['facade.py'] = 'from identity import subject\n'
            result = PARSER.analyze(packet(files))
            self.assertEqual('UNRESOLVED', result['bindings'][0]['resolution'])
            self.assertIn(reason, result['reasonCodes'])

    def test_module_rebinding_in_defaults_annotations_and_class_globals_is_not_unique_import(self):
        for statement in ['selected = replacement', 'def other(value=(selected := replacement)):\n    pass',
                          '@(selected := replacement)\ndef other():\n    pass',
                          'def other(value: (selected := replacement)):\n    pass',
                          'class Other:\n    global selected\n    selected = replacement',
                          'other = lambda value=(selected := replacement): value']:
            files = sample()
            files['orders.py'] += '\n' + statement + '\n'
            result = PARSER.analyze(packet(files))
            self.assertFalse(any(row['providerSource'] for row in result['bindings']), statement)

    def test_comprehension_target_does_not_rebind_module_but_walrus_does(self):
        files = sample()
        files['orders.py'] += 'values = [selected for selected in []]\n'
        self.assertEqual('subject', PARSER.analyze(packet(files))['bindings'][0]['providerName'])
        files['orders.py'] += 'other = [(selected := value) for value in []]\n'
        self.assertEqual([], PARSER.analyze(packet(files))['moduleSources'])

    def test_star_import_does_not_preserve_apparent_unique_bindings(self):
        files = sample()
        files['orders.py'] += 'from other import *\n'
        result = PARSER.analyze(packet(files))
        self.assertEqual([], result['bindings'])
        self.assertIn('MODULE_STAR_IMPORT_BINDINGS_UNRESOLVED', result['reasonCodes'])

    def test_annotated_security_and_unicode_crlf_source_coordinates(self):
        files = sample()
        files['orders.py'] = '# 中文😀\nfrom typing import Annotated\nfrom fastapi import Security\nfrom identity import subject\n@route\nasync def handler(user: Annotated[dict, Security(subject, scopes=["orders"]) ]):\n    return user\n'.replace('\n', '\r\n')
        result = PARSER.analyze(packet(files))
        self.assertEqual('subject', result['bindings'][0]['providerName'])
        self.assertEqual(5, result['bindings'][0]['ownerSource']['line'])
        source = result['bindings'][0]['providerExpressionSource']
        self.assertEqual(b'subject', files['orders.py'].encode()[source['byteStart']:source['byteEndExclusive']])

    def test_factory_shadow_and_dependency_options_remain_unresolved(self):
        files = sample()
        files['fastapi.py'] = 'Depends = None\n'
        result = PARSER.analyze(packet(files))
        self.assertIn('MODULE_FACTORY_IMPORT_SHADOW_UNRESOLVED', result['reasonCodes'])
        files = sample()
        files['orders.py'] = files['orders.py'].replace('Depends(selected)', 'Depends(selected, custom=True)')
        self.assertIn('MODULE_DEPENDENCY_OPTIONS_UNRESOLVED', PARSER.analyze(packet(files))['reasonCodes'])

    def test_paths_catalogue_bytes_and_handler_anchor_are_bounded(self):
        for filename in ['../identity.py', '/identity.py', 'app/../identity.py', 'app\\identity.py']:
            request = packet(sample())
            request['catalogue'].append(filename)
            with self.assertRaises(PARSER.Unsupported):
                PARSER.analyze(request)
        request = packet(sample())
        request['handler'][0] += 1
        with self.assertRaisesRegex(PARSER.Unsupported, 'MODULE_HANDLER_ANCHOR_MISMATCH'):
            PARSER.analyze(request)
        request = packet(sample())
        request['files']['identity.py'] += '#' * 65536
        self.assertIn('MODULE_SOURCE_EMPTY_OR_LIMIT', PARSER.analyze(request)['reasonCodes'])

    def test_dependency_cycle_stays_explicit_and_runtime_configuration_is_never_proof(self):
        files = sample()
        files['identity.py'] = 'from fastapi import Depends\ndef subject(value=Depends(subject)):\n    return value\napp.dependency_overrides[subject] = other\n'
        result = PARSER.analyze(packet(files))
        self.assertIn('MODULE_DEPENDENCY_CYCLE_UNRESOLVED', result['reasonCodes'])
        self.assertIn('MODULE_RUNTIME_CONFIGURATION_REFERENCE_UNRESOLVED', result['reasonCodes'])


if __name__ == '__main__':
    unittest.main()
