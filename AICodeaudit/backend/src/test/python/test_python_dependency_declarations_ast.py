import copy
import importlib.util
from pathlib import Path
import unittest

import test_python_initialization_ast as initialization
import test_python_module_dependencies_ast as support


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_dependency_declarations_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('dependency_declarations', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
PARSER.__audit_base = initialization.PARSER.__dict__
SPECIFICATION.loader.exec_module(PARSER)


def analyze(source):
    files = {'orders.py': source}
    packet = support.packet(files, 'orders.py')
    packet['initialization'] = initialization.PARSER.analyze(packet)
    packet['initializationDigest'] = 'bound-test-initialization'
    return PARSER.analyze(packet), packet


def rows(result):
    return [dependency for root in result.get('scenarios', []) for function in root['functions'] for parameter in function['parameters'] for dependency in parameter['dependencies']]


HEADER = 'from typing import Annotated\nfrom fastapi import Depends,Security\ndef original():\n    return 1\n'


class DependencyDeclarationsTest(unittest.TestCase):
    def test_annotated_captures_the_definition_time_function_candidate_without_evaluating_it(self):
        result, packet = analyze(HEADER + 'def handler(subject: Annotated[str,Depends(original)]):\n    return subject\noriginal=unknown_later\n')
        self.assertEqual('PARTIAL', result['status'])
        self.assertEqual('FUNCTION', rows(result)[0]['arguments'][0]['kind'])
        self.assertEqual('original', rows(result)[0]['arguments'][0]['name'])
        self.assertTrue(packet['initialization']['scenarios'][0]['prefixOnly'])

    def test_function_redefinition_uses_previous_same_name_for_its_annotation(self):
        result, _ = analyze(HEADER + 'def original(value: Annotated[str,Depends(original)]):\n    return value\ndef handler():\n    return original\n')
        dependency = rows(result)[0]
        functions = result['scenarios'][0]['functions']
        self.assertEqual(functions[0]['source']['byteStart'], dependency['arguments'][0]['byteStart'])
        self.assertNotEqual(functions[1]['source']['byteStart'], dependency['arguments'][0]['byteStart'])

    def test_future_annotations_do_not_acquire_eager_binding(self):
        result, _ = analyze('from __future__ import annotations\n' + HEADER + 'def handler(subject: Annotated[str,Depends(original)]):\n    return subject\n')
        self.assertEqual('FUTURE_ANNOTATIONS_DEFERRED_BINDING_UNRESOLVED', rows(result)[0]['resolution'])

    def test_alias_and_module_qualified_apis_are_recognized_by_binding(self):
        source = 'import typing as t\nimport fastapi as f\ndef original():\n    return 1\ndef handler(subject: t.Annotated[str,f.Security(original,scopes=["read"]) ]):\n    return subject\n'
        result, _ = analyze(source)
        self.assertEqual('EAGER_ANNOTATED_STANDARD_API_HYPOTHESIS', rows(result)[0]['resolution'])
        self.assertEqual(['read'], [value['value'] for value in rows(result)[0]['keywords']['scopes']['values']])

    def test_shadowed_dependency_api_is_not_treated_as_fastapi(self):
        result, _ = analyze(HEADER + 'def Depends(value):\n    return value\ndef handler(subject: Annotated[str,Depends(original)]):\n    return subject\n')
        self.assertEqual('ANNOTATED_METADATA_OR_ALIAS_UNRESOLVED', rows(result)[0]['resolution'])

    def test_multiple_metadata_and_arbitrary_calls_remain_unresolved_and_are_not_executed(self):
        for metadata in ('Depends(original),Security(original)', 'dangerous(),Depends(original)', 'Depends(dangerous())'):
            result, packet = analyze(HEADER + 'def dangerous():\n    raise RuntimeError("must not execute")\ndef handler(subject: Annotated[str,' + metadata + ']):\n    return subject\n')
            self.assertTrue(all(row['resolution'] != 'EAGER_ANNOTATED_STANDARD_API_HYPOTHESIS' for row in rows(result)))
            self.assertFalse(any(event['kind'] == 'FUNCTION_CALL_ENTER' for scenario in packet['initialization']['scenarios'] for event in scenario['events']))

    def test_conflicting_default_and_annotation_keep_both_source_locations(self):
        result, _ = analyze(HEADER + 'def handler(subject: Annotated[str,Depends(original)]=Depends(original)):\n    return subject\n')
        dependency = rows(result)[0]
        self.assertEqual('ANNOTATED_AND_DEFAULT_DEPENDENCY_CONFLICT', dependency['resolution'])
        self.assertNotEqual(dependency['source'], dependency['conflictingDefaultSource'])

    def test_registration_keywords_are_lexical_inventory_not_framework_bindings(self):
        result, _ = analyze(HEADER + 'def handler():\n    return 1\nunknown(dependencies=[Depends(original)])\n')
        self.assertEqual('DEPENDENCIES_KEYWORD_SYNTAX_NOT_FRAMEWORK_BINDING', result['registrationDeclarations'][0]['kind'])

    def test_initialization_tampering_is_rejected(self):
        _, packet = analyze(HEADER + 'def handler():\n    return 1\n')
        changed = copy.deepcopy(packet)
        changed['initialization']['scenarios'][0]['events'].clear()
        self.assertEqual('DECLARATION_INITIALIZATION_OBSERVATION_MISMATCH', PARSER.analyze(changed)['reasonCode'])

    def test_defaults_and_original_initializer_are_unchanged(self):
        result, packet = analyze(HEADER + 'def handler(subject=Depends(original)):\n    return subject\n')
        self.assertEqual([], rows(result))
        self.assertEqual(packet['initialization'], initialization.PARSER.analyze(packet))
        self.assertIn('DEFERRED', result['annotationEvaluationHypothesis'])

    def test_keyword_provider_and_annotated_import_alias_preserve_their_sources(self):
        source = HEADER.replace('from typing import Annotated', 'from typing import Annotated as A')
        result, _ = analyze(source + 'def handler(subject: A[str,Depends(dependency=original,use_cache=False)]):\n    return subject\n')
        dependency = rows(result)[0]
        self.assertEqual('EAGER_ANNOTATED_STANDARD_API_HYPOTHESIS', dependency['resolution'])
        self.assertEqual([], dependency['arguments'])
        self.assertEqual('FUNCTION', dependency['keywords']['dependency']['kind'])
        self.assertFalse(dependency['keywords']['use_cache']['value'])
        self.assertEqual('Call', dependency['source']['nodeKind'])


if __name__ == '__main__':
    unittest.main()
