import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import test_python_module_dependencies_ast as support


RESOURCE = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_initialization_ast.py'
SPECIFICATION = importlib.util.spec_from_file_location('frozen_initialization', RESOURCE)
PARSER = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(PARSER)


def analyze(files):
    files = dict(files)
    files.setdefault('orders.py', 'def handler():\n    return 1\n')
    return PARSER.analyze(support.packet(files, 'orders.py'))


def scenario(result, root):
    return next(row for row in result['scenarios'] if row['rootFile'] == root)


def markers(row):
    return [event['arguments'][0]['value'] for event in row['events']
            if event['kind'] == 'CALL_CANDIDATE' and event['callee'].get('name') == 'append']


def runtime(files, root):
    with tempfile.TemporaryDirectory() as directory:
        for filename, content in files.items():
            destination = Path(directory) / filename
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding='utf-8')
        script = 'import sys,json,importlib\nsys.path.insert(0,sys.argv[1])\nerror=None\ntry:\n importlib.import_module(sys.argv[2])\nexcept Exception as failure:\n error=type(failure).__name__\nfrom trace_support import events\nprint(json.dumps(dict(events=events,error=error)))\n'
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', script, directory, root],
                                capture_output=True, text=True, timeout=5, check=True)
        return json.loads(result.stdout)


class InitializationAstTest(unittest.TestCase):
    def test_import_dependency_before_importer_matches_controlled_python_execution(self):
        files = {'trace_support.py': 'events=[]\n',
                 'child.py': 'from trace_support import events\nevents.append("child")\n',
                 'bootstrap.py': 'from trace_support import events\nimport child\nevents.append("bootstrap")\n'}
        row = scenario(analyze(files), 'bootstrap.py')
        self.assertFalse(row['prefixOnly'])
        self.assertEqual(['child', 'bootstrap'], markers(row))
        self.assertEqual(markers(row), runtime(files, 'bootstrap')['events'])
        self.assertEqual('IMPORT_MODULE_HYPOTHESIS', row['rootMode'])
        self.assertIn('INITIALIZATION_ROOT_IS_IMPORT_HYPOTHESIS_NOT_DEPLOYMENT_EVIDENCE', row['reasonCodes'])

    def test_package_initialization_and_from_submodule_order_match_runtime(self):
        files = {'trace_support.py': 'events=[]\n',
                 'pkg/__init__.py': 'from trace_support import events\nevents.append("package")\n',
                 'pkg/router.py': 'from trace_support import events\nevents.append("router")\n',
                 'bootstrap.py': 'from trace_support import events\nfrom pkg import router\nevents.append("bootstrap")\n'}
        row = scenario(analyze(files), 'bootstrap.py')
        self.assertEqual(['package', 'router', 'bootstrap'], markers(row))
        self.assertEqual(markers(row), runtime(files, 'bootstrap')['events'])

    def test_dictionary_keys_and_values_evaluate_pairwise_in_runtime_order(self):
        files = {'trace_support.py': 'events=[]\n',
                 'bootstrap.py': 'from trace_support import events\ndef mark(label):\n    events.append(label)\n    return label\nmapping={mark("key1"):mark("value1"),mark("key2"):mark("value2")}\n'}
        row = scenario(analyze(files), 'bootstrap.py')
        self.assertEqual(['key1', 'value1', 'key2', 'value2'], markers(row))
        self.assertEqual(markers(row), runtime(files, 'bootstrap')['events'])

    def test_circular_import_uses_partial_cache_without_double_execution(self):
        files = {'trace_support.py': 'events=[]\n',
                 'first.py': 'from trace_support import events\nimport second\nevents.append("first")\n',
                 'second.py': 'from trace_support import events\nimport first\nevents.append("second")\n'}
        row = scenario(analyze(files), 'first.py')
        self.assertEqual(['second', 'first'], markers(row))
        self.assertEqual(markers(row), runtime(files, 'first')['events'])
        self.assertIn('INITIALIZATION_CIRCULAR_PARTIAL_MODULE', row['reasonCodes'])

    def test_circular_from_missing_binding_stops_before_later_events(self):
        files = {'trace_support.py': 'events=[]\n',
                 'first.py': 'from trace_support import events\nimport second\nlate=1\nevents.append("first")\n',
                 'second.py': 'from first import late\nfrom trace_support import events\nevents.append("second")\n'}
        row = scenario(analyze(files), 'first.py')
        self.assertTrue(row['prefixOnly'])
        self.assertEqual([], markers(row))
        self.assertEqual('ImportError', runtime(files, 'first')['error'])

    def test_direct_factory_calls_have_distinct_activation_and_return_candidates(self):
        files = {'bootstrap.py': 'from fastapi import FastAPI\ndef factory():\n    app=FastAPI()\n    return app\nfirst=factory()\nsecond=factory()\n'}
        row = scenario(analyze(files), 'bootstrap.py')
        calls = [event for event in row['events'] if event['kind'] == 'FUNCTION_CALL_ENTER']
        self.assertEqual(2, len(calls))
        self.assertNotEqual(calls[0]['activationId'], calls[1]['activationId'])
        writes = {event['name']: event['value'] for event in row['events'] if event['kind'] == 'BINDING_WRITE'}
        self.assertNotEqual(writes['first']['activationId'], writes['second']['activationId'])

    def test_explicit_function_parameter_preserves_receiver_candidate(self):
        row = scenario(analyze({'bootstrap.py': 'from fastapi import FastAPI\napp=FastAPI()\ndef configure(target):\n    target.dependency_overrides[configure]=configure\nconfigure(app)\n'}), 'bootstrap.py')
        write = next(event for event in row['events'] if event['kind'] == 'SUBSCRIPT_WRITE')
        app = next(event['value'] for event in row['events'] if event['kind'] == 'BINDING_WRITE' and event['name'] == 'app')
        self.assertEqual(app, write['receiver']['owner'])
        self.assertEqual('FUNCTION', write['key']['kind'])

    def test_branch_retains_prefix_and_does_not_infer_later_initialization(self):
        row = scenario(analyze({'bootstrap.py': 'before=1\nif unknown:\n    changed=1\nafter=2\n'}), 'bootstrap.py')
        self.assertTrue(row['prefixOnly'])
        self.assertEqual(['before'], [event['name'] for event in row['events'] if event['kind'] == 'BINDING_WRITE'])

    def test_local_use_before_assignment_cannot_borrow_global_value(self):
        row = scenario(analyze({'bootstrap.py': 'value=1\ndef configure():\n    first=value\n    value=2\nconfigure()\n'}), 'bootstrap.py')
        self.assertTrue(row['prefixOnly'])
        self.assertIn('INITIALIZATION_NAME_BINDING_UNRESOLVED', row['reasonCodes'])
        self.assertFalse(any(event.get('name') == 'first' for event in row['events']))

    def test_definition_time_defaults_do_not_rebind_at_call_time(self):
        row = scenario(analyze({'bootstrap.py': 'value=1\ndef factory(selected=value):\n    return selected\nvalue=2\nresult=factory()\n'}), 'bootstrap.py')
        result = next(event['value'] for event in row['events'] if event['kind'] == 'BINDING_WRITE' and event['name'] == 'result')
        self.assertEqual(1, result['value'])

    def test_decorated_or_async_call_does_not_execute_original_function_body(self):
        for declaration in ['@external\ndef factory():', 'async def factory():']:
            row = scenario(analyze({'bootstrap.py': declaration + '\n    hidden=1\nfactory()\n'}), 'bootstrap.py')
            self.assertFalse(any(event['kind'] == 'FUNCTION_CALL_ENTER' for event in row['events']))
            self.assertFalse(any(event.get('name') == 'hidden' for event in row['events']))

    def test_relative_import_initializes_parent_and_reads_explicit_module(self):
        row = scenario(analyze({'pkg/__init__.py': '', 'pkg/identity.py': 'value=1\n', 'pkg/bootstrap.py': 'from .identity import value\nselected=value\n'}), 'pkg/bootstrap.py')
        self.assertFalse(row['prefixOnly'])
        self.assertEqual(1, next(event['value']['value'] for event in row['events'] if event.get('name') == 'selected'))

    def test_ambiguous_and_missing_package_imports_remain_unresolved(self):
        for files in [{'pkg.py': '', 'pkg/__init__.py': '', 'bootstrap.py': 'import pkg\n'},
                      {'pkg/child.py': '', 'bootstrap.py': 'import pkg.child\n'}]:
            self.assertTrue(scenario(analyze(files), 'bootstrap.py')['prefixOnly'])

    def test_dynamic_runtime_mutation_and_module_getattr_stop_static_import_resolution(self):
        for body in ['import sys\nsys.path.insert(0,"elsewhere")\nafter=1\n',
                     'import sys\nsys.modules["foreign"]=None\nafter=1\n',
                     'from importlib import import_module\nimport_module("foreign")\nafter=1\n']:
            row = scenario(analyze({'bootstrap.py': body}), 'bootstrap.py')
            self.assertTrue(row['prefixOnly'])
            self.assertIn('INITIALIZATION_DYNAMIC_IMPORT_OR_RUNTIME_MUTATION_UNRESOLVED', row['reasonCodes'])
            self.assertFalse(any(event.get('name') == 'after' for event in row['events']))
        row = scenario(analyze({'pkg/__init__.py': 'def __getattr__(name):\n    return 1\n',
                                'pkg/child.py': 'value=1\n', 'bootstrap.py': 'from pkg import child\n'}), 'bootstrap.py')
        self.assertTrue(row['prefixOnly'])
        self.assertIn('INITIALIZATION_DYNAMIC_MODULE_ATTRIBUTE_UNRESOLVED', row['reasonCodes'])

    def test_module_sources_include_full_utf8_bytes_and_utf16_positions(self):
        files = {'orders.py': '# 中文😀\ndef handler():\n    return "😀"'}
        result = analyze(files)
        source = result['moduleSources'][0]
        self.assertEqual(len(files['orders.py'].encode('utf-8')), source['byteEndExclusive'])
        self.assertEqual(len('    return "😀"'.encode('utf-16-le')) // 2 + 1, source['endColumnExclusive'])

    def test_annotated_assignment_does_not_claim_annotation_evaluation_was_resolved(self):
        row = scenario(analyze({'bootstrap.py': 'selected: annotation_effect()=1\n'}), 'bootstrap.py')
        self.assertIn('INITIALIZATION_ANNOTATION_EVALUATION_MODE_AND_EFFECTS_UNRESOLVED', row['reasonCodes'])
        self.assertEqual(1, next(event['value']['value'] for event in row['events'] if event.get('name') == 'selected'))

    def test_limits_are_visible_and_do_not_execute_source(self):
        row = scenario(analyze({'bootstrap.py': 'raise RuntimeError("do not execute")\nafter=1\n'}), 'bootstrap.py')
        self.assertTrue(row['prefixOnly'])
        self.assertIn('INITIALIZATION_CONTROL_OR_EFFECT_UNRESOLVED:Raise', row['reasonCodes'])
        row = scenario(analyze({'bootstrap.py': '\n'.join('value=1' for _ in range(600))}), 'bootstrap.py')
        self.assertTrue(row['prefixOnly'])
        self.assertTrue(any('LIMIT' in reason for reason in row['reasonCodes']))


if __name__ == '__main__':
    unittest.main()
