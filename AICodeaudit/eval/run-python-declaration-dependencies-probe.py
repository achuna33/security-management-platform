import argparse
import hashlib
import importlib
import importlib.metadata
import json
from pathlib import Path
import sys
import tempfile


def sources(variant):
    header = "from fastapi import APIRouter,Depends,Security\nfrom typing import Annotated\ndef old_guard():\n    return 'old-guard'\ndef new_guard():\n    return 'new-guard'\ndef original(value: Annotated[str,Depends(old_guard)]):\n    return 'original:'+value\ndef replacement(value: Annotated[str,Security(new_guard,scopes=['read'])]):\n    return 'replacement:'+value\ndef fresh():\n    return 'fresh'\nrouter=APIRouter()\n@router.get('/value')\n"
    parameter = 'subject: Annotated[str,Depends(original)]'
    if variant == 'future':
        header = 'from __future__ import annotations\n' + header
    if variant == 'unknown-metadata':
        parameter = 'subject: Annotated[str,unknown(),Depends(original)]'
    if variant == 'conflict':
        parameter += '=Depends(original)'
    program = 'from fastapi import FastAPI\nfrom orders import router,original,replacement,new_guard,fresh\nfirst=FastAPI()\nfirst.include_router(router)\n'
    if variant == 'two-applications':
        program += 'second=FastAPI()\nsecond.include_router(router)\n'
    if variant == 'redefined-key':
        program += "def original():\n    return 'later'\n"
    program += 'first.dependency_overrides[original]=replacement\n'
    if variant == 'replacement-key':
        program += 'first.dependency_overrides[replacement]=fresh\n'
    if variant == 'child-override':
        program += 'first.dependency_overrides[new_guard]=fresh\n'
    return {'orders.py': header + 'def handler(' + parameter + "):\n    return {'subject':subject}\n", 'bootstrap.py': program}


def main():
    parser = argparse.ArgumentParser(description='Execute only byte-matched built-in Annotated samples; not arbitrary uploaded archives.')
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    from fastapi.testclient import TestClient
    framework = {}
    for name in ('fastapi.applications', 'fastapi.routing', 'fastapi.dependencies.utils'):
        path = Path(importlib.import_module(name).__file__)
        framework[name] = dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    cases = []
    requests = 0
    variants = ('replacement', 'replacement-key', 'child-override', 'redefined-key', 'two-applications', 'future', 'unknown-metadata', 'conflict')
    for variant in variants:
        evidence = arguments.evidence / variant
        files = sources(variant)
        for filename, content in files.items():
            assert (evidence / filename).read_bytes() == content.encode('utf-8'), (variant, filename)
        initialization = json.loads((evidence / 'initialization.json').read_text())
        declarations = json.loads((evidence / 'declarations.json').read_text())
        projected = json.loads((evidence / 'request.json').read_text())
        assert projected['version'] == 'python-observed-request-dependencies/2' and projected['status'] == 'PARTIAL'
        assert 'DEFERRED_RESOLUTION_UNRESOLVED' in projected['annotationEvaluationHypothesis']
        root = next(row for row in projected['scenarios'] if row['rootFile'] == 'bootstrap.py')
        events = next(row for row in initialization['scenarios'] if row['rootFile'] == 'bootstrap.py')['events']
        selected = [events[edge['selectedDefinitionSequence']]['name'] if edge['selectedDefinitionSequence'] is not None else None for edge in root['applicationGraphs'][0]['dependencies']]
        expected_selected = [None] if variant in ('future', 'unknown-metadata', 'conflict') else ['original', 'old_guard'] if variant == 'redefined-key' else ['replacement', 'fresh' if variant == 'child-override' else 'new_guard']
        assert selected == expected_selected, (variant, selected)
        case = dict(case=variant, sourceSha256={name: hashlib.sha256(content.encode('utf-8')).hexdigest() for name, content in files.items()},
                    initializationSha256=hashlib.sha256((evidence / 'initialization.json').read_bytes()).hexdigest(),
                    declarationsSha256=hashlib.sha256((evidence / 'declarations.json').read_bytes()).hexdigest(),
                    projectedSha256=hashlib.sha256((evidence / 'request.json').read_bytes()).hexdigest(), selectedDefinitionNames=selected, responses=[])
        with tempfile.TemporaryDirectory() as directory:
            for name, content in files.items():
                (Path(directory) / name).write_text(content, encoding='utf-8')
            sys.path.insert(0, directory)
            try:
                importlib.invalidate_caches()
                try:
                    module = importlib.import_module('bootstrap')
                except Exception as failure:
                    expected = {'unknown-metadata': 'NameError', 'conflict': 'AssertionError'}.get(variant)
                    assert type(failure).__name__ == expected, (variant, repr(failure))
                    case['initializationFailure'] = type(failure).__name__
                else:
                    assert variant not in ('unknown-metadata', 'conflict')
                    for application in ('first', 'second') if variant == 'two-applications' else ('first',):
                        response = TestClient(getattr(module, application)).get('/value')
                        expected = 'original:old-guard' if application == 'second' or variant == 'redefined-key' else 'replacement:fresh' if variant == 'child-override' else 'replacement:new-guard'
                        assert response.status_code == 200 and response.json() == {'subject': expected}, (variant, response.text)
                        case['responses'].append(dict(application=application, status=response.status_code, body=response.json()))
                        requests += 1
            finally:
                sys.path.remove(directory)
                for name in ('bootstrap', 'orders'):
                    sys.modules.pop(name, None)
        cases.append(case)
    result = dict(kind='CONTROLLED_FASTAPI_ANNOTATED_DECLARATION_BINDING', runnerSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  python=sys.version, versions={name: importlib.metadata.version(name) for name in ('fastapi', 'starlette', 'httpx')}, frameworkSources=framework,
                  cases=cases, requests=requests,
                  boundary='Fixed byte-matched samples; eager hypothesis is not deployment/runtime annotation identity, independent business truth, live model recall or production acceptance.')
    with arguments.output.open('x') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(cases=len(cases), requests=requests, expectedInitializationFailures=sum('initializationFailure' in case for case in cases))))


if __name__ == '__main__':
    main()
