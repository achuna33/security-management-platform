import argparse
import hashlib
import importlib
import importlib.metadata
import json
from pathlib import Path
import sys
import tempfile


def sources():
    header = 'first=FastAPI()\nfirst.include_router(router)\n'
    programs = {
        'original': header,
        'replacement': header + 'first.dependency_overrides[original]=replacement\n',
        'before-include': 'first=FastAPI()\nfirst.dependency_overrides[original]=replacement\nfirst.include_router(router)\n',
        'replacement-key': header + 'first.dependency_overrides[original]=replacement\nfirst.dependency_overrides[replacement]=fresh\n',
        'child-override': header + 'first.dependency_overrides[original]=replacement\nfirst.dependency_overrides[new_guard]=fresh\n',
        'captured-alias': header + 'captured=original\noriginal=fresh\nfirst.dependency_overrides[captured]=replacement\n',
        'redefined-key': header + "def original():\n    return 'later'\nfirst.dependency_overrides[original]=replacement\n",
        'two-applications': header + 'second=FastAPI()\nsecond.include_router(router)\nfirst.dependency_overrides[original]=replacement\n',
        'unknown-update': header + 'first.dependency_overrides[original]=replacement\nfirst.dependency_overrides.update({original:fresh})\n',
        'prefix': header + 'first.dependency_overrides[original]=replacement\nif dynamic:\n    first.dependency_overrides.clear()\n',
        'decorated-replacement': header + "def wrapper(target):\n    return target\n@wrapper\ndef decorated():\n    return 'decorated'\nfirst.dependency_overrides[original]=decorated\n",
    }
    orders = "from fastapi import APIRouter,Depends\nfrom typing import Annotated\ndef old_guard():\n    return 'old-guard'\ndef new_guard():\n    return 'new-guard'\ndef original(value=Depends(old_guard)):\n    return 'original:'+value\ndef replacement(value=Depends(new_guard)):\n    return 'replacement:'+value\ndef fresh():\n    return 'fresh'\nrouter=APIRouter()\n@router.get('/value')\ndef handler(subject=Depends(original)):\n    return {'subject':subject}\n"
    return {name: {'orders.py': orders, 'bootstrap.py': 'from fastapi import FastAPI\nfrom orders import router,original,replacement,new_guard,fresh\n' + program} for name, program in programs.items()}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description='Executes only fixed built-in controlled sources after byte matching Java evidence, never audit archives.')
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    from fastapi.testclient import TestClient
    results = []
    expected = {'original': 'original:old-guard', 'replacement': 'replacement:new-guard', 'before-include': 'replacement:new-guard',
                'replacement-key': 'replacement:new-guard', 'child-override': 'replacement:fresh', 'captured-alias': 'replacement:new-guard',
                'redefined-key': 'original:old-guard', 'two-applications': 'replacement:new-guard', 'unknown-update': 'fresh', 'decorated-replacement': 'decorated'}
    for name, files in sources().items():
        evidence = arguments.evidence / name
        for filename, text in files.items():
            assert (evidence / filename).read_bytes() == text.encode('utf-8'), (name, filename)
        initialization = json.loads((evidence / 'initialization.json').read_text())
        projected = json.loads((evidence / 'request.json').read_text())
        assert projected['version'] == 'python-observed-request-dependencies/1' and projected['status'] == 'PARTIAL'
        scenario = next(row for row in projected['scenarios'] if row['rootFile'] == 'bootstrap.py')
        edges = scenario['applicationGraphs'][0]['dependencies']
        events = next(row for row in initialization['scenarios'] if row['rootFile'] == 'bootstrap.py')['events']
        selected = [events[row['selectedDefinitionSequence']]['name'] if row['selectedDefinitionSequence'] is not None else None for row in edges]
        if name in ('replacement', 'before-include', 'replacement-key', 'captured-alias', 'two-applications'):
            assert selected == ['replacement', 'new_guard'], (name, selected)
        elif name == 'child-override':
            assert selected == ['replacement', 'fresh']
        elif name in ('original', 'redefined-key'):
            assert selected == ['original', 'old_guard']
        else:
            assert selected == [None], (name, selected)
        record = dict(case=name, sourceSha256={filename: digest(evidence / filename) for filename in files},
                      projectedSha256=digest(evidence / 'request.json'), selectedDefinitionNames=selected, responses=[])
        with tempfile.TemporaryDirectory(prefix='controlled-request-dependencies-') as temporary:
            directory = Path(temporary)
            for filename, text in files.items():
                (directory / filename).write_text(text, encoding='utf-8')
            sys.path.insert(0, temporary)
            for module in ('bootstrap', 'orders'):
                sys.modules.pop(module, None)
            importlib.invalidate_caches()
            try:
                if name == 'prefix':
                    try:
                        importlib.import_module('bootstrap')
                    except NameError:
                        record['initializationFailure'] = 'NameError'
                    else:
                        raise AssertionError('prefix unexpectedly imported')
                else:
                    bootstrap = importlib.import_module('bootstrap')
                    for application, value in [('first', expected[name])] + ([('second', 'original:old-guard')] if name == 'two-applications' else []):
                        with TestClient(getattr(bootstrap, application)) as client:
                            response = client.get('/value')
                        assert response.status_code == 200 and response.json() == {'subject': value}, (name, response.text)
                        record['responses'].append(dict(application=application, status=response.status_code, body=response.json()))
            finally:
                sys.path.remove(temporary)
                for module in ('bootstrap', 'orders'):
                    sys.modules.pop(module, None)
        results.append(record)
    report = dict(kind='CONTROLLED_FASTAPI_REQUEST_DEPENDENCY_SELECTION', runnerSha256=digest(__file__), python=sys.version,
                  versions={name: importlib.metadata.version(name) for name in ('fastapi', 'starlette', 'httpx')},
                  frameworkSources={name: dict(path=importlib.import_module(name).__file__, sha256=digest(importlib.import_module(name).__file__))
                                    for name in ('fastapi.applications', 'fastapi.routing', 'fastapi.dependencies.utils')},
                  cases=results, requests=sum(len(row['responses']) for row in results),
                  boundary='Fixed controlled sources and conditional graph pairing only, not uploaded archives, independent policy/vulnerability truth, live LLM recall or production acceptance.')
    with arguments.output.open('x', encoding='utf-8') as output:
        json.dump(report, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(cases=len(results), requests=report['requests'], initializationFailures=sum('initializationFailure' in row for row in results))))


if __name__ == '__main__':
    main()
