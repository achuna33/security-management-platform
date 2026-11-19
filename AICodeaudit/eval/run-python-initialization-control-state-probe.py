import argparse
import hashlib
import importlib
import importlib.metadata
import json
from pathlib import Path
import sys
import tempfile

from fastapi.testclient import TestClient


ORDERS = "from fastapi import APIRouter,Depends\ndef original():\n    return 'original'\ndef replacement():\n    return 'replacement'\nrouter=APIRouter()\n@router.get('/value')\ndef handler(subject=Depends(original)):\n    return {'subject':subject}\n"
PREFIX = 'from fastapi import FastAPI\nfrom orders import router,original,replacement\n'
PROGRAMS = {
    'two-applications': 'first=FastAPI()\nsecond=FastAPI()\nfirst.include_router(router)\nsecond.include_router(router)\nfirst.dependency_overrides[original]=replacement\n',
    'write-before-include': 'first=FastAPI()\nfirst.dependency_overrides[original]=replacement\nfirst.include_router(router)\n',
    'write-after-include': 'first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\n',
    'last-write': 'first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=original\nfirst.dependency_overrides[original]=replacement\n',
    'clear': 'first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\nfirst.dependency_overrides.clear()\n',
    'pop': 'first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=replacement\nfirst.dependency_overrides.pop(original)\n',
    'unknown-update': 'first=FastAPI()\nfirst.include_router(router)\nfirst.dependency_overrides[original]=original\nfirst.dependency_overrides.update({original:replacement})\n',
    'factory-two-calls': 'def factory():\n    application=FastAPI()\n    application.include_router(router)\n    return application\nfirst=factory()\nsecond=factory()\nfirst.dependency_overrides[original]=replacement\n',
    'parameter-and-dictionary-alias': 'first=FastAPI()\nfirst.include_router(router)\ndef configure(target):\n    controls=target.dependency_overrides\n    controls[original]=replacement\nconfigure(first)\n',
}


def paired_case(name, evidence):
    directory = evidence / name
    expected = {'orders.py': ORDERS, 'bootstrap.py': PREFIX + PROGRAMS[name]}
    for filename, source in expected.items():
        if (directory / 'project' / filename).read_bytes() != source.encode('utf-8'):
            raise ValueError('Controlled source mismatch; refusing to execute: ' + name + '/' + filename)
    projected = json.loads((directory / 'control-state.json').read_text())
    assert projected['version'] == 'python-initialization-control-state/1' and projected['status'] == 'PARTIAL'
    scenario = next(row for row in projected['scenarios'] if row['rootFile'] == 'bootstrap.py')
    candidates = [row for row in scenario['candidateInstances'] if row['constructor'] == 'FastAPI']
    calls = scenario['includeCalls']
    for module in ('orders', 'bootstrap'):
        sys.modules.pop(module, None)
    with tempfile.TemporaryDirectory(prefix='controlled-initialization-state-') as temporary:
        for filename, source in expected.items():
            (Path(temporary) / filename).write_text(source, encoding='utf-8')
        sys.path.insert(0, temporary)
        try:
            importlib.invalidate_caches()
            bootstrap = importlib.import_module('bootstrap')
            orders = importlib.import_module('orders')
            applications = [('first', bootstrap.first)]
            if hasattr(bootstrap, 'second'):
                assert bootstrap.first is not bootstrap.second
                applications.append(('second', bootstrap.second))
            assert len(applications) == len(candidates)
            responses = []
            for index, (label, application) in enumerate(applications):
                observed = candidates[index]['stateAtObservedPrefixEnd']
                actual = application.dependency_overrides.get(orders.original)
                actual_name = None if actual is None else actual.__name__
                if name == 'unknown-update':
                    assert observed['unknownMutationSequences'] and not observed['lastObservedWrites']
                else:
                    writes = observed['lastObservedWrites']
                    expected_name = writes[0]['value']['name'] if writes else None
                    assert actual_name == expected_name, (name, label, actual_name, expected_name)
                with TestClient(application) as client:
                    response = client.get('/value')
                expected_subject = 'original' if actual is None else actual_name
                assert response.status_code == 200 and response.json() == {'subject': expected_subject}
                responses.append(dict(application=label, actualOverride=actual_name,
                                      status=response.status_code, body=response.json(),
                                      candidateId=candidates[index]['candidateId'],
                                      unknownState=bool(observed['unknownMutationSequences'])))
        finally:
            sys.path.remove(temporary)
            for module in ('orders', 'bootstrap'):
                sys.modules.pop(module, None)
    return dict(case=name, sourceSha256={filename: hashlib.sha256(source.encode('utf-8')).hexdigest() for filename, source in expected.items()},
                projectedStateSha256=hashlib.sha256((directory / 'control-state.json').read_bytes()).hexdigest(),
                includeParentObservedWriteCounts=[len(row['parentStateAtCall']['lastObservedWrites']) for row in calls],
                responses=responses)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--evidence-dir', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    results = [paired_case(name, arguments.evidence_dir) for name in PROGRAMS]
    by_name = {row['case']: row for row in results}
    assert by_name['write-before-include']['includeParentObservedWriteCounts'] == [1]
    assert by_name['write-after-include']['includeParentObservedWriteCounts'] == [0]
    assert by_name['write-before-include']['responses'][0]['body'] == by_name['write-after-include']['responses'][0]['body'] == {'subject': 'replacement'}
    result = dict(kind='CONTROLLED_FASTAPI_INITIALIZATION_STATE_BEHAVIOR',
                  python=sys.version, versions={name: importlib.metadata.version(name) for name in ('fastapi', 'starlette', 'httpx')},
                  runnerSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  frameworkSources={name: dict(path=importlib.import_module(name).__file__,
                                              sha256=hashlib.sha256(Path(importlib.import_module(name).__file__).read_bytes()).hexdigest())
                                    for name in ('fastapi.applications', 'fastapi.routing', 'fastapi.dependencies.utils')},
                  cases=results, requests=sum(len(row['responses']) for row in results),
                  includeSnapshotsDifferButRuntimeProviderEqual=True,
                  boundary='Executes only exact built-in controlled sources, never arbitrary audit archives; no SQL, live model, policy authority or independent vulnerability recall proof.')
    with arguments.output.open('x', encoding='utf-8') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(cases=len(results), requests=result['requests'], includeSnapshotsDifferButRuntimeProviderEqual=True)))


if __name__ == '__main__':
    main()
