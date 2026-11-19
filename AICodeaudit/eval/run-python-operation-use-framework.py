import argparse
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description='Execute only built-in byte-matched operation use samples with explicit controlled SQLite configuration.')
    parser.add_argument('--fixtures', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    generator_path = Path(__file__).with_name('generate-python-operation-use-fixtures.py')
    specification = importlib.util.spec_from_file_location('controlled_operation_use_sources', generator_path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool
    framework = {}
    for name in ('fastapi.dependencies.utils', 'fastapi.routing', 'sqlalchemy.sql.selectable', 'sqlalchemy.orm.session'):
        path = Path(importlib.import_module(name).__file__)
        framework[name] = dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    cases = []
    requests = 0
    for variant, files in generator.sources().items():
        fixture = arguments.fixtures / variant
        for filename, content in files.items():
            assert (fixture / 'project' / filename).read_bytes() == content.encode('utf-8'), (variant, filename)
        scope_path = fixture / 'database-scope.json'
        scope = json.loads(scope_path.read_text())
        relation = scope['observations'][0]['pythonOperationDependencyUses']
        assert relation['version'] == 'python-operation-dependency-use-relations/1' and relation['status'] == 'PARTIAL'
        operands = [row for row in relation['operandUses'] if row.get('role') == 'SELECTOR' and row.get('parameterPath') == ['id']]
        observed = {row['parameterName'] for row in operands}
        expected = {'user', 'other'} if variant == 'operation-use-branch' else {'other'} if variant == 'operation-use-reassigned' else {'user'}
        assert observed == expected, (variant, observed)
        case = dict(case=variant, sourceSha256={name: hashlib.sha256(content.encode()).hexdigest() for name, content in files.items()},
                    frozenScopeSha256=hashlib.sha256(scope_path.read_bytes()).hexdigest(), observedOperandParameters=sorted(observed), responses=[])
        with tempfile.TemporaryDirectory() as directory:
            for filename, content in files.items():
                (Path(directory) / filename).write_text(content, encoding='utf-8')
            sys.path.insert(0, directory)
            engine = None
            try:
                importlib.invalidate_caches()
                bootstrap = importlib.import_module('bootstrap')
                orders_module = importlib.import_module('orders')
                orders_module.engine.dispose()
                engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
                orders_module.engine = engine
                orders_module.orders.metadata.create_all(engine)
                with engine.begin() as connection:
                    connection.execute(orders_module.orders.insert(), [dict(id='owned-b', tenant_id='tenant-b', owner_id='user-b'), dict(id='owned-c', tenant_id='tenant-c', owner_id='user-c')])
                routes = [route for route in bootstrap.app.routes if getattr(route, 'endpoint', None) is orders_module.read]
                assert len(routes) == 1 and '{order_id}' in routes[0].path
                for flag in (False, True) if variant == 'operation-use-branch' else (False,):
                    owner = 'user-c' if variant == 'operation-use-reassigned' or variant == 'operation-use-branch' and flag else 'user-b'
                    with TestClient(bootstrap.app) as client:
                        for identifier in ('owned-b', 'owned-c'):
                            path = routes[0].path.replace('{order_id}', identifier)
                            response = client.get(path, params={'flag': str(flag).lower()})
                            assert response.status_code == 200, (variant, response.text)
                            body = response.json()
                            expected_owner = 'user-b' if identifier == 'owned-b' else 'user-c'
                            assert (body is not None) == (owner == expected_owner), (variant, flag, identifier, body)
                            if body is not None:
                                assert body['id'] == identifier and body['owner_id'] == owner
                            case['responses'].append(dict(flag=flag, id=identifier, status=response.status_code, body=body))
                            requests += 1
            finally:
                if engine is not None:
                    engine.dispose()
                sys.path.remove(directory)
                for name in files:
                    sys.modules.pop(Path(name).stem, None)
        cases.append(case)
    result = dict(kind='CONTROLLED_FASTAPI_SQLALCHEMY_OPERATION_TIME_PARAMETER_BEHAVIOR', runnerSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  generatorSha256=hashlib.sha256(generator_path.read_bytes()).hexdigest(), python=sys.version,
                  versions={name: importlib.metadata.version(name) for name in ('fastapi', 'starlette', 'httpx', 'sqlalchemy')},
                  frameworkSources=framework, cases=cases, requests=requests,
                  runtimeConfiguration='Controlled in-memory SQLite StaticPool and seeded rows replace each built-in sample engine after import; no code changes, production or uploaded-archive execution.',
                  boundary='Operation-time origin/SQL result pairing only; not credential trust, authorization policy, deployment identity, independent vulnerability truth or live model recall.')
    with arguments.output.open('x') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(cases=len(cases), requests=requests)))


if __name__ == '__main__':
    main()
