import argparse
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.pool import StaticPool


SPECIFICATION = importlib.util.spec_from_file_location('controlled_entry_discovery_generator', Path(__file__).with_name('generate-python-entry-discovery-fixtures.py'))
GENERATOR = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(GENERATOR)


def run(variant, files):
    behavior = variant[len('router-only-'):] if variant.startswith('router-only-') else variant
    for name in ('orders', 'identity', 'tokens', 'alternate', 'bootstrap'):
        sys.modules.pop(name, None)
    with tempfile.TemporaryDirectory(prefix='controlled-python-assembly-') as directory:
        for filename, content in files.items():
            path = Path(directory) / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
        sys.path.insert(0, directory)
        try:
            importlib.invalidate_caches()
            orders = importlib.import_module('orders')
            bootstrap = importlib.import_module('bootstrap')
            engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
            orders.engine.dispose()
            orders.engine = engine
            orders.orders.metadata.create_all(engine)
            with engine.begin() as connection:
                connection.execute(orders.orders.insert(), [dict(id='order-a', tenant_id='tenant-a', owner_id='user-a'), dict(id='order-b', tenant_id='tenant-b', owner_id='user-b')])
            statements = []

            @event.listens_for(engine, 'before_cursor_execute')
            def capture(connection, cursor, statement, parameters, context, executemany):
                statements.append(dict(statement=statement, parameters=list(parameters)))

            applications = {'bootstrap.app': bootstrap.app}
            if hasattr(orders, 'app'):
                applications = {'orders.app': orders.app, **applications}
            if hasattr(bootstrap, 'other'):
                applications['bootstrap.other'] = bootstrap.other
            results = []
            for label, application in applications.items():
                routes = [dict(path=route.path, methods=sorted(route.methods), endpointFile=str(Path(route.endpoint.__code__.co_filename).relative_to(directory)), endpointFirstLine=route.endpoint.__code__.co_firstlineno,
                               providerReceiver=next((name for name, candidate in applications.items() if route.dependency_overrides_provider is candidate), 'OTHER_OR_UNKNOWN'))
                          for route in application.routes if isinstance(route, APIRoute)]
                if label == 'orders.app':
                    expected_paths = ['/orders/{order_id}'] + (['/local/copies/{order_id}'] if behavior == 'registration-before-include' else [])
                elif label == 'bootstrap.other':
                    expected_paths = ['/other/copies/{order_id}']
                elif behavior in {'unmounted', 'conditional-false', 'deferred-not-called', 'registration-before-include', 'registration-after-include'}:
                    expected_paths = []
                else:
                    expected_paths = ['/external/parent/nested/copies/{order_id}'] if behavior == 'nested-router' else ['/external/copies/{order_id}']
                    if behavior == 'duplicate-include':
                        expected_paths *= 2
                assert [route['path'] for route in routes] == expected_paths, (variant, label, routes, expected_paths)
                assert all(route['providerReceiver'] == label for route in routes), (variant, label, routes)
                test_path = expected_paths[0].replace('{order_id}', 'order-b') if expected_paths else '/external/copies/order-b'
                requests = []
                with TestClient(application, raise_server_exceptions=False) as client:
                    for credential in ('alpha', 'beta', 'invalid', 'readless'):
                        statements.clear()
                        response = client.get(test_path, headers={'authorization': 'Bearer ' + credential})
                        substituted = behavior == 'application-override' and label == 'bootstrap.app'
                        expected_status = 404 if not expected_paths else 200 if substituted else 401 if credential == 'invalid' else 403 if credential == 'readless' else 200
                        assert response.status_code == expected_status, (variant, label, credential, response.text)
                        if expected_status == 200:
                            subject = 'user-b' if substituted or credential == 'beta' else 'user-a'
                            assert len(statements) == 1 and statements[0]['parameters'] == ['order-b', subject], (variant, label, credential, statements)
                        else:
                            assert not statements, (variant, label, credential, statements)
                        requests.append(dict(credential=credential, path=test_path, status=response.status_code, payload=response.json(), statements=list(statements)))
                results.append(dict(application=label, routes=routes, requests=requests))
            engine.dispose()
            return dict(variant=variant, sourceSha256={filename: hashlib.sha256(content.encode()).hexdigest() for filename, content in sorted(files.items())}, applications=results)
        finally:
            sys.path.remove(directory)


def main():
    parser = argparse.ArgumentParser(description='Execute only controlled assembly generator output, never an audited archive.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    results = [run(variant, files) for variant, files in GENERATOR.sources().items()]
    result = dict(boundary='CONTROLLED_DISCOVERY_ROUTE_TABLE_PROVIDER_RECEIVER_AND_SQL_NOT_DEPLOYED_CONFIGURATION_OR_INDEPENDENT_VULNERABILITY_TRUTH',
                  versions={name: importlib.metadata.version(name) for name in ('fastapi', 'sqlalchemy', 'httpx', 'starlette')}, results=results)
    with arguments.output.open('x', encoding='utf-8') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(scenarios=len(results), applications=sum(len(row['applications']) for row in results), requests=sum(len(application['requests']) for row in results for application in row['applications']))))


if __name__ == '__main__':
    main()
