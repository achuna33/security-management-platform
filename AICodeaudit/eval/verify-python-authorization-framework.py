#!/usr/bin/env python3
import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace


def verify(output):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool

    generator_path = Path(__file__).with_name('generate-python-authorization-fixtures.py')
    specification = importlib.util.spec_from_file_location('python_authorization_fixture_generator', generator_path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    results = []
    for variant in ('base', 'object-fixed', 'or-predicate'):
        source = generator.sources()[variant]
        namespace = {'__name__': 'controlled_python_authorization_fixture'}
        exec(compile(source, str(generator_path) + ':' + variant, 'exec'), namespace)
        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        namespace['engine'].dispose()
        namespace['engine'] = engine
        table = namespace['orders']
        table.metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(table.insert(), [
                {'id': 'owned', 'tenant_id': 'tenant-a', 'owner_id': 'user-a', 'note': 'private-a'},
                {'id': 'foreign', 'tenant_id': 'tenant-b', 'owner_id': 'user-b', 'note': 'private-b'},
            ])
        application = namespace['app']
        expected_paths = {'/v1/orders/{order_id}', '/v2/orders/{order_id}'}
        actual_routes = [route for route in application.routes if getattr(route, 'path', None) in expected_paths]
        assert len(actual_routes) == 4
        assert {route.path for route in actual_routes} == expected_paths
        checks = []
        try:
            with TestClient(application) as client:
                for prefix in ('/v1', '/v2'):
                    owned = client.get(prefix + '/orders/owned')
                    assert owned.status_code == 200 and owned.json()['id'] == 'owned'
                    if variant == 'or-predicate':
                        application.dependency_overrides[namespace['get_user']] = lambda: SimpleNamespace(id='user-c', tenant_id='tenant-c')
                    foreign = client.get(prefix + '/orders/foreign')
                    assert foreign.status_code == 200
                    if variant == 'object-fixed':
                        assert foreign.json() is None
                    else:
                        assert foreign.json()['id'] == 'foreign'
                    checks.append({'mount': prefix, 'ownedAllowed': True, 'foreignRequester': 'user-c' if variant == 'or-predicate' else 'user-a',
                                   'foreignReturned': foreign.json() is not None})
                    application.dependency_overrides.clear()
                application.dependency_overrides[namespace['get_user']] = lambda: SimpleNamespace(id='user-b', tenant_id='tenant-b')
                replaced = client.get('/v1/orders/foreign')
                assert replaced.status_code == 200 and replaced.json()['id'] == 'foreign'
                checks.append({'dependencyOverrideChangesEffectiveIdentity': True})
                application.dependency_overrides.clear()
            with namespace['Session'](engine) as session:
                user = SimpleNamespace(id='user-a', tenant_id='tenant-a')
                assert namespace['write']('foreign', session=session, user=user).rowcount == 0
                assert namespace['write']('owned', session=session, user=user).rowcount == 1
                session.rollback()
            checks.append({'actualTenantRestrictedWrite': True, 'mutationRolledBack': True})
        finally:
            engine.dispose()
        results.append({'variant': variant, 'sourceSha256': hashlib.sha256(source.encode()).hexdigest(), 'checks': checks})
    report = {
        'kind': 'CONTROLLED_FRAMEWORK_EXECUTION_NOT_AGENT_ORACLE',
        'versions': {name: importlib.metadata.version(name) for name in ('SQLAlchemy', 'fastapi', 'httpx', 'starlette')},
        'policy': 'Only user-a owned records are readable to user-a; tenant-a writes cannot affect tenant-b; fixture identities are deliberately synthetic and not authentication proof.',
        'results': results,
        'limits': ['Only repository-controlled fixtures are executed.', 'No live LLM, production identity or concurrency/transaction coverage.', 'Independent human semantic adjudication and Agent recall remain unverified.'],
    }
    with output.open('x', encoding='utf-8') as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    print(json.dumps({'variants': len(results), 'versions': report['versions'], 'output': str(output)}))


def main():
    parser = argparse.ArgumentParser(description='Execute only repository-controlled Python authorization fixtures with installed frameworks; not an Agent scoring oracle.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.exit(2, 'Output already exists; preserve prior verification evidence.\n')
    verify(arguments.output)


if __name__ == '__main__':
    main()
