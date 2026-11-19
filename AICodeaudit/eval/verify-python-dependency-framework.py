import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace


def verify(output):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, event
    from sqlalchemy.pool import StaticPool

    generator_path = Path(__file__).with_name('generate-python-dependency-fixtures.py')
    specification = importlib.util.spec_from_file_location('python_dependency_fixtures', generator_path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    results = []
    variants = ['annotated-security', 'default-security', 'keyword-provider', 'typing-extensions', 'alias-imports', 'noncached',
                'coordinates', 'async-provider', 'annotated-depends', 'scope-ignored', 'object-unscoped', 'object-or',
                'provider-substitution', 'constant-return', 'provider-try', 'provider-decorated', 'swallowed-token-rejection']
    for variant in variants:
        text = generator.sources()[variant]
        namespace = {'__name__': 'controlled_python_dependency_fixture'}
        exec(compile(text, str(generator_path) + ':' + variant, 'exec'), namespace)
        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        namespace['engine'].dispose()
        namespace['engine'] = engine
        table = namespace['orders']
        table.metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(table.insert(), [
                {'id': 'owned', 'owner_id': 'user-a', 'tenant_id': 'tenant-a'},
                {'id': 'foreign', 'owner_id': 'user-b', 'tenant_id': 'tenant-b'},
            ])
        statements = []

        def record(connection, cursor, statement, parameters, context, executemany):
            statements.append({'sql': statement, 'parameters': list(parameters)})

        event.listen(engine, 'before_cursor_execute', record)
        application = namespace['app']
        checks = []

        def request(client, target, token, expected_status, expected_record):
            before = len(statements)
            headers = {} if token is None else {'Authorization': token}
            response = client.get('/orders/' + target, headers=headers)
            assert response.status_code == expected_status, (variant, token, target, response.status_code, response.text)
            if expected_status == 200:
                actual = response.json()['id'] if response.json() is not None else None
                assert actual == expected_record, (variant, token, target, actual, expected_record)
                assert len(statements) - before == 1, (variant, statements)
            else:
                assert len(statements) == before, (variant, 'SQL after dependency rejection')
            checks.append({'requestTarget': target, 'credentialCase': token, 'status': response.status_code,
                           'returnedId': expected_record, 'sqlStatements': len(statements) - before})

        try:
            with TestClient(application) as client:
                substitution = variant == 'provider-substitution'
                constant = variant == 'constant-return'
                unscoped = variant in {'object-unscoped', 'object-or'}
                request(client, 'owned', 'Bearer alpha', 200, None if substitution else 'owned')
                request(client, 'foreign', 'Bearer alpha', 200, 'owned' if variant == 'object-or' else 'foreign' if substitution or unscoped else None)
                request(client, 'foreign', 'Bearer beta', 200, None if constant else 'foreign')
                request(client, 'owned', 'Bearer readless', 200 if variant in {'scope-ignored', 'annotated-depends'} else 403,
                        'owned' if variant in {'scope-ignored', 'annotated-depends'} else None)
                for token in [None, 'Bearer invalid']:
                    swallowed = variant == 'swallowed-token-rejection'
                    request(client, 'owned', token, 200 if swallowed else 401, 'owned' if swallowed else None)
                application.dependency_overrides[namespace['get_subject']] = lambda: SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=[])
                request(client, 'foreign', 'Bearer invalid', 200, 'foreign')
                checks.append({'overrideReplacesProviderAndNestedCredentialChecks': True})
                application.dependency_overrides.clear()
            assert all(statement['sql'].lstrip().upper().startswith('SELECT') for statement in statements)
        finally:
            event.remove(engine, 'before_cursor_execute', record)
            engine.dispose()
        results.append({'variant': variant, 'sourceSha256': hashlib.sha256(text.encode()).hexdigest(), 'checks': checks, 'actualSql': statements})
    report = {'kind': 'CONTROLLED_DEPENDENCY_FAILURE_AND_OBJECT_EFFECT_NOT_AGENT_ORACLE',
              'versions': {name: importlib.metadata.version(name) for name in ('SQLAlchemy', 'fastapi', 'httpx', 'starlette')},
              'policy': 'Synthetic controlled fixture: token maps to a subject, subject must hold declared orders:read and read only owned objects. Negative variants deliberately alter wiring; none is production authentication proof.',
              'results': results,
              'limits': ['Only repository-controlled generators execute; arbitrary audited code never runs.',
                         'Scope labels alone are not enforcement; provider return/raise candidates do not prove all-path semantics.',
                         'No live model, independent human labels, production identity policy, writes, concurrency or deployment verification.']}
    with output.open('x', encoding='utf-8') as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    print(json.dumps({'variants': len(results), 'versions': report['versions'], 'output': str(output)}))


def main():
    parser = argparse.ArgumentParser(description='Run controlled dependency and object-query effects, not an Agent recall oracle.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.exit(2, 'Output exists; preserve prior evidence.\n')
    verify(arguments.output)


if __name__ == '__main__':
    main()
