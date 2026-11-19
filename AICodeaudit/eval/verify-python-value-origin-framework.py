import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace


def verify(output):
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, event
    from sqlalchemy.pool import StaticPool

    generator_path = Path(__file__).with_name('generate-python-value-origin-fixtures.py')
    specification = importlib.util.spec_from_file_location('python_value_origin_fixtures', generator_path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    results = []
    for variant in ('direct', 'alias', 'chain', 'local-query', 'commented-group', 'continuation', 'coordinates', 'object-before', 'object-after', 'or-predicate'):
        source = generator.sources()[variant]
        namespace = {'__name__': 'controlled_python_value_origin_fixture'}
        exec(compile(source, str(generator_path) + ':' + variant, 'exec'), namespace)
        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        namespace['engine'].dispose()
        namespace['engine'] = engine
        table = namespace['orders']
        table.metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(table.insert(), [
                {'id': 'owned', 'owner_id': 'user-a', 'tenant_id': 'tenant-a', 'note': 'owned'},
                {'id': 'foreign', 'owner_id': 'user-b', 'tenant_id': 'tenant-b', 'note': 'foreign'},
            ])
        statements = []

        def record(connection, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        def reject_identity():
            raise HTTPException(status_code=401, detail='Controlled dependency failure')

        event.listen(engine, 'before_cursor_execute', record)
        checks = []
        application = namespace['app']
        try:
            with TestClient(application) as client:
                owned = client.get('/owned')
                assert owned.status_code == 200 and owned.json()['id'] == 'owned', variant
                checks.append({'ownedAllowed': True})
                if variant == 'or-predicate':
                    application.dependency_overrides[namespace['get_user']] = lambda: SimpleNamespace(id='user-c', tenant_id='tenant-c')
                foreign = client.get('/foreign')
                assert foreign.status_code == 200
                returned = foreign.json() is not None and foreign.json()['id'] == 'foreign'
                expected = variant in {'object-before', 'or-predicate'}
                assert returned == expected, variant
                checks.append({'foreignRequester': 'user-c' if variant == 'or-predicate' else 'user-a', 'foreignReturned': returned})
                application.dependency_overrides[namespace['get_user']] = lambda: SimpleNamespace(id='user-b', tenant_id='tenant-b')
                replaced = client.get('/foreign')
                assert replaced.status_code == 200 and replaced.json()['id'] == 'foreign', variant
                checks.append({'dependencyOverrideChangesEffectiveIdentity': True})
                application.dependency_overrides[namespace['get_user']] = reject_identity
                before = len(statements)
                rejected = client.get('/owned')
                assert rejected.status_code == 401 and len(statements) == before, variant
                checks.append({'failedDependencyStatus': 401, 'sqlStatementsAfterFailure': len(statements) - before})
                application.dependency_overrides.clear()
            checks.append({'actualSelectStatements': len(statements), 'sqlExecuted': all(statement.lstrip().upper().startswith('SELECT') for statement in statements)})
        finally:
            event.remove(engine, 'before_cursor_execute', record)
            engine.dispose()
        results.append({'variant': variant, 'sourceSha256': hashlib.sha256(source.encode()).hexdigest(), 'checks': checks})
    report = {'kind': 'CONTROLLED_FRAMEWORK_EXECUTION_NOT_AGENT_ORACLE',
              'versions': {name: importlib.metadata.version(name) for name in ('SQLAlchemy', 'fastapi', 'httpx', 'starlette')},
              'policy': 'Synthetic fixture: user-a may read only its own records. Registered dependencies and SQL are executed, not inferred from names.',
              'results': results,
              'limits': ['Only repository-controlled fixtures execute; never arbitrary audited input.',
                         'Overrides are deliberate test wiring, not proof of production authentication or immutable policy.',
                         'No live model, independent human semantic labels, concurrent writes or production deployment verification.']}
    with output.open('x', encoding='utf-8') as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    print(json.dumps({'variants': len(results), 'versions': report['versions'], 'output': str(output)}))


def main():
    parser = argparse.ArgumentParser(description='Execute controlled FastAPI dependency and SQLAlchemy value-origin cases; not Agent recall measurement.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.exit(2, 'Output exists; preserve prior verification evidence.\n')
    verify(arguments.output)


if __name__ == '__main__':
    main()
