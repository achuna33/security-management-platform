import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path


def verify(output):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, event, select
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool

    generator_path = Path(__file__).with_name('generate-python-write-fixtures.py')
    specification = importlib.util.spec_from_file_location('controlled_write_fixtures', generator_path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    results = []
    for variant, text in generator.sources().items():
        namespace = {'__name__': 'controlled_python_write_fixture'}
        exec(compile(text, str(generator_path) + ':' + variant, 'exec'), namespace)
        namespace['engine'].dispose()
        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        namespace['engine'] = engine
        table = namespace['orders']
        table.metadata.create_all(engine)
        baseline = [{'id': 'owned', 'owner_id': 'user-a', 'tenant_id': 'tenant-a', 'status': 'approved', 'amount': 10},
                    {'id': 'foreign', 'owner_id': 'user-b', 'tenant_id': 'tenant-b', 'status': 'approved', 'amount': 20}]
        with engine.begin() as connection:
            connection.execute(table.insert(), baseline)
        variant_result = {'variant': variant, 'sourceSha256': hashlib.sha256(text.encode()).hexdigest(), 'requests': []}
        for credential in ['invalid', 'alpha', 'beta']:
            session = Session(engine)
            namespace['app'].dependency_overrides[namespace['get_session']] = lambda: session
            statements = []

            def record(connection, cursor, statement, parameters, context, executemany):
                statements.append({'sql': statement, 'parameters': repr(parameters), 'executemany': executemany})

            event.listen(engine, 'before_cursor_execute', record)
            object_id = 'created' if variant in {'insert-write', 'bulk-write'} else 'owned'
            parameters = {'owner_id': 'chosen-owner', 'tenant_id': 'chosen-tenant', 'status': 'status', 'amount': 3}
            with TestClient(namespace['app'], raise_server_exceptions=False) as client:
                response = client.post('/orders/' + object_id, params=parameters,
                                       headers={'Authorization': 'Bearer ' + credential})
            event.remove(engine, 'before_cursor_execute', record)
            expected_failure = variant in {'keyword-spread', 'mixed-write', 'no-values', 'field-limit', 'argument-limit', 'unicode-field', 'late-alias'}
            assert response.status_code == (401 if credential == 'invalid' else 500 if expected_failure else 200), (variant, credential, response.status_code, response.text)
            if credential == 'invalid':
                assert not statements, (variant, statements)
            rows = [dict(row) for row in session.execute(select(table).order_by(table.c.id)).mappings()]
            by_id = {row['id']: row for row in rows}
            if credential != 'invalid' and not expected_failure:
                if variant in {'subject-write', 'alias-write'}:
                    assert by_id['owned']['owner_id'] == ('user-a' if credential == 'alpha' else 'user-b')
                if variant in {'request-write', 'overwritten-write', 'dict-duplicate', 'dict-spread'}:
                    assert by_id['owned']['owner_id'] == 'chosen-owner'
                if variant == 'expression-write':
                    assert by_id['owned']['amount'] == 7 and by_id['foreign']['amount'] == 20
                if variant in {'status-write', 'call-limit'}:
                    assert by_id['owned']['status'] == 'status'
                if variant == 'dynamic-key':
                    assert by_id['owned']['status'] == 'chosen-owner'
                if variant == 'delete-api':
                    assert 'owned' not in by_id and 'foreign' in by_id
                if variant in {'insert-write', 'bulk-write'}:
                    assert by_id['created']['owner_id'] == 'chosen-owner'
            session.rollback()
            after_rollback = [dict(row) for row in session.execute(select(table).order_by(table.c.id)).mappings()]
            assert after_rollback == sorted(baseline, key=lambda row: row['id']), (variant, credential, after_rollback)
            variant_result['requests'].append({'credential': credential, 'status': response.status_code,
                                              'statements': statements, 'rowsInSessionBeforeRollback': rows,
                                              'rowsAfterRollback': after_rollback})
            session.close()
        results.append(variant_result)
        engine.dispose()
    report = {'kind': 'CONTROLLED_FASTAPI_SQLALCHEMY_SESSION_EFFECTS_NOT_COMMIT_POLICY_OR_AGENT_ORACLE',
              'versions': {name: importlib.metadata.version(name) for name in ['fastapi', 'sqlalchemy', 'httpx', 'starlette']},
              'variants': len(results), 'requests': sum(len(result['requests']) for result in results),
              'results': results}
    with output.open('x') as destination:
        json.dump(report, destination, ensure_ascii=False, indent=2)
        destination.write('\n')
    print(json.dumps({'variants': report['variants'], 'requests': report['requests'], 'versions': report['versions']}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Execute only repository-owned generated write fixtures, never an audited archive.')
    parser.add_argument('--output', type=Path, required=True)
    verify(parser.parse_args().output)
