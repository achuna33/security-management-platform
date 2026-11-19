import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path


def verify(output, generator_name='generate-python-control-fixtures.py', expectation=None):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, event, select
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool

    path = Path(__file__).with_name(generator_name)
    specification = importlib.util.spec_from_file_location('controlled_handler_paths', path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    results = []
    for name, text in generator.sources().items():
        namespace = {'__name__': 'controlled_handler_path_fixture'}
        exec(compile(text, str(path) + ':' + name, 'exec'), namespace)
        namespace['engine'].dispose()
        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        namespace['engine'] = engine
        table = namespace['orders']
        table.metadata.create_all(engine)
        baseline = [{'id': 'owned', 'owner_id': 'user-a', 'tenant_id': 'tenant-a', 'status': 'approved', 'amount': 10},
                    {'id': 'foreign', 'owner_id': 'user-b', 'tenant_id': 'tenant-b', 'status': 'approved', 'amount': 20}]
        with engine.begin() as connection:
            connection.execute(table.insert(), baseline)
        probes = [('invalid', True), ('alpha', True), ('alpha', False), ('beta', True), ('beta', False)]
        row = dict(variant=name, sourceSha256=hashlib.sha256(text.encode()).hexdigest(), requests=[])
        for credential, matched in probes:
            session = Session(engine)
            namespace['app'].dependency_overrides[namespace['get_session']] = lambda: session
            statements = []

            def record(connection, cursor, statement, parameters, context, executemany):
                statements.append(dict(sql=statement, parameters=repr(parameters), executemany=executemany))

            event.listen(engine, 'before_cursor_execute', record)
            owner = 'user-a' if credential == 'alpha' else 'user-b'
            parameters = dict(checked_id='owned' if matched else 'foreign', next_id='foreign',
                              owner_id=owner if name == 'guarded-write-field' and matched else 'chosen-owner', flag=matched)
            with TestClient(namespace['app'], raise_server_exceptions=False) as client:
                response = client.post('/orders/owned', params=parameters, headers={'Authorization': 'Bearer ' + credential})
            event.remove(engine, 'before_cursor_execute', record)
            expected_status = 200
            expected_sql = 1
            if credential == 'invalid':
                expected_status = 401
                expected_sql = 0
            elif name in {'exit-raise', 'check-then-change', 'query-before-change', 'guarded-write-field'} and not matched:
                expected_status = 403
                expected_sql = 0
            elif name in {'exit-return', 'positive-branch', 'predicate-call', 'guard-in-else'} and not matched:
                expected_sql = 0
            elif name == 'both-exit':
                expected_sql = 0
                expected_status = 200 if matched else 403
            elif name == 'literal-dead':
                expected_sql = 0
            expected_target = 'foreign' if name == 'check-then-change' or name == 'branch-merge' and not matched else 'owned'
            if expectation is not None:
                expected_status, expected_sql, expected_target = expectation(name, credential, matched)
            assert response.status_code == expected_status and len(statements) == expected_sql, (name, credential, matched, response.status_code, response.text, statements)
            rows = [dict(value) for value in session.execute(select(table).order_by(table.c.id)).mappings()]
            target = None
            if expected_sql:
                target = expected_target
                assert next(value for value in rows if value['id'] == target)['owner_id'] == parameters['owner_id']
                untouched = 'owned' if target == 'foreign' else 'foreign'
                assert next(value for value in rows if value['id'] == untouched) == next(value for value in baseline if value['id'] == untouched)
            else:
                assert rows == sorted(baseline, key=lambda value: value['id'])
            session.rollback()
            restored = [dict(value) for value in session.execute(select(table).order_by(table.c.id)).mappings()]
            assert restored == sorted(baseline, key=lambda value: value['id'])
            try:
                response_value = response.json()
            except ValueError:
                response_value = {'nonJsonBody': response.text}
            row['requests'].append(dict(credential=credential, conditionInputsMatched=matched, parameters=parameters,
                                        status=response.status_code, response=response_value, statements=statements,
                                        affectedObjectId=target, rowsInSession=rows, rowsAfterRollback=restored))
            session.close()
        engine.dispose()
        results.append(row)
    report = dict(kind='CONTROLLED_HANDLER_PATH_AND_CHECK_USE_EFFECTS_NOT_POLICY_TRUTH_OR_AGENT_RECALL',
                  versions={name: importlib.metadata.version(name) for name in ['fastapi', 'sqlalchemy', 'httpx', 'starlette']},
                  variants=len(results), requests=sum(len(row['requests']) for row in results), results=results)
    with output.open('x') as destination:
        json.dump(report, destination, ensure_ascii=False, indent=2)
        destination.write('\n')
    print(json.dumps(dict(variants=report['variants'], requests=report['requests'], versions=report['versions'])))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Execute only repository-controlled handler-flow fixtures; never execute audited archives.')
    parser.add_argument('--output', type=Path, required=True)
    verify(parser.parse_args().output)
