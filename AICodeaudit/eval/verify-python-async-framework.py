import argparse
import asyncio
import gc
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import warnings


async def verify(output):
    import httpx
    from sqlalchemy import event, select
    from sqlalchemy.ext.asyncio import AsyncSession

    path = Path(__file__).with_name('generate-python-async-fixtures.py')
    specification = importlib.util.spec_from_file_location('controlled_async_paths', path)
    generator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(generator)
    results = []
    for name, text in generator.sources().items():
        namespace = {'__name__': 'controlled_async_fixture'}
        exec(compile(text, str(path) + ':' + name, 'exec'), namespace)
        engine = namespace['engine']
        table = namespace['orders']
        baseline = [{'id': 'owned', 'owner_id': 'user-a', 'tenant_id': 'tenant-a', 'status': 'approved', 'amount': 10},
                    {'id': 'foreign', 'owner_id': 'user-b', 'tenant_id': 'tenant-b', 'status': 'approved', 'amount': 20}]
        async with engine.begin() as connection:
            await connection.run_sync(table.metadata.create_all)
            await connection.execute(table.insert(), baseline)
        row = dict(variant=name, sourceSha256=hashlib.sha256(text.encode()).hexdigest(), requests=[])
        for credential, matched in [('invalid', True), ('alpha', True), ('alpha', False), ('beta', True), ('beta', False)]:
            session = AsyncSession(engine)

            async def get_session():
                return session

            namespace['app'].dependency_overrides[namespace['get_session']] = get_session
            statements = []

            def record(connection, cursor, statement, parameters, context, executemany):
                statements.append(dict(sql=statement, parameters=repr(parameters), executemany=executemany))

            event.listen(engine.sync_engine, 'before_cursor_execute', record)
            parameters = dict(checked_id='owned' if matched else 'foreign', next_id='foreign', owner_id='chosen-owner', flag=matched)
            with warnings.catch_warnings(record=True) as observed_warnings:
                warnings.simplefilter('always', RuntimeWarning)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=namespace['app'], raise_app_exceptions=False), base_url='http://controlled.test') as client:
                    response = await client.post('/orders/owned', params=parameters, headers={'Authorization': 'Bearer ' + credential})
                gc.collect()
            event.remove(engine.sync_engine, 'before_cursor_execute', record)
            expected_status, expected_sql = 200, 1
            if credential == 'invalid':
                expected_status, expected_sql = 401, 0
            elif name in {'await-guard', 'await-check-change', 'await-query-before-change'} and not matched:
                expected_status, expected_sql = 403, 0
            elif name == 'unawaited-call' or name == 'await-boolean-guard' and not matched:
                expected_sql = 0
            elif name == 'await-finally-raise':
                expected_status = 418
            assert response.status_code == expected_status and len(statements) == expected_sql, (name, credential, matched, response.status_code, response.text, statements)
            rows = [dict(value) for value in (await session.execute(select(table).order_by(table.c.id))).mappings()]
            target = None
            if expected_sql:
                target = 'foreign' if name == 'await-check-change' else 'owned'
                assert next(value for value in rows if value['id'] == target)['owner_id'] == parameters['owner_id']
                untouched = 'owned' if target == 'foreign' else 'foreign'
                assert next(value for value in rows if value['id'] == untouched) == next(value for value in baseline if value['id'] == untouched)
            else:
                assert rows == sorted(baseline, key=lambda value: value['id'])
            await session.rollback()
            restored = [dict(value) for value in (await session.execute(select(table).order_by(table.c.id))).mappings()]
            assert restored == sorted(baseline, key=lambda value: value['id'])
            row['requests'].append(dict(credential=credential, conditionInputsMatched=matched, parameters=parameters, status=response.status_code,
                                        response=response.json(), statements=statements, affectedObjectId=target,
                                        runtimeWarnings=[str(value.message) for value in observed_warnings], rowsInSession=rows, rowsAfterRollback=restored))
            await session.close()
        await engine.dispose()
        results.append(row)
    report = dict(kind='CONTROLLED_REAL_ASYNCSESSION_HTTP_SQL_EFFECTS_NOT_IDENTITY_POLICY_OR_AGENT_TRUTH',
                  versions={name: importlib.metadata.version(name) for name in ['fastapi', 'sqlalchemy', 'httpx', 'starlette', 'aiosqlite']},
                  variants=len(results), requests=sum(len(row['requests']) for row in results), results=results)
    with output.open('x') as destination:
        json.dump(report, destination, ensure_ascii=False, indent=2)
        destination.write('\n')
    print(json.dumps(dict(variants=report['variants'], requests=report['requests'], versions=report['versions'])))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Execute only repository-controlled async fixtures, never audited archives.')
    parser.add_argument('--output', type=Path, required=True)
    asyncio.run(verify(parser.parse_args().output))
