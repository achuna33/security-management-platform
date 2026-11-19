import argparse
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.pool import StaticPool


SPECIFICATION = importlib.util.spec_from_file_location('controlled_override_generator', Path(__file__).with_name('generate-python-override-fixtures.py'))
GENERATOR = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(GENERATOR)


def run(variant, files, import_bootstrap=True):
    for name in list(sys.modules):
        if name in {'orders', 'identity', 'alternate', 'tokens', 'bootstrap'}:
            del sys.modules[name]
    with tempfile.TemporaryDirectory(prefix='controlled-python-override-runtime-') as directory:
        for filename, content in files.items():
            path = Path(directory) / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
        sys.path.insert(0, directory)
        previous_profile = threading.getprofile()
        try:
            importlib.invalidate_caches()
            module = importlib.import_module('orders')
            if variant == 'bootstrap-module' and import_bootstrap:
                importlib.import_module('bootstrap')
            engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
            module.engine.dispose()
            module.engine = engine
            module.orders.metadata.create_all(engine)
            with engine.begin() as connection:
                connection.execute(module.orders.insert(), [dict(id='order-a', tenant_id='tenant-a', owner_id='user-a'), dict(id='order-b', tenant_id='tenant-b', owner_id='user-b')])
            statements = []
            function_calls = []

            @event.listens_for(engine, 'before_cursor_execute')
            def capture(connection, cursor, statement, parameters, context, executemany):
                statements.append(dict(statement=statement, parameters=list(parameters)))

            def profile(frame, event_name, argument):
                if event_name == 'call' and frame.f_code.co_filename.startswith(directory + '/'):
                    function_calls.append(dict(file=str(Path(frame.f_code.co_filename).relative_to(directory)), name=frame.f_code.co_name, firstLine=frame.f_code.co_firstlineno))

            threading.setprofile(profile)
            original = variant in {'no-override', 'last-write', 'clear-after-set', 'delete-after-set', 'reset-empty', 'other-application', 'conditional-false', 'deferred-not-called'} or variant == 'bootstrap-module' and not import_bootstrap
            checked = variant == 'checked-replacement'
            requests = []
            with TestClient(module.app, raise_server_exceptions=False) as client:
                for credential, order in [('alpha', 'order-a'), ('alpha', 'order-b'), ('beta', 'order-b'), ('beta', 'order-a'), ('invalid', 'order-b'), ('readless', 'order-b')]:
                    statements.clear()
                    function_calls.clear()
                    response = client.get('/orders/' + order, headers={'authorization': 'Bearer ' + credential})
                    expected_status = 401 if credential == 'invalid' and (original or checked) else 403 if credential == 'readless' and original else 200
                    assert response.status_code == expected_status, (variant, credential, response.text)
                    payload = response.json()
                    called = [call['name'] for call in function_calls]
                    if original:
                        assert 'get_token' in called and 'replacement' not in called and 'checked_replacement' not in called, (variant, credential, called)
                        assert ('get_subject' in called) == (credential != 'invalid'), (variant, credential, called)
                    elif checked:
                        assert 'get_token' in called and 'get_subject' not in called and 'replacement' not in called, (variant, credential, called)
                        assert ('checked_replacement' in called) == (credential != 'invalid'), (variant, credential, called)
                    else:
                        assert 'replacement' in called and 'get_token' not in called and 'get_subject' not in called, (variant, credential, called)
                    if expected_status == 200:
                        subject = 'user-a' if original and credential == 'alpha' else 'user-b'
                        assert len(statements) == 1 and statements[0]['parameters'] == [order, subject], (variant, credential, statements)
                        expected_owner = 'user-a' if order == 'order-a' else 'user-b'
                        assert (payload is not None) == (subject == expected_owner), (variant, credential, payload)
                    else:
                        assert not statements, (variant, credential, statements)
                    requests.append(dict(credential=credential, orderId=order, status=response.status_code, payload=payload,
                                         statements=list(statements), actualSourceFunctionCalls=list(function_calls)))
            engine.dispose()
            return dict(variant=variant, runtimeEntry='bootstrap' if variant == 'bootstrap-module' and import_bootstrap else 'orders',
                        sourceSha256={filename: hashlib.sha256(content.encode()).hexdigest() for filename, content in sorted(files.items())}, requests=requests)
        finally:
            threading.setprofile(previous_profile)
            sys.path.remove(directory)


def main():
    parser = argparse.ArgumentParser(description='Execute only trusted controlled override generator output, never an audited archive.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    samples = GENERATOR.sources()
    results = [run(variant, files) for variant, files in samples.items()]
    results.append(run('bootstrap-module', samples['bootstrap-module'], import_bootstrap=False))
    result = dict(boundary='CONTROLLED_FRAMEWORK_PROVIDER_CALLS_AND_SQL_NOT_INDEPENDENT_VULNERABILITY_LABELS_OR_DEPLOYED_CONFIGURATION_PROOF',
                  versions={name: importlib.metadata.version(name) for name in ('fastapi', 'sqlalchemy', 'httpx', 'starlette')}, results=results)
    with arguments.output.open('x', encoding='utf-8') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(scenarios=len(results), requests=sum(len(row['requests']) for row in results), sqlExecutions=sum(len(request['statements']) for row in results for request in row['requests']))))


if __name__ == '__main__':
    main()
