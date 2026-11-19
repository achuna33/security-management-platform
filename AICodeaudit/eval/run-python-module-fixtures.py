import argparse
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.pool import StaticPool


SPECIFICATION = importlib.util.spec_from_file_location('controlled_modules_generator', Path(__file__).with_name('generate-python-module-fixtures.py'))
GENERATOR = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(GENERATOR)


def run(variant, files, override=False):
    for name in list(sys.modules):
        if name in {'orders', 'identity', 'facade', 'tokens', 'app'} or name.startswith('app.'):
            del sys.modules[name]
    with tempfile.TemporaryDirectory(prefix='controlled-python-module-runtime-') as directory:
        for filename, content in files.items():
            path = Path(directory) / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
        sys.path.insert(0, directory)
        try:
            importlib.invalidate_caches()
            module = importlib.import_module('app.orders' if 'app/orders.py' in files else 'orders')
            engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
            module.engine.dispose()
            module.engine = engine
            module.orders.metadata.create_all(engine)
            with engine.begin() as connection:
                connection.execute(module.orders.insert(), [dict(id='order-a', tenant_id='tenant-a', owner_id='user-a'), dict(id='order-b', tenant_id='tenant-b', owner_id='user-b')])
            if override:
                identity = importlib.import_module('identity')

                def controlled_subject_override():
                    return SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read'])

                module.app.dependency_overrides[identity.get_subject] = controlled_subject_override
            statements = []

            @event.listens_for(engine, 'before_cursor_execute')
            def capture(connection, cursor, statement, parameters, context, executemany):
                statements.append(dict(statement=statement, parameters=list(parameters)))

            requests = []
            with TestClient(module.app, raise_server_exceptions=False) as client:
                for credential, order in [('alpha', 'order-a'), ('alpha', 'order-b'), ('beta', 'order-b'), ('beta', 'order-a'), ('invalid', 'order-b'), ('readless', 'order-b')]:
                    statements.clear()
                    response = client.get('/orders/' + order, headers={'authorization': 'Bearer ' + credential})
                    expected_status = 200 if override or credential in {'alpha', 'beta'} else 401 if credential == 'invalid' else 403
                    assert response.status_code == expected_status, (variant, credential, response.text)
                    payload = response.json()
                    if expected_status == 200:
                        expected_subject = 'user-b' if override or variant == 'provider-substitution' or credential == 'beta' else 'user-a'
                        assert len(statements) == 1 and statements[0]['parameters'] == [order, expected_subject], (variant, credential, statements)
                        expected_owner = 'user-a' if order == 'order-a' else 'user-b'
                        assert (payload is not None) == (expected_subject == expected_owner), (variant, credential, payload)
                    else:
                        assert not statements, (variant, credential, statements)
                    requests.append(dict(credential=credential, orderId=order, status=response.status_code, payload=payload, statements=list(statements)))
            engine.dispose()
            return dict(variant=variant, runtimeOverrideOutsideFrozenSource=override,
                        sourceSha256={filename: hashlib.sha256(content.encode()).hexdigest() for filename, content in sorted(files.items())}, requests=requests)
        finally:
            sys.path.remove(directory)


def main():
    parser = argparse.ArgumentParser(description='Execute only trusted controlled generator output, never an audited archive.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    samples = GENERATOR.sources()
    variants = ['absolute-alias', 'module-alias', 'relative-package', 'empty-package', 'reexport-chain', 'nested-module', 'provider-substitution', 'provider-decorated']
    results = [run(variant, samples[variant]) for variant in variants]
    results.append(run('absolute-alias', samples['absolute-alias'], override=True))
    result = dict(boundary='CONTROLLED_FRAMEWORK_BEHAVIOR_NOT_INDEPENDENT_VULNERABILITY_LABELS_OR_STATIC_PROVIDER_IDENTITY_PROOF',
                  versions={name: importlib.metadata.version(name) for name in ('fastapi', 'sqlalchemy', 'httpx', 'starlette')}, results=results)
    with arguments.output.open('x', encoding='utf-8') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')
    print(json.dumps(dict(scenarios=len(results), requests=sum(len(row['requests']) for row in results), sqlExecutions=sum(len(request['statements']) for row in results for request in row['requests']))))


if __name__ == '__main__':
    main()
