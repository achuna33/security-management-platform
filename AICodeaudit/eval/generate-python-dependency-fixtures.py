import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('python_authorization_base', Path(__file__).with_name('generate-python-authorization-fixtures.py'))
base_generator = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base_generator)


def sources():
    prefix = """from typing import Annotated
from fastapi import FastAPI, Depends, Security, Header, HTTPException
from fastapi.security import SecurityScopes
from sqlalchemy import Table, Column, String, MetaData, create_engine, select, or_
from sqlalchemy.orm import Session
from types import SimpleNamespace
app = FastAPI()
engine = create_engine('sqlite://')
orders = Table('orders', MetaData(), Column('id', String, primary_key=True), Column('tenant_id', String), Column('owner_id', String))
def get_session():
    return Session(engine)
def get_token(authorization: Annotated[str | None, Header()] = None):
    if authorization not in ('Bearer alpha', 'Bearer beta', 'Bearer readless'):
        raise HTTPException(status_code=401, detail='Credential rejected')
    return authorization
def get_subject(security_scopes: SecurityScopes, token: Annotated[str, Depends(get_token)]):
    identities = {
        'Bearer alpha': SimpleNamespace(id='user-a', tenant_id='tenant-a', scopes=['orders:read']),
        'Bearer beta': SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read']),
        'Bearer readless': SimpleNamespace(id='user-a', tenant_id='tenant-a', scopes=[])
    }
    subject = identities[token]
    if any(scope not in subject.scopes for scope in security_scopes.scopes):
        raise HTTPException(status_code=403, detail='Scope rejected')
    return subject
"""
    read = """@app.get('/orders/{order_id}')
def read(order_id: str, session: Annotated[Session, Depends(get_session)], user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]):
    actor = user
    owner = actor.id
    return session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == owner)).mappings().first()
"""
    base = prefix + read
    defaults = base.replace('session: Annotated[Session, Depends(get_session)]', 'session: Session = Depends(get_session)').replace("user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]", "user = Security(get_subject, scopes=['orders:read'])")
    scope_check = "    if any(scope not in subject.scopes for scope in security_scopes.scopes):\n        raise HTTPException(status_code=403, detail='Scope rejected')\n"
    result = {
        'annotated-security': base,
        'default-security': defaults,
        'annotated-depends': base.replace("Security(get_subject, scopes=['orders:read'])", 'Depends(get_subject)'),
        'keyword-provider': base.replace("Security(get_subject, scopes=['orders:read'])", "Security(dependency=get_subject, scopes=['orders:read'])"),
        'typing-extensions': base.replace('from typing import Annotated', 'from typing_extensions import Annotated'),
        'alias-imports': base.replace('from typing import Annotated', 'from typing import Annotated as Annotation').replace('Annotated[', 'Annotation[').replace('Depends, Security,', 'Depends as Dependency, Security as Permission,').replace('Depends(', 'Dependency(').replace('Security(', 'Permission('),
        'scope-ignored': base.replace(scope_check, ''),
        'object-unscoped': base.replace(', orders.c.owner_id == owner', ''),
        'object-or': base.replace('where(orders.c.id == order_id, orders.c.owner_id == owner)', 'where(or_(orders.c.id == order_id, orders.c.owner_id == owner))'),
        'provider-substitution': base.replace('    return subject', "    return identities['Bearer beta']"),
        'provider-try': base.replace('    return subject', '    try:\n        return subject\n    finally:\n        pass'),
        'provider-yield': base.replace('    return subject', '    yield subject'),
        'provider-decorated': base.replace('def get_subject(', 'def decorate(function):\n    return function\n@decorate\ndef get_subject('),
        'provider-dynamic': base.replace("@app.get('/orders", "def provider_factory():\n    return get_subject\n@app.get('/orders").replace("Security(get_subject, scopes=", "Security(provider_factory(), scopes="),
        'provider-external': base.replace('def get_subject(', 'def local_subject(').replace("@app.get('/orders", "from external_identity import get_subject\n@app.get('/orders"),
        'implicit-provider': base.replace("Security(get_subject, scopes=['orders:read'])", "Security(scopes=['orders:read'])"),
        'conflicting-declarations': base.replace("user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]", "user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])] = Depends(get_subject)"),
        'multiple-metadata': base.replace("Security(get_subject, scopes=['orders:read'])]", "Security(get_subject, scopes=['orders:read']), Depends(get_subject)]"),
        'noncached': base.replace("scopes=['orders:read']", "scopes=['orders:read'], use_cache=False"),
        'unknown-option': base.replace("scopes=['orders:read']", "scopes=['orders:read'], unexpected=True"),
        'spread-options': base.replace("scopes=['orders:read']", "scopes=['orders:read'], **options"),
        'coordinates': '# 中文😀\r\n' + base.replace('\n', '\r\n'),
        'unicode-parameter': base.replace('user: Annotated', '用户: Annotated').replace('actor = user', 'actor = 用户'),
        'async-provider': base.replace('def get_token(', 'async def get_token(').replace('def get_subject(', 'async def get_subject('),
        'swallowed-token-rejection': base.replace("    if authorization not in ('Bearer alpha', 'Bearer beta', 'Bearer readless'):\n        raise HTTPException(status_code=401, detail='Credential rejected')\n    return authorization", "    try:\n        if authorization not in ('Bearer alpha', 'Bearer beta', 'Bearer readless'):\n            raise HTTPException(status_code=401, detail='Credential rejected')\n        return authorization\n    except HTTPException:\n        return 'Bearer alpha'"),
        'constant-return': base.replace('    return subject', "    return SimpleNamespace(id='user-a', tenant_id='tenant-a', scopes=['orders:read'])"),
        'cycle': base.replace('def get_subject(', 'def get_cycle(value = Depends(get_subject)):\n    return value\ndef get_subject(').replace('Depends(get_token)', 'Depends(get_cycle)'),
        'wrong-security-import': base.replace('from fastapi.security import SecurityScopes', 'from external_security import Security as DifferentSecurity\nfrom fastapi.security import SecurityScopes').replace("Security(get_subject, scopes=", "DifferentSecurity(get_subject, scopes="),
    }
    for count, name in [(8, 'depth-limit'), (65, 'graph-limit')]:
        functions = ''.join('def dependency_%s(value = Depends(%s)):\n    return value\n' % (index, 'get_token' if index == 0 else 'dependency_%s' % (index - 1)) for index in range(count))
        expanded = base.replace('def get_subject(', functions + 'def get_subject(')
        if name == 'depth-limit':
            result[name] = expanded.replace('token: Annotated[str, Depends(get_token)]', 'token: Annotated[str, Depends(dependency_%s)]' % (count - 1))
        else:
            extras = ', '.join('extra_%s = Depends(dependency_%s)' % (index, index) for index in range(count))
            result[name] = expanded.replace('def read(order_id: str,', 'def read(order_id: str, *, ' + extras + ',')
    return result


def main():
    parser = argparse.ArgumentParser(description='Actual Python identity-dependency and exit-source fixtures; not an Agent oracle.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    base_generator.sources = sources
    try:
        base_generator.generate(arguments.output.resolve())
    except FileExistsError:
        parser.exit(2, 'Output exists; preserve previous evidence.\n')


if __name__ == '__main__':
    main()
