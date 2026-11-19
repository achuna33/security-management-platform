import argparse
import json
from pathlib import Path
import subprocess
import sys
import zipfile


def sources():
    root = """from typing import Annotated
from fastapi import FastAPI, Depends, Security
from sqlalchemy import Table, Column, String, MetaData, create_engine, select
from sqlalchemy.orm import Session
from types import SimpleNamespace
from identity import get_subject as selected
app = FastAPI()
engine = create_engine('sqlite://')
orders = Table('orders', MetaData(), Column('id', String, primary_key=True), Column('tenant_id', String), Column('owner_id', String))
def get_session():
    return Session(engine)
@app.get('/orders/{order_id}')
def read(order_id: str, session: Annotated[Session, Depends(get_session)], user: Annotated[SimpleNamespace, Security(selected, scopes=['orders:read'])]):
    return session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user.id)).mappings().first()
"""
    token = """from typing import Annotated
from fastapi import Header, HTTPException
def get_token(authorization: Annotated[str | None, Header()] = None):
    if authorization not in ('Bearer alpha', 'Bearer beta', 'Bearer readless'):
        raise HTTPException(status_code=401, detail='Credential rejected')
    return authorization
"""
    subject = """from fastapi import Depends, HTTPException
from fastapi.security import SecurityScopes
from types import SimpleNamespace
IDENTITIES = {
    'Bearer alpha': SimpleNamespace(id='user-a', tenant_id='tenant-a', scopes=['orders:read']),
    'Bearer beta': SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read']),
    'Bearer readless': SimpleNamespace(id='user-a', tenant_id='tenant-a', scopes=[])
}
def get_subject(security_scopes: SecurityScopes, token: str = Depends(get_token)):
    subject = IDENTITIES[token]
    if any(scope not in subject.scopes for scope in security_scopes.scopes):
        raise HTTPException(status_code=403, detail='Scope rejected')
    return subject
"""
    identity = token + subject
    result = {
        'absolute-alias': {'orders.py': root, 'identity.py': identity},
        'module-alias': {'orders.py': root.replace('from identity import get_subject as selected', 'import identity as identity_module').replace('Security(selected,', 'Security(identity_module.get_subject,'), 'identity.py': identity},
        'relative-package': {'app/__init__.py': 'PACKAGE_CONFIGURATION = True\n', 'app/orders.py': root.replace('from identity import', 'from .identity import'), 'app/identity.py': identity},
        'empty-package': {'app/__init__.py': '', 'app/orders.py': root.replace('from identity import', 'from .identity import'), 'app/identity.py': identity},
        'reexport-chain': {'orders.py': root.replace('from identity import', 'from facade import'), 'facade.py': 'from identity import get_subject\n', 'identity.py': identity},
        'nested-module': {'orders.py': root, 'identity.py': 'from tokens import get_token\n' + subject, 'tokens.py': token},
        'provider-substitution': {'orders.py': root, 'identity.py': identity.replace('    return subject', "    return IDENTITIES['Bearer beta']")},
        'provider-decorated': {'orders.py': root, 'identity.py': identity.replace('def get_subject(', 'def passthrough(function):\n    return function\n@passthrough\ndef get_subject(')},
        'ambiguous-package': {'orders.py': root, 'identity.py': identity, 'identity/__init__.py': identity},
        'module-missing': {'orders.py': root},
        'import-cycle': {'orders.py': root, 'identity.py': 'from facade import get_subject\n', 'facade.py': 'from identity import get_subject\n'},
        'star-provider': {'orders.py': root, 'identity.py': identity + 'from alternate import *\n', 'alternate.py': 'get_subject = None\n'},
        'provider-rebound': {'orders.py': root, 'identity.py': identity + 'get_subject = replacement\n'},
    }
    return result


def generate(output, authorization_facts_version=4):
    worker = Path(__file__).resolve().parents[1] / 'python-analysis-worker/bin/python-analyze'
    output.mkdir(parents=True, exist_ok=False)
    for variant, files in sources().items():
        directory = output / variant
        project = directory / 'project'
        project.mkdir(parents=True)
        archive_path = directory / 'source.zip'
        with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as archive:
            for filename, source in sorted(files.items()):
                content = source.encode('utf-8')
                path = project / filename
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                entry = zipfile.ZipInfo(filename, (2020, 1, 1, 0, 0, 0))
                entry.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(entry, content)
        subprocess.run([sys.executable, str(worker), '--project', str(archive_path), '--output', str(directory / 'facts.json'), '--authorization-facts-version', str(authorization_facts_version)], check=True)
        facts = json.loads((directory / 'facts.json').read_text(encoding='utf-8'))
        business = facts['businessRelationFacts']
        envelope = dict(analysisRunId='python-modules-' + variant, state='COMPLETED', engine='PYTHON_SAST', facts=facts, businessRelationFacts=business)
        (directory / 'worker-result.json').write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(variant, 'files', len(files), 'routes', len(facts['routes']), 'operations', len(business['operations']))


def main():
    parser = argparse.ArgumentParser(description='Controlled multi-file source fixtures, not independent vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
