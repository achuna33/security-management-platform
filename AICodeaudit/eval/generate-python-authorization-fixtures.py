#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
import subprocess
import sys
import zipfile


def sources():
    prefix = """from fastapi import FastAPI, APIRouter, Depends
from sqlalchemy import Table, Column, String, MetaData, create_engine, select, update, or_
from sqlalchemy.orm import Session
from types import SimpleNamespace
app = FastAPI()
router = APIRouter(prefix='/orders')
engine = create_engine('sqlite://')
orders = Table('orders', MetaData(), Column('id', String, primary_key=True), Column('tenant_id', String), Column('owner_id', String), Column('note', String))
def get_session():
    return Session(engine)
def get_user():
    return SimpleNamespace(id='user-a', tenant_id='tenant-a')
"""
    read = """@router.get('/{order_id}')
def read(order_id: str, session: Session = Depends(get_session), user = Depends(get_user)):
    return session.execute(select(orders).where(orders.c.id == order_id)).mappings().first()
"""
    write = """@router.post('/{order_id}')
def write(order_id: str, session: Session = Depends(get_session), user = Depends(get_user)):
    query = update(orders).where(orders.c.id == order_id, orders.c.tenant_id == user.tenant_id).values(note='updated')
    return session.execute(query)
"""
    mounts = """app.include_router(router, prefix='/v1')
app.include_router(router, prefix='/v2')
"""
    base = prefix + read + write + mounts
    return {
        'base': base,
        'object-fixed': base.replace('where(orders.c.id == order_id)', 'where(orders.c.id == order_id, orders.c.owner_id == user.id)'),
        'single': prefix + read.replace('@router.get', '@app.get'),
        'coordinates': '# 中文😀\r\n' + base.replace('\n', '\r\n'),
        'wrong-import': base.replace('from sqlalchemy import ', 'from unrelated import '),
        'shadowed': base.replace('def read(order_id: str,', 'def read(orders, order_id: str,'),
        'rewritten': base + 'orders = replacement\n',
        'dynamic': base.replace("@router.get('/{order_id}')", '@router.get(dynamic_path)').replace("@router.post('/{order_id}')", '@router.post(dynamic_path)'),
        'or-predicate': base.replace('where(orders.c.id == order_id)', 'where(or_(orders.c.id == order_id, orders.c.tenant_id == user.tenant_id))'),
        'query-replaced': base.replace('    return session.execute(query)', '    query = replacement\n    return session.execute(query)'),
        'dependency-dynamic': base.replace('Depends(get_user)', 'Depends(provider_factory())'),
        'multiple-tables': base.replace('def get_session():', "other = Table('orders', MetaData(), Column('id', String))\ndef get_session():").replace('update(orders)', 'update(other)'),
        'nested-execution': (prefix + read.replace('    return session.execute', '    def nested():\n        return session.execute') + mounts),
        'async': (prefix.replace('from sqlalchemy.orm import Session', 'from sqlalchemy.ext.asyncio import AsyncSession as Session') + read.replace('def read(', 'async def read(').replace('return session.execute(select(orders).where(orders.c.id == order_id)).mappings().first()', 'return await session.execute(select(orders).where(orders.c.id == order_id))') + mounts),
    }


def generate(output):
    worker = Path(__file__).resolve().parents[1] / 'python-analysis-worker/bin/python-analyze'
    output.mkdir(parents=True, exist_ok=False)
    for variant, source in sources().items():
        directory = output / variant
        project = directory / 'project'
        project.mkdir(parents=True)
        content = source.encode('utf-8')
        (project / 'orders.py').write_bytes(content)
        archive_path = directory / 'source.zip'
        with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as archive:
            info = zipfile.ZipInfo('orders.py', (2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
        subprocess.run([sys.executable, str(worker), '--project', str(archive_path), '--output', str(directory / 'facts.json'), '--authorization-facts-version', '4'], check=True)
        facts = json.loads((directory / 'facts.json').read_text(encoding='utf-8'))
        business = facts['businessRelationFacts']
        result = {'analysisRunId': 'python-authz-' + variant, 'state': 'COMPLETED',
                  'engine': 'PYTHON_SAST', 'facts': facts, 'businessRelationFacts': business}
        (directory / 'worker-result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(variant, 'routes', len(facts['routes']), 'resources', len(business['resources']), 'operations', len(business['operations']))


def main():
    parser = argparse.ArgumentParser(description='Generate source-bound Python authorization fixtures using the actual worker; not a vulnerability oracle.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    try:
        generate(arguments.output.resolve())
    except FileExistsError:
        parser.exit(2, 'Output already exists; choose a new directory to preserve previous evidence.\n')


if __name__ == '__main__':
    main()
