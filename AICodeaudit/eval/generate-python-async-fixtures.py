import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('controlled_async_base', Path(__file__).with_name('generate-python-control-fixtures.py'))
base = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base)


def sources():
    prefix = base.sources()['exit-raise'].split("@app.post('/orders", 1)[0]
    prefix = prefix.replace('from sqlalchemy.orm import Session', 'from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine')
    prefix = prefix.replace("engine = create_engine('sqlite://')", "engine = create_async_engine('sqlite+aiosqlite://')")
    prefix = prefix.replace('def get_session():\n    return Session(engine)', 'async def get_session():\n    async with AsyncSession(engine) as session:\n        yield session')
    prefix += 'async def condition_probe(flag):\n    if not flag:\n        raise ValueError()\n    return True\nasync def compare_async(left, right):\n    return left == right\n'
    handler = """@app.post('/orders/{order_id}')
async def change(order_id: str, checked_id: str, next_id: str, owner_id: str, flag: bool, db: Annotated[AsyncSession, Depends(get_session)], user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]):
"""
    query = 'update(orders).where(orders.c.id == order_id).values(owner_id=owner_id)'
    execute = '    await db.execute(' + query + ')\n'
    guard = '    if order_id != checked_id:\n        raise HTTPException(status_code=403)\n'
    bodies = {
        'await-guard': guard + execute,
        'await-check-change': '    selected = order_id\n' + guard.replace('order_id !=', 'selected !=') + '    selected = next_id\n' + execute.replace('== order_id', '== selected'),
        'await-query-before-change': '    selected = order_id\n    statement = ' + query.replace('== order_id', '== selected') + '\n' + guard + '    selected = next_id\n    await db.execute(statement)\n',
        'await-finally-return': "    try:\n        return {'executed': False}\n    finally:\n    " + execute,
        'await-caught-check': "    try:\n        await condition_probe(flag)\n        if order_id != checked_id:\n            return {'executed': False}\n    except ValueError:\n        pass\n" + execute,
        'unawaited-call': '    db.execute(' + query + ')\n',
        'await-boolean-guard': '    if await compare_async(order_id, checked_id):\n    ' + execute,
        'await-finally-raise': '    try:\n        raise HTTPException(status_code=418)\n    finally:\n    ' + execute,
    }
    return {name: prefix + handler + body + "    return {'executed': True}\n" for name, body in bodies.items()}


def main():
    parser = argparse.ArgumentParser(description='Controlled async-source fixtures; not independent vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    base.base.base.base_generator.sources = sources
    base.base.base.base_generator.generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
