import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('controlled_handler_base', Path(__file__).with_name('generate-python-control-fixtures.py'))
base = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base)


def sources():
    prefix = base.sources()['exit-raise'].split("@app.post('/orders", 1)[0]
    prefix += 'def condition_probe(flag):\n    if not flag:\n        raise ValueError()\n    return True\n'
    handler = """@app.post('/orders/{order_id}')
def change(order_id: str, checked_id: str, next_id: str, owner_id: str, flag: bool, db: Annotated[Session, Depends(get_session)], user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]):
"""
    query = 'update(orders).where(orders.c.id == order_id).values(owner_id=owner_id)'
    execute = '    db.execute(' + query + ')\n'
    guard = "        if order_id != checked_id:\n            raise HTTPException(status_code=403)\n"
    bodies = {
        'caught-return': '    try:\n' + guard + '    except:\n        return {\'executed\': False}\n' + execute,
        'caught-reraise': '    try:\n' + guard + '    except Exception:\n        raise\n' + execute,
        'finally-raise-override': "    try:\n        if not flag:\n            return {'executed': False}\n    finally:\n        raise HTTPException(status_code=409)\n" + execute,
        'finally-return-override': "    try:\n        raise HTTPException(status_code=403)\n    finally:\n        return {'executed': False}\n" + execute,
        'else-effect': '    try:\n' + guard + '    except:\n        pass\n    else:\n    ' + execute,
        'finally-selector-rebind': '    selected = order_id\n    try:\n        pass\n    finally:\n        selected = next_id\n' + execute.replace('== order_id', '== selected'),
        'constructed-finally-rebind': '    selected = order_id\n    statement = ' + query.replace('== order_id', '== selected') + '\n    try:\n        pass\n    finally:\n        selected = next_id\n    db.execute(statement)\n',
        'finally-effect-pending-raise': "    try:\n        raise HTTPException(status_code=418)\n    finally:\n        if order_id != checked_id:\n            return {'executed': False}\n    " + execute,
        'call-before-guard': "    try:\n        condition_probe(flag)\n        if order_id != checked_id:\n            return {'executed': False}\n    except:\n        pass\n" + execute,
        'else-raise-not-recaught': '    try:\n        pass\n    except:\n    ' + execute + '    else:\n        raise HTTPException(status_code=409)\n',
        'handler-target-delete': '    selected = order_id\n    try:\n        raise ValueError()\n    except Exception as selected:\n        pass\n' + execute.replace('== order_id', '== selected'),
        'nested-finally-reraise': '    try:\n        try:\n' + ''.join('    ' + line for line in guard.splitlines(keepends=True)) + '        finally:\n            condition_probe(True)\n    except:\n        raise\n' + execute,
    }
    return {name: prefix + handler + body + "    return {'executed': True}\n" for name, body in bodies.items()}


def main():
    parser = argparse.ArgumentParser(description='Controlled exception-path source fixtures, not vulnerability truth labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    base.base.base.base_generator.sources = sources
    base.base.base.base_generator.generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
