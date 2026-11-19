import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('controlled_write_base', Path(__file__).with_name('generate-python-write-fixtures.py'))
base = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base)


def sources():
    prefix = base.sources()['request-write'].split("@app.post('/orders", 1)[0]
    prefix += 'def compare_object(left, right):\n    return left == right\n'
    handler = """@app.post('/orders/{order_id}')
def change(order_id: str, checked_id: str, next_id: str, owner_id: str, flag: bool, db: Annotated[Session, Depends(get_session)], user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]):
"""
    query = 'update(orders).where(orders.c.id == order_id).values(owner_id=owner_id)'
    execute = '    db.execute(' + query + ')\n'
    guard = "    if order_id != checked_id:\n        raise HTTPException(status_code=403, detail='Condition rejected')\n"
    bodies = {
        'exit-raise': guard + execute,
        'exit-return': '    if order_id != checked_id:\n        return {\'executed\': False}\n' + execute,
        'positive-branch': '    if order_id == checked_id:\n    ' + execute,
        'ignored-result': '    compare_object(order_id, checked_id)\n' + execute,
        'assigned-result': '    permitted = compare_object(order_id, checked_id)\n' + execute,
        'swallowed-raise': "    try:\n        if order_id != checked_id:\n            raise HTTPException(status_code=403)\n    except HTTPException:\n        pass\n" + execute,
        'check-then-change': '    selected = order_id\n' + guard.replace('order_id !=', 'selected !=') + '    selected = next_id\n' + execute.replace('== order_id', '== selected'),
        'query-before-change': '    selected = order_id\n    statement = ' + query.replace('== order_id', '== selected') + '\n' + guard.replace('order_id !=', 'selected !=') + '    selected = next_id\n    db.execute(statement)\n',
        'branch-merge': '    if flag:\n        selected = order_id\n    else:\n        selected = next_id\n' + execute.replace('== order_id', '== selected'),
        'guarded-write-field': "    if owner_id != user.id:\n        raise HTTPException(status_code=403)\n" + execute,
        'try-finally': "    try:\n        if order_id != checked_id:\n            return {'executed': False}\n    finally:\n    " + execute,
        'both-exit': "    if flag:\n        return {'executed': False}\n    else:\n        raise HTTPException(status_code=403)\n" + execute,
        'literal-dead': '    if False:\n    ' + execute,
        'predicate-call': '    if compare_object(order_id, checked_id):\n    ' + execute,
        'post-effect-loop': execute + '    for unused in []:\n        compare_object(order_id, checked_id)\n',
        'nested-dnf': "    if flag:\n        if order_id != checked_id:\n            raise HTTPException(status_code=403)\n" + execute,
        'loop-selected': '    for selected in [order_id]:\n    ' + execute.replace('== order_id', '== selected'),
        'guard-in-else': '    if order_id != checked_id:\n        pass\n    else:\n    ' + execute,
    }
    return {name: prefix + handler + body + "    return {'executed': True}\n" for name, body in bodies.items()}


def main():
    parser = argparse.ArgumentParser(description='Controlled handler path and check/use source fixtures, not vulnerability truth labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    base.base.base_generator.sources = sources
    base.base.base_generator.generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
