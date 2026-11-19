import argparse
import importlib.util
from pathlib import Path


SPECIFICATION = importlib.util.spec_from_file_location('operation_use_declarations', Path(__file__).with_name('generate-python-declaration-fixtures.py'))
BASE = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(BASE)


def sources():
    original = BASE.sources()['declaration-replacement']
    result = {}
    for name in ('direct', 'reassigned', 'captured-before-reassignment', 'branch', 'alias'):
        files = dict(original)
        source = files['orders.py'].replace("@router.get", "def other_subject():\n    return SimpleNamespace(id='user-c', tenant_id='tenant-c', scopes=['orders:read'])\n@router.get", 1)
        source = source.replace("scopes=['orders:read'])]):", "scopes=['orders:read'])], other: Annotated[SimpleNamespace, Depends(other_subject)], flag: bool = False):")
        old = '    return session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user.id)).mappings().first()'
        assert old in source and 'other: Annotated' in source
        query = 'select(orders).where(orders.c.id == order_id, orders.c.owner_id == ' + ('actor.id' if name == 'alias' else 'user.id') + ')'
        body = '    user=other\n' if name == 'reassigned' else '    if flag:\n        user=other\n' if name == 'branch' else '    actor=user\n' if name == 'alias' else ''
        body += '    query=' + query + '\n'
        if name == 'captured-before-reassignment':
            body += '    user=other\n'
        body += '    return session.execute(query).mappings().first()'
        files['orders.py'] = source.replace(old, body)
        result['operation-use-' + name] = files
    return result


def main():
    parser = argparse.ArgumentParser(description='Controlled operation-time dependency use fixtures; not independent policy/vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    BASE.BASE.BASE.BASE.BASE.sources = sources
    BASE.BASE.BASE.BASE.BASE.generate(arguments.output.resolve(), authorization_facts_version=5)


if __name__ == '__main__':
    main()
