import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('python_dependency_base', Path(__file__).with_name('generate-python-dependency-fixtures.py'))
base = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base)


def sources():
    prefix = base.sources()['annotated-security'].split("@app.get('/orders", 1)[0]
    prefix = prefix.replace('select, or_', 'select, or_, update, insert, delete, Integer')
    prefix = prefix.replace("Column('owner_id', String))", "Column('owner_id', String), Column('status', String), Column('amount', Integer))")
    handler = """@app.post('/orders/{order_id}')
def change(order_id: str, owner_id: str, tenant_id: str, status: str, amount: int, db: Annotated[Session, Depends(get_session)], user: Annotated[SimpleNamespace, Security(get_subject, scopes=['orders:read'])]):
"""
    query = 'update(orders).where(orders.c.id == order_id)'
    expressions = {
        'subject-write': query + '.values(owner_id=user.id, tenant_id=user.tenant_id)',
        'request-write': query + '.values(owner_id=owner_id, tenant_id=tenant_id)',
        'overwritten-write': query + '.values(owner_id=user.id).values(owner_id=owner_id)',
        'dict-write': query + ".values({'owner_id': user.id, 'status': status})",
        'dict-duplicate': query + ".values({'owner_id': user.id, 'owner_id': owner_id})",
        'expression-write': query + '.values(amount=orders.c.amount - amount)',
        'status-write': query + '.values(status=status)',
        'insert-write': 'insert(orders).values(id=order_id, owner_id=owner_id, tenant_id=tenant_id)',
        'bulk-write': "insert(orders).values([{'id': order_id, 'owner_id': owner_id}])",
        'keyword-spread': query + ".values(owner_id=user.id, **{'owner_id': owner_id})",
        'dict-spread': query + ".values({'owner_id': user.id, **{'owner_id': owner_id}})",
        'dynamic-key': query + '.values({status: owner_id})',
        'mixed-write': query + ".values({'owner_id': user.id}, status=status)",
        'no-values': query,
        'delete-api': 'delete(orders).where(orders.c.id == order_id)',
        'select-api': 'select(orders).where(orders.c.id == order_id)',
        'field-limit': query + '.values(' + ', '.join('field_%d=status' % index for index in range(65)) + ')',
        'call-limit': query + '.values(status=status)' * 17,
        'argument-limit': query + '.values(' + ', '.join('field_%d=status' % index for index in range(129)) + ')',
        'unicode-field': query + '.values(状态=status)',
    }
    result = {name: prefix + handler + '    db.execute(' + expression + ")\n    return {'executed': True}\n"
              for name, expression in expressions.items()}
    result['alias-write'] = prefix + handler + '    selected_owner = user.id\n    db.execute(' + query + ".values(owner_id=selected_owner))\n    return {'executed': True}\n"
    result['late-alias'] = prefix + handler + '    statement = ' + query + ".values(owner_id=selected_owner)\n    selected_owner = user.id\n    db.execute(statement)\n    return {'executed': True}\n"
    return result


def main():
    parser = argparse.ArgumentParser(description='Controlled field-write source fixtures, not policy or Agent truth labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    base.base_generator.sources = sources
    base.base_generator.generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
