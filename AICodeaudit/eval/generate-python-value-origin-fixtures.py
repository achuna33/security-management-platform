import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('python_authorization_base', Path(__file__).with_name('generate-python-authorization-fixtures.py'))
base_generator = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base_generator)
base_sources = base_generator.sources


def sources():
    direct = base_sources()['single'].replace('where(orders.c.id == order_id)', 'where(orders.c.id == order_id, orders.c.owner_id == user.id)')
    alias = direct.replace('    return session.execute', '    actor = user\n    return session.execute').replace('== user.id', '== actor.id')
    chain = alias.replace('    return session.execute', '    owner = actor.id\n    return session.execute').replace('== actor.id', '== owner')
    local_query = chain.replace('    return session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == owner)).mappings().first()',
                                '    query = select(orders).where(orders.c.id == order_id, orders.c.owner_id == owner)\n    return session.execute(query).mappings().first()')
    return {
        'direct': direct,
        'alias': alias,
        'chain': chain,
        'composed-path': chain.replace('actor = user', 'actor = user.profile'),
        'parameter-alias': direct.replace('    return session.execute', '    key = order_id\n    return session.execute').replace('== order_id', '== key'),
        'local-query': local_query,
        'after-query': local_query.replace('    owner = actor.id\n', '').replace('    return session.execute(query)', '    owner = actor.id\n    return session.execute(query)'),
        'alias-reassigned': chain.replace('    owner = actor.id', '    actor = replacement\n    owner = actor.id'),
        'parameter-reassigned': chain.replace('    actor = user', '    user = replacement\n    actor = user'),
        'branch-definition': chain.replace('    actor = user', '    if order_id:\n        actor = user'),
        'loop-definition': chain.replace('    actor = user', '    for item in items:\n        actor = user'),
        'call-input': chain.replace('actor = user', 'actor = factory(user)'),
        'subscript-input': chain.replace('actor = user', "actor = user['profile']"),
        'definition-after-read': chain.replace('    actor = user\n    owner = actor.id', '    owner = actor.id\n    actor = user'),
        'depth-limit': direct.replace('    return session.execute', ''.join('    alias%s = %s\n' % (index, 'user' if index == 0 else 'alias%s' % (index - 1)) for index in range(17)) + '    return session.execute').replace('== user.id', '== alias16.id'),
        'commented-group': chain.replace('    actor = user', '    (actor) = (\n        user  # source reference\n    )'),
        'continuation': chain.replace('    actor = user', '    actor = \\\n        user'),
        'coordinates': '# 中文😀\r\n' + chain.replace('\n', '\r\n'),
        'dynamic-scope': chain.replace('    actor = user', '    locals()\n    actor = user'),
        'exception-binding': chain.replace('    actor = user', '    try:\n        pass\n    except Exception as user:\n        pass\n    actor = user'),
        'function-binding': chain.replace('    owner = actor.id', '    def actor():\n        pass\n    owner = actor.id'),
        'declaration-limit': chain.replace('    actor = user', '    actor = (\n        # ' + 'source ' * 1400 + '\n        user\n    )'),
        'object-before': chain.replace(', orders.c.owner_id == owner', ''),
        'object-after': chain,
        'or-predicate': chain.replace('where(orders.c.id == order_id, orders.c.owner_id == owner)', 'where(or_(orders.c.id == order_id, orders.c.owner_id == owner))'),
        'dependency-override': chain + '\napp.dependency_overrides[get_user] = replacement\n',
    }


def main():
    parser = argparse.ArgumentParser(description='Actual Python worker value-origin fixtures, not an Agent semantic oracle.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    base_generator.sources = sources
    try:
        base_generator.generate(arguments.output.resolve())
    except FileExistsError:
        parser.exit(2, 'Output exists; choose a new directory to preserve prior evidence.\n')


if __name__ == '__main__':
    main()
