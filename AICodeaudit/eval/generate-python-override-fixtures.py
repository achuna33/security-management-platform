import argparse
import importlib.util
from pathlib import Path


SPECIFICATION = importlib.util.spec_from_file_location('controlled_module_base', Path(__file__).with_name('generate-python-module-fixtures.py'))
BASE = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(BASE)
BASE_SOURCES = BASE.sources


def sources():
    original = BASE_SOURCES()['nested-module']
    alternate = """from types import SimpleNamespace
from fastapi import Depends
from tokens import get_token
def replacement():
    return SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read'])
def checked_replacement(token: str = Depends(get_token)):
    return SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read'])
"""
    mutations = {
        'no-override': '',
        'inline-set': 'app.dependency_overrides[selected] = replacement\n',
        'last-write': 'app.dependency_overrides[selected] = replacement\napp.dependency_overrides[selected] = selected\n',
        'clear-after-set': 'app.dependency_overrides[selected] = replacement\napp.dependency_overrides.clear()\n',
        'delete-after-set': 'app.dependency_overrides[selected] = replacement\ndel app.dependency_overrides[selected]\n',
        'reset-empty': 'app.dependency_overrides[selected] = replacement\napp.dependency_overrides = {}\n',
        'reset-literal': 'app.dependency_overrides = {selected: replacement}\n',
        'update-literal': 'app.dependency_overrides.update({selected: replacement})\n',
        'other-application': 'other = FastAPI()\nother.dependency_overrides[selected] = replacement\n',
        'conditional-false': 'if False:\n    app.dependency_overrides[selected] = replacement\n',
        'conditional-true': 'if True:\n    app.dependency_overrides[selected] = replacement\n',
        'deferred-not-called': 'def configure():\n    app.dependency_overrides[selected] = replacement\n',
        'deferred-called': 'def configure():\n    app.dependency_overrides[selected] = replacement\nconfigure()\n',
        'checked-replacement': 'app.dependency_overrides[selected] = checked_replacement\n',
        'dynamic-update': 'CONFIGURATION = {selected: replacement}\napp.dependency_overrides.update(CONFIGURATION)\n',
        'decorated-replacement': 'app.dependency_overrides[selected] = replacement\n',
    }
    result = {}
    for variant, mutation in mutations.items():
        files = dict(original)
        files['alternate.py'] = alternate
        if variant == 'decorated-replacement':
            files['alternate.py'] = alternate.replace('def replacement():', 'def passthrough(function):\n    return function\n@passthrough\ndef replacement():')
        files['orders.py'] += 'from alternate import replacement, checked_replacement\n' + mutation
        result[variant] = files
    result['bootstrap-module'] = dict(original, **{'alternate.py': alternate, 'bootstrap.py': 'from orders import app\nfrom identity import get_subject as selected\nfrom alternate import replacement\napp.dependency_overrides[selected] = replacement\n'})
    return result


def main():
    parser = argparse.ArgumentParser(description='Controlled frozen override source variants, not independent vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    BASE.sources = sources
    BASE.generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
