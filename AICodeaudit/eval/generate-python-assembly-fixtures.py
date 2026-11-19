import argparse
import importlib.util
from pathlib import Path


SPECIFICATION = importlib.util.spec_from_file_location('controlled_assembly_base', Path(__file__).with_name('generate-python-module-fixtures.py'))
BASE = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(BASE)
BASE_SOURCES = BASE.sources


def sources():
    original = BASE_SOURCES()['nested-module']
    root = original['orders.py'].replace('FastAPI, Depends, Security', 'FastAPI, Depends, Security, APIRouter')
    root = root.replace('app = FastAPI()', "app = FastAPI()\nrouter = APIRouter(prefix='/copies')")
    root = root.replace("@app.get('/orders/{order_id}')", "@app.get('/orders/{order_id}')\n@router.get('/{order_id}')")
    header = 'from fastapi import FastAPI, APIRouter\nfrom orders import router\napp = FastAPI()\n'
    variants = {
        'cross-file': header + "app.include_router(router, prefix='/external')\n",
        'unmounted': header,
        'two-applications': header + "other = FastAPI()\napp.include_router(router, prefix='/external')\nother.include_router(router, prefix='/other')\n",
        'duplicate-include': header + "app.include_router(router, prefix='/external')\napp.include_router(router, prefix='/external')\n",
        'conditional-false': header + "if False:\n    app.include_router(router, prefix='/external')\n",
        'conditional-true': header + "if True:\n    app.include_router(router, prefix='/external')\n",
        'deferred-not-called': header + "def install():\n    app.include_router(router, prefix='/external')\n",
        'deferred-called': header + "def install():\n    app.include_router(router, prefix='/external')\ninstall()\n",
        'nested-router': header + "parent = APIRouter(prefix='/parent')\nparent.include_router(router, prefix='/nested')\napp.include_router(parent, prefix='/external')\n",
        'module-alias': "import fastapi as framework\nimport orders as endpoint\napp = framework.FastAPI()\napp.include_router(endpoint.router, prefix='/external')\n",
        'factory-two-calls': "from fastapi import FastAPI\nfrom orders import router\ndef create_app(prefix):\n    instance = FastAPI()\n    instance.include_router(router, prefix=prefix)\n    return instance\napp = create_app('/external')\nother = create_app('/other')\n",
        'registration-before-include': header,
        'registration-after-include': header,
        'application-override': header + "from identity import get_subject\nfrom alternate import replacement\napp.include_router(router, prefix='/external')\napp.dependency_overrides[get_subject] = replacement\n",
        'router-override': header + "from identity import get_subject\nfrom alternate import replacement\nrouter.dependency_overrides = {get_subject: replacement}\napp.include_router(router, prefix='/external')\n",
    }
    result = {}
    for variant, bootstrap in variants.items():
        files = dict(original, **{'orders.py': root, 'bootstrap.py': bootstrap})
        if variant.startswith('registration-'):
            call = "app.include_router(router, prefix='/local')\n"
            files['orders.py'] = root + call if variant == 'registration-before-include' else root.replace('@app.get', call + '@app.get', 1)
        if variant.endswith('override'):
            files['alternate.py'] = "from types import SimpleNamespace\ndef replacement():\n    return SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read'])\n"
        result[variant] = files
    return result


def main():
    parser = argparse.ArgumentParser(description='Controlled assembly candidate fixtures, not effective deployment or independent vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    BASE.sources = sources
    BASE.generate(arguments.output.resolve())


if __name__ == '__main__':
    main()
