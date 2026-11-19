import argparse
import importlib.util
from pathlib import Path


SPECIFICATION = importlib.util.spec_from_file_location('controlled_request_discovery', Path(__file__).with_name('generate-python-entry-discovery-fixtures.py'))
BASE = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(BASE)


def sources():
    original = BASE.sources()['router-only-cross-file']
    orders = original['orders.py'].replace('session: Annotated[Session, Depends(get_session)]', 'session: Session = Depends(get_session)')
    orders = orders.replace("user: Annotated[SimpleNamespace, Security(selected, scopes=['orders:read'])]", "user: SimpleNamespace = Security(selected, scopes=['orders:read'])")
    assert orders != original['orders.py'] and 'def read(' in orders
    alternate = "from fastapi import Depends\nfrom types import SimpleNamespace\ndef replacement_token():\n    return 'replacement-token'\ndef fresh():\n    return SimpleNamespace(id='user-c', tenant_id='tenant-c', scopes=['orders:read'])\ndef replacement(value=Depends(replacement_token)):\n    return SimpleNamespace(id='user-b', tenant_id='tenant-b', scopes=['orders:read'])\n"
    header = original['bootstrap.py'] + 'from identity import get_subject\nfrom alternate import replacement,fresh\n'
    result = {}
    for name, tail in {
        'request-replacement': 'app.dependency_overrides[get_subject] = replacement\n',
        'request-replacement-key': 'app.dependency_overrides[get_subject] = replacement\napp.dependency_overrides[replacement] = fresh\n',
        'request-two-applications': "other = FastAPI()\nother.include_router(router, prefix='/other')\napp.dependency_overrides[get_subject] = replacement\n",
    }.items():
        result[name] = dict(original, **{'orders.py': orders, 'bootstrap.py': header + tail, 'alternate.py': alternate})
    return result


def main():
    parser = argparse.ArgumentParser(description='Controlled request-selection worker fixtures, not independent policy or vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    BASE.BASE.BASE.sources = sources
    BASE.BASE.BASE.generate(arguments.output.resolve(), authorization_facts_version=5)


if __name__ == '__main__':
    main()
