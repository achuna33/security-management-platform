import argparse
import importlib.util
from pathlib import Path


SPECIFICATION = importlib.util.spec_from_file_location('controlled_declaration_requests', Path(__file__).with_name('generate-python-request-fixtures.py'))
BASE = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(BASE)


def sources():
    result = {}
    for name, files in BASE.sources().items():
        current = dict(files)
        current['orders.py'] = current['orders.py'].replace('session: Session = Depends(get_session)', 'session: Annotated[Session, Depends(get_session)]')
        current['orders.py'] = current['orders.py'].replace("user: SimpleNamespace = Security(selected, scopes=['orders:read'])", "user: Annotated[SimpleNamespace, Security(selected, scopes=['orders:read'])]")
        current['alternate.py'] = current['alternate.py'].replace('from fastapi import Depends', 'from fastapi import Depends\nfrom typing import Annotated')
        current['alternate.py'] = current['alternate.py'].replace('def replacement(value=Depends(replacement_token)):', 'def replacement(value: Annotated[str,Depends(replacement_token)]):')
        assert current['orders.py'] != files['orders.py'] and current['alternate.py'] != files['alternate.py']
        result[name.replace('request-', 'declaration-', 1)] = current
    return result


def main():
    parser = argparse.ArgumentParser(description='Controlled Annotated declaration fixtures; not independent vulnerability/policy labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    BASE.BASE.BASE.BASE.sources = sources
    BASE.BASE.BASE.BASE.generate(arguments.output.resolve(), authorization_facts_version=5)


if __name__ == '__main__':
    main()
