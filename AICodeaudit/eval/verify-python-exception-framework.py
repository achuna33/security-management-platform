import argparse
import importlib.util
from pathlib import Path


specification = importlib.util.spec_from_file_location('controlled_framework_paths', Path(__file__).with_name('verify-python-control-framework.py'))
base = importlib.util.module_from_spec(specification)
specification.loader.exec_module(base)


def expectation(name, credential, matched):
    if credential == 'invalid':
        return 401, 0, None
    if name in {'finally-raise-override', 'else-raise-not-recaught'}:
        return 409, 0, None
    if name in {'finally-return-override'}:
        return 200, 0, None
    if name == 'handler-target-delete':
        return 500, 0, None
    if name == 'finally-selector-rebind':
        return 200, 1, 'foreign'
    if name == 'finally-effect-pending-raise':
        return (418, 1, 'owned') if matched else (200, 0, None)
    if name in {'caught-return', 'else-effect'} and not matched:
        return 200, 0, None
    if name in {'caught-reraise', 'nested-finally-reraise'} and not matched:
        return 403, 0, None
    return 200, 1, 'owned'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Run only repository-controlled exception-flow fixtures; never run audited archives.')
    parser.add_argument('--output', type=Path, required=True)
    base.verify(parser.parse_args().output, 'generate-python-exception-fixtures.py', expectation)
