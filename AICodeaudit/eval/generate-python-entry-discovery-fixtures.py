import argparse
import importlib.util
from pathlib import Path


SPECIFICATION = importlib.util.spec_from_file_location('controlled_discovery_assembly_base', Path(__file__).with_name('generate-python-assembly-fixtures.py'))
BASE = importlib.util.module_from_spec(SPECIFICATION)
SPECIFICATION.loader.exec_module(BASE)
BASE_SOURCES = BASE.sources


def sources():
    result = BASE_SOURCES()
    for variant in ('cross-file', 'unmounted', 'conditional-false', 'conditional-true', 'factory-two-calls', 'two-applications'):
        files = dict(result[variant])
        files['orders.py'] = files['orders.py'].replace('app = FastAPI()\n', '').replace("@app.get('/orders/{order_id}')\n", '')
        result['router-only-' + variant] = files
    return result


def main():
    parser = argparse.ArgumentParser(description='Actual worker-v5 mount and non-HTTP declaration entry discovery fixtures, not independent vulnerability labels.')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    BASE.BASE.sources = sources
    BASE.BASE.generate(arguments.output.resolve(), authorization_facts_version=5)


if __name__ == '__main__':
    main()
