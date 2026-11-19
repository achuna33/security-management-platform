import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.server import make_server
from test_authorization import fixture_generator
from test_value_origins import fixture_generator as origin_generator
from test_dependency_bindings import fixture_generator as dependency_generator
from test_write_bindings import fixture_generator as write_generator


class AuthorizationHttpTest(unittest.TestCase):
    def test_actual_queued_http_and_cli_return_the_same_source_candidates(self):
        server = make_server(0, 'python-authz-test')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = 'http://127.0.0.1:%d' % server.server_port
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def request(path, body=None, token='python-authz-test'):
            headers = {'X-Worker-Token': token, 'Content-Type': 'application/json'}
            encoded = json.dumps(body).encode() if body is not None else None
            with opener.open(urllib.request.Request(base + path, encoded, headers), timeout=5) as response:
                return json.loads(response.read())

        try:
            with self.assertRaises(urllib.error.HTTPError) as denied:
                request('/worker/v1/capabilities', token='wrong')
            self.assertEqual(401, denied.exception.code)
            capability = request('/worker/v1/capabilities')
            self.assertEqual('python-fastapi-sqlalchemy-facts/5', capability['authorizationFacts']['schemaVersion'])
            for variant, source in [('base', fixture_generator.sources()['base']), ('chain', origin_generator.sources()['chain']), ('dependencies', dependency_generator.sources()['annotated-security']), ('writes', write_generator.sources()['overwritten-write'])]:
                with tempfile.TemporaryDirectory() as directory:
                    Path(directory, 'orders.py').write_text(source, encoding='utf-8')
                    run = 'python-authz-local-' + variant
                    submitted = request('/worker/v1/analysis-runs', {'analysisRunId': run, 'artifactPath': directory})
                    self.assertEqual('QUEUED', submitted['state'])
                    deadline = time.monotonic() + 10
                    while request('/worker/v1/analysis-runs/' + run)['state'] not in {'COMPLETED', 'FAILED'}:
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                    result = request('/worker/v1/analysis-runs/' + run + '/result')
                    self.assertEqual('COMPLETED', result['state'])
                    output = Path(directory, 'cli.json')
                    worker = Path(__file__).resolve().parents[1] / 'bin/python-analyze'
                    subprocess.run([sys.executable, str(worker), '--project', directory, '--output', str(output)], check=True, capture_output=True)
                    cli = json.loads(output.read_text())
                    self.assertEqual(cli['businessRelationFacts'], result['businessRelationFacts'])
                    self.assertEqual(result['businessRelationFacts'], result['facts']['businessRelationFacts'])
                    self.assertEqual(cli['routes'], result['facts']['routes'])
                    if variant == 'chain':
                        origin = result['businessRelationFacts']['operations'][0]['valueUses'][-1]['valueOrigin']
                        self.assertEqual('LOCAL_ALIAS_CHAIN', origin['resolution'])
                        self.assertEqual(2, len(origin['bindings']))
                    if variant == 'dependencies':
                        graph = result['businessRelationFacts']['operations'][0]['dependencyGraph']
                        self.assertEqual('python-dependency-bindings/1', graph['schemaVersion'])
                        self.assertEqual(3, len(graph['bindings']))
                        self.assertEqual(2, len(graph['bindings'][1]['providerFlow']['exits']))
                    if variant == 'writes':
                        graph = result['businessRelationFacts']['operations'][0]['writeBindings']
                        self.assertEqual(2, len(graph['calls']))
                        self.assertEqual([0, 1], [write['callIndex'] for write in graph['writes']])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
