import ast
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / 'main/resources/audit/python_authorization_core_ast.py'
PROJECT = Path(__file__).resolve().parents[4]
WORKER = PROJECT / 'python-analysis-worker'
PROVIDER = 'def authenticated():\n    pass\ndef get_session():\n    pass\n'
PREFIX = '''from fastapi import FastAPI, Depends
from sqlalchemy import Table, Column, Integer, String, MetaData, create_engine, select, update, delete, and_, or_, not_
from sqlalchemy.orm import Session
from security import authenticated, get_session
app = FastAPI()
metadata = MetaData()
engine = create_engine('sqlite://')
orders = Table('orders', metadata, Column('id', Integer, primary_key=True), Column('owner_id', Integer), Column('tenant_id', Integer), Column('note', String))
@app.get('/orders/{order_id}')
def endpoint(order_id: int, other: int, session: Session = Depends(get_session), principal = Depends(authenticated)):
'''


def worker_facts(directory):
    command = [sys.executable, '-B', str(WORKER / 'bin/python-analyze'), '--project', str(directory),
               '--output', str(directory / 'facts.json')]
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads((directory / 'facts.json').read_text())['businessRelationFacts']


class CoreAuthorizationAstTest(unittest.TestCase):
    def packet(self, body, action='READ'):
        source = PREFIX + body
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'app.py').write_text(source)
            (directory / 'security.py').write_text(PROVIDER)
            facts = worker_facts(directory)
        self.assertEqual(1, len(facts['operations']), facts['discoveryDebts'])
        operation = facts['operations'][0]
        route = next(item for item in facts['routes'] if item['handlerRef'] == operation['handlerRef'])
        resource = next(item for item in facts['resources'] if item['resourceId'] == operation['resourceId'])
        digest = hashlib.sha256(PROVIDER.encode()).hexdigest()
        return dict(source=source, sourceSha256=hashlib.sha256(source.encode()).hexdigest(), file='app.py',
                    function='endpoint', action=action, operationRange=operation['querySource'],
                    executionRange=operation['source'], handlerRange=operation['handlerSource'], operationId=operation['operationId'],
                    pythonRoute=route, pythonResource=resource, entryKey='entry-1', artifactSha256='a' * 64,
                    providerSource=PROVIDER, sessionProviderSource=PROVIDER, rule=dict(
                        version='authorization-semantic-rule/1', policyStatementId='owner-read',
                        policyContract='OWNER_TENANT_ALLOW_CONJUNCTION', entryKey='entry-1', artifactSha256='a' * 64,
                        language='python', file='app.py', function='endpoint', route=dict(app='app', method='GET', path='/orders/{order_id}'),
                        subject=dict(parameter='principal', dependency='security.authenticated', idField='id', tenantField='tenant_id',
                                     contract='FASTAPI_AUTHENTICATED_DEPENDENCY', trustOrigin='APPROVED_EXTERNAL_IDENTITY_CONTRACT',
                                     credentialValidation='EXTERNALLY_ATTESTED', providerFile='security.py', providerSha256=digest,
                                     scalarTypes=dict(id='INTEGER', tenant_id='INTEGER')),
                        session=dict(parameter='session', dependency='security.get_session', contract='SQLALCHEMY_SESSION_DEPENDENCY',
                                     providerFile='security.py', providerSha256=digest),
                        object=dict(table='orders', idField='id', idParameter='order_id', ownerField='owner_id', tenantField='tenant_id',
                                    fieldContract='IMMUTABLE_RECORD_FIELDS'),
                        operation=dict(kind='SQLALCHEMY_CORE_QUERY', contract='SQLALCHEMY_CORE_QUERY', action=action)))

    def run_packet(self, packet):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', SCRIPT.read_text()],
                                input=json.dumps(packet), text=True, capture_output=True, timeout=5)
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def test_real_worker_select_owner_tenant_vulnerable_fixed_pair(self):
        vulnerable = self.run_packet(self.packet('    return session.execute(select(orders).where(orders.c.id == order_id))\n'))
        fixed = self.run_packet(self.packet('    return session.execute(select(orders).where(orders.c.id == order_id, '
                                            'orders.c.owner_id == principal.id, orders.c.tenant_id == principal.tenant_id))\n'))
        self.assertEqual('VERIFIED', fixed['status'], fixed)
        for dimension in ('OBJECT', 'TENANT'):
            self.assertEqual('SUPPORTED', vulnerable['dimensionGuards'][dimension]['counterexampleRelation'])
            self.assertEqual('SUPPORTED', fixed['dimensionGuards'][dimension]['relation'])
        self.assertEqual('SUPPORTED', fixed['dimensionGuards']['ACTION']['relation'])
        self.assertEqual('UNRESOLVED', fixed['dimensionGuards']['FIELD']['relation'])

    def test_real_worker_update_and_delete_conjunction_and_aliases(self):
        for root, suffix, action in (('update', ".values(note='updated')", 'UPDATE'), ('delete', '', 'DELETE')):
            packet = self.packet('    owner = principal.id\n    query = ' + root + '(orders).where(and_('
                                 'orders.c.id == order_id, orders.c.owner_id == owner, '
                                 'orders.c.tenant_id == principal.tenant_id))' + suffix + '\n    return session.execute(query)\n', action)
            result = self.run_packet(packet)
            self.assertEqual('VERIFIED', result['status'], result)
            self.assertEqual('SUPPORTED', result['dimensionGuards']['OBJECT']['relation'])
            self.assertEqual('SUPPORTED', result['dimensionGuards']['TENANT']['relation'])
            self.assertTrue(any(item['role'] == 'execution' for item in result['sourceBindings']))

    def test_batch_membership_and_per_row_predicate(self):
        packet = self.packet('    return session.execute(select(orders).where(orders.c.id == order_id))\n')
        packet['source'] = packet['source'].replace('order_id: int', 'order_id: list[int]').replace(
            'orders.c.id == order_id', 'orders.c.id.in_(order_id), orders.c.owner_id == principal.id, orders.c.tenant_id == principal.tenant_id')
        packet['source'] = packet['source'].replace('/orders/{order_id}', '/orders')
        packet['rule']['route']['path'] = '/orders'
        self.rebind(packet)
        result = self.run_packet(packet)
        self.assertEqual('VERIFIED', result['status'], result)
        per_row = next(item for item in result['relations'] if item['kind'] == 'COLLECTION_PER_ITEM_AUTHZ')
        self.assertEqual('SUPPORTED', per_row['relation'])

    def test_delivered_helper_is_recomputed_within_receipt_range(self):
        packet = self.packet('    return session.execute(select(orders).where(orders.c.id == order_id))\n')
        source = packet['source'].replace('@app.', 'def predicate(user):\n    return orders.c.owner_id == user.id\n\n@app.')
        packet['source'] = source.replace('orders.c.id == order_id)', 'orders.c.id == order_id, predicate(principal))')
        self.rebind(packet)
        self.assertEqual('CORE_PREDICATE_SOURCE_REQUIRED:predicate', self.run_packet(packet)['reasonCode'])
        start = source[:source.index('def predicate')].count('\n') + 1
        packet['codeObservation'] = dict(symbol='predicate', sourceSha256=packet['sourceSha256'], receiptId='receipt-1',
                                         range=dict(startLine=start, startColumn=1, endLine=start + 2, endColumnExclusive=1))
        result = self.run_packet(packet)
        self.assertEqual('VERIFIED', result['status'], result)
        self.assertEqual('SUPPORTED', result['dimensionGuards']['OBJECT']['relation'])
        packet['codeObservation']['range']['endLine'] = start
        self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'])

    def test_or_and_not_remain_unknown(self):
        for expression in ('or_(orders.c.owner_id == principal.id, orders.c.tenant_id == principal.tenant_id)',
                           'not_(orders.c.owner_id == principal.id)'):
            result = self.run_packet(self.packet('    return session.execute(select(orders).where(orders.c.id == order_id, ' + expression + '))\n'))
            self.assertEqual('UNRESOLVED', result['status'])

    def test_unknown_call_and_reassignment_are_not_ignored(self):
        baseline = self.packet('    owner = principal.id\n    query = select(orders).where(orders.c.id == order_id, '
                               'orders.c.owner_id == owner, orders.c.tenant_id == principal.tenant_id)\n'
                               '    return session.execute(query)\n')
        for extra in ('    owner = other\n', '    principal = other\n', '    mutate(principal)\n'):
            packet = copy.deepcopy(baseline)
            packet['source'] = packet['source'].replace('    owner = principal.id\n', '    owner = principal.id\n' + extra)
            self.rebind(packet)
            result = self.run_packet(packet)
            self.assertEqual('UNRESOLVED', result['status'], result)

    def rebind(self, packet):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'app.py').write_text(packet['source'])
            (directory / 'security.py').write_text(PROVIDER)
            facts = worker_facts(directory)
        if not facts['operations']:
            return
        operation = facts['operations'][0]
        packet.update(sourceSha256=hashlib.sha256(packet['source'].encode()).hexdigest(), operationRange=operation['querySource'],
                      executionRange=operation['source'], handlerRange=operation['handlerSource'], pythonRoute=facts['routes'][0],
                      pythonResource=facts['resources'][0])

    def test_worker_ranges_route_and_provider_are_rechecked(self):
        baseline = self.packet('    return session.execute(select(orders).where(orders.c.id == order_id))\n')
        for change in ('query', 'execution', 'handler', 'route', 'provider'):
            packet = copy.deepcopy(baseline)
            if change in ('query', 'execution', 'handler'):
                field = {'query': 'operationRange', 'execution': 'executionRange', 'handler': 'handlerRange'}[change]
                packet[field]['byteStart'] += 1
            elif change == 'route':
                packet['pythonRoute']['path'] = '/other'
            else:
                packet['providerSource'] += '\nreplaced = True\n'
            self.assertEqual('UNRESOLVED', self.run_packet(packet)['status'], change)

    def test_owner_filter_does_not_close_tenant(self):
        result = self.run_packet(self.packet('    return session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == principal.id))\n'))
        self.assertEqual('SUPPORTED', result['dimensionGuards']['OBJECT']['relation'])
        self.assertEqual('SUPPORTED', result['dimensionGuards']['TENANT']['counterexampleRelation'])

    def test_no_primary_key_target_or_multiple_conflicting_values_stays_unknown(self):
        for where in ('orders.c.owner_id == principal.id',
                      'orders.c.id == order_id, orders.c.id == other, orders.c.owner_id == principal.id'):
            result = self.run_packet(self.packet('    return session.execute(select(orders).where(' + where + '))\n'))
            self.assertEqual('UNRESOLVED', result['status'])

    def test_script_does_not_execute_audited_source_and_fits_runner(self):
        self.assertLessEqual(len(SCRIPT.read_bytes()), 49152)
        forbidden = {'exec', 'eval', 'compile', '__import__'}
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in forbidden
                             for node in ast.walk(ast.parse(SCRIPT.read_text()))))


if __name__ == '__main__':
    unittest.main()
