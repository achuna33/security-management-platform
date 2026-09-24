import assert from 'node:assert/strict';
import test from 'node:test';
import { agentRecordStatus, agentEventMessage, agentRecordsUrl, agentRecordsQuery, formatAgentValue } from './agentRecords.ts';
import { canViewAgentRecords } from './authz.ts';

test('both active casing variants refresh while failed, cancelled and partial runs stay terminal', () => {
  for (const status of ['pending', 'QUEUED', 'RUNNING', 'in_progress']) assert.equal(agentRecordStatus(status).active, true);
  for (const status of ['FAILED', 'cancelled', 'TIMEOUT', 'success', 'partial_success', 'INCOMPLETE', null]) {
    assert.equal(agentRecordStatus(status).active, false);
  }
  assert.equal(agentRecordStatus('INCOMPLETE').label, '未完成');
  assert.equal(agentRecordStatus('PARTIAL').label, '部分完成');
  assert.equal(agentRecordStatus('FAILED').color, 'error');
});

test('task links preserve project/task identity and safely encode arbitrary run IDs', () => {
  const url = agentRecordsUrl({ projectId: 12, taskId: 34, runId: 'run/a?b#c' });
  const parsed = new URL(url, 'http://localhost');
  assert.equal(parsed.pathname, '/agent-records');
  assert.equal(parsed.searchParams.get('projectId'), '12');
  assert.equal(parsed.searchParams.get('taskId'), '34');
  assert.equal(parsed.searchParams.get('runId'), 'run/a?b#c');
  assert.equal(agentRecordsUrl({ projectId: null, runId: '' }), '/agent-records');
});

test('first-page query keeps page zero and removes cleared filters', () => {
  const query = new URLSearchParams(agentRecordsQuery({ page: 0, size: 20, status: '', projectId: undefined, eventType: 'MESSAGE' }));
  assert.equal(query.get('page'), '0');
  assert.equal(query.get('eventType'), 'MESSAGE');
  assert.equal(query.has('projectId'), false);
  assert.equal(query.has('status'), false);
});

test('tool-call-only assistant messages and reasoning-only responses are retained without invented answers', () => {
  const message = agentEventMessage({ id: 1, eventType: 'MESSAGE', role: 'assistant', payload: {
    reasoningContent: 'recorded model content', toolCalls: [{ id: 'call-1', function: { name: 'read_file', arguments: '{"path":"a.java"}' } }],
  } });
  assert.equal(message.content, '');
  assert.equal(message.thinking, 'recorded model content');
  assert.match(message.toolCalls, /read_file/);
  assert.equal(message.role, 'assistant');
});

test('tool responses keep structured output, invocation identity and truncation notice', () => {
  const message = agentEventMessage({ id: 2, eventType: 'MESSAGE', role: 'tool', toolName: 'read_file', toolCallId: 'call-1', truncated: true,
    payload: { content: { lines: ['<script>not executed</script>'], count: 1 } },
  });
  assert.equal(message.toolName, 'read_file');
  assert.equal(message.toolCallId, 'call-1');
  assert.deepEqual(JSON.parse(message.content), { lines: ['<script>not executed</script>'], count: 1 });
  assert.equal(message.truncated, true);
});

test('unknown events retain raw payload and unknown roles remain explicit', () => {
  assert.equal(agentEventMessage({ id: 3, eventType: 'MESSAGE', payload: null }).role, 'unknown');
  assert.equal(formatAgentValue(null), '');
  assert.equal(formatAgentValue(0), '0');
  assert.equal(formatAgentValue('raw\ntext'), 'raw\ntext');
});

test('record entry requires both menu access and existing log-read authority', () => {
  let user = {};
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => JSON.stringify(user) } });
  try {
    user = { menus: ['agent_records'], permissions: [] };
    assert.equal(canViewAgentRecords(), false);
    user = { menus: [], permissions: ['system:ai-logs:view'] };
    assert.equal(canViewAgentRecords(), false);
    user = { menus: ['agent_records'], permissions: ['system:logs:view'] };
    assert.equal(canViewAgentRecords(), true);
    user = { menus: ['agent_records'], role: 'SUPER_ADMIN' };
    assert.equal(canViewAgentRecords(), true);
  } finally {
    if (previous) Object.defineProperty(globalThis, 'localStorage', previous); else delete globalThis.localStorage;
  }
});
