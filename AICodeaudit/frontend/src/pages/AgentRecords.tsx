import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Alert, Button, Card, Collapse, Descriptions, Drawer, Empty, Input, Pagination, Select, Space, Spin, Switch, Table, Tabs, Tag, Timeline, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined } from '@ant-design/icons';
import dayjs from 'dayjs';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import { usePageStyles } from '../hooks/usePageStyles';
import { useAgentRecordsQuery } from '../hooks/useAgentRecordsQuery';
import ExecutionBlackboard from '../components/ExecutionBlackboard';
import HoverExpandAlert from '../components/HoverExpandAlert';
import { PHASE_LABELS, PHASE_META, type ExecutionStep } from '../utils/executionSteps';
import { stepKeyLabel } from '../utils/toolNameLabels';
import { isSuperAdmin } from '../utils/authz';
import {
  AGENT_EVENT_LABELS, AGENT_ROLE_LABELS, agentEventMessage, agentRecordStatus, providerLabel, agentRecordsQuery, formatAgentValue,
  type AgentEventRecord, type AgentHistoryMessage, type AgentRecordPage, type AgentRunRecord, type AgentSessionRecord,
} from '../utils/agentRecords';

const { Text, Paragraph } = Typography;
const PAGE_SIZE = 20;
const timeLabel = (value?: string | null) => value && dayjs(value).isValid() ? dayjs(value).format('YYYY-MM-DD HH:mm:ss') : '—';
const runPath = (runId: string) => `/api/agent-records/runs/${encodeURIComponent(runId)}`;
const sessionPath = (sessionId: string) => `/api/agent-records/sessions/${encodeURIComponent(sessionId)}`;
/** 非超级管理员按项目查看：详情类请求带上 projectId，由服务端校验 run / 会话确属该项目。 */
const scopedPath = (path: string, projectId: string) =>
  projectId ? `${path}${path.includes('?') ? '&' : '?'}projectId=${encodeURIComponent(projectId)}` : path;
const SCOPE_NOTICE = {
  type: 'info' as const,
  showIcon: true,
  title: '请先指定项目',
  description: 'Agent 记录按项目查看：请在上方「项目 ID」中填写项目后查询；也可以从「审计任务」里对应任务的「Agent 记录」进入，会自动带上项目。只有超级管理员可以不指定项目、查看全部项目。',
};

function StatusTag({ status }: { status?: string | null }) {
  const meta = agentRecordStatus(status);
  return <Tag color={meta.color}>{meta.label}</Tag>;
}

function LoadError({ error, retry }: { error?: string; retry: () => void }) {
  return error ? <Alert type="error" showIcon message="记录加载失败" description={error}
    action={<Button size="small" onClick={retry}>重试</Button>} style={{ marginBottom: 12 }} /> : null;
}

function RecordedText({ text, label = '内容' }: { text?: string | null; label?: string }) {
  if (!text) return null;
  return <div style={{ minWidth: 0 }}>
    <Text type="secondary" copyable={{ text }}>{label}</Text>
    <pre style={{ margin: '6px 0 12px', padding: 12, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
      fontFamily: 'inherit', fontSize: 13, maxHeight: 360, overflow: 'auto', border: '1px solid var(--ant-color-border, #d9d9d9)', borderRadius: 6 }}>{text}</pre>
  </div>;
}

function EventMessage({ event }: { event: AgentEventRecord }) {
  const record = agentEventMessage(event);
  return <Card className={`agent-message agent-message-${record.role}`} size="small" style={{ marginBottom: 12 }} title={<Space wrap>
    <Tag>{AGENT_ROLE_LABELS[record.role] || `角色：${record.role}`}</Tag>
    {event.turn != null && <Text type="secondary">第 {event.turn} 轮</Text>}
    <Text type="secondary">{timeLabel(event.createdAt)}</Text>
    {event.model && <Text>{event.model}</Text>}
  </Space>}>
    {record.truncated && <Alert type="warning" showIcon message="该消息保存时已截断，以下不是完整内容" style={{ marginBottom: 12 }} />}
    {record.toolName && <Paragraph>工具：{record.toolName}{record.toolCallId ? ` · 调用 ${record.toolCallId}` : ''}</Paragraph>}
    <RecordedText text={record.content} label="对话内容" />
    {record.thinking && <Collapse size="small" items={[{ key: 'thinking', label: '模型返回的思考内容', children: <RecordedText text={record.thinking} /> }]} style={{ marginBottom: 12 }} />}
    <RecordedText text={record.toolCalls} label="请求调用的工具" />
    {!record.content && !record.thinking && !record.toolCalls && <Text type="secondary">该消息未保存正文。</Text>}
  </Card>;
}

function EventStep({ event }: { event: AgentEventRecord }) {
  const payload = event.payload || {};
  const failure = [payload.errorCode, payload.errorMessage].filter(Boolean).map(formatAgentValue).join(' · ');
  return <Card className="agent-step" size="small" style={{ marginBottom: 10 }} title={<Space wrap>
    <Tag>{AGENT_EVENT_LABELS[event.eventType] || event.eventType}</Tag>
    {event.status && <StatusTag status={event.status} />}
    {event.turn != null && <Text>第 {event.turn} 轮</Text>}
    {event.toolName && <Text strong>{event.toolName}</Text>}
    <Text type="secondary">{timeLabel(event.createdAt)}</Text>
  </Space>}>
    <Space wrap style={{ marginBottom: 8 }}>
      {event.model && <Text>模型：{event.model}</Text>}
      {event.durationMs != null && <Text>耗时：{event.durationMs} ms</Text>}
      {event.toolCallId && <Text type="secondary">调用：{event.toolCallId}</Text>}
      {payload.messageCount != null && <Text>输入消息：{formatAgentValue(payload.messageCount)}</Text>}
      {payload.finishReason != null && <Text>结束原因：{formatAgentValue(payload.finishReason)}</Text>}
    </Space>
    {failure && <Alert type="error" showIcon message={failure} style={{ marginBottom: 8 }} />}
    {event.truncated && <Alert type="warning" showIcon message="此步骤内容保存时已截断" style={{ marginBottom: 8 }} />}
    <Collapse size="small" items={[{
      key: String(event.id), label: event.eventType === 'TOOL_CALL' ? '查看工具输入' : event.eventType === 'TOOL_RESULT' ? '查看工具输出' : '查看步骤详情',
      children: <RecordedText text={formatAgentValue(event.payload)} />,
    }]} />
  </Card>;
}

/** PR-5：AI_MEM 运行执行过程——/runs/{runId}/execution 蛇形画布。 */
function RunBlackboard({ runId, projectId, active, autoRefresh }: { runId: string; projectId: string; active: boolean; autoRefresh: boolean }) {
  const data = useAgentRecordsQuery<{
    steps?: Array<{ key: string; status: string; durationMs?: number; detail?: string }>;
    stats?: { llmCalls?: number; toolCalls?: number; durationMs?: number; tokensIn?: number; tokensOut?: number };
  }>(scopedPath(`${runPath(runId)}/execution`, projectId), autoRefresh && active ? 4000 : 0);
  const steps: ExecutionStep[] = (data.data?.steps ?? []).map((s) => {
    // 工具步骤名翻成中文；没映射的原样显示并标记，渲染时降为次要颜色
    const display = stepKeyLabel(s.key, PHASE_LABELS);
    return {
      key: s.key,
      label: display.label,
      unmappedLabel: !display.mapped,
      status: s.status as ExecutionStep['status'],
      durationMs: s.durationMs,
      detail: s.detail,
      icon: PHASE_META[s.key]?.icon ?? 'tool',
    };
  });
  if (!data.data || steps.length === 0) return null;
  return <div style={{ marginBottom: 16 }}>
    <ExecutionBlackboard steps={steps} stats={data.data.stats} />
  </div>;
}

function RunDetail({ runId, projectId, autoRefresh }: { runId: string; projectId: string; autoRefresh: boolean }) {
  const [tab, setTab] = useState('steps');
  const [page, setPage] = useState(0);
  const [eventType, setEventType] = useState('');
  const detail = useAgentRecordsQuery<AgentRunRecord>(scopedPath(runPath(runId), projectId), autoRefresh ? 4000 : 0);
  const active = agentRecordStatus(detail.data?.status).active;
  const query = agentRecordsQuery({ page, size: PAGE_SIZE, eventType: tab === 'messages' ? 'MESSAGE' : eventType, projectId });
  const events = useAgentRecordsQuery<AgentRecordPage<AgentEventRecord>>(`${runPath(runId)}/events?${query}`, autoRefresh && active ? 4000 : 0);
  const refresh = () => { detail.refresh(); events.refresh(); };
  const record = detail.data;

  return <div>
    <Space wrap style={{ marginBottom: 16 }}>
      <Button icon={<ReloadOutlined />} onClick={refresh} loading={detail.loading || events.loading}>刷新记录</Button>
      {active && <Text type="secondary">{autoRefresh ? '运行中，每 4 秒刷新已保存记录' : '运行中，自动刷新已关闭'}</Text>}
    </Space>
    <LoadError error={detail.error} retry={detail.refresh} />
    {detail.loading && !record ? <Spin /> : record && <>
      <Descriptions column={2} size="small" style={{ marginBottom: 16 }} items={[
        { key: 'run', label: '运行编号', span: 2, children: <Text copyable style={{ overflowWrap: 'anywhere' }}>{record.runId}</Text> },
        { key: 'status', label: '状态', children: <StatusTag status={record.status} /> },
        { key: 'engine', label: '引擎', children: record.engine || '—' },
        { key: 'project', label: '项目', children: record.projectId ?? '—' },
        { key: 'task', label: '扫描任务', children: record.taskId ?? '—' },
        { key: 'model', label: '模型', span: 2, children: record.model || '未记录（可在模型步骤中查看）' },
        { key: 'start', label: '开始时间', children: timeLabel(record.startedAt || record.createdAt) },
        { key: 'end', label: '结束时间', children: timeLabel(record.completedAt) },
      ]} />
      {record.errorMessage && <Alert type="error" showIcon message="执行失败原因" description={record.errorMessage} style={{ marginBottom: 12 }} />}
      {record.recordingAvailable === false && <HoverExpandAlert type="info" message="此运行未保存 Agent 执行明细"
        description="历史版本或未启用 Agent 的扫描可能只有运行摘要，无法还原未保存的步骤与对话。" style={{ marginBottom: 12 }} />}
      {record.metrics && Object.keys(record.metrics).length > 0 && <Collapse size="small" style={{ marginBottom: 12 }} items={[{
        key: 'metrics', label: '运行统计', children: <RecordedText text={formatAgentValue(record.metrics)} />,
      }]} />}
      <RunBlackboard runId={runId} projectId={projectId} active={active} autoRefresh={autoRefresh} />
    </>}
    <Tabs activeKey={tab} onChange={(value) => { setTab(value); setPage(0); }} items={[
      { key: 'steps', label: '执行步骤' }, { key: 'messages', label: '对话内容' },
    ]} />
    {tab === 'steps' && <Select aria-label="步骤类型" value={eventType} style={{ width: 180, marginBottom: 12 }} onChange={(value) => { setEventType(value); setPage(0); }}
      options={[{ value: '', label: '全部步骤' }, ...Object.entries(AGENT_EVENT_LABELS).map(([value, label]) => ({ value, label }))]} />}
    <LoadError error={events.error} retry={events.refresh} />
    {events.loading && !events.data ? <Spin /> : <>
      {events.data?.content.length ? tab === 'messages'
        ? events.data.content.map((event) => <EventMessage key={event.id} event={event} />)
        : <Timeline className="agent-execution-timeline" items={events.data.content.map((event) => ({
          key: event.id, color: agentRecordStatus(event.status).color === 'error' ? 'red' : 'blue', content: <EventStep event={event} />,
        }))} />
        : !events.error && <Empty description={active ? '运行尚未写入这类记录，稍后刷新查看。' : tab === 'messages' ? '此运行没有保存对话内容。' : '此运行没有保存执行步骤。'} />}
      {(events.data?.totalElements || 0) > 0 && <Pagination current={page + 1} pageSize={PAGE_SIZE} total={events.data?.totalElements} showSizeChanger={false}
        showTotal={(total) => `共 ${total} 条，按发生顺序显示`} onChange={(value) => setPage(value - 1)} style={{ marginTop: 16 }} />}
    </>}
  </div>;
}

function SessionDetail({ sessionId, projectId, autoRefresh }: { sessionId: string; projectId: string; autoRefresh: boolean }) {
  const [page, setPage] = useState(0);
  const detail = useAgentRecordsQuery<AgentSessionRecord>(scopedPath(sessionPath(sessionId), projectId), autoRefresh ? 4000 : 0);
  const messages = useAgentRecordsQuery<AgentRecordPage<AgentHistoryMessage>>(`${sessionPath(sessionId)}/messages?${agentRecordsQuery({ page, size: PAGE_SIZE, projectId })}`, autoRefresh ? 4000 : 0);
  const record = detail.data;
  return <>
    <Button icon={<ReloadOutlined />} style={{ marginBottom: 16 }} loading={detail.loading || messages.loading} onClick={() => { detail.refresh(); messages.refresh(); }}>刷新会话</Button>
    <LoadError error={detail.error} retry={detail.refresh} />
    {record && <Descriptions size="small" column={2} style={{ marginBottom: 16 }} items={[
      { key: 'id', label: '会话', children: String(record.sessionId) },
      { key: 'scene', label: '场景', children: record.scene || '—' },
      { key: 'project', label: '项目', children: record.projectId ?? '—' },
      { key: 'user', label: '用户', children: record.userId ?? '—' },
      { key: 'provider', label: '模型服务', children: providerLabel(record.provider) },
      { key: 'updated', label: '最近消息', children: timeLabel(record.lastMessageAt) },
    ]} />}
    <HoverExpandAlert type="info" message="历史会话按项目与场景保存，不代表某次扫描的完整执行记录。" style={{ marginBottom: 16 }} />
    <LoadError error={messages.error} retry={messages.refresh} />
    {messages.loading && !messages.data ? <Spin /> : messages.data?.content.length ? messages.data.content.map((item) => <Card key={item.id} size="small" style={{ marginBottom: 12 }} title={<Space wrap>
      <Tag>{AGENT_ROLE_LABELS[item.role || ''] || item.role || '未知角色'}</Tag>
      {item.category && <Text type="secondary">{item.category}</Text>}
      <Text type="secondary">{timeLabel(item.timestamp)}</Text>
    </Space>}>
      {item.truncated && <Alert type="warning" showIcon message="该消息内容已截断" style={{ marginBottom: 12 }} />}
      <RecordedText text={item.content} label="对话内容" />
      {item.thinking && <Collapse size="small" items={[{ key: 'thinking', label: '模型返回的思考内容', children: <RecordedText text={item.thinking} /> }]} />}
      {!item.content && !item.thinking && <Text type="secondary">该消息未保存正文。</Text>}
      {(item.modelSnapshot || item.contextMetadata) && <Collapse size="small" style={{ marginTop: 12 }} items={[{
        key: 'metadata', label: '模型与上下文信息', children: <><RecordedText label="模型" text={formatAgentValue(item.modelSnapshot)} /><RecordedText label="上下文" text={formatAgentValue(item.contextMetadata)} /></>,
      }]} />}
    </Card>) : !messages.error && <Empty description="此会话没有保存对话内容。" />}
    {(messages.data?.totalElements || 0) > 0 && <Pagination current={page + 1} pageSize={PAGE_SIZE} total={messages.data?.totalElements} showSizeChanger={false}
      showTotal={(total) => `共 ${total} 条消息，按发生顺序显示`} onChange={(value) => setPage(value - 1)} style={{ marginTop: 16 }} />}
  </>;
}

const AgentRecords: React.FC = () => {
  const styles = usePageStyles();
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState(params.get('tab') === 'sessions' ? 'sessions' : 'runs');
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [page, setPage] = useState(0);
  const [status, setStatus] = useState('');
  const [scene, setScene] = useState('');
  const [projectInput, setProjectInput] = useState(params.get('projectId') || '');
  const [taskInput, setTaskInput] = useState(params.get('taskId') || '');
  const projectId = params.get('projectId') || '';
  const taskId = params.get('taskId') || '';
  const runId = params.get('runId');
  const sessionId = params.get('sessionId');
  const selected = tab === 'runs' ? runId : sessionId;
  // TODO-241（OPS-13）：不带项目的全局列表只有超级管理员可用（服务端 AgentRecordQueryService.requireListScope）。
  // 其他角色进入本页先引导选项目，不发注定 403 的请求。
  const scopeMissing = !isSuperAdmin() && !projectId;
  const query = agentRecordsQuery({ page, size: PAGE_SIZE, projectId, ...(tab === 'runs' ? { taskId, status } : { scene }) });
  const runs = useAgentRecordsQuery<AgentRecordPage<AgentRunRecord>>(tab === 'runs' && !scopeMissing ? `/api/agent-records/runs?${query}` : null, autoRefresh ? 4000 : 0);
  const sessions = useAgentRecordsQuery<AgentRecordPage<AgentSessionRecord>>(tab === 'sessions' && !scopeMissing ? `/api/agent-records/sessions?${query}` : null, autoRefresh ? 4000 : 0);
  const activeQuery = tab === 'runs' ? runs : sessions;

  useEffect(() => { setProjectInput(projectId); setTaskInput(taskId); setPage(0); }, [projectId, taskId]);
  useEffect(() => { setTab(params.get('tab') === 'sessions' ? 'sessions' : 'runs'); }, [params]);

  const changeSelection = (id: string | null) => {
    const next = new URLSearchParams(params);
    next.delete('runId'); next.delete('sessionId');
    if (id) next.set(tab === 'runs' ? 'runId' : 'sessionId', id);
    setParams(next);
  };
  const applyFilters = () => {
    const next = new URLSearchParams(params);
    for (const [key, value] of [['projectId', projectInput], ['taskId', taskInput]]) {
      if (value.trim()) next.set(key, value.trim()); else next.delete(key);
    }
    next.delete('runId'); next.delete('sessionId');
    setPage(0); setParams(next);
  };
  const runColumns: ColumnsType<AgentRunRecord> = [
    { title: '开始时间', width: 180, render: (_, row) => timeLabel(row.startedAt || row.createdAt) },
    { title: '运行编号', dataIndex: 'runId', ellipsis: true, width: 210, render: (value: string) => <Button type="link" size="small" onClick={() => changeSelection(value)} style={{ maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis' }}>{value}</Button> },
    { title: '项目 / 任务', width: 130, render: (_, row) => `${row.projectId ?? '—'} / ${row.taskId ?? '—'}` },
    { title: '引擎', dataIndex: 'engine', width: 130 },
    { title: '模型', dataIndex: 'model', ellipsis: true, width: 160, render: (value?: string) => value || '—' },
    { title: '状态', dataIndex: 'status', width: 100, render: (value?: string) => <StatusTag status={value} /> },
    { title: '失败原因', dataIndex: 'errorMessage', ellipsis: true, render: (value?: string) => value || '—' },
    { title: '操作', width: 105, fixed: 'right', render: (_, row) => <Button type="link" onClick={() => changeSelection(row.runId)}>查看记录</Button> },
  ];
  const sessionColumns: ColumnsType<AgentSessionRecord> = [
    { title: '最近消息', width: 180, render: (_, row) => timeLabel(row.lastMessageAt || row.createdAt) },
    { title: '会话', dataIndex: 'sessionId', width: 180, ellipsis: true },
    { title: '项目', dataIndex: 'projectId', width: 90, render: (value?: number) => value ?? '—' },
    { title: '场景', dataIndex: 'scene', width: 150 },
    { title: '用户', dataIndex: 'userId', width: 150, ellipsis: true },
    { title: '模型服务', dataIndex: 'provider', ellipsis: true, render: (value?: string | null) => providerLabel(value) },
    { title: '状态', dataIndex: 'status', width: 110, render: (value?: string) => value || '—' },
    { title: '操作', width: 100, fixed: 'right', render: (_, row) => <Button type="link" onClick={() => changeSelection(String(row.sessionId))}>查看对话</Button> },
  ];

  return <div className="workbench-page agent-records-page">
    <WorkbenchPageHeader eyebrow="AGENT OBSERVABILITY" title="Agent 记录"
      description="回看 AI 审计的历史会话，以及 AI 巡检运行的模型调用与执行步骤。"
      actions={<Space><Text type="secondary" style={{ fontSize: 12 }}>自动刷新</Text><Switch checked={autoRefresh} onChange={setAutoRefresh} aria-label="自动刷新记录" size="small" />
        <Button icon={<ReloadOutlined />} loading={activeQuery.loading} onClick={activeQuery.refresh}>刷新</Button></Space>} />
    <Card style={styles.card}>
      <Tabs activeKey={tab} onChange={(value) => {
        setTab(value); setPage(0); setStatus('');
        const next = new URLSearchParams(params); next.set('tab', value); next.delete('runId'); next.delete('sessionId'); setParams(next);
      }} items={[{ key: 'runs', label: '巡检运行' }, { key: 'sessions', label: '历史会话' }]} />
      <Space wrap style={{ marginBottom: 16 }}>
        <Input aria-label="项目 ID" placeholder="项目 ID" value={projectInput} onChange={(event) => setProjectInput(event.target.value)} onPressEnter={applyFilters} allowClear style={{ width: 130 }} />
        {tab === 'runs' && <Input aria-label="扫描任务 ID" placeholder="扫描任务 ID" value={taskInput} onChange={(event) => setTaskInput(event.target.value)} onPressEnter={applyFilters} allowClear style={{ width: 150 }} />}
        {tab === 'runs' ? <Select aria-label="运行状态" style={{ width: 130 }} value={status} onChange={(value) => { setStatus(value); setPage(0); }} options={[
          { value: '', label: '全部状态' }, { value: 'RUNNING', label: '运行中' }, { value: 'COMPLETED', label: '已完成' }, { value: 'FAILED', label: '失败' }, { value: 'CANCELLED', label: '已取消' },
        ]} /> : <Select aria-label="会话场景" value={scene} style={{ width: 170 }} onChange={(value) => { setScene(value); setPage(0); }} options={[
          { value: '', label: '全部场景' }, { value: 'audit_chat', label: '审计聊天' }, { value: 'stream_chat', label: '代码分析' }, { value: 'defect_audit', label: '漏洞审计' },
        ]} />}
        <Button type="primary" onClick={applyFilters}>查询</Button>
        <Button onClick={() => { setProjectInput(''); setTaskInput(''); setStatus(''); setScene(''); setPage(0); setParams(tab === 'sessions' ? { tab } : {}); }}>清除筛选</Button>
      </Space>
      {tab === 'sessions' && taskId && <HoverExpandAlert type="info" message={`当前显示项目 ${projectId || '全部'} 的历史会话；历史会话没有扫描任务关联，不按任务 ${taskId} 筛选。`} style={{ marginBottom: 12 }} />}
      {scopeMissing && <Alert {...SCOPE_NOTICE} style={{ marginBottom: 16 }} />}
      <LoadError error={activeQuery.error} retry={activeQuery.refresh} />
      {scopeMissing ? null : tab === 'runs' ? <Table<AgentRunRecord> rowKey="runId" loading={runs.loading && !runs.data} dataSource={runs.data?.content || []} columns={runColumns} scroll={{ x: 1250 }}
        locale={{ emptyText: runs.error ? '加载失败，请重试。' : '没有匹配的巡检运行记录。此页仅收录 AI 巡检（管理面批量模板发起的全量技能审计）的运行；项目扫描的 AI 复核轨迹请前往 AI 审计工作台的「审计日志」。' }}
        pagination={{ current: page + 1, pageSize: PAGE_SIZE, total: runs.data?.totalElements || 0, showSizeChanger: false, onChange: (value) => setPage(value - 1) }} />
        : <Table<AgentSessionRecord> rowKey="sessionId" loading={sessions.loading && !sessions.data} dataSource={sessions.data?.content || []} columns={sessionColumns} scroll={{ x: 1100 }}
          locale={{ emptyText: sessions.error ? '加载失败，请重试。' : '没有匹配的历史会话。尚未进行 AI 对话的项目不会产生会话记录。' }}
          pagination={{ current: page + 1, pageSize: PAGE_SIZE, total: sessions.data?.totalElements || 0, showSizeChanger: false, onChange: (value) => setPage(value - 1) }} />}
    </Card>
    <Drawer rootClassName="agent-records-drawer" title={tab === 'runs' ? '巡检执行记录' : '历史对话'} open={Boolean(selected)} onClose={() => changeSelection(null)} width="min(960px, 94vw)">
      {scopeMissing
        ? <Alert {...SCOPE_NOTICE} />
        : <>
          {tab === 'runs' && runId && <RunDetail key={runId} runId={runId} projectId={projectId} autoRefresh={autoRefresh} />}
          {tab === 'sessions' && sessionId && <SessionDetail key={sessionId} sessionId={sessionId} projectId={projectId} autoRefresh={autoRefresh} />}
        </>}
    </Drawer>
  </div>;
};

export default AgentRecords;
