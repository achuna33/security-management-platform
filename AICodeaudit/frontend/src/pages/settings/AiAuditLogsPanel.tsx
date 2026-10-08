import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  DatePicker,
  Drawer,
  Input,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import dayjs from 'dayjs';
import type { Dayjs } from 'dayjs';
import { useSearchParams } from 'react-router-dom';
import { get } from '../../utils/api';

const { Text, Paragraph } = Typography;
const { RangePicker } = DatePicker;

type AiAuditLogRow = {
  id: number;
  eventType?: string;
  status?: string;
  operatorUsername?: string;
  projectId?: number | null;
  systemId?: number | null;
  defectId?: number | null;
  jobId?: number | null;
  sessionId?: string | null;
  scene?: string | null;
  conversationId?: string | null;
  durationMs?: number | null;
  difyCalls?: number | null;
  llmCalls?: number | null;
  modelName?: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
  detailJson?: string | null;
  requestId?: string | null;
  createdAt?: string;
};

type PageResp = {
  content: AiAuditLogRow[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
};

const EVENT_OPTIONS = [
  { label: '全部事件', value: '' },
  { label: 'BATCH_START', value: 'BATCH_START' },
  { label: 'BATCH_COMPLETE', value: 'BATCH_COMPLETE' },
  { label: 'BATCH_JOB_CREATED', value: 'BATCH_JOB_CREATED' },
  { label: 'BATCH_JOB_CANCELLED', value: 'BATCH_JOB_CANCELLED' },
  { label: 'DEFECT_AUDIT_START', value: 'DEFECT_AUDIT_START' },
  { label: 'DEFECT_AUDIT_COMPLETE', value: 'DEFECT_AUDIT_COMPLETE' },
  { label: 'DEFECT_AUDIT_FAILED', value: 'DEFECT_AUDIT_FAILED' },
  { label: 'DEFECT_AUDIT_SKIPPED', value: 'DEFECT_AUDIT_SKIPPED' },
  { label: 'SKILL_RESOLVED（技能命中）', value: 'SKILL_RESOLVED' },
  { label: 'SKILL_HOOK_EXECUTED（技能钩子执行）', value: 'SKILL_HOOK_EXECUTED' },
  { label: 'SKILL_SCRIPT_RUN（技能脚本试运行）', value: 'SKILL_SCRIPT_RUN' },
  { label: 'SKILL_IMPORTED（技能包导入）', value: 'SKILL_IMPORTED' },
  { label: 'SKILL_REVIEWED（技能包放行）', value: 'SKILL_REVIEWED' },
  { label: 'SKILL_UNINSTALLED（技能包卸载）', value: 'SKILL_UNINSTALLED' },
  { label: 'SKILL_TOGGLED（技能开关变更）', value: 'SKILL_TOGGLED' },
  { label: 'MODEL_RESOLVED（技能引擎模型解析）', value: 'MODEL_RESOLVED' },
  { label: 'HIT_DEFECTS_SSE', value: 'HIT_DEFECTS_SSE' },
  { label: 'CHAT_REQUEST', value: 'CHAT_REQUEST' },
  { label: 'STREAM_CHAT', value: 'STREAM_CHAT' },
  { label: 'WORKFLOW_ENSURE', value: 'WORKFLOW_ENSURE' },
  { label: 'TEST_DIFY', value: 'TEST_DIFY' },
  { label: 'DIFY_STREAM_COMPLETE', value: 'DIFY_STREAM_COMPLETE' },
  { label: 'DIFY_STREAM_FAILED', value: 'DIFY_STREAM_FAILED' },
  { label: 'RAG_BUILD_START', value: 'RAG_BUILD_START' },
  { label: 'RAG_BUILD_COMPLETE', value: 'RAG_BUILD_COMPLETE' },
  { label: 'RAG_BUILD_FAILED', value: 'RAG_BUILD_FAILED' },
  { label: 'CHAT_HISTORY_CLEAR', value: 'CHAT_HISTORY_CLEAR' },
  { label: 'CODE_STORE_IMPORT（补码库导入）', value: 'CODE_STORE_IMPORT' },
  { label: 'PI_AGENT_TURN（GLM 轮次）', value: 'PI_AGENT_TURN' },
  { label: 'PI_AGENT_SCAN（技能引擎扫描）', value: 'PI_AGENT_SCAN' },
  { label: 'CHAIN_CONTRACT_PASSED（链级契约通过）', value: 'CHAIN_CONTRACT_PASSED' },
  { label: 'CHAIN_CONTRACT_REPAIRED（链级契约修复）', value: 'CHAIN_CONTRACT_REPAIRED' },
  { label: 'CHAIN_CONTRACT_VIOLATION（链级契约违规）', value: 'CHAIN_CONTRACT_VIOLATION' },
  { label: 'EDGE_INTAKE（边提议守门）', value: 'EDGE_INTAKE' },
  { label: 'PLAN_GATE_PASSED（批末守门通过）', value: 'PLAN_GATE_PASSED' },
  { label: 'PLAN_GATE_FAILED（批末守门未过）', value: 'PLAN_GATE_FAILED' },
  { label: 'AUDIT_PUBLISHED（审计结果发布）', value: 'AUDIT_PUBLISHED' },
  { label: 'DEBRIEF_COMPLETED（跨漏洞复盘）', value: 'DEBRIEF_COMPLETED' },
  { label: 'SETTINGS_PANEL_VIEW（设置面板访问）', value: 'SETTINGS_PANEL_VIEW' },
  { label: 'SETTINGS_ACTION（设置操作）', value: 'SETTINGS_ACTION' },
  { label: 'SECURITY_AGENT_REVIEW（漏洞模型复核）', value: 'SECURITY_AGENT_REVIEW' },
];

const STATUS_OPTIONS = [
  { label: '全部状态', value: '' },
  { label: 'success', value: 'success' },
  { label: 'failed', value: 'failed' },
  { label: 'skipped', value: 'skipped' },
  { label: 'cancelled', value: 'cancelled' },
  { label: 'running', value: 'running' },
];

function statusColor(status?: string) {
  switch ((status || '').toLowerCase()) {
    case 'success':
      return 'success';
    case 'failed':
      return 'error';
    case 'skipped':
      return 'default';
    case 'cancelled':
      return 'warning';
    case 'running':
      return 'processing';
    default:
      return 'default';
  }
}

type AiAuditLogsPanelProps = {
  /** 传入时锁定为项目级视图：强制查询该项目、走项目级端点、隐藏项目筛选框（工作台抽屉用）；缺省为系统全局视图（设置页用） */
  fixedProjectId?: number | null;
};

const AiAuditLogsPanel: React.FC<AiAuditLogsPanelProps> = ({ fixedProjectId = null }) => {
  const [searchParams] = useSearchParams();
  const [loading, setLoading] = useState(false);
  const [rows, setRows] = useState<AiAuditLogRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(20);
  const [eventType, setEventType] = useState(searchParams.get('eventType') || '');
  const [status, setStatus] = useState(searchParams.get('status') || '');
  const [projectId, setProjectId] = useState(
    fixedProjectId != null ? String(fixedProjectId) : searchParams.get('projectId') || '',
  );
  const [defectId, setDefectId] = useState('');
  const [operator, setOperator] = useState('');
  const [range, setRange] = useState<[Dayjs | null, Dayjs | null] | null>(null);
  const [detail, setDetail] = useState<AiAuditLogRow | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        page: String(page),
        size: String(pageSize),
        sortBy: 'createdAt',
        sortDir: 'desc',
      });
      if (eventType) params.set('eventType', eventType);
      if (status) params.set('status', status);
      if (fixedProjectId != null) {
        params.set('projectId', String(fixedProjectId));
      } else if (projectId.trim()) {
        params.set('projectId', projectId.trim());
      }
      if (defectId.trim()) params.set('defectId', defectId.trim());
      if (operator.trim()) params.set('operatorUsername', operator.trim());
      if (range?.[0]) params.set('startTime', range[0].startOf('day').toISOString());
      if (range?.[1]) params.set('endTime', range[1].endOf('day').toISOString());

      const endpoint = fixedProjectId != null
        ? `/api/ai-audit/projects/${fixedProjectId}/logs`
        : '/api/system/ai-logs';
      const data = await get<PageResp>(`${endpoint}?${params.toString()}`);
      setRows(data?.content ?? []);
      setTotal(data?.totalElements ?? 0);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 AI 日志失败');
    } finally {
      setLoading(false);
    }
  }, [page, pageSize, eventType, status, projectId, defectId, operator, range, fixedProjectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const columns: ColumnsType<AiAuditLogRow> = [
    {
      title: '时间',
      dataIndex: 'createdAt',
      width: 180,
      render: (v?: string) => (v ? dayjs(v).format('YYYY-MM-DD HH:mm:ss') : '—'),
    },
    {
      title: '事件',
      dataIndex: 'eventType',
      width: 180,
      ellipsis: true,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (v?: string) => <Tag color={statusColor(v)}>{v || '—'}</Tag>,
    },
    {
      title: '项目',
      dataIndex: 'projectId',
      width: 90,
      render: (v?: number | null) => v ?? '—',
    },
    {
      title: '漏洞',
      dataIndex: 'defectId',
      width: 90,
      render: (v?: number | null) => v ?? '—',
    },
    {
      title: '耗时',
      dataIndex: 'durationMs',
      width: 90,
      render: (v?: number | null) => (v != null ? `${v}ms` : '—'),
    },
    {
      title: '操作者',
      dataIndex: 'operatorUsername',
      width: 120,
      ellipsis: true,
    },
    {
      title: '错误摘要',
      dataIndex: 'errorMessage',
      ellipsis: true,
      render: (v?: string | null, row?: AiAuditLogRow) =>
        v || row?.errorCode ? `${row?.errorCode || ''} ${v || ''}`.trim() : '—',
    },
    {
      title: '操作',
      width: 80,
      fixed: 'right',
      render: (_, row) => (
        <Button type="link" size="small" onClick={() => setDetail(row)}>
          详情
        </Button>
      ),
    },
  ];

  return (
    <Card hoverable style={{ borderRadius: 8 }} title={<Text strong>AI 审计日志</Text>}>
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        记录单漏洞/批量 AI 审计、技能（SKILL）调用全链路——命中解析、pre_audit 钩子执行、脚本试运行、导入/放行/卸载/开关变更、技能引擎模型解析——以及聊天、RAG、链级契约等结构化事件；同时写入服务器{' '}
        <Text code>ai.log</Text>。AI 审计的 GLM 余额/协议错误会出现在{' '}
        <Text code>PI_AGENT_TURN</Text> / <Text code>PI_AGENT_SCAN</Text>。原始文件也可在「系统日志」中选择 ai.log 查看。
      </Paragraph>

      <Space wrap style={{ marginBottom: 16 }}>
        <Select
          style={{ width: 220 }}
          value={eventType}
          options={EVENT_OPTIONS}
          onChange={(v) => {
            setPage(0);
            setEventType(v);
          }}
        />
        <Select
          style={{ width: 140 }}
          value={status}
          options={STATUS_OPTIONS}
          onChange={(v) => {
            setPage(0);
            setStatus(v);
          }}
        />
        {fixedProjectId == null && (
          <Input
            style={{ width: 120 }}
            placeholder="项目 ID"
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
            allowClear
          />
        )}
        <Input
          style={{ width: 120 }}
          placeholder="漏洞 ID"
          value={defectId}
          onChange={(e) => setDefectId(e.target.value)}
          allowClear
        />
        <Input
          style={{ width: 140 }}
          placeholder="操作者"
          value={operator}
          onChange={(e) => setOperator(e.target.value)}
          allowClear
        />
        <RangePicker
          value={range}
          onChange={(v) => {
            setPage(0);
            setRange(v);
          }}
        />
        <Button
          type="primary"
          onClick={() => {
            setPage(0);
            void load();
          }}
          loading={loading}
        >
          查询
        </Button>
      </Space>

      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        scroll={{ x: 1100 }}
        pagination={{
          current: page + 1,
          pageSize,
          total,
          showSizeChanger: true,
          onChange: (p, ps) => {
            setPage(p - 1);
            setPageSize(ps);
          },
        }}
      />

      <Drawer
        title={`AI 日志详情 #${detail?.id ?? ''}`}
        open={!!detail}
        width={560}
        onClose={() => setDetail(null)}
      >
        {detail ? (
          <Space direction="vertical" style={{ width: '100%' }} size="middle">
            <div>
              <Text type="secondary">事件 / 状态</Text>
              <div>
                <Tag>{detail.eventType}</Tag>
                <Tag color={statusColor(detail.status)}>{detail.status}</Tag>
              </div>
            </div>
            <div>
              <Text type="secondary">时间</Text>
              <div>{detail.createdAt ? dayjs(detail.createdAt).format('YYYY-MM-DD HH:mm:ss') : '—'}</div>
            </div>
            <div>
              <Text type="secondary">项目 / 漏洞 / 任务</Text>
              <div>
                project={detail.projectId ?? '—'} · defect={detail.defectId ?? '—'} · job=
                {detail.jobId ?? '—'}
              </div>
            </div>
            <div>
              <Text type="secondary">场景 / 会话</Text>
              <div>
                {detail.scene || '—'} / {detail.sessionId || '—'}
              </div>
            </div>
            <div>
              <Text type="secondary">模型 / 耗时 / LLM 调用</Text>
              <div>
                {detail.modelName || '—'} · {detail.durationMs != null ? `${detail.durationMs}ms` : '—'} ·{' '}
                {detail.llmCalls ?? detail.difyCalls ?? '—'}
              </div>
            </div>
            <div>
              <Text type="secondary">操作者 / requestId</Text>
              <div>
                {detail.operatorUsername || '—'} / {detail.requestId || '—'}
              </div>
            </div>
            {(detail.errorCode || detail.errorMessage) && (
              <div>
                <Text type="secondary">错误</Text>
                <pre style={{ whiteSpace: 'pre-wrap', fontSize: 12, background: '#fafafa', padding: 12 }}>
                  {[detail.errorCode, detail.errorMessage].filter(Boolean).join('\n')}
                </pre>
              </div>
            )}
            {detail.detailJson && (
              <div>
                <Text type="secondary">详情 JSON</Text>
                <pre style={{ whiteSpace: 'pre-wrap', fontSize: 12, background: '#fafafa', padding: 12 }}>
                  {(() => {
                    try {
                      return JSON.stringify(JSON.parse(detail.detailJson), null, 2);
                    } catch {
                      return detail.detailJson;
                    }
                  })()}
                </pre>
              </div>
            )}
          </Space>
        ) : null}
      </Drawer>
    </Card>
  );
};

export default AiAuditLogsPanel;
