import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Checkbox,
  Card,
  DatePicker,
  Drawer,
  Input,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import dayjs from 'dayjs';
import type { Dayjs } from 'dayjs';
import { aiLogRangeParams } from '../../utils/aiLogRange';
import { useSearchParams } from 'react-router-dom';
import { get } from '../../utils/api';
import {
  AI_AUDIT_EVENT_FILTER_CODES,
  AI_AUDIT_STATUS_LABELS,
  aiAuditEventLabel,
  aiAuditStatusColor,
} from '../../constants/aiAuditEvents';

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
  ...AI_AUDIT_EVENT_FILTER_CODES.map((code) => ({
    label: `${aiAuditEventLabel(code)}（${code}）`,
    value: code,
  })),
];

const STATUS_OPTIONS = [
  { label: '全部状态', value: '' },
  ...Object.entries(AI_AUDIT_STATUS_LABELS).map(([value, label]) => ({ label, value })),
];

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
  // TODO-241（运维验收 OPS-26）：设置面板访问埋点量大且排障价值低，默认隐藏；需要时取消勾选或直接选该事件类型
  const [hideUsageEvents, setHideUsageEvents] = useState(true);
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
      if (hideUsageEvents && !eventType) params.set('excludeEventType', 'SETTINGS_PANEL_VIEW');
      if (status) params.set('status', status);
      if (fixedProjectId != null) {
        params.set('projectId', String(fixedProjectId));
      } else if (projectId.trim()) {
        params.set('projectId', projectId.trim());
      }
      if (defectId.trim()) params.set('defectId', defectId.trim());
      if (operator.trim()) params.set('operatorUsername', operator.trim());
      // TODO-241（运维验收 OPS-08）：按本地日期的墙上时间传参，不做时区换算——
      // 后端按 LocalDateTime 解释该参数、日志时间也按服务器本地时间保存；此前用 toISOString()
      // 会把本地零点换成 UTC（减 8 小时），晚间调用的记录被算到前一天。
      const rangeParams = aiLogRangeParams(range);
      if (rangeParams.startTime) params.set('startTime', rangeParams.startTime);
      if (rangeParams.endTime) params.set('endTime', rangeParams.endTime);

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
  }, [page, pageSize, eventType, status, projectId, defectId, operator, range, fixedProjectId, hideUsageEvents]);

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
      render: (v?: string) =>
        v ? (
          <Tooltip title={v}>
            <div>
              <div>{aiAuditEventLabel(v)}</div>
              <Text type="secondary" style={{ fontSize: 12 }}>
                {v}
              </Text>
            </div>
          </Tooltip>
        ) : (
          '—'
        ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (v?: string) =>
        v ? (
          <Tag color={aiAuditStatusColor(v)}>
            {AI_AUDIT_STATUS_LABELS[v.toLowerCase()] || v}
          </Tag>
        ) : (
          <Tag>—</Tag>
        ),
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
    <Card hoverable style={{ borderRadius: 8 }} title={<Text strong>AI 日志</Text>}>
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
        <Checkbox
          checked={hideUsageEvents}
          onChange={(event) => {
            setPage(0);
            setHideUsageEvents(event.target.checked);
          }}
        >
          隐藏「设置面板访问」埋点
        </Checkbox>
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
                <Tag>{aiAuditEventLabel(detail.eventType)}</Tag>
                {detail.eventType && (
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    {detail.eventType}
                  </Text>
                )}
                {detail.status && (
                  <Tag color={aiAuditStatusColor(detail.status)}>
                    {AI_AUDIT_STATUS_LABELS[detail.status.toLowerCase()] || detail.status}
                  </Tag>
                )}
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
                {detail.llmCalls ?? '—'}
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
