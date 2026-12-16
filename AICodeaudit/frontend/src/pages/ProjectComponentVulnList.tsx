import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import {
  Card,
  Table,
  Tag,
  Typography,
  Button,
  Space,
  message,
  notification,
  Collapse,
  Empty,
  Modal,
  Select,
  Tabs,
  Tooltip,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  AlertOutlined,
  DownloadOutlined,
  ExclamationCircleOutlined,
  InfoCircleOutlined,
  LinkOutlined,
  ReloadOutlined,
  SwapOutlined,
} from '@ant-design/icons';
import { getAiConclusionTagPropsFromRecord } from '../hooks/useHitDefectsAudit';
import { get, getToken, post } from '../utils/api';
import { updateFindingStatus } from '../api/findings';
import { UNDO_REMARK } from '../components/finding/queue/queueVocabulary';
import type { FindingStatus } from '../types/finding';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useVulnIntelSync } from '../contexts/VulnIntelSyncContext';
import {
  vulnerabilityStatusLabel,
  vulnerabilityStatusTagColor,
} from '../utils/vulnerabilityStatus';
import { severityLabel } from '../utils/severityDisplay';
import { analysisEngineLabel, normalizeAnalysisEngine } from '../utils/analysisEngine';
import { componentDataSourceLabel, componentResolutionSourceLabel } from '../utils/componentDataSource';

const { Text } = Typography;
const { Panel } = Collapse;

type ComponentFinding = {
  id?: number;
  vulnId: string;
  severity?: string;
  summary?: string;
  cvssScore?: number;
  detailsUrl?: string;
  dataSource?: string;
  matchConfidence?: string;
  status?: string;
  reachable?: boolean | null;
  aiAuditConclusion?: string;
  aiAuditResult?: string;
  findingId?: number;
  vulnNo?: string;
  aiSuggestedStatus?: string;
};

type DiffRow = {
  id?: number;
  vulnId: string;
  severity?: string;
  packageName?: string;
  version?: string;
  summary?: string;
  status?: string;
};

type DiffApiResponse = {
  baseTaskId: number;
  targetTaskId: number;
  addedCount: number;
  fixedCount: number;
  unchangedCount: number;
  added: DiffRow[];
  fixed: DiffRow[];
};

type AuditTaskOption = {
  id: number;
  status: string;
  endTime?: string | null;
  revision?: string;
  engine?: string;
  /** SCAN 正式扫描 / CHAT_SNAPSHOT 对话技能快照（TODO-114） */
  taskKind?: string;
};

type ProjectComponent = {
  id: number;
  ecosystem: string;
  packageName: string;
  version: string;
  scope?: string;
  sourcePath?: string;
  direct?: boolean;
  versionResolved?: boolean;
  resolutionConfidence?: string;
  resolutionSource?: string;
  vulnCount: number;
  reachable?: boolean | null;
  findings: ComponentFinding[];
};

type ComponentsApiResponse = {
  projectId: number;
  taskId?: number;
  engine?: string;
  total: number;
  vulnerableCount: number;
  vulnCount: number;
  components: ProjectComponent[];
  warnings?: string[];
  intelSnapshot?: {
    stale?: boolean;
    totalEntries?: number;
    daysSinceLastSuccessSync?: number | null;
    staleThresholdDays?: number;
  };
};

const getSeverityColor = (severity?: string) => {
  const s = (severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'red';
  if (s === 'MEDIUM') return 'orange';
  if (s === 'LOW') return 'blue';
  return 'default';
};

const getSeverityIcon = (severity?: string) => {
  const s = (severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') {
    return <ExclamationCircleOutlined style={{ marginRight: 4 }} />;
  }
  if (s === 'MEDIUM') {
    return <AlertOutlined style={{ marginRight: 4 }} />;
  }
  return <InfoCircleOutlined style={{ marginRight: 4 }} />;
};

type ProjectComponentVulnListProps = {
  taskId?: number;
  engine?: string;
  /** 「处置…」：进工作队列并打开该漏洞的详情抽屉（处置走队列统一的弹窗，这里不再直接改状态） */
  onDispose?: (findingId: number) => void;
};

const ProjectComponentVulnList: React.FC<ProjectComponentVulnListProps> = ({ taskId, engine, onDispose }) => {
  const { id } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const tokens = useThemeTokens();
  const { status: intelStatus } = useVulnIntelSync();

  const projectId = useMemo(() => {
    return (id ? String(id) : null) || searchParams.get('projectId');
  }, [id, searchParams]);

  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<ComponentsApiResponse | null>(null);
  // 默认只看有漏洞的组件（2026-12 产品评审 F3）：全量列表是排查场景，点「显示全部」切换
  const [showVulnerableOnly, setShowVulnerableOnly] = useState(true);
  const [ecosystemFilter, setEcosystemFilter] = useState<string>('all');
  const [auditTasks, setAuditTasks] = useState<AuditTaskOption[]>([]);
  const [baseTaskId, setBaseTaskId] = useState<number | undefined>();
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffData, setDiffData] = useState<DiffApiResponse | null>(null);

  // 当前视图任务是否为对话快照（TODO-114：与正式扫描区分口径提示）
  const currentTaskIsSnapshot = useMemo(
    () => auditTasks.some((t) => t.id === data?.taskId && t.taskKind === 'CHAT_SNAPSHOT'),
    [auditTasks, data?.taskId],
  );

  const fetchComponents = useCallback(async () => {
    if (!projectId) {
      return;
    }
    setLoading(true);
    try {
      const query = new URLSearchParams();
      const requestedTaskId = taskId ?? (Number(searchParams.get('taskId') || 0) || undefined);
      const requestedEngine = engine ?? searchParams.get('engine') ?? undefined;
      if (requestedTaskId) query.set('taskId', String(requestedTaskId));
      if (requestedEngine) query.set('engine', requestedEngine);
      const response = (await get(
        `/api/projects/${projectId}/components${query.size ? `?${query.toString()}` : ''}`
      )) as ComponentsApiResponse;
      setData(response);
    } catch (err) {
      console.error('获取组件漏洞数据失败:', err);
      message.error('获取组件漏洞数据失败');
    } finally {
      setLoading(false);
    }
  }, [projectId, taskId, engine, searchParams]);

  useEffect(() => {
    fetchComponents();
  }, [fetchComponents]);

  useEffect(() => {
    if (!projectId) return;
    get<AuditTaskOption[]>(`/api/audit-tasks?projectId=${projectId}`)
      .then((tasks) => {
        const successTasks = (tasks || [])
          .filter((t) => t.status === 'success')
          .filter((t) => !data?.engine
            || normalizeAnalysisEngine(t.engine) === normalizeAnalysisEngine(data.engine))
          .sort((a, b) => (b.id ?? 0) - (a.id ?? 0));
        setAuditTasks(successTasks);
        if (successTasks.length >= 2 && data?.taskId) {
          const prev = successTasks.find((t) => t.id !== data.taskId);
          if (prev) setBaseTaskId(prev.id);
        }
      })
      .catch(() => setAuditTasks([]));
  }, [projectId, data?.taskId]);

  const fetchDiff = async () => {
    if (!projectId || !data?.taskId || !baseTaskId) {
      message.warning('请选择基准任务，且当前任务需有扫描结果');
      return;
    }
    setDiffLoading(true);
    try {
      const result = await get<DiffApiResponse>(
        `/api/projects/${projectId}/components/diff?baseTaskId=${baseTaskId}&targetTaskId=${data.taskId}`
      );
      setDiffData(result);
      setDiffOpen(true);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '对比失败');
    } finally {
      setDiffLoading(false);
    }
  };

  const reachableTag = (reachable?: boolean | null) => {
    if (reachable === true) {
      return <Tag color="orange" style={{ fontSize: 10 }}>可达</Tag>;
    }
    if (reachable === false) {
      return <Tag style={{ fontSize: 10 }}>未引用</Tag>;
    }
    return <Tag color="default" style={{ fontSize: 10 }}>未分析</Tag>;
  };

  const diffColumns: ColumnsType<DiffRow> = [
    { title: 'CVE', dataIndex: 'vulnId', key: 'vulnId', width: 140 },
    { title: '包名', dataIndex: 'packageName', key: 'packageName', ellipsis: true },
    { title: '版本', dataIndex: 'version', key: 'version', width: 100 },
    {
      // 与下方主表同写法：中文标签走 severityLabel，不再裸显英文枚举
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 90,
      render: (severity?: string) => (
        <Tag color={getSeverityColor(severity)} style={{ fontSize: 11 }}>
          {getSeverityIcon(severity)}
          {severityLabel(severity)}
        </Tag>
      ),
    },
    { title: '摘要', dataIndex: 'summary', key: 'summary', ellipsis: true },
  ];

  const exportCsv = async () => {
    if (!projectId) return;
    try {
      const token = getToken();
      const taskQuery = data?.taskId ? `&taskId=${data.taskId}` : '';
      const ecoQuery = ecosystemFilter !== 'all' ? `&ecosystem=${encodeURIComponent(ecosystemFilter)}` : '';
      const response = await fetch(
        `/api/projects/${projectId}/components/export?format=csv${taskQuery}${ecoQuery}`,
        token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
      );
      if (!response.ok) {
        throw new Error('导出失败');
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `component-vulns-${projectId}${ecosystemFilter !== 'all' ? '-' + ecosystemFilter : ''}.csv`;
      anchor.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '导出 CSV 失败');
    }
  };

  const buildComponentRiskLink = (record: ProjectComponent) => {
    const params = new URLSearchParams();
    params.set('keyword', record.packageName);
    if (record.ecosystem) params.set('ecosystem', record.ecosystem);
    if (record.version) params.set('version', record.version);
    // 真实路由是 /components（见 App.tsx）；此前写成 /component-risk，会落到兜底重定向回首页
    return `/components?${params.toString()}`;
  };

  /** 正在接受 AI 建议的台账 id：请求期间禁用该行的「一键确认」，防止重复提交 */
  const [acceptingFindingId, setAcceptingFindingId] = useState<number | null>(null);

  /**
   * 一键确认：接受 AI 建议状态。接受前的处理状态记进撤销动作——成功后 toast 提供「撤销」，
   * 与工作队列「已确认」的撤销同链路（PATCH /findings/{id}/status 改回原状态，备注「撤销误操作」留痕）。
   */
  const acceptAiSuggestion = async (registryFindingId: number, previousStatus?: string) => {
    if (!projectId) return;
    setAcceptingFindingId(registryFindingId);
    const messageKey = `accept-ai-${registryFindingId}`;
    try {
      await post(`/api/projects/${projectId}/findings/${registryFindingId}/accept-ai-suggestion`, {});
      message.open({
        key: messageKey,
        type: 'success',
        duration: 6,
        content: (
          <span>
            已接受 AI 建议状态
            <Button
              type="link"
              size="small"
              style={{ height: 20, padding: '0 4px' }}
              onClick={() => {
                message.destroy(messageKey);
                void (async () => {
                  try {
                    await updateFindingStatus(projectId, registryFindingId, {
                      status: (previousStatus || 'open') as FindingStatus,
                      remark: UNDO_REMARK,
                    });
                    message.info('已撤销这次确认');
                    fetchComponents();
                  } catch (err) {
                    message.error(err instanceof Error ? err.message : '撤销失败，请稍后重试');
                    fetchComponents();
                  }
                })();
              }}
            >
              撤销
            </Button>
          </span>
        ),
      });
      fetchComponents();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '接受 AI 建议失败');
    } finally {
      setAcceptingFindingId(null);
    }
  };

  const statusLabel = (status?: string) => vulnerabilityStatusLabel(status);

  const intelAlert = useMemo(() => {
    const snapshot = data?.intelSnapshot;
    const stale = snapshot?.stale ?? intelStatus?.stale;
    const totalEntries = snapshot?.totalEntries ?? intelStatus?.totalEntries;
    if (totalEntries === 0) {
      return {
        type: 'warning' as const,
        message: '本地漏洞库为空',
        description: '组件 CVE 匹配可能不完整，请先在系统设置 → SCA 设置中同步多生态 OSV 漏洞库。',
      };
    }
    if (stale) {
      const days = snapshot?.daysSinceLastSuccessSync ?? intelStatus?.daysSinceLastSuccessSync;
      const threshold = snapshot?.staleThresholdDays ?? intelStatus?.staleThresholdDays ?? 7;
      return {
        type: 'warning' as const,
        message: days != null ? `漏洞库已 ${days} 天未更新` : '漏洞库尚未成功更新',
        description: `超过 ${threshold} 天未同步时，SCA 结果可信度会下降。`,
      };
    }
    return null;
  }, [data, intelStatus]);

  useEffect(() => {
    if (!intelAlert) return;
    notification.warning({
      key: 'sca-intel-freshness',
      message: intelAlert.message,
      description: intelAlert.description,
      placement: 'topRight',
      duration: 4.5,
    });
  }, [intelAlert]);

  const ecosystemSummary = useMemo(() => {
    const rows = data?.components ?? [];
    const counts = new Map<string, { total: number; vulnerable: number }>();
    for (const row of rows) {
      const eco = row.ecosystem || 'unknown';
      const cur = counts.get(eco) ?? { total: 0, vulnerable: 0 };
      cur.total += 1;
      if ((row.vulnCount ?? 0) > 0) {
        cur.vulnerable += 1;
      }
      counts.set(eco, cur);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1].total - a[1].total);
  }, [data]);

  const tableData = useMemo(() => {
    let rows = data?.components ?? [];
    if (ecosystemFilter !== 'all') {
      rows = rows.filter((row) => row.ecosystem === ecosystemFilter);
    }
    if (showVulnerableOnly) {
      rows = rows.filter((row) => (row.vulnCount ?? 0) > 0);
    }
    return rows;
  }, [data, showVulnerableOnly, ecosystemFilter]);

  const findingColumns: ColumnsType<ComponentFinding> = [
    {
      title: '漏洞编号',
      dataIndex: 'vulnNo',
      key: 'vulnNo',
      width: 165,
      render: (vulnNo: string | undefined, record: Record<string, unknown>) => (
        <Text
          copyable={vulnNo ? { text: vulnNo } : undefined}
          style={{ fontFamily: 'monospace', fontSize: 11 }}
        >
          {vulnNo || (record.findingId ? `#${record.findingId}` : '—')}
        </Text>
      ),
    },
    {
      title: 'CVE / ID',
      dataIndex: 'vulnId',
      key: 'vulnId',
      width: 140,
      render: (vulnId: string, record) =>
        record.detailsUrl ? (
          <a href={record.detailsUrl} target="_blank" rel="noopener noreferrer">
            {vulnId} <LinkOutlined />
          </a>
        ) : (
          vulnId
        ),
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (severity: string) => (
        <Tag color={getSeverityColor(severity)} style={{ fontSize: 11 }}>
          {getSeverityIcon(severity)}
          {/* 统一词表：此前直接显示 HIGH / MEDIUM 等英文枚举 */}
          {severityLabel(severity)}
        </Tag>
      ),
    },
    {
      title: 'CVSS',
      dataIndex: 'cvssScore',
      key: 'cvssScore',
      width: 70,
      render: (score?: number) => (score != null ? score.toFixed(1) : '—'),
    },
    {
      title: '摘要',
      dataIndex: 'summary',
      key: 'summary',
      ellipsis: true,
    },
    {
      title: '来源',
      dataIndex: 'dataSource',
      key: 'dataSource',
      width: 90,
      // 统一词表：内部枚举（local/online/hybrid）不再当正文；未知取值正文固定「其他来源」，原文进悬浮提示
      render: (src?: string) => {
        const label = componentDataSourceLabel(src);
        return (
          <Tooltip title={label.tooltip}>
            <span>{label.text}</span>
          </Tooltip>
        );
      },
    },
    {
      title: '处理状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (status?: string) => (
        <Tag color={vulnerabilityStatusTagColor(status)} style={{ fontSize: 11 }}>
          {statusLabel(status)}
        </Tag>
      ),
    },
    {
      title: '建议状态',
      key: 'aiSuggestedStatus',
      width: 110,
      render: (_: unknown, record: ComponentFinding) => {
        if (!record.aiSuggestedStatus || record.aiSuggestedStatus === record.status) {
          return <Text type="secondary">—</Text>;
        }
        return (
          <Space size={4} direction="vertical">
            <Tag color="purple" style={{ fontSize: 11, margin: 0 }}>
              {statusLabel(record.aiSuggestedStatus)}
            </Tag>
            {record.findingId ? (
              <Button
                size="small"
                type="link"
                style={{ padding: 0, height: 'auto', fontSize: 11 }}
                disabled={acceptingFindingId === record.findingId}
                onClick={() => acceptAiSuggestion(record.findingId!, record.status)}
              >
                一键确认
              </Button>
            ) : null}
          </Space>
        );
      },
    },
    {
      title: 'AI 结论',
      key: 'aiAuditConclusion',
      width: 100,
      render: (_: unknown, record: ComponentFinding) => {
        const resolved = getAiConclusionTagPropsFromRecord(record.aiAuditResult, record.aiAuditConclusion);
        return (
          <Tag color={resolved.color} style={{ fontSize: 11 }}>
            {resolved.label}
          </Tag>
        );
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 96,
      // 全站不保留一击改状态的入口（结果体验 v2 速赢 1）：原先的「误报 / 风险接受 / 已修复 / 待处理」四个按钮
      // 直接写台账且不记理由；现在统一进工作队列的详情抽屉，理由、守卫、到期日都在那里
      render: (_: unknown, record: ComponentFinding) => {
        if (!record.id) return null;
        if (record.findingId && onDispose) {
          return (
            <Button size="small" type="link" onClick={() => onDispose(record.findingId as number)}>
              处置…
            </Button>
          );
        }
        return (
          <Tooltip title="这条组件漏洞还没有进入漏洞台账（台账未启用，或尚未随扫描登记），这里不能直接改状态">
            <Button size="small" type="link" disabled>
              处置…
            </Button>
          </Tooltip>
        );
      },
    },
  ];

  const columns: ColumnsType<ProjectComponent> = [
    {
      title: '生态',
      dataIndex: 'ecosystem',
      key: 'ecosystem',
      width: 80,
    },
    {
      title: '包名',
      dataIndex: 'packageName',
      key: 'packageName',
      ellipsis: true,
      render: (name: string, record) => (
        <Space size={4}>
          <Text style={{ fontFamily: 'monospace', fontSize: 12 }}>{name}</Text>
          <Link to={buildComponentRiskLink(record)} title="在组件漏洞页查看">
            <LinkOutlined style={{ fontSize: 11 }} />
          </Link>
        </Space>
      ),
    },
    {
      title: '版本',
      dataIndex: 'version',
      key: 'version',
      width: 120,
      render: (version: string, record) => (
        <Space size={4}>
          <Text style={{ fontFamily: 'monospace', fontSize: 12 }}>{version}</Text>
          {!record.versionResolved && (
            <Tag color="default" style={{ fontSize: 10 }}>
              未解析
            </Tag>
          )}
        </Space>
      ),
    },
    {
      title: '来源',
      dataIndex: 'resolutionSource',
      key: 'resolutionSource',
      width: 100,
      // 版本来源同样走词表：manifest / lock 这类内部取值不当正文
      render: (src?: string) => {
        const label = componentResolutionSourceLabel(src);
        return (
          <Tooltip title={label.tooltip}>
            <Tag style={{ fontSize: 11, margin: 0 }}>{label.text}</Tag>
          </Tooltip>
        );
      },
    },
    {
      title: '直接依赖',
      dataIndex: 'direct',
      key: 'direct',
      width: 96,
      render: (direct?: boolean) => (direct ? '是' : '否'),
    },
    {
      title: '漏洞数',
      dataIndex: 'vulnCount',
      key: 'vulnCount',
      width: 80,
      render: (count: number) =>
        count > 0 ? (
          <Tag color="red" style={{ fontSize: 11 }}>
            {count}
          </Tag>
        ) : (
          <Tag style={{ fontSize: 11 }}>0</Tag>
        ),
    },
    {
      title: '可达性',
      dataIndex: 'reachable',
      key: 'reachable',
      width: 80,
      render: (reachable?: boolean | null) => reachableTag(reachable),
    },
    {
      title: '文件路径',
      dataIndex: 'sourcePath',
      key: 'sourcePath',
      ellipsis: true,
      render: (path?: string) => (
        <Text type="secondary" style={{ fontSize: 11 }} ellipsis={{ tooltip: path }}>
          {path || '—'}
        </Text>
      ),
    },
  ];

  if (!projectId) {
    return (
      <Card>
        <Empty description="缺少项目 ID，请从项目详情或漏洞审计页进入" />
      </Card>
    );
  }

  return (
    <div>
      <div style={{ marginBottom: 16, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        {/* 标题由抽屉给（「组件漏洞」），这里只留口径说明与引擎 */}
        <div>
          <Text type="secondary" style={{ fontSize: 12 }}>
            基于最新成功扫描任务的 SCA 结果
            {data?.taskId ? `（任务 #${data.taskId}${currentTaskIsSnapshot ? ' · 对话快照' : ''}）` : ''}
          </Text>
          <Tag color="processing" style={{ marginTop: 6 }}>
            {analysisEngineLabel(data?.engine || engine)}
          </Tag>
        </div>
        <Space wrap>
          {auditTasks.length >= 2 && (
            <>
              <Select
                size="small"
                style={{ width: 160 }}
                placeholder="基准任务"
                value={baseTaskId}
                onChange={(v) => setBaseTaskId(v)}
                options={auditTasks
                  .filter((t) => t.id !== data?.taskId)
                  .map((t) => ({
                    value: t.id,
                    label: `#${t.id}${t.revision ? ` (${t.revision.slice(0, 8)})` : ''}${t.taskKind === 'CHAT_SNAPSHOT' ? ' · 对话快照' : ''}`,
                  }))}
              />
              <Button
                size="small"
                icon={<SwapOutlined />}
                loading={diffLoading}
                onClick={fetchDiff}
                disabled={!baseTaskId || !data?.taskId}
              >
                对比变更
              </Button>
            </>
          )}
          <Button
            size="small"
            type={showVulnerableOnly ? 'primary' : 'default'}
            onClick={() => setShowVulnerableOnly((v) => !v)}
          >
            {showVulnerableOnly ? '显示全部' : '仅有漏洞'}
          </Button>
          <Button size="small" icon={<DownloadOutlined />} onClick={exportCsv} disabled={!data?.total}>
            导出 CSV
          </Button>
          <Button size="small" icon={<ReloadOutlined />} onClick={fetchComponents} loading={loading}>
            刷新
          </Button>
        </Space>
      </div>

      <Card size="small" style={{ marginBottom: 16 }}>
        <Space size={32}>
          <span>
            组件总数：<Text strong>{data?.total ?? 0}</Text>
          </span>
          <span>
            有漏洞组件：<Text strong style={{ color: tokens.color.status.error }}>
              {data?.vulnerableCount ?? 0}
            </Text>
          </span>
          <span>
            漏洞条目：<Text strong>{data?.vulnCount ?? 0}</Text>
          </span>
        </Space>
      </Card>

      {data?.warnings && data.warnings.length > 0 && (
        <Collapse ghost style={{ marginBottom: 12 }}>
          <Panel header={`扫描警告 (${data.warnings.length})`} key="warnings">
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {data.warnings.map((w, i) => (
                <li key={i}>
                  <Text type="secondary">{w}</Text>
                </li>
              ))}
            </ul>
          </Panel>
        </Collapse>
      )}

      {ecosystemSummary.length > 0 && (
        <Tabs
          style={{ marginBottom: 12 }}
          activeKey={ecosystemFilter}
          onChange={setEcosystemFilter}
          items={[
            {
              key: 'all',
              label: `全部 (${data?.total ?? 0})`,
            },
            ...ecosystemSummary.map(([eco, stat]) => ({
              key: eco,
              label: `${eco} (${stat.total}${stat.vulnerable > 0 ? ` · ${stat.vulnerable} 漏洞` : ''})`,
            })),
          ]}
        />
      )}

      <Table<ProjectComponent>
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={tableData}
        pagination={{ pageSize: 15, showSizeChanger: true, showTotal: (t) => `共 ${t} 个组件` }}
        expandable={{
          expandedRowRender: (record) =>
            record.findings?.length ? (
              <Table<ComponentFinding>
                rowKey={(row) => String(row.id ?? row.vulnId)}
                size="small"
                columns={findingColumns}
                dataSource={record.findings}
                pagination={false}
              />
            ) : (
              <Text type="secondary">暂无已知漏洞</Text>
            ),
          rowExpandable: () => true,
        }}
        locale={{ emptyText: loading ? '加载中…' : '暂无组件扫描结果，请先完成项目扫描' }}
      />

      <Modal
        title="组件漏洞变更对比"
        open={diffOpen}
        onCancel={() => setDiffOpen(false)}
        footer={null}
        width={900}
      >
        {diffData && (
          <>
            <Text type="secondary" style={{ display: 'block', marginBottom: 12 }}>
              基准任务 #{diffData.baseTaskId} → 当前任务 #{diffData.targetTaskId} ·
              新增 {diffData.addedCount} · 修复 {diffData.fixedCount} · 未变 {diffData.unchangedCount}
            </Text>
            <Tabs
              items={[
                {
                  key: 'added',
                  label: `新增 (${diffData.addedCount})`,
                  children: (
                    <Table<DiffRow>
                      rowKey={(r) => `${r.vulnId}-${r.packageName}-${r.version}`}
                      size="small"
                      columns={diffColumns}
                      dataSource={diffData.added}
                      pagination={{ pageSize: 8 }}
                      locale={{ emptyText: '无新增漏洞' }}
                    />
                  ),
                },
                {
                  key: 'fixed',
                  label: `已修复 (${diffData.fixedCount})`,
                  children: (
                    <Table<DiffRow>
                      rowKey={(r) => `${r.vulnId}-${r.packageName}-${r.version}`}
                      size="small"
                      columns={diffColumns}
                      dataSource={diffData.fixed}
                      pagination={{ pageSize: 8 }}
                      locale={{ emptyText: '无修复项' }}
                    />
                  ),
                },
              ]}
            />
          </>
        )}
      </Modal>
    </div>
  );
};

export default ProjectComponentVulnList;
