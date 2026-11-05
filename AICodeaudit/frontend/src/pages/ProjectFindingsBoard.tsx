import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useParams, useSearchParams, useNavigate } from 'react-router-dom';
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Drawer,
  Dropdown,
  Empty,
  Input,
  Segmented,
  Select,
  Space,
  Spin,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { MenuProps } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  AppstoreOutlined,
  BugOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  DashboardOutlined,
  FilterOutlined,
  ReloadOutlined,
  RobotOutlined,
  SyncOutlined,
  UnorderedListOutlined,
  FileProtectOutlined,
  EyeOutlined,
} from '@ant-design/icons';
import { get, patch, post } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useHitDefectsAudit } from '../hooks/useHitDefectsAudit';
import HoverExpandAlert from '../components/HoverExpandAlert';
import { buildVulnOpsUrl } from '../utils/vulnOpsNavigation';
import { formatReviewReason } from '../utils/reviewReason';
import { hasMenu } from '../utils/authz';
import { useVulnOpsIntegration } from '../contexts/VulnOpsIntegrationContext';
import {
  isVulnOpsIntegrationReady,
  VULN_OPS_INTEGRATION_REQUIRED_TIP,
} from '../config/vulnOps';
import { getRiskTagStyle } from '../themes/riskStyles';
import type { ThemeTokens } from '../themes/types';
import {
  VULNERABILITY_STATUS_OPTIONS,
  vulnerabilityStatusLabel,
  vulnerabilityStatusTagColor,
} from '../utils/vulnerabilityStatus';
import { analysisEngineLabel } from '../utils/analysisEngine';
import { AI_CONCLUSION_FILTER_OPTIONS, classifyAiConclusion } from '../utils/defectFilters';

const { Text, Title } = Typography;

type ProjectFinding = {
  id: number;
  vulnNo?: string;
  vulnOpsSyncStatus?: string;
  vulnOpsLastSyncAt?: string;
  vulnOpsLastSyncError?: string;
  projectId: number;
  kind?: string;
  fingerprint?: string;
  status?: string;
  resolutionType?: string;
  severity?: string;
  title?: string;
  assigneeUserId?: number;
  dueDate?: string;
  remark?: string;
  aiAuditResult?: string | null;
  aiAuditConclusion?: string | null;
  aiSuggestedStatus?: string;
  firstSeenAt?: string;
  lastSeenAt?: string;
  occurrenceCount?: number;
  regressionCount?: number;
};

type FindingsListResponse = {
  items: ProjectFinding[];
  total: number;
};

type SecurityAgentEvidence = {
  id: number;
  runId: number;
  auditTaskId: number;
  module: string;
  ruleKey: string;
  ruleVersion?: string;
  title: string;
  severity: string;
  filePath?: string;
  lineNumber?: number;
  confidence?: number;
  evidenceLevel?: string;
  verificationStatus?: string;
  reviewStatus?: string;
  reviewReason?: string;
  description?: string;
  recommendation?: string;
  evidenceJson?: string;
  createdAt?: string;
};

type SecurityAgentEvidenceLocation = {
  filePath?: string;
  startLine?: number;
  endLine?: number;
  symbol?: string;
};

type SecurityAgentEvidenceBundle = {
  schemaVersion: string;
  ruleVersion?: string;
  artifactSha256?: string;
  module?: string;
  ruleKey?: string;
  evidenceLevel?: string;
  signal?: string;
  line?: number;
  locations: SecurityAgentEvidenceLocation[];
  facts: Record<string, unknown>;
  redaction?: Record<string, unknown>;
  limitations: string[];
};

type BackfillResult = {
  created: number;
  linked: number;
  regressed: number;
  sastCount: number;
  scaCount: number;
};

type OpsMetrics = {
  detection?: {
    totalFindings?: number;
    sast?: number;
    sca?: number;
  };
  triage?: {
    open?: number;
    fixed?: number;
  };
  scan?: {
    lastTaskId?: number;
    engine?: string;
    lastScanAt?: string;
  };
};

type ParsedTitle = {
  headline: string;
  subtitle: string;
  full: string;
};

type ViewMode = 'list' | 'board';

const BOARD_STATUSES = VULNERABILITY_STATUS_OPTIONS.map((item) => item.key);

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const severityLevel = (severity?: string): 'high' | 'medium' | 'low' => {
  const s = (severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'high';
  if (s === 'MEDIUM') return 'medium';
  return 'low';
};

const severityLabel = (severity?: string): string => {
  switch ((severity || '').toUpperCase()) {
    case 'CRITICAL':
      return '严重';
    case 'HIGH':
      return '高危';
    case 'MEDIUM':
      return '中危';
    case 'LOW':
      return '低危';
    default:
      return severity || '未知';
  }
};

const statusAccent = (tokens: ThemeTokens, status: string): string => {
  switch (status) {
    case 'confirmed':
      return tokens.color.risk.high.fg;
    case 'false_positive':
      return tokens.color.text.tertiary;
    case 'fixed':
      return tokens.color.status.success;
    case 'fixed_candidate':
      return tokens.color.status.warning;
    case 'ignored':
      return tokens.color.text.tertiary;
    case 'risk_accepted':
      return tokens.color.status.warning;
    default:
      return tokens.color.primary;
  }
};

const parseFindingTitle = (title?: string): ParsedTitle => {
  const full = (title || '').trim();
  if (!full) {
    return { headline: '未命名漏洞', subtitle: '', full: '' };
  }

  const dotIdx = full.lastIndexOf('.');
  if (dotIdx > 0 && dotIdx < full.length - 1) {
    const beforeDot = full.slice(0, dotIdx);
    const afterDot = full.slice(dotIdx + 1);
    const shortClass = beforeDot.split(/[/\\]/).pop() || beforeDot;
    const methodName = afterDot.split(/[\s:（(]/)[0] || afterDot;
    const spaceIdx = full.indexOf(' ');
    const extra = spaceIdx > 0 ? full.slice(spaceIdx + 1).trim() : '';
    if (extra && !extra.startsWith(shortClass)) {
      return { headline: extra, subtitle: `${shortClass}.${methodName}`, full };
    }
    return { headline: methodName, subtitle: `${shortClass}.${methodName}`, full };
  }

  return { headline: full, subtitle: '', full };
};

const SCA_TITLE_SEP = ' · ';

const parseScaFingerprint = (fingerprint?: string): { packageName: string; vulnId: string } | null => {
  if (!fingerprint?.startsWith('sca|')) return null;
  const parts = fingerprint.split('|');
  if (parts.length < 5) return null;
  return { packageName: parts[3] || '', vulnId: parts[4] || '' };
};

const parseScaFromTitle = (title?: string): { packageName: string; vulnId: string } | null => {
  if (!title?.includes(SCA_TITLE_SEP)) return null;
  const idx = title.indexOf(SCA_TITLE_SEP);
  return {
    packageName: title.slice(0, idx).trim(),
    vulnId: title.slice(idx + SCA_TITLE_SEP.length).trim(),
  };
};

const getFindingDisplay = (finding: Pick<ProjectFinding, 'kind' | 'title' | 'fingerprint'>): ParsedTitle => {
  if ((finding.kind || '').toLowerCase() === 'sca') {
    const fromFp = parseScaFingerprint(finding.fingerprint);
    const fromTitle = parseScaFromTitle(finding.title);
    const packageName = fromFp?.packageName || fromTitle?.packageName || '';
    const vulnId = fromFp?.vulnId || fromTitle?.vulnId || '';
    if (packageName || vulnId) {
      return {
        headline: packageName || vulnId,
        subtitle: packageName && vulnId ? vulnId : '',
        full: packageName && vulnId ? `${packageName}${SCA_TITLE_SEP}${vulnId}` : packageName || vulnId,
      };
    }
  }
  return parseFindingTitle(finding.title);
};

const kindLabel = (kind?: string): string => {
  if (!kind) return '未知';
  if (kind.toLowerCase() === 'sast') return '代码';
  if (kind.toLowerCase() === 'sca') return '组件';
  if (kind.toLowerCase() === 'agent') return '智能审计';
  if (kind.toLowerCase() === 'llm') return '巡检';
  return kind.toUpperCase();
};

const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: '严重' },
  { value: 'HIGH', label: '高危' },
  { value: 'MEDIUM', label: '中危' },
  { value: 'LOW', label: '低危' },
] as const;

const formatDateTime = (value?: string): string => {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '-';
  return date.toLocaleString('zh-CN', { hour12: false });
};

const formatRelativeTime = (value?: string): string => {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '-';
  const diffMs = Date.now() - date.getTime();
  const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));
  if (diffDays <= 0) return '今天';
  if (diffDays === 1) return '昨天';
  if (diffDays < 7) return `${diffDays} 天前`;
  return date.toLocaleDateString('zh-CN', { month: 'short', day: 'numeric' });
};

const formatEvidenceJson = (value?: string): string => {
  if (!value) return '-';
  try {
    return JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    return value;
  }
};

const asRecord = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;

const parseEvidenceBundle = (value?: string): SecurityAgentEvidenceBundle | null => {
  if (!value) return null;
  try {
    const parsed = asRecord(JSON.parse(value));
    if (!parsed || parsed.schemaVersion !== '1.0') return null;
    const locations = Array.isArray(parsed.locations)
      ? parsed.locations
          .map((item) => asRecord(item))
          .filter((item): item is Record<string, unknown> => item !== null)
          .map((item) => ({
            filePath: typeof item.filePath === 'string' ? item.filePath : undefined,
            startLine: typeof item.startLine === 'number' ? item.startLine : undefined,
            endLine: typeof item.endLine === 'number' ? item.endLine : undefined,
            symbol: typeof item.symbol === 'string' ? item.symbol : undefined,
          }))
      : [];
    const limitations = Array.isArray(parsed.limitations)
      ? parsed.limitations.filter((item): item is string => typeof item === 'string')
      : [];
    return {
      schemaVersion: parsed.schemaVersion,
      ruleVersion: typeof parsed.ruleVersion === 'string' ? parsed.ruleVersion : undefined,
      artifactSha256:
        typeof parsed.artifactSha256 === 'string' ? parsed.artifactSha256 : undefined,
      module: typeof parsed.module === 'string' ? parsed.module : undefined,
      ruleKey: typeof parsed.ruleKey === 'string' ? parsed.ruleKey : undefined,
      evidenceLevel:
        typeof parsed.evidenceLevel === 'string' ? parsed.evidenceLevel : undefined,
      signal: typeof parsed.signal === 'string' ? parsed.signal : undefined,
      line: typeof parsed.line === 'number' ? parsed.line : undefined,
      locations,
      facts: asRecord(parsed.facts) || {},
      redaction: asRecord(parsed.redaction) || undefined,
      limitations,
    };
  } catch {
    return null;
  }
};

const formatEvidenceValue = (value: unknown): string => {
  if (value == null) return '-';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
};

const verificationStatusMeta = (status?: string): { label: string; color: string } => {
  switch ((status || '').toUpperCase()) {
    case 'STATIC_EVIDENCE':
    case 'STATIC_DETECTED':
      return { label: '静态发现', color: 'default' };
    case 'AI_ACCEPTED':
      return { label: 'AI 已接受', color: 'processing' };
    case 'AI_REJECTED':
      return { label: 'AI 已驳回', color: 'error' };
    case 'VERIFY_PLANNED':
      return { label: '待验证', color: 'warning' };
    case 'VERIFY_RUNNING':
      return { label: '验证中', color: 'processing' };
    case 'VERIFIED':
      return { label: '已确认', color: 'success' };
    case 'DISPROVED':
      return { label: '已排除', color: 'default' };
    case 'INCONCLUSIVE':
      return { label: '证据不足', color: 'warning' };
    case 'SKIPPED_POLICY':
      return { label: '策略跳过', color: 'default' };
    case 'SKIPPED_ENVIRONMENT':
      return { label: '环境不足', color: 'default' };
    case 'VERIFY_ERROR':
      return { label: '验证异常', color: 'error' };
    default:
      return { label: status || '-', color: 'default' };
  }
};

const evidenceLevelColor = (level?: string): string => {
  switch ((level || '').toUpperCase()) {
    case 'E4':
      return 'success';
    case 'E3':
      return 'processing';
    case 'E2':
      return 'warning';
    default:
      return 'default';
  }
};

const reviewStatusMeta = (status?: string): { label: string; color: string } => {
  switch ((status || '').toUpperCase()) {
    case 'ACCEPTED':
      return { label: 'AI 接受', color: 'processing' };
    case 'REJECTED':
      return { label: 'AI 驳回', color: 'error' };
    case 'ERROR':
      return { label: '复核异常', color: 'warning' };
    case 'UNREVIEWED':
      return { label: '未复核', color: 'default' };
    default:
      return { label: status || '-', color: 'default' };
  }
};

const vulnOpsSyncMeta = (status?: string): { label: string; color: string } => {
  switch ((status || '').toLowerCase()) {
    case 'synced':
      return { label: '已同步', color: 'success' };
    case 'failed':
      return { label: '失败', color: 'error' };
    case 'partial':
      return { label: '部分失败', color: 'warning' };
    case 'pending':
      return { label: '待同步', color: 'processing' };
    default:
      return { label: '未同步', color: 'default' };
  }
};

const sortFindings = (items: ProjectFinding[]): ProjectFinding[] => {
  return [...items].sort((a, b) => {
    const sa = SEVERITY_ORDER[(a.severity || '').toUpperCase()] ?? 99;
    const sb = SEVERITY_ORDER[(b.severity || '').toUpperCase()] ?? 99;
    if (sa !== sb) return sa - sb;
    return (b.id ?? 0) - (a.id ?? 0);
  });
};

const SeverityBadge: React.FC<{ severity?: string; tokens: ThemeTokens }> = ({ severity, tokens }) => {
  if (!severity) return <Text type="secondary">-</Text>;
  const level = severityLevel(severity);
  const style = getRiskTagStyle(
    tokens,
    level === 'high' ? '高风险' : level === 'medium' ? '中风险' : '低风险'
  );
  return (
    <span style={{ ...style, fontSize: 11, padding: '2px 8px', lineHeight: '20px', whiteSpace: 'nowrap' }}>
      {severityLabel(severity)}
    </span>
  );
};

type EditableSeverityBadgeProps = {
  severity?: string;
  tokens: ThemeTokens;
  loading?: boolean;
  onChange: (severity: string) => void;
};

const EditableSeverityBadge: React.FC<EditableSeverityBadgeProps> = ({
  severity,
  tokens,
  loading,
  onChange,
}) => {
  const normalized = (severity || '').toUpperCase();
  const menuItems: MenuProps['items'] = SEVERITY_OPTIONS.map((option) => ({
    key: option.value,
    label: <SeverityBadge severity={option.value} tokens={tokens} />,
    disabled: loading,
  }));

  return (
    <Dropdown
      menu={{
        items: menuItems,
        onClick: ({ key }) => {
          if (key !== normalized) {
            onChange(String(key));
          }
        },
      }}
      trigger={['click']}
      disabled={loading}
    >
      <span
        style={{
          cursor: loading ? 'wait' : 'pointer',
          opacity: loading ? 0.65 : 1,
          display: 'inline-flex',
        }}
      >
        <SeverityBadge severity={severity} tokens={tokens} />
      </span>
    </Dropdown>
  );
};

type EditableStatusTagProps = {
  status?: string;
  loading?: boolean;
  onChange: (status: string) => void;
};

const EditableStatusTag: React.FC<EditableStatusTagProps> = ({ status, loading, onChange }) => {
  const current = status || 'open';
  const menuItems: MenuProps['items'] = VULNERABILITY_STATUS_OPTIONS.map((option) => ({
    key: option.key,
    label: (
      <Tag color={vulnerabilityStatusTagColor(option.key)} style={{ margin: 0, fontSize: 11 }}>
        {option.label}
      </Tag>
    ),
    disabled: loading,
  }));

  return (
    <Dropdown
      menu={{
        items: menuItems,
        onClick: ({ key }) => {
          if (key !== current) {
            onChange(String(key));
          }
        },
      }}
      trigger={['click']}
      disabled={loading}
    >
      <Tag
        color={vulnerabilityStatusTagColor(current)}
        style={{
          margin: 0,
          fontSize: 11,
          cursor: loading ? 'wait' : 'pointer',
          opacity: loading ? 0.65 : 1,
        }}
      >
        {vulnerabilityStatusLabel(current)}
      </Tag>
    </Dropdown>
  );
};

type FindingCardProps = {
  finding: ProjectFinding;
  tokens: ThemeTokens;
  onOpenAgentEvidence?: (finding: ProjectFinding) => void;
};

const FindingCard: React.FC<FindingCardProps> = ({ finding, tokens, onOpenAgentEvidence }) => {
  const parsed = getFindingDisplay(finding);
  const level = severityLevel(finding.severity);
  const stripeColor =
    level === 'high'
      ? tokens.color.risk.high.fg
      : level === 'medium'
        ? tokens.color.risk.medium.fg
        : tokens.color.risk.low.fg;

  return (
    <Tooltip title={parsed.full || parsed.headline} placement="topLeft" mouseEnterDelay={0.35}>
      <div
        style={{
          flexShrink: 0,
          background: tokens.color.bg.elevated,
          border: `1px solid ${tokens.color.border.subtle}`,
          borderRadius: 8,
          padding: '10px 12px 10px 14px',
          position: 'relative',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            position: 'absolute',
            left: 0,
            top: 0,
            bottom: 0,
            width: 3,
            background: stripeColor,
          }}
        />
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
          <Text strong style={{ fontSize: 13, flex: 1, minWidth: 0 }} ellipsis>
            {parsed.headline}
          </Text>
          <Space size={4}>
            <Text type="secondary" style={{ fontSize: 11, flexShrink: 0, fontFamily: 'monospace' }}>
              {finding.vulnNo || `#${finding.id}`}
            </Text>
            {(finding.kind || '').toLowerCase() === 'agent' && (
              <Tooltip title="查看 Agent 证据">
                <Button
                  type="text"
                  size="small"
                  icon={<EyeOutlined />}
                  aria-label="查看 Agent 证据"
                  onClick={() => onOpenAgentEvidence?.(finding)}
                />
              </Tooltip>
            )}
          </Space>
        </div>
        {parsed.subtitle && (
          <Text
            type="secondary"
            style={{ fontSize: 11, fontFamily: 'monospace', display: 'block', marginBottom: 6 }}
            ellipsis
          >
            {parsed.subtitle}
          </Text>
        )}
        <Space size={4} wrap>
          <SeverityBadge severity={finding.severity} tokens={tokens} />
          <Tag style={{ margin: 0, fontSize: 10 }}>{kindLabel(finding.kind)}</Tag>
          <Tag color={vulnOpsSyncMeta(finding.vulnOpsSyncStatus).color} style={{ margin: 0, fontSize: 10 }}>
            {vulnOpsSyncMeta(finding.vulnOpsSyncStatus).label}
          </Tag>
          {finding.aiSuggestedStatus && (
            <Tag icon={<RobotOutlined />} color="processing" style={{ margin: 0, fontSize: 10 }}>
              AI
            </Tag>
          )}
        </Space>
      </div>
    </Tooltip>
  );
};

type ProjectFindingsBoardProps = {
  taskId?: number;
  engine?: string;
};

const ProjectFindingsBoard: React.FC<ProjectFindingsBoardProps> = ({ taskId, engine }) => {
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const { id } = useParams<{ id?: string }>();
  const [searchParams] = useSearchParams();
  const projectId = useMemo(
    () => (id ? String(id) : null) || searchParams.get('projectId'),
    [id, searchParams]
  );
  const projectName = searchParams.get('projectName');
  const { configured: vulnOpsConfigured, loading: vulnOpsIntegrationLoading } = useVulnOpsIntegration();
  const hasVulnOpsMenu = hasMenu('vuln_ops') || hasMenu('vuln_ops_vulnerabilities');
  const canOpenVulnOps = hasVulnOpsMenu
    && isVulnOpsIntegrationReady(vulnOpsIntegrationLoading, vulnOpsConfigured);
  const scopedTaskId = taskId ?? (Number(searchParams.get('taskId') || 0) || undefined);
  const scopedEngine = engine ?? searchParams.get('engine') ?? undefined;

  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [vulnOpsSyncing, setVulnOpsSyncing] = useState(false);
  const [findings, setFindings] = useState<ProjectFinding[]>([]);
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [opsMetrics, setOpsMetrics] = useState<OpsMetrics | null>(null);
  const [pendingAutoClose, setPendingAutoClose] = useState<ProjectFinding[]>([]);
  const [actionId, setActionId] = useState<number | null>(null);
  const [updatingField, setUpdatingField] = useState<{ id: number; field: 'severity' | 'status' } | null>(null);
  const [backfillHint, setBackfillHint] = useState<string | null>(null);
  const [keyword, setKeyword] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [kindFilter, setKindFilter] = useState<string>('all');
  const [aiConclusionFilter, setAiConclusionFilter] = useState<string>('all');
  const [reviewReauditing, setReviewReauditing] = useState(false);
  // G9（2026-11-04）：复核项定向批量重审（后台任务模式；桶筛选在服务端收窄候选）
  const reviewReaudit = useHitDefectsAudit({
    onComplete: () => {
      setReviewReauditing(false);
      message.success('复核项批量重审已结束');
    },
    onError: (msg) => {
      setReviewReauditing(false);
      message.error(`复核项批量重审失败：${msg}`);
    },
  });
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [viewMode, setViewMode] = useState<ViewMode>('list');
  const [showEmptyColumns, setShowEmptyColumns] = useState(false);
  const [agentEvidenceOpen, setAgentEvidenceOpen] = useState(false);
  const [agentEvidenceLoading, setAgentEvidenceLoading] = useState(false);
  const [selectedAgentFinding, setSelectedAgentFinding] = useState<ProjectFinding | null>(null);
  const [agentEvidence, setAgentEvidence] = useState<SecurityAgentEvidence[]>([]);

  const fetchFindings = useCallback(async () => {
    if (!projectId) {
      return { items: [] as ProjectFinding[], total: 0 };
    }
    const listRes = await get<FindingsListResponse>(
      `/api/projects/${projectId}/findings?page=0&size=500`
    );
    return {
      items: listRes.items || [],
      total: listRes.total ?? listRes.items?.length ?? 0,
    };
  }, [projectId]);

  const syncFromSnapshots = useCallback(async (options?: { silent?: boolean }) => {
    if (!projectId) return null;
    setSyncing(true);
    try {
      const taskQuery = scopedTaskId ? `?taskId=${scopedTaskId}` : '';
      const result = await post<BackfillResult>(
        `/api/projects/${projectId}/findings/backfill${taskQuery}`,
        {}
      );
      const synced = (result.created ?? 0) + (result.linked ?? 0);
      if (synced > 0) {
        const hint = `已从扫描结果同步 ${synced} 条台账（新建 ${result.created ?? 0}，关联 ${result.linked ?? 0}）`;
        setBackfillHint(hint);
        if (!options?.silent) {
          message.success(hint);
        }
      } else if (!options?.silent) {
        message.info('台账已是最新，无需从扫描结果同步');
      }
      return result;
    } catch (error) {
      if (!options?.silent) {
        message.error(error instanceof Error ? error.message : '从扫描结果同步台账失败');
      }
      throw error;
    } finally {
      setSyncing(false);
    }
  }, [projectId, scopedTaskId]);

  const loadData = useCallback(async (autoBackfill = true) => {
    if (!projectId) return;
    setLoading(true);
    try {
      if (autoBackfill) {
        await syncFromSnapshots({ silent: true });
      }
      const metricsQuery = new URLSearchParams();
      if (scopedTaskId) metricsQuery.set('taskId', String(scopedTaskId));
      if (scopedEngine) metricsQuery.set('engine', scopedEngine);
      const [list, metrics, pendingRes] = await Promise.all([
        fetchFindings(),
        get<OpsMetrics>(
          `/api/projects/${projectId}/ops-metrics${
            metricsQuery.size ? `?${metricsQuery.toString()}` : ''
          }`
        ),
        get<ProjectFinding[]>(`/api/projects/${projectId}/findings/pending-auto-close`),
      ]);
      setFindings(list.items);
      setFindingsTotal(list.total);
      setOpsMetrics(metrics);
      setPendingAutoClose(pendingRes || []);
    } catch (error) {
      console.error(error);
      message.error('加载漏洞运营数据失败');
    } finally {
      setLoading(false);
    }
  }, [projectId, fetchFindings, syncFromSnapshots, scopedTaskId, scopedEngine]);

  const syncToVulnOps = useCallback(async () => {
    if (!projectId) return;
    setVulnOpsSyncing(true);
    try {
      const result = await post<{
        findingCount: number;
        totalFindings?: number;
        skipped?: number;
        created: number;
        updated: number;
        partial?: number;
        failed: number;
        error?: string;
      }>(`/api/integrations/vuln-ops/finding-sync/projects/${projectId}`, {});
      if ((result.findingCount ?? 0) === 0) {
        message.info(
          `无已确认漏洞可同步（台账 ${result.totalFindings ?? 0} 条，已跳过 ${result.skipped ?? 0} 条未确认项）`
        );
      } else if ((result.partial ?? 0) > 0) {
        message.warning(
          `同步完成，但有 ${result.partial} 条需复核（新建 ${result.created ?? 0}，更新 ${result.updated ?? 0}，失败 ${result.failed ?? 0}）`
        );
      } else if ((result.failed ?? 0) > 0) {
        message.warning(
          `同步完成：新建 ${result.created ?? 0} 条，更新 ${result.updated ?? 0} 条，失败 ${result.failed} 条${
            result.error ? `（${result.error}）` : ''
          }`
        );
      } else {
        message.success(
          `已同步 ${result.findingCount} 条已确认漏洞（新建 ${result.created ?? 0}，更新 ${result.updated ?? 0}，跳过 ${result.skipped ?? 0} 条）`
        );
      }
    } catch (error) {
      message.error(error instanceof Error ? error.message : '同步到漏洞运营失败');
    } finally {
      setVulnOpsSyncing(false);
      void loadData(false);
    }
  }, [loadData, projectId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const filteredFindings = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return findings.filter((f) => {
      if (statusFilter !== 'all' && (f.status || 'open') !== statusFilter) return false;
      if (severityFilter !== 'all' && (f.severity || '').toUpperCase() !== severityFilter) return false;
      if (kindFilter !== 'all' && (f.kind || '').toLowerCase() !== kindFilter) return false;
      if (aiConclusionFilter !== 'all' && classifyAiConclusion(f) !== aiConclusionFilter) return false;
      if (!kw) return true;
      const haystack = [f.title, f.remark, f.fingerprint, String(f.id), f.kind, f.severity]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(kw);
    });
  }, [findings, keyword, severityFilter, kindFilter, statusFilter, aiConclusionFilter]);

  const grouped = useMemo(() => {
    const map: Record<string, ProjectFinding[]> = {};
    BOARD_STATUSES.forEach((status) => {
      map[status] = [];
    });
    filteredFindings.forEach((finding) => {
      const status = finding.status || 'open';
      if (!map[status]) map[status] = [];
      map[status].push(finding);
    });
    BOARD_STATUSES.forEach((status) => {
      map[status] = sortFindings(map[status] || []);
    });
    return map;
  }, [filteredFindings]);

  const statusCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    BOARD_STATUSES.forEach((s) => {
      counts[s] = grouped[s]?.length ?? 0;
    });
    return counts;
  }, [grouped]);

  const visibleBoardStatuses = useMemo(() => {
    if (showEmptyColumns) return BOARD_STATUSES;
    const nonEmpty = BOARD_STATUSES.filter((s) => (statusCounts[s] ?? 0) > 0);
    return nonEmpty.length > 0 ? nonEmpty : ['open'];
  }, [showEmptyColumns, statusCounts]);

  const stats = useMemo(() => {
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    findings.forEach((f) => {
      const s = (f.severity || '').toUpperCase();
      if (s === 'CRITICAL') bySeverity.critical += 1;
      else if (s === 'HIGH') bySeverity.high += 1;
      else if (s === 'MEDIUM') bySeverity.medium += 1;
      else if (s === 'LOW') bySeverity.low += 1;
    });
    return {
      total: findingsTotal,
      open: statusCounts.open ?? 0,
      fixed: statusCounts.fixed ?? 0,
      bySeverity,
    };
  }, [findings, findingsTotal, statusCounts]);

  const tableData = useMemo(() => sortFindings(filteredFindings), [filteredFindings]);

  const applyFindingUpdate = useCallback((updated: ProjectFinding) => {
    setFindings((prev) => prev.map((item) => (item.id === updated.id ? { ...item, ...updated } : item)));
  }, []);

  const handleUpdateSeverity = useCallback(async (findingId: number, severity: string) => {
    if (!projectId) return;
    setUpdatingField({ id: findingId, field: 'severity' });
    try {
      const updated = await patch<ProjectFinding>(
        `/api/projects/${projectId}/findings/${findingId}/severity`,
        { severity }
      );
      applyFindingUpdate(updated);
      message.success('等级已更新');
    } catch {
      message.error('更新等级失败');
    } finally {
      setUpdatingField(null);
    }
  }, [projectId, applyFindingUpdate]);

  const handleUpdateStatus = useCallback(async (findingId: number, status: string, resolutionType?: string) => {
    if (!projectId) return;
    setUpdatingField({ id: findingId, field: 'status' });
    try {
      const updated = await patch<ProjectFinding>(
        `/api/projects/${projectId}/findings/${findingId}/status`,
        resolutionType ? { status, resolutionType } : { status }
      );
      applyFindingUpdate(updated);
      message.success('状态已更新');
    } catch {
      message.error('更新状态失败');
    } finally {
      setUpdatingField(null);
    }
  }, [projectId, applyFindingUpdate]);

  const openAgentEvidence = useCallback(async (finding: ProjectFinding) => {
    setSelectedAgentFinding(finding);
    setAgentEvidenceOpen(true);
    setAgentEvidenceLoading(true);
    try {
      const evidence = await get<SecurityAgentEvidence[]>(
        `/api/projects/${finding.projectId}/security-agent/findings/${finding.id}/evidence`
      );
      setAgentEvidence(evidence || []);
    } catch (error) {
      setAgentEvidence([]);
      message.error(error instanceof Error ? error.message : '加载 Agent 证据失败');
    } finally {
      setAgentEvidenceLoading(false);
    }
  }, []);

  const columns: ColumnsType<ProjectFinding> = useMemo(
    () => [
      {
        title: '漏洞编号',
        dataIndex: 'vulnNo',
        width: 148,
        render: (vulnNo: string, record) => (
          <Text
            copyable={vulnNo ? { text: vulnNo } : undefined}
            style={{ fontSize: 12, fontFamily: 'monospace', color: tokens.color.primary }}
          >
            {vulnNo || `#${record.id}`}
          </Text>
        ),
      },
      {
        title: '漏洞',
        dataIndex: 'title',
        ellipsis: true,
        render: (_: string, record) => {
          const parsed = getFindingDisplay(record);
          return (
            <div style={{ minWidth: 0 }}>
              <Text strong style={{ fontSize: 13, display: 'block' }} ellipsis={{ tooltip: parsed.full }}>
                {parsed.headline}
              </Text>
              {parsed.subtitle && (
                <Text type="secondary" style={{ fontSize: 11, fontFamily: 'monospace' }} ellipsis>
                  {parsed.subtitle}
                </Text>
              )}
            </div>
          );
        },
      },
      {
        title: '等级',
        dataIndex: 'severity',
        width: 80,
        render: (severity: string, record) => (
          <EditableSeverityBadge
            severity={severity}
            tokens={tokens}
            loading={updatingField?.id === record.id && updatingField.field === 'severity'}
            onChange={(value) => handleUpdateSeverity(record.id, value)}
          />
        ),
      },
      {
        title: '类型',
        dataIndex: 'kind',
        width: 72,
        render: (kind: string) => (
          <Tag style={{ margin: 0, fontSize: 11 }}>{kindLabel(kind)}</Tag>
        ),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 96,
        render: (status: string, record) => (
          <EditableStatusTag
            status={status}
            loading={updatingField?.id === record.id && updatingField.field === 'status'}
            onChange={(value) => handleUpdateStatus(record.id, value)}
          />
        ),
      },
      {
        title: '运营同步',
        dataIndex: 'vulnOpsSyncStatus',
        width: 122,
        render: (_: string, record) => {
          const meta = vulnOpsSyncMeta(record.vulnOpsSyncStatus);
          const details = [
            record.vulnOpsLastSyncAt ? `时间：${formatDateTime(record.vulnOpsLastSyncAt)}` : '',
            record.vulnOpsLastSyncError ? `错误：${record.vulnOpsLastSyncError}` : '',
          ].filter(Boolean).join('\n');
          return (
            <Tooltip title={details || undefined}>
              <Tag color={meta.color} style={{ margin: 0, fontSize: 11 }}>
                {meta.label}
              </Tag>
            </Tooltip>
          );
        },
      },
      {
        title: '最近出现',
        dataIndex: 'lastSeenAt',
        width: 168,
        render: (_: string, record) => {
          const v = record.lastSeenAt || record.firstSeenAt;
          const formatted = formatDateTime(v);
          return (
            <Tooltip title={v ? formatRelativeTime(v) : undefined}>
              <Text type="secondary" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                {formatted}
              </Text>
            </Tooltip>
          );
        },
      },
      {
        title: '',
        key: 'agentEvidence',
        width: 108,
        align: 'center',
        render: (_: unknown, record) => {
          const kind = (record.kind || '').toLowerCase();
          if (kind === 'agent') {
            return (
              <Tooltip title="查看 Agent 证据">
                <Button
                  type="text"
                  icon={<EyeOutlined />}
                  aria-label="查看 Agent 证据"
                  onClick={() => openAgentEvidence(record)}
                />
              </Tooltip>
            );
          }
          if (kind === 'llm') {
            /* 处置三选（呈现设计 §4.4）：控制缺失的关闭路径是决策不是改码——归因随行留痕 */
            const items: MenuProps['items'] = [
              { key: 'control_added', label: '加控制（入口层已补齐）' },
              { key: 'upstream_covered', label: '上游已覆盖（网关/统一鉴权）' },
              { key: 'risk_accepted', label: '风险接受（内部接口/豁免）' },
            ];
            const disabled = record.status === 'fixed' || record.status === 'risk_accepted';
            return (
              <Dropdown
                menu={{
                  items,
                  onClick: ({ key }) => {
                    if (key === 'risk_accepted') {
                      handleUpdateStatus(record.id, 'risk_accepted', 'risk_accepted');
                    } else {
                      handleUpdateStatus(record.id, 'fixed', key);
                    }
                  },
                }}
                disabled={disabled || (updatingField?.id === record.id && updatingField.field === 'status')}
              >
                <Button size="small" disabled={disabled}>处置…</Button>
              </Dropdown>
            );
          }
          return null;
        },
      },
    ],
    [handleUpdateSeverity, handleUpdateStatus, openAgentEvidence, tokens, updatingField]
  );

  const handleConfirmAutoClose = async (findingId: number) => {
    if (!projectId) return;
    setActionId(findingId);
    try {
      await post(`/api/projects/${projectId}/findings/${findingId}/confirm-auto-close`, {});
      message.success('已确认自动关闭');
      await loadData(false);
    } catch {
      message.error('确认失败');
    } finally {
      setActionId(null);
    }
  };

  const handleRejectAutoClose = async (findingId: number) => {
    if (!projectId) return;
    setActionId(findingId);
    try {
      await post(`/api/projects/${projectId}/findings/${findingId}/reject-auto-close`, {});
      message.success('已驳回自动关闭');
      await loadData(false);
    } catch {
      message.error('驳回失败');
    } finally {
      setActionId(null);
    }
  };

  if (!projectId) {
    return (
      <Card>
        <Empty description="请从项目入口进入，URL 需包含 projectId 参数" />
      </Card>
    );
  }

  const emptyColumnCount = BOARD_STATUSES.filter((s) => (statusCounts[s] ?? 0) === 0).length;

  return (
    <div
      style={{
        background: tokens.color.bg.surface,
        borderRadius: 12,
        border: `1px solid ${tokens.color.border.subtle}`,
        padding: 20,
      }}
    >
      <Spin spinning={loading || syncing}>
        <Space direction="vertical" size={14} style={{ width: '100%' }}>
          {/* 页头 */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
              <div
                style={{
                  width: 36,
                  height: 36,
                  borderRadius: 8,
                  background: tokens.color.interactive.selectedBg,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                <DashboardOutlined style={{ fontSize: 18, color: tokens.color.primary }} />
              </div>
              <div>
                <Title level={5} style={{ margin: 0 }}>
                  漏洞运营
                </Title>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  本次扫描检出 {opsMetrics?.detection?.totalFindings ?? '-'} 条
                  （SAST {opsMetrics?.detection?.sast ?? 0} + SCA {opsMetrics?.detection?.sca ?? 0}）
                  · 台账 {stats.total} 条
                  {(opsMetrics?.triage?.fixed ?? 0) > 0 ? `（含已关闭 ${opsMetrics?.triage?.fixed}）` : ''}
                  · 待处理 {stats.open}
                  · 高危及以上 {stats.bySeverity.critical + stats.bySeverity.high}
                </Text>
                <Space size={6} wrap style={{ marginTop: 6 }}>
                  <Tag color="processing" style={{ margin: 0 }}>
                    扫描统计：{analysisEngineLabel(opsMetrics?.scan?.engine || scopedEngine)}
                  </Tag>
                  {(opsMetrics?.scan?.lastTaskId || scopedTaskId) && (
                    <Tag style={{ margin: 0 }}>
                      任务 #{opsMetrics?.scan?.lastTaskId || scopedTaskId}
                    </Tag>
                  )}
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    下方台账保留跨引擎生命周期与处置历史
                  </Text>
                </Space>
              </div>
            </div>
            <Space wrap>
              {hasVulnOpsMenu && projectId && (
                <>
                  <Button
                    icon={<SyncOutlined />}
                    loading={vulnOpsSyncing}
                    disabled={!canOpenVulnOps}
                    onClick={() => {
                      if (!canOpenVulnOps) {
                        message.warning(VULN_OPS_INTEGRATION_REQUIRED_TIP);
                        return;
                      }
                      void syncToVulnOps();
                    }}
                    title={canOpenVulnOps ? '仅同步已确认为漏洞的台账项' : VULN_OPS_INTEGRATION_REQUIRED_TIP}
                  >
                    同步到漏洞运营
                  </Button>
                  <Button
                    icon={<FileProtectOutlined />}
                    disabled={!canOpenVulnOps}
                    title={canOpenVulnOps ? undefined : VULN_OPS_INTEGRATION_REQUIRED_TIP}
                    onClick={() => {
                      if (!canOpenVulnOps) {
                        message.warning(VULN_OPS_INTEGRATION_REQUIRED_TIP);
                        return;
                      }
                      navigate(buildVulnOpsUrl({
                        projectId,
                        projectName,
                        targetPath: '/vulnerabilities',
                      }));
                    }}
                  >
                    漏洞运营台账
                  </Button>
                </>
              )}
              <Segmented
                value={viewMode}
                onChange={(v) => setViewMode(v as ViewMode)}
                options={[
                  { label: '列表', value: 'list', icon: <UnorderedListOutlined /> },
                  { label: '看板', value: 'board', icon: <AppstoreOutlined /> },
                ]}
              />
              <Button icon={<ReloadOutlined />} loading={loading || syncing} onClick={() => loadData(true)}>
                刷新
              </Button>
            </Space>
          </div>

          {/* 状态分布条 — 可点击筛选 */}
          <div
            style={{
              display: 'flex',
              gap: 8,
              flexWrap: 'wrap',
              padding: '8px 10px',
              borderRadius: 8,
              background: tokens.color.bg.muted,
              border: `1px solid ${tokens.color.border.subtle}`,
            }}
          >
            <Tag
              style={{ cursor: 'pointer', margin: 0 }}
              color={statusFilter === 'all' ? 'blue' : 'default'}
              onClick={() => setStatusFilter('all')}
            >
              全部 {findingsTotal}
            </Tag>
            {BOARD_STATUSES.map((status) => {
              const count = statusCounts[status] ?? 0;
              const accent = statusAccent(tokens, status);
              const active = statusFilter === status;
              return (
                <Tag
                  key={status}
                  style={{
                    cursor: 'pointer',
                    margin: 0,
                    borderColor: active ? accent : undefined,
                    color: active ? accent : undefined,
                  }}
                  color={active ? undefined : count > 0 ? vulnerabilityStatusTagColor(status) : 'default'}
                  onClick={() => setStatusFilter(active ? 'all' : status)}
                >
                  {vulnerabilityStatusLabel(status)} {count}
                </Tag>
              );
            })}
          </div>

          {/* 筛选 */}
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <Input
              allowClear
              placeholder="搜索漏洞…"
              prefix={<BugOutlined style={{ color: tokens.color.text.tertiary }} />}
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              style={{ width: 220 }}
            />
            <Select
              value={severityFilter}
              onChange={setSeverityFilter}
              style={{ width: 110 }}
              options={[
                { value: 'all', label: '全部等级' },
                { value: 'CRITICAL', label: '严重' },
                { value: 'HIGH', label: '高危' },
                { value: 'MEDIUM', label: '中危' },
                { value: 'LOW', label: '低危' },
              ]}
            />
            <Select
              value={kindFilter}
              onChange={setKindFilter}
              style={{ width: 110 }}
              options={[
                { value: 'all', label: '全部类型' },
                { value: 'sast', label: '代码' },
                { value: 'sca', label: '组件' },
                { value: 'agent', label: '智能审计' },
                { value: 'llm', label: '巡检' },
              ]}
            />
            <Select
              value={aiConclusionFilter}
              onChange={setAiConclusionFilter}
              style={{ width: 140 }}
              options={[
                { value: 'all', label: '全部 AI 结论' },
                ...AI_CONCLUSION_FILTER_OPTIONS,
              ]}
            />
            {aiConclusionFilter === 'uncertain' && (
              <Tooltip title="对本项目全部「需要人工复核」缺陷按复核分桶定向重审（含审计失败兜底 PATH_AUDIT_FAILED；服务端只筛复核行，不影响其他结论）">
                <Button
                  size="small"
                  loading={reviewReauditing || reviewReaudit.running}
                  onClick={() => {
                    if (!projectId) return;
                    setReviewReauditing(true);
                    reviewReaudit.start({
                      projectId: String(projectId),
                      useBackgroundJob: true,
                      useLayoutPanel: false,
                      reviewReasonCodes: [
                        'SUPPLEMENT_UNRESOLVED',
                        'SUPPLEMENT_EXHAUSTED',
                        'EVIDENCE_GAP',
                        'MODEL_UNCERTAIN',
                        'CONCLUSION_UNPARSEABLE',
                        'PATH_AUDIT_FAILED',
                        'PATH_AUDIT_SKIPPED',
                      ],
                    });
                  }}
                >
                  批量重审复核项
                </Button>
              </Tooltip>
            )}
            <Text type="secondary" style={{ fontSize: 12, marginLeft: 'auto' }}>
              {filteredFindings.length} 条结果
            </Text>
          </div>

          {backfillHint && (
            <Alert type="info" showIcon message={backfillHint} closable onClose={() => setBackfillHint(null)} />
          )}

          {pendingAutoClose.length > 0 && (
            <HoverExpandAlert
              type="warning"
              message={`${pendingAutoClose.length} 条待复核自动关闭`}
              description={
                <div
                  style={{
                    maxHeight: 280,
                    overflowY: 'auto',
                    paddingRight: 8,
                  }}
                >
                  {pendingAutoClose.map((item) => {
                    const parsed = getFindingDisplay(item);
                    return (
                      <div
                        key={item.id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                          minHeight: 32,
                          padding: '3px 0',
                          borderBottom: '1px solid rgba(217, 169, 0, 0.18)',
                        }}
                      >
                        <Text
                          ellipsis={{ tooltip: `#${item.id} ${parsed.headline}` }}
                          style={{
                            flex: 1,
                            minWidth: 0,
                            whiteSpace: 'nowrap',
                          }}
                        >
                          <Text strong>#{item.id}</Text> {parsed.headline}
                        </Text>
                        <Space size={4} style={{ flexShrink: 0 }}>
                          <Button
                            size="small"
                            type="primary"
                            icon={<CheckCircleOutlined />}
                            loading={actionId === item.id}
                            onClick={() => handleConfirmAutoClose(item.id)}
                          >
                            确认
                          </Button>
                          <Button
                            size="small"
                            danger
                            icon={<CloseCircleOutlined />}
                            loading={actionId === item.id}
                            onClick={() => handleRejectAutoClose(item.id)}
                          >
                            驳回
                          </Button>
                        </Space>
                      </div>
                    );
                  })}
                </div>
              }
            />
          )}

          {/* 主内容 */}
          {viewMode === 'list' ? (
            <Table
              rowKey="id"
              size="middle"
              columns={columns}
              dataSource={tableData}
              pagination={{ pageSize: 15, showSizeChanger: true, showTotal: (t) => `共 ${t} 条` }}
              locale={{ emptyText: <Empty description="暂无匹配的漏洞" /> }}
              scroll={{ x: 720 }}
            />
          ) : (
            <>
              {emptyColumnCount > 0 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <FilterOutlined style={{ color: tokens.color.text.tertiary, fontSize: 12 }} />
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    已隐藏 {emptyColumnCount} 个空列
                  </Text>
                  <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={() => setShowEmptyColumns((v) => !v)}>
                    {showEmptyColumns ? '收起空列' : '显示全部列'}
                  </Button>
                </div>
              )}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: `repeat(${visibleBoardStatuses.length}, minmax(0, 1fr))`,
                  gap: 12,
                  alignItems: 'start',
                }}
              >
                {visibleBoardStatuses.map((status) => {
                  const items = grouped[status] || [];
                  const accent = statusAccent(tokens, status);
                  return (
                    <div
                      key={status}
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        minWidth: 0,
                        maxHeight: 560,
                        borderRadius: 8,
                        border: `1px solid ${tokens.color.border.subtle}`,
                        overflow: 'hidden',
                        background: tokens.color.bg.muted,
                      }}
                    >
                      <div
                        style={{
                          padding: '8px 12px',
                          borderTop: `3px solid ${accent}`,
                          background: tokens.color.bg.elevated,
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          flexShrink: 0,
                        }}
                      >
                        <Text strong style={{ fontSize: 13 }}>
                          {vulnerabilityStatusLabel(status)}
                        </Text>
                        <Tag style={{ margin: 0, borderRadius: 10 }} color={vulnerabilityStatusTagColor(status)}>
                          {items.length}
                        </Tag>
                      </div>
                      <div
                        style={{
                          flex: 1,
                          minHeight: 0,
                          overflowY: 'auto',
                          padding: 8,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 8,
                        }}
                      >
                        {items.length === 0 ? (
                          <Text type="secondary" style={{ fontSize: 12, textAlign: 'center', padding: 24 }}>
                            暂无
                          </Text>
                        ) : (
                          items.map((finding) => (
                            <FindingCard
                              key={finding.id}
                              finding={finding}
                              tokens={tokens}
                              onOpenAgentEvidence={openAgentEvidence}
                            />
                          ))
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </Space>
      </Spin>
      <Drawer
        title={selectedAgentFinding?.title || 'Security Agent 证据'}
        width={640}
        open={agentEvidenceOpen}
        onClose={() => setAgentEvidenceOpen(false)}
        destroyOnClose
      >
        <Spin spinning={agentEvidenceLoading}>
          {agentEvidence.length === 0 && !agentEvidenceLoading ? (
            <Empty description="暂无 Agent 证据快照" />
          ) : (
            <Space direction="vertical" size={18} style={{ width: '100%' }}>
              {agentEvidence.map((evidence, index) => {
                const bundle = parseEvidenceBundle(evidence.evidenceJson);
                const statusMeta = verificationStatusMeta(evidence.verificationStatus);
                const reviewMeta = reviewStatusMeta(evidence.reviewStatus);
                const evidenceLevel = evidence.evidenceLevel || bundle?.evidenceLevel;
                const ruleVersion = evidence.ruleVersion || bundle?.ruleVersion;
                return (
                  <div
                    key={evidence.id}
                    style={{
                      paddingBottom: 18,
                      borderBottom:
                        index < agentEvidence.length - 1
                          ? `1px solid ${tokens.color.border.subtle}`
                          : undefined,
                    }}
                  >
                    <Descriptions
                      size="small"
                      bordered
                      column={1}
                      items={[
                        { key: 'module', label: '模块', children: evidence.module },
                        {
                          key: 'rule',
                          label: '规则',
                          children: (
                            <Space size={6} wrap>
                              <Text code>{evidence.ruleKey}</Text>
                              {ruleVersion ? <Tag style={{ margin: 0 }}>v{ruleVersion}</Tag> : null}
                            </Space>
                          ),
                        },
                        {
                          key: 'location',
                          label: '位置',
                          children: `${evidence.filePath || '-'}${
                            evidence.lineNumber ? `:${evidence.lineNumber}` : ''
                          }`,
                        },
                        {
                          key: 'confidence',
                          label: '可信度',
                          children:
                            evidence.confidence == null
                              ? '-'
                              : `${(evidence.confidence * 100).toFixed(0)}%`,
                        },
                        {
                          key: 'evidenceLevel',
                          label: '证据等级',
                          children: evidenceLevel ? (
                            <Tag color={evidenceLevelColor(evidenceLevel)} style={{ margin: 0 }}>
                              {evidenceLevel}
                            </Tag>
                          ) : (
                            '-'
                          ),
                        },
                        {
                          key: 'verification',
                          label: '验证状态',
                          children: (
                            <Tag color={statusMeta.color} style={{ margin: 0 }}>
                              {statusMeta.label}
                            </Tag>
                          ),
                        },
                        {
                          key: 'review',
                          label: 'AI 复核',
                          children: (
                            <Tag color={reviewMeta.color} style={{ margin: 0 }}>
                              {reviewMeta.label}
                            </Tag>
                          ),
                        },
                        {
                          key: 'task',
                          label: '来源任务',
                          children: `审计任务 #${evidence.auditTaskId} / Agent #${evidence.runId}`,
                        },
                      ]}
                    />
                    {evidence.reviewReason ? (
                      <HoverExpandAlert
                        type={evidence.reviewStatus === 'REJECTED' ? 'warning' : 'info'}
                        style={{ marginTop: 12 }}
                        message="复核说明"
                        description={formatReviewReason(evidence.reviewReason)}
                      />
                    ) : null}
                    <div style={{ marginTop: 14 }}>
                      <Text strong>风险说明</Text>
                      <Text style={{ display: 'block', marginTop: 4 }}>
                        {evidence.description || '-'}
                      </Text>
                    </div>
                    <div style={{ marginTop: 14 }}>
                      <Text strong>修复建议</Text>
                      <Text style={{ display: 'block', marginTop: 4 }}>
                        {evidence.recommendation || '-'}
                      </Text>
                    </div>
                    {bundle ? (
                      <div style={{ marginTop: 14 }}>
                        <Space size={6} wrap>
                          <Text strong>结构化证据</Text>
                          <Tag style={{ margin: 0 }}>Schema {bundle.schemaVersion}</Tag>
                          {bundle.signal ? (
                            <Tag color="processing" style={{ margin: 0 }}>
                              {bundle.signal}
                            </Tag>
                          ) : null}
                          {bundle.redaction?.applied === true ? (
                            <Tag color="success" style={{ margin: 0 }}>
                              已脱敏
                            </Tag>
                          ) : null}
                        </Space>
                        {bundle.locations.length > 0 ? (
                          <Descriptions
                            size="small"
                            column={1}
                            style={{ marginTop: 8 }}
                            items={bundle.locations.map((location, locationIndex) => ({
                              key: `location-${locationIndex}`,
                              label: locationIndex === 0 ? '证据位置' : `证据位置 ${locationIndex + 1}`,
                              children: `${location.filePath || '-'}${
                                location.startLine ? `:${location.startLine}` : ''
                              }${
                                location.endLine && location.endLine !== location.startLine
                                  ? `-${location.endLine}`
                                  : ''
                              }${location.symbol ? ` / ${location.symbol}` : ''}`,
                            }))}
                          />
                        ) : null}
                        {Object.keys(bundle.facts).length > 0 ? (
                          <Descriptions
                            size="small"
                            bordered
                            column={1}
                            style={{ marginTop: 8 }}
                            items={Object.entries(bundle.facts).map(([key, value]) => ({
                              key,
                              label: key,
                              children: (
                                <Text
                                  code={typeof value !== 'object' || value === null}
                                  style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}
                                >
                                  {formatEvidenceValue(value)}
                                </Text>
                              ),
                            }))}
                          />
                        ) : null}
                        {bundle.limitations.length > 0 ? (
                          <HoverExpandAlert
                            type="warning"
                            style={{ marginTop: 10 }}
                            message="证据限制"
                            description={bundle.limitations.join('；')}
                          />
                        ) : null}
                        <details style={{ marginTop: 10 }}>
                          <summary style={{ cursor: 'pointer', color: tokens.color.text.secondary }}>
                            原始证据 JSON
                          </summary>
                          <pre
                            style={{
                              margin: '6px 0 0',
                              padding: 12,
                              overflowX: 'auto',
                              borderRadius: 6,
                              background: tokens.color.bg.muted,
                              border: `1px solid ${tokens.color.border.subtle}`,
                              fontSize: 12,
                              whiteSpace: 'pre-wrap',
                              overflowWrap: 'anywhere',
                            }}
                          >
                            {formatEvidenceJson(evidence.evidenceJson)}
                          </pre>
                        </details>
                      </div>
                    ) : (
                      <div style={{ marginTop: 14 }}>
                        <Text strong>历史脱敏证据</Text>
                        <pre
                          style={{
                            margin: '6px 0 0',
                            padding: 12,
                            overflowX: 'auto',
                            borderRadius: 6,
                            background: tokens.color.bg.muted,
                            border: `1px solid ${tokens.color.border.subtle}`,
                            fontSize: 12,
                            whiteSpace: 'pre-wrap',
                            overflowWrap: 'anywhere',
                          }}
                        >
                          {formatEvidenceJson(evidence.evidenceJson)}
                        </pre>
                      </div>
                    )}
                  </div>
                );
              })}
            </Space>
          )}
        </Spin>
      </Drawer>
    </div>
  );
};

export default ProjectFindingsBoard;
