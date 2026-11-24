import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Card, Typography, Table, Select, Button, Space, Tag, message, Modal, Spin, Input, Form, Popconfirm, Tooltip, Dropdown } from 'antd';
import { FilterOutlined, SearchOutlined, PlusOutlined, DeleteOutlined, ReloadOutlined, FileProtectOutlined, MoreOutlined, CheckOutlined } from '@ant-design/icons';
import { del, get, post, put } from '../utils/api';
import { getAiConclusionTagPropsFromRecord } from '../hooks/useHitDefectsAudit';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { buildVulnOpsUrl } from '../utils/vulnOpsNavigation';
import { hasMenu } from '../utils/authz';
import { useVulnOpsIntegration } from '../contexts/VulnOpsIntegrationContext';
import {
  isVulnOpsIntegrationReady,
  VULN_OPS_INTEGRATION_REQUIRED_TIP,
} from '../config/vulnOps';
import { formatVulnerabilityType, getVulnerabilityTypeLabel } from '../utils/vulnerabilityTypeDisplay';
import { normalizeCountMap, normalizeSeverity, severityLabel, severityTokenKey } from '../utils/severityDisplay';
import { formatDateTime } from '../utils/dateTime';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import ControlArgumentCard from '../components/entryPatrol/ControlArgumentCard';
import { findPatrolResult } from '../components/entryPatrol/api';
import type { PatrolResultRow } from '../components/entryPatrol/types';
import { LazyHttpRequestTemplatePanel } from '../components/HttpRequestTemplatePanel';
import AiAuditSummaryCard from '../components/AiAuditSummaryCard';

const { Title, Text } = Typography;
const { Option } = Select;

// 漏洞数据类型定义
interface VulnerabilityDTO {
  id: number;
  taskId: number;
  projectId: number;
  file: string;
  line: number;
  columnNumber: number;
  type: string;
  severity: string;
  name?: string;
  description: string;
  recommendation: string;
  status: string;
  detectedTime: string;
  sourceLink: string;
  slink: string;
  vulnNo?: string;
  methodName?: string | null;
  discoverySource?: string | null;
  /** TODO-159 VARIANT_OF 变体数（展示位，不落库）；A5 冲突筛选经 conflicts 端点客户端过滤。 */
  variantCount?: number | null;
  aiAuditResult?: string;
  aiAuditConclusion?: string;
  hit?: boolean;
  httpRequests?: Array<Record<string, unknown>> | null;
  /** 入口清单路由事实 / 请求包可得性状态码（HTTP 请求面板兜底与原因说明）。 */
  routeEvidence?: { routeUri?: string | null; routeHttpMethod?: string | null; entryLogicalId?: string | null; routeFramework?: string | null; routeSource?: string | null }[] | null;
  httpRequestStatus?: string | null;
}

interface ProjectOption {
  id: number;
  name: string;
}

/** 服务端分页响应（GET /api/vulnerabilities?page&size）：当前页切片 + 当前筛选口径的聚合。 */
interface VulnerabilityFilterPage {
  total: number;
  page: number;
  size: number;
  bySeverity: Record<string, number> | null;
  byStatus: Record<string, number> | null;
  byType: Record<string, number> | null;
  /** 发现来源 → 数量（TODO-159）：SAST/LLM/HYBRID，NULL/空已由后端归一为 SAST。 */
  byDiscoverySource?: Record<string, number> | null;
  items: VulnerabilityDTO[] | null;
}

interface CreateVulnerabilityForm {
  projectId?: number;
  file: string;
  line?: number;
  columnNumber?: number;
  type: string;
  severity: string;
  status: string;
  description: string;
  recommendation: string;
}

interface FilterState {
  projectId: number | undefined;
  severity: string | undefined;
  status: string | undefined;
  type: string | undefined;
  discoverySource: string | undefined;
  keyword: string;
}

interface SavedFilterTemplate {
  id: string;
  name: string;
  filters: FilterState;
}

const FILTER_TEMPLATE_STORAGE_KEY = 'vulnerability_filter_templates_v1';

/** 旧版全量数组响应降级用：按行属性计数（空值归 unknown，与后端聚合口径一致）。 */
const countRowsBy = (
  rows: VulnerabilityDTO[],
  keyOf: (row: VulnerabilityDTO) => string | undefined
): Record<string, number> => {
  const counts: Record<string, number> = {};
  for (const row of rows) {
    const key = keyOf(row) || 'unknown';
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
};

// 漏洞管理页面组件
/** §4.1 巡检行展开论证卡：按 file#method 反查逐入口结果行（§7.4 跨页端点），404 降级提示。 */
const PatrolArgumentSection: React.FC<{ record: VulnerabilityDTO; projectId?: number }> = ({ record, projectId }) => {
  const [row, setRow] = useState<PatrolResultRow | null>(null);
  const [state, setState] = useState<'loading' | 'ok' | 'missing'>('loading');
  useEffect(() => {
    let alive = true;
    setState('loading');
    if (projectId == null || !record.file || !record.methodName) {
      setState('missing');
      return;
    }
    void (async () => {
      try {
        const r = await findPatrolResult(projectId, record.file, record.methodName);
        if (alive) {
          setRow(r);
          setState('ok');
        }
      } catch {
        if (alive) setState('missing');
      }
    })();
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, record.file, record.methodName]);

  if (state === 'loading') {
    return <div style={{ padding: 8 }}><Spin size="small" /></div>;
  }
  if (state === 'missing' || row == null) {
    return (
      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
        无逐入口巡检结果（旧版本批次）——重新发起巡检后可查看控制论证卡
      </Typography.Text>
    );
  }
  return (
    <div>
      <Typography.Title level={5} style={{ fontWeight: 600, marginBottom: 8 }}>控制论证（入口巡检）</Typography.Title>
      <ControlArgumentCard row={row} compact />
    </div>
  );
};

/** §9.4 HYBRID 双源并排卡：主行 callGraph 信封的 crossStreamMerge.entries 前端首消费——
 *  SAST 污点链证据（本行）与被并入的巡检控制论证（按 entries 指针反查）并排互证。 */
const HybridDualEvidenceSection: React.FC<{ record: VulnerabilityDTO }> = ({ record }) => {
  const [patrolRow, setPatrolRow] = useState<PatrolResultRow | null>(null);
  const [mergedEntry, setMergedEntry] = useState<{ file?: string; methodName?: string } | null>(null);
  const [state, setState] = useState<'loading' | 'ok' | 'none'>('loading');

  useEffect(() => {
    let alive = true;
    setState('loading');
    void (async () => {
      try {
        const detail = await get<VulnerabilityDTO & { callGraph?: string | null }>(`/api/vulnerabilities/${record.id}`);
        const raw = typeof detail.callGraph === 'string' && detail.callGraph ? detail.callGraph : '';
        let llmEntry: { file?: string; methodName?: string } | null = null;
        if (raw) {
          try {
            const cg = JSON.parse(raw) as {
              crossStreamMerge?: { entries?: Array<{ discoverySource?: string; file?: string; methodName?: string }> };
            };
            llmEntry = (cg.crossStreamMerge?.entries ?? []).find(
              (e) => (e.discoverySource ?? '').toUpperCase() === 'LLM' && e.file && e.methodName,
            ) ?? null;
          } catch { /* 信封损坏按无双源处理 */ }
        }
        if (!llmEntry || record.projectId == null) {
          if (alive) setState('none');
          return;
        }
        setMergedEntry(llmEntry);
        const r = await findPatrolResult(record.projectId, llmEntry.file as string, llmEntry.methodName as string);
        if (alive) {
          setPatrolRow(r);
          setState('ok');
        }
      } catch {
        if (alive) setState('none');
      }
    })();
    return () => { alive = false; };
  }, [record.id, record.projectId]);

  if (state !== 'ok' || patrolRow == null) return null;
  return (
    <div>
      <Typography.Title level={5} style={{ fontWeight: 600, marginBottom: 8 }}>
        双源证据（SAST 污点链 × 入口巡检论证）
      </Typography.Title>
      <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>
        本行为 SAST 命中与巡检发现同 sink 收敛的主行（HYBRID）；上方「HTTP 请求/漏洞描述」承载污点链证据，
        下方为被并入的巡检控制论证（{mergedEntry?.file ?? ''}）——双源互证。
      </Typography.Text>
      <ControlArgumentCard row={patrolRow} compact />
    </div>
  );
};

const Vulnerabilities: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const { configured: vulnOpsConfigured, loading: vulnOpsIntegrationLoading } = useVulnOpsIntegration();
  const hasVulnOpsMenu = hasMenu('vuln_ops') || hasMenu('vuln_ops_vulnerabilities');
  const canOpenVulnOps = hasVulnOpsMenu
    && isVulnOpsIntegrationReady(vulnOpsIntegrationLoading, vulnOpsConfigured);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityDTO[]>([]);

  // A5/TODO-163 互证冲突筛选：同 sink 一报一否的立场冲突组（派生视图，客户端过滤当前页行）
  const [conflictIds, setConflictIds] = useState<Set<number> | null>(null);
  const [conflictTotal, setConflictTotal] = useState(0);
  const [conflictLoading, setConflictLoading] = useState(false);
  const toggleConflictFilter = async () => {
    if (conflictIds) {
      setConflictIds(null);
      return;
    }
    if (filters.projectId === undefined) {
      message.warning('请先选择项目，再筛互证冲突');
      return;
    }
    setConflictLoading(true);
    try {
      const data = await get<{
        conflictGroups: number;
        conflicts: Array<{ anchorId: number; memberIds: number[] }>;
      }>(`/api/ai-audit/cross-stream-merge/conflicts/${filters.projectId}`);
      const ids = new Set<number>();
      (data?.conflicts ?? []).forEach((c) => {
        ids.add(Number(c.anchorId));
        (c.memberIds ?? []).forEach((m) => ids.add(Number(m)));
      });
      setConflictIds(ids);
      setConflictTotal(data?.conflictGroups ?? 0);
    } catch {
      message.error('冲突队列加载失败（需管理员权限）');
    } finally {
      setConflictLoading(false);
    }
  };
  const displayedVulnerabilities = conflictIds
    ? vulnerabilities.filter((v) => v.id != null && conflictIds.has(Number(v.id)))
    : vulnerabilities;
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  // 服务端分页后的当前筛选聚合（统计卡 + 类型下拉不再依赖全量行）
  const [filterStats, setFilterStats] = useState<{
    bySeverity: Record<string, number>;
    byStatus: Record<string, number>;
    byType: Record<string, number>;
  }>({ bySeverity: {}, byStatus: {}, byType: {} });
  // 支持 /vulnerabilities?severity=high 直达筛选（仪表盘高危入口）；
  // 内部统一存大写权威值（后端 _ci 排序规则大小写不敏感匹配，兼容存量小写行）
  const [filters, setFilters] = useState<FilterState>(() => {
    const severityParam = new URLSearchParams(window.location.search).get('severity') ?? undefined;
    const severityUpper = normalizeSeverity(severityParam);
    return {
      projectId: undefined as number | undefined,
      severity:
        ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(severityUpper) ? severityUpper : undefined,
      status: undefined as string | undefined,
      type: undefined as string | undefined,
      discoverySource: undefined as string | undefined,
      keyword: ''
    };
  });
  const [savedTemplates, setSavedTemplates] = useState<SavedFilterTemplate[]>([]);
  const [newTemplateName, setNewTemplateName] = useState('');
  // 关键字输入即时回显到本地 state，防抖 300ms 才提交到 filters 触发请求
  const [keywordInput, setKeywordInput] = useState('');
  const [isCreateModalVisible, setIsCreateModalVisible] = useState(false);
  const [isCreating, setIsCreating] = useState(false);
  const [form] = Form.useForm<CreateVulnerabilityForm>();
  const [pagination, setPagination] = useState({
    current: 1,
    pageSize: 10,
    total: 0
  });
  // 源码模态框状态
  const [isSourceCodeModalVisible, setIsSourceCodeModalVisible] = useState<boolean>(false);
  const [sourceCode, setSourceCode] = useState<string>('');
  const [isLoadingSourceCode, setIsLoadingSourceCode] = useState<boolean>(false);
  const [sourceCodeFileName, setSourceCodeFileName] = useState<string>('');
  const [sourceCodeLineNumber, setSourceCodeLineNumber] = useState<number>(0);

  // 加载漏洞列表（服务端分页：后端只返回当前页切片 + 当前筛选聚合）
  const loadVulnerabilities = async () => {
    setIsLoading(true);
    try {
      // 构建查询参数
      const params = new URLSearchParams();
      if (filters.projectId !== undefined) params.append('projectId', String(filters.projectId));
      if (filters.severity) params.append('severity', filters.severity);
      if (filters.status) params.append('status', filters.status);
      if (filters.type) params.append('type', filters.type);
      if (filters.discoverySource) params.append('discoverySource', filters.discoverySource);
      if (filters.keyword.trim()) params.append('keyword', filters.keyword.trim());
      params.append('page', String(pagination.current - 1));
      params.append('size', String(pagination.pageSize));

      const data = await get<VulnerabilityFilterPage | VulnerabilityDTO[]>(
        `/api/vulnerabilities?${params.toString()}`
      );
      // 旧版后端（未重启/未升级）不认识 page 参数，返回全量数组：
      // 降级为前端统计 + antd 本地分页，保证页面可用不崩溃
      if (Array.isArray(data)) {
        setVulnerabilities(data);
        setPagination(prev => ({ ...prev, total: data.length }));
        setFilterStats({
          bySeverity: normalizeCountMap(countRowsBy(data, v => v.severity)),
          byStatus: normalizeCountMap(countRowsBy(data, v => v.status)),
          byType: normalizeCountMap(countRowsBy(data, v => v.type))
        });
        return;
      }
      const items = Array.isArray(data.items) ? data.items : [];
      // total 守卫：响应缺失 total 时按当前页行数兜底，绝不让 undefined 进 state（统计卡会崩）
      const total = typeof data.total === 'number' ? data.total : items.length;
      // 删除末页最后一条后当前页可能越界为空：回退到实际末页重新拉取
      if (items.length === 0 && total > 0 && pagination.current > 1) {
        setPagination(prev => ({
          ...prev,
          current: Math.max(1, Math.ceil(total / prev.pageSize))
        }));
        return;
      }
      setVulnerabilities(items);
      setPagination(prev => ({ ...prev, total }));
      // 后端聚合 key 为 DB 原值（存量大小写混杂），统一大写后再进 state
      setFilterStats({
        bySeverity: normalizeCountMap(data.bySeverity),
        byStatus: normalizeCountMap(data.byStatus),
        byType: normalizeCountMap(data.byType)
      });
    } catch (error) {
      console.error('Error loading vulnerabilities:', error);
      message.error('加载漏洞列表失败');
    } finally {
      setIsLoading(false);
    }
  };

  const loadProjects = async () => {
    try {
      const data = await get<ProjectOption[]>('/api/projects');
      setProjects(data || []);
    } catch (error) {
      console.error('Error loading projects:', error);
      message.error('加载项目列表失败');
    }
  };

  const loadSavedTemplates = () => {
    try {
      const raw = localStorage.getItem(FILTER_TEMPLATE_STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw) as SavedFilterTemplate[];
      if (Array.isArray(parsed)) {
        setSavedTemplates(parsed);
      }
    } catch (error) {
      console.error('Error parsing saved filter templates:', error);
    }
  };

  const persistTemplates = (templates: SavedFilterTemplate[]) => {
    setSavedTemplates(templates);
    localStorage.setItem(FILTER_TEMPLATE_STORAGE_KEY, JSON.stringify(templates));
  };

  const createVulnerability = async () => {
    try {
      const values = await form.validateFields();
      if (values.projectId === undefined) {
        message.warning('请选择所属项目');
        return;
      }

      setIsCreating(true);
      const payload: Partial<VulnerabilityDTO> = {
        projectId: values.projectId,
        file: values.file,
        line: values.line || 1,
        columnNumber: values.columnNumber || 1,
        type: values.type,
        severity: values.severity,
        status: values.status,
        description: values.description,
        recommendation: values.recommendation
      };
      await post<VulnerabilityDTO>('/api/vulnerabilities', payload);
      message.success('漏洞添加成功');
      setIsCreateModalVisible(false);
      form.resetFields();
      await loadVulnerabilities();
    } catch (error) {
      // 任何失败都要给用户可见反馈（历史 BUG：500 被静默吞掉，弹窗无响应）
      console.error('Error creating vulnerability:', error);
      const detail = error instanceof Error && error.message ? `：${error.message}` : '';
      message.error(`漏洞添加失败${detail}`);
    } finally {
      setIsCreating(false);
    }
  };

  const deleteVulnerability = async (id: number) => {
    try {
      await del(`/api/vulnerabilities/${id}`);
      message.success('漏洞删除成功');
      await loadVulnerabilities();
    } catch (error) {
      console.error('Error deleting vulnerability:', error);
      message.error('漏洞删除失败');
    }
  };

  // 更新漏洞状态
  const updateVulnerabilityStatus = async (id: number, status: string) => {
    try {
      const updatedVulnerability = await put<VulnerabilityDTO>(`/api/vulnerabilities/${id}/status`, { status });
      // 更新本地状态
      setVulnerabilities(prev =>
        prev.map(vuln =>
          vuln.id === id ? updatedVulnerability : vuln
        )
      );
      message.success('漏洞状态更新成功');
    } catch (error) {
      console.error('Error updating vulnerability status:', error);
      message.error('更新漏洞状态失败');
    }
  };

  // 查看源码
  const viewSourceCode = async (sourceLink: string) => {
    setIsLoadingSourceCode(true);
    try {
      const data = await get<{ sourceCode: string; fileName: string; lineNumber: number }>(`/api/files/source-code?sourceLink=${encodeURIComponent(sourceLink)}`);
      setSourceCode(data.sourceCode);
      setSourceCodeFileName(data.fileName);
      setSourceCodeLineNumber(data.lineNumber);
      setIsSourceCodeModalVisible(true);
    } catch (error) {
      console.error('Error loading source code:', error);
      message.error('加载源码失败');
    } finally {
      setIsLoadingSourceCode(false);
    }
  };

  // 巡检行源码回退（呈现设计 §7.5）：sourceLink 恒空 → file-content 按文件路径直读
  const viewPatrolSource = async (record: VulnerabilityDTO) => {
    if (record.projectId == null || !record.file) return;
    setIsLoadingSourceCode(true);
    try {
      const params = new URLSearchParams({
        projectId: String(record.projectId),
        className: record.file,
        entryName: record.file,
      });
      if (record.methodName) params.set('methodName', record.methodName);
      if (record.line) params.set('primaryLine', String(record.line));
      const data = await get<{ content?: string }>(`/api/code-inspect/file-content?${params.toString()}`);
      setSourceCode(data.content || '（无源码内容）');
      setSourceCodeFileName(record.file);
      setSourceCodeLineNumber(Number(record.line) || 0);
      setIsSourceCodeModalVisible(true);
    } catch (error) {
      console.error('Error loading patrol source:', error);
      message.error('加载源码失败（制品解析）');
    } finally {
      setIsLoadingSourceCode(false);
    }
  };

  // 关闭源码模态框
  const handleCloseModal = () => {
    setIsSourceCodeModalVisible(false);
    setSourceCode('');
    setSourceCodeFileName('');
    setSourceCodeLineNumber(0);
  };

  // 页面加载时获取漏洞列表：筛选或翻页变化时重新拉取当前页
  useEffect(() => {
    loadVulnerabilities();
  }, [filters, pagination.current, pagination.pageSize]);

  // 关键字防抖提交：停顿 300ms 才进入 filters；与 filters 同步的变更（重置/模板）不重复触发
  useEffect(() => {
    if (keywordInput === filters.keyword) return;
    const timer = setTimeout(() => {
      setFilters(prev => ({ ...prev, keyword: keywordInput }));
      setPagination(prev => ({ ...prev, current: 1 }));
    }, 300);
    return () => clearTimeout(timer);
  }, [keywordInput, filters.keyword]);

  useEffect(() => {
    loadProjects();
    loadSavedTemplates();
  }, []);

  // 处理筛选条件变化
  const handleFilterChange = (filterName: keyof typeof filters, value: string | number | undefined) => {
    setFilters(prev => ({
      ...prev,
      [filterName]: value
    }));
    setPagination(prev => ({ ...prev, current: 1 })); // 重置页码
  };

  const clearFilters = () => {
    setFilters({
      projectId: undefined,
      severity: undefined,
      status: undefined,
      type: undefined,
      discoverySource: undefined,
      keyword: ''
    });
    setKeywordInput('');
    setPagination(prev => ({ ...prev, current: 1 }));
  };

  const applyQuickFilter = (partial: Partial<FilterState>) => {
    const nextKeyword = partial.keyword ?? '';
    setFilters({
      projectId: undefined,
      severity: undefined,
      status: undefined,
      type: undefined,
      discoverySource: undefined,
      keyword: nextKeyword,
      ...partial
    });
    setKeywordInput(nextKeyword);
    setPagination(prev => ({ ...prev, current: 1 }));
  };

  const saveCurrentFilterTemplate = () => {
    const name = newTemplateName.trim();
    if (!name) {
      message.warning('请输入模板名称');
      return;
    }

    const exists = savedTemplates.some(t => t.name === name);
    if (exists) {
      message.warning('模板名称已存在，请更换名称');
      return;
    }

    const newTemplate: SavedFilterTemplate = {
      id: `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      name,
      filters: { ...filters }
    };
    persistTemplates([newTemplate, ...savedTemplates]);
    setNewTemplateName('');
    message.success('筛选模板保存成功');
  };

  const applySavedTemplate = (templateId: string) => {
    const template = savedTemplates.find(t => t.id === templateId);
    if (!template) return;
    setFilters(template.filters);
    setKeywordInput(template.filters.keyword);
    setPagination(prev => ({ ...prev, current: 1 }));
    message.success(`已应用模板：${template.name}`);
  };

  const deleteSavedTemplate = (templateId: string) => {
    const template = savedTemplates.find(t => t.id === templateId);
    persistTemplates(savedTemplates.filter(t => t.id !== templateId));
    if (template) {
      message.success(`已删除模板：${template.name}`);
    }
  };

  const isTemplateActive = (template: SavedFilterTemplate) =>
    JSON.stringify(template.filters) === JSON.stringify(filters);

  const typeOptions = useMemo(() => (
    Object.entries(filterStats.byType)
      .sort((a, b) => b[1] - a[1])
      .map(([type]) => type)
  ), [filterStats.byType]);

  // 描边式信号灯胶囊（替代实心 Tag，长时间扫读不刺眼）
  const pillStyle = (fg: string, bg: string, border: string): React.CSSProperties => ({
    color: fg,
    background: bg,
    borderColor: border,
  });

  const renderSeverityPill = (severity: string) => {
    // 大小写归一后匹配（后端权威值大写；禁止裸字符串相等比较，历史 BUG：HIGH 全显示"低危"）
    const r = tokens.color.risk[severityTokenKey(severity)];
    return (
      <span className="risk-pill" style={pillStyle(r.fg, r.bg, r.border)}>
        <span className="risk-pill__dot" style={{ background: r.fg }} />
        {severityLabel(severity)}
      </span>
    );
  };

  const renderStatusPill = (status: string) => {
    const map: Record<string, { fg: string; bg: string; border: string; label: string }> = {
      open: {
        fg: tokens.color.risk.high.fg,
        bg: tokens.color.risk.high.bg,
        border: tokens.color.risk.high.border,
        label: '未处理',
      },
      fixed: {
        fg: tokens.color.status.success,
        bg: tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.12)' : '#F0FAF4',
        border: tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.35)' : '#C8E8D5',
        label: '已修复',
      },
      ignored: {
        fg: tokens.color.text.tertiary,
        bg: tokens.color.bg.muted,
        border: tokens.color.border.default,
        label: '已忽略',
      },
    };
    const item = map[status] ?? { ...map.ignored, label: status };
    return (
      <span className="risk-pill" style={pillStyle(item.fg, item.bg, item.border)}>
        <span className="risk-pill__dot" style={{ background: item.fg }} />
        {item.label}
      </span>
    );
  };

  const renderTaintPill = (record: VulnerabilityDTO) => {
    const rawHit = record.hit as unknown;
    const hit =
      rawHit === true || rawHit === 1 || rawHit === '1' || rawHit === 'true'
        ? true
        : rawHit === false || rawHit === 0 || rawHit === '0' || rawHit === 'false'
          ? false
          : undefined;
    if (hit === true) {
      return (
        <span className="risk-pill" style={pillStyle(tokens.color.status.success, tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.12)' : '#F0FAF4', tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.35)' : '#C8E8D5')}>
          <span className="risk-pill__dot" style={{ background: tokens.color.status.success }} />
          命中
        </span>
      );
    }
    if (hit === false) {
      const r = tokens.color.risk.high;
      return (
        <span className="risk-pill" style={pillStyle(r.fg, r.bg, r.border)}>
          <span className="risk-pill__dot" style={{ background: r.fg }} />
          未命中
        </span>
      );
    }
    return (
      <span className="risk-pill" style={pillStyle(tokens.color.text.tertiary, tokens.color.bg.muted, tokens.color.border.default)}>
        未执行
      </span>
    );
  };

  const renderAiConclusionPill = (record: VulnerabilityDTO) => {
    const { color, label } = getAiConclusionTagPropsFromRecord(record.aiAuditResult, record.aiAuditConclusion);
    const styleMap: Record<string, { fg: string; bg: string; border: string }> = {
      red: {
        fg: tokens.color.risk.high.fg,
        bg: tokens.color.risk.high.bg,
        border: tokens.color.risk.high.border,
      },
      orange: {
        fg: tokens.color.risk.medium.fg,
        bg: tokens.color.risk.medium.bg,
        border: tokens.color.risk.medium.border,
      },
      green: {
        fg: tokens.color.status.success,
        bg: tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.12)' : '#F0FAF4',
        border: tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.35)' : '#C8E8D5',
      },
      default: {
        fg: tokens.color.text.tertiary,
        bg: tokens.color.bg.muted,
        border: tokens.color.border.default,
      },
    };
    const s = styleMap[color] ?? styleMap.default;
    return (
      <Tooltip title={label} placement="topLeft">
        <span className="risk-pill" style={{ ...pillStyle(s.fg, s.bg, s.border), maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', display: 'inline-block' }}>
          {label}
        </span>
      </Tooltip>
    );
  };

  // 表格列定义
  const columns = [
    {
      title: '漏洞编号',
      dataIndex: 'vulnNo',
      key: 'vulnNo',
      width: 165,
      fixed: 'left' as const,
      render: (vulnNo?: string) => (
        <Text
          copyable={vulnNo ? { text: vulnNo, tooltips: false } : undefined}
          className="data-mono"
          style={{ fontSize: 12.5 }}
        >
          {vulnNo || '-'}
        </Text>
      ),
    },
    {
      title: '漏洞类型',
      dataIndex: 'type',
      key: 'type',
      width: 190,
      render: (text: string) => (
        <Text strong style={{ fontSize: 13 }}>{formatVulnerabilityType(text, { includeCategory: true })}</Text>
      )
    },
    {
      title: '漏洞名称',
      dataIndex: 'name',
      key: 'name',
      width: 180,
      render: (text?: string) => (
        <Text ellipsis={{ tooltip: text }} style={{ maxWidth: 170 }}>
          {text || '-'}
        </Text>
      ),
    },
    {
      title: '文件',
      dataIndex: 'file',
      key: 'file',
      width: 220,
      render: (text: string) => (
        <Text ellipsis={{ tooltip: text }} className="data-mono" style={{ maxWidth: 210, fontSize: 12 }}>
          {text}
        </Text>
      )
    },
    {
      title: '位置',
      key: 'location',
      width: 100,
      render: (_, record: VulnerabilityDTO) => {
        // line/columnNumber 可能为空/空串/0（部分来源只定位到方法），缺失段不渲染，
        // 防止出现 "L:Cundefined" 或孤零零的 "C0"
        const has = (v: unknown) => v !== undefined && v !== null && String(v) !== '' && String(v) !== '0';
        const segments = [
          has(record.line) ? `L${record.line}` : null,
          has(record.columnNumber) ? `C${record.columnNumber}` : null,
        ].filter(Boolean);
        const tooltip = [
          has(record.line) ? `行 ${record.line}` : null,
          has(record.columnNumber) ? `列 ${record.columnNumber}` : null,
        ].filter(Boolean).join('，');
        return (
          <Tooltip title={tooltip || undefined}>
            <Text className="data-mono" style={{ fontSize: 12, color: tokens.color.text.secondary }}>
              {segments.join(':') || '-'}
            </Text>
          </Tooltip>
        );
      }
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 92,
      render: (text: string) => renderSeverityPill(text)
    },
    {
      title: '检测规则',
      dataIndex: 'slink',
      key: 'slink',
      width: 170,
      render: (text: string, record: VulnerabilityDTO) => (
        (record.discoverySource ?? '').toUpperCase() === 'LLM' ? (
          /* §4.1 列映射：内部码入 tooltip，评审者读人话 */
          <Tooltip title={text}>
            <Tag color="purple" style={{ fontSize: 11, margin: 0 }}>入口巡检 · {record.type === 'JWT_AUTH_BYPASS' ? 'JWT 缺陷' : '控制缺失'}</Tag>
          </Tooltip>
        ) : (
          <Text ellipsis={{ tooltip: text }} className="data-mono" style={{ maxWidth: 160, fontSize: 12 }}>
            {text}
          </Text>
        )
      )
    },
    {
      title: '来源',
      dataIndex: 'discoverySource',
      key: 'discoverySource',
      width: 78,
      render: (source: string | null | undefined, record: VulnerabilityDTO) => {
        const resolved = (source ?? 'SAST').trim().toUpperCase() || 'SAST';
        const meta = resolved === 'HYBRID'
          ? { color: 'gold', tip: 'SAST 与 LLM 双源命中合并（证据并集）' }
          : resolved === 'LLM'
            ? { color: 'purple', tip: 'LLM Agent 巡检发现' }
            : { color: 'blue', tip: 'SAST 规则引擎发现' };
        return (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 2 }}>
            <Tag color={meta.color} style={{ fontSize: 10, padding: '0 5px', margin: 0 }} title={meta.tip}>
              {resolved}
            </Tag>
            {(record.variantCount ?? 0) > 0 && (
              <Tag
                color="default"
                style={{ fontSize: 10, padding: '0 4px', margin: 0, cursor: 'default' }}
                title={`同 sink 不同链的变体 ${record.variantCount} 条（VARIANT_OF：数据保留、独立证据，未合并）`}
              >
                +{record.variantCount}
              </Tag>
            )}
          </span>
        );
      }
    },
    {
      title: 'AI结论',
      key: 'aiAudit',
      width: 150,
      render: (_, record: VulnerabilityDTO) => renderAiConclusionPill(record)
    },
    {
      title: '污点追踪',
      key: 'hit',
      width: 96,
      render: (_, record: VulnerabilityDTO) => (
        (record.discoverySource ?? '').toUpperCase() === 'LLM'
          /* 范式无关列：控制存在性论证不走污点链（呈现设计 §一） */
          ? <Text type="secondary" style={{ fontSize: 12 }}>—</Text>
          : renderTaintPill(record)
      )
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 96,
      render: (text: string) => renderStatusPill(text)
    },
    {
      title: '检测时间',
      dataIndex: 'detectedTime',
      key: 'detectedTime',
      width: 165,
      render: (text: string) => (
        <Text className="data-mono" style={{ fontSize: 12, color: tokens.color.text.secondary }}>
          {formatDateTime(text)}
        </Text>
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 200,
      fixed: 'right' as const,
      render: (_, record: VulnerabilityDTO) => (
        <Space size={4}>
          <Button
            type="primary"
            size="small"
            ghost
            icon={<CheckOutlined />}
            disabled={record.status === 'fixed'}
            onClick={() => updateVulnerabilityStatus(record.id, 'fixed')}
          >
            已修复
          </Button>
          <Popconfirm
            title="确认删除该漏洞？"
            description="删除后不可恢复"
            onConfirm={() => deleteVulnerability(record.id)}
            okText="删除"
            cancelText="取消"
          >
            <Button size="small" danger icon={<DeleteOutlined />}>
              删除
            </Button>
          </Popconfirm>
          <Dropdown
            menu={{
              items: [
                { key: 'ignored', label: '标记已忽略', disabled: record.status === 'ignored' },
                { key: 'open', label: '标记未处理', disabled: record.status === 'open' },
              ],
              onClick: ({ key }) => updateVulnerabilityStatus(record.id, key),
            }}
          >
            <Button size="small" icon={<MoreOutlined />} />
          </Dropdown>
        </Space>
      )
    }
  ];

  // 分页变化处理
  const handlePaginationChange = (page: number, pageSize: number) => {
    setPagination(prev => ({
      ...prev,
      current: page,
      pageSize
    }));
  };

  return (
    <div className="workbench-page vulnerabilities-workbench">
      <WorkbenchPageHeader
        eyebrow="VULNERABILITY FINDINGS"
        title="漏洞结果"
        description="聚焦风险，定位源码，跟踪每一项漏洞的处理进展。"
        actions={<Space size="small">
          <Button icon={<PlusOutlined />} onClick={() => setIsCreateModalVisible(true)}>
            添加漏洞
          </Button>
          <Button icon={<ReloadOutlined />} onClick={loadVulnerabilities}>
            刷新
          </Button>
          {hasVulnOpsMenu && (
            <Button
              type="primary"
              icon={<FileProtectOutlined />}
              disabled={!canOpenVulnOps}
              title={canOpenVulnOps ? undefined : VULN_OPS_INTEGRATION_REQUIRED_TIP}
              onClick={() => {
                if (!canOpenVulnOps) {
                  message.warning(VULN_OPS_INTEGRATION_REQUIRED_TIP);
                  return;
                }
                navigate(buildVulnOpsUrl({ targetPath: '/vulnerabilities' }));
              }}
            >
              漏洞运营台账
            </Button>
          )}
        </Space>}
      />

      {/* 漏洞统计（后端分页聚合，与当前筛选同口径） */}
      <Card className="workbench-risk-overview" style={{ ...ps.card, marginBottom: 24 }} styles={{ body: { padding: '22px 24px' } }}>
        <div className="workbench-risk-caption">当前筛选结果</div>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: 16 }}>
          {[
            { label: '漏洞总数', value: pagination.total, color: tokens.color.text.primary, filter: {} as Partial<FilterState> },
            { label: '严重', value: filterStats.bySeverity.CRITICAL ?? 0, color: tokens.color.risk.critical.fg, filter: { severity: 'CRITICAL' } as Partial<FilterState> },
            { label: '高危', value: filterStats.bySeverity.HIGH ?? 0, color: tokens.color.risk.high.fg, filter: { severity: 'HIGH' } as Partial<FilterState> },
            { label: '中危', value: filterStats.bySeverity.MEDIUM ?? 0, color: tokens.color.risk.medium.fg, filter: { severity: 'MEDIUM' } as Partial<FilterState> },
            { label: '低危', value: filterStats.bySeverity.LOW ?? 0, color: tokens.color.risk.low.fg, filter: { severity: 'LOW' } as Partial<FilterState> },
            { label: '未处理', value: filterStats.byStatus.OPEN ?? 0, color: tokens.color.status.error, filter: { status: 'open' } as Partial<FilterState> },
          ].map((item) => (
            <button
              key={item.label}
              type="button"
              onClick={() => applyQuickFilter(item.filter)}
              style={{
                background: 'transparent',
                border: 'none',
                cursor: 'pointer',
                textAlign: 'left',
                padding: 0,
              }}
            >
              <Text style={{ display: 'block', fontSize: 12, color: tokens.color.text.secondary, marginBottom: 2 }}>
                {item.label}
              </Text>
              <span className="data-mono" style={{ fontSize: 30, fontWeight: 600, color: item.color, lineHeight: 1.2 }}>
                {item.value.toLocaleString()}
              </span>
            </button>
          ))}
        </div>
      </Card>

      {/* 筛选条件卡片 */}
      <Card className="workbench-findings-filters" style={{ ...ps.card, marginBottom: 20 }} styles={{ body: { padding: 20 } }}>
        <Space direction="vertical" size={10} style={{ width: '100%' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            <Input
              placeholder="关键字（文件/描述/建议）"
              value={keywordInput}
              onChange={(e) => setKeywordInput(e.target.value)}
              allowClear
              style={{ width: 240 }}
              prefix={<SearchOutlined />}
            />
            <Select
              placeholder="按项目筛选"
              style={{ width: 180 }}
              allowClear
              value={filters.projectId}
              onChange={(value) => handleFilterChange('projectId', value)}
            >
              {projects.map(project => (
                <Option key={project.id} value={project.id}>{project.name}</Option>
              ))}
            </Select>

            <Select
              placeholder="按严重程度筛选"
              style={{ width: 130 }}
              allowClear
              value={filters.severity}
              onChange={(value) => handleFilterChange('severity', value)}
            >
              <Option value="CRITICAL">严重</Option>
              <Option value="HIGH">高</Option>
              <Option value="MEDIUM">中</Option>
              <Option value="LOW">低</Option>
            </Select>

            <Select
              placeholder="按状态筛选"
              style={{ width: 120 }}
              allowClear
              value={filters.status}
              onChange={(value) => handleFilterChange('status', value)}
            >
              <Option value="open">未处理</Option>
              <Option value="fixed">已修复</Option>
              <Option value="ignored">已忽略</Option>
            </Select>
            <Select
              placeholder="按漏洞类型筛选"
              style={{ width: 190 }}
              allowClear
              value={filters.type}
              onChange={(value) => handleFilterChange('type', value)}
            >
              {typeOptions.map(type => (
                <Option key={type} value={type}>{getVulnerabilityTypeLabel(type)}</Option>
              ))}
            </Select>
            <Select
              placeholder="按来源筛选"
              style={{ width: 120 }}
              allowClear
              value={filters.discoverySource}
              onChange={(value) => handleFilterChange('discoverySource', value)}
            >
              <Option value="SAST">SAST 规则</Option>
              <Option value="LLM">LLM 巡检</Option>
              <Option value="HYBRID">双源合并</Option>
            </Select>
            <Tooltip title="A5 互证冲突队列：同 sink 双源「一报一否」的立场冲突组（不自动裁决，供人工复核）">
              <Button
                type={conflictIds ? 'primary' : 'default'}
                loading={conflictLoading}
                onClick={toggleConflictFilter}
              >
                互证冲突{conflictIds ? `（共 ${conflictTotal} 组）` : ''}
              </Button>
            </Tooltip>
            <Button icon={<ReloadOutlined />} onClick={clearFilters}>
              重置
            </Button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <FilterOutlined style={{ color: tokens.color.text.tertiary, fontSize: 12 }} />
            <Button size="small" type={filters.severity === 'HIGH' && filters.status === 'open' ? 'primary' : 'default'} onClick={() => applyQuickFilter({ severity: 'HIGH', status: 'open' })}>
              高危未处理
            </Button>
            <Button size="small" type={filters.severity === 'HIGH' && !filters.status ? 'primary' : 'default'} onClick={() => applyQuickFilter({ severity: 'HIGH' })}>
              全部高危
            </Button>
            <Button size="small" type={filters.severity === 'CRITICAL' ? 'primary' : 'default'} onClick={() => applyQuickFilter({ severity: 'CRITICAL' })}>
              全部严重
            </Button>
            <Button size="small" type={!filters.severity && filters.status === 'open' ? 'primary' : 'default'} onClick={() => applyQuickFilter({ status: 'open' })}>
              全部未处理
            </Button>
            <Button size="small" type={filters.status === 'fixed' ? 'primary' : 'default'} onClick={() => applyQuickFilter({ status: 'fixed' })}>
              已修复
            </Button>
            <span style={{ flex: 1 }} />
            <Input
              placeholder="模板名称（如：高危排查）"
              size="small"
              style={{ width: 170 }}
              value={newTemplateName}
              onChange={(e) => setNewTemplateName(e.target.value)}
            />
            <Button size="small" onClick={saveCurrentFilterTemplate}>保存当前筛选</Button>
          </div>
          {savedTemplates.length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
              {savedTemplates.map((template) => (
                <Tag
                  key={template.id}
                  color={isTemplateActive(template) ? 'processing' : 'default'}
                  closable
                  onClose={(e) => {
                    e.preventDefault();
                    deleteSavedTemplate(template.id);
                  }}
                  style={{ cursor: 'pointer', paddingInline: 10, lineHeight: '22px', fontSize: 12 }}
                >
                  <Tooltip title="点击应用模板，点击右侧 x 删除模板">
                    <span onClick={() => applySavedTemplate(template.id)}>
                      {template.name}
                    </span>
                  </Tooltip>
                </Tag>
              ))}
            </div>
          )}
        </Space>
      </Card>

      {/* 漏洞列表表格 */}
      <Card className="workbench-table-card" style={{ ...ps.card, flex: 1, overflow: 'auto' }} styles={{ body: { padding: 20 } }}>
        {isLoading ? (
          <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: 300 }}>
            <Spin tip="加载中" />
          </div>
        ) : vulnerabilities.length === 0 ? (
          <div className="workbench-findings-empty" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center', height: 300, gap: 8, borderRadius: 6 }}>
            <SearchOutlined style={{ fontSize: 26, color: tokens.color.text.tertiary }} />
            <Text type="secondary">暂无漏洞数据</Text>
            <Text type="secondary" style={{ fontSize: 12 }}>调整筛选条件，或在项目工作台上传代码后发起扫描</Text>
          </div>
        ) : (
          <Table
            size="middle"
            columns={columns}
            dataSource={displayedVulnerabilities}
            rowKey="id"
            pagination={{
              ...pagination,
              onChange: handlePaginationChange,
              showSizeChanger: true,
              showTotal: (total, range) => `第 ${range[0]}-${range[1]} 条，共 ${total} 条`
            }}
            expandable={{
              expandedRowRender: (record: VulnerabilityDTO) => (
                <div style={{ padding: '16px', background: tokens.color.bg.muted, borderRadius: '4px' }}>
                  <Space direction="vertical" size="large" style={{ width: '100%' }}>
                    {(record.discoverySource ?? '').toUpperCase() === 'LLM' ? (
                      /* §4.1 控制论证卡（紧凑版）：LLM 行不渲染污点形状槽位；项目上下文取行内 projectId（列表可能未选项目） */
                      <PatrolArgumentSection record={record} projectId={record.projectId ?? filters.projectId} />
                    ) : (
                      <>
                        {(record.discoverySource ?? '').toUpperCase() === 'HYBRID' && record.id ? (
                          /* §9.4 双源并排卡：HYBRID 主行同时展示污点链与巡检论证 */
                          <HybridDualEvidenceSection record={record} />
                        ) : null}
                        <LazyHttpRequestTemplatePanel record={record} />
                      </>
                    )}
                    <div>
                      <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                        漏洞描述
                      </Title>
                      <Text>{record.description}</Text>
                    </div>

                    <div>
                      <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                        修复建议
                      </Title>
                      <Text type="success">{record.recommendation}</Text>
                    </div>

                    {record.aiAuditResult && (
                      <div>
                        <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                          AI审查结果
                        </Title>
                        {/* 结构化展示三要素判定/传播路径/调用栈证据；原始 JSON 收进卡片底部折叠 + 复制 */}
                        <AiAuditSummaryCard aiAuditResult={record.aiAuditResult} />
                      </div>
                    )}

                    {record.aiAuditConclusion && (
                      <div>
                        <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                          AI审查结论
                        </Title>
                        <Text style={{ color: tokens.color.status.info }}>{record.aiAuditConclusion}</Text>
                      </div>
                    )}

                    <div>
                      <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                        漏洞详情
                      </Title>
                      <Space direction="vertical" size="small">
                        <Text>任务ID: {record.taskId}</Text>
                        <Text>项目ID: {record.projectId}</Text>
                        <Text>检测时间: {new Date(record.detectedTime).toLocaleString()}</Text>
                        {record.sourceLink ? (
                          <Text>
                            源代码链接: <a href="#" onClick={(e) => { e.preventDefault(); viewSourceCode(record.sourceLink); }} style={ps.link}>
                              查看源码
                            </a>
                          </Text>
                        ) : (record.discoverySource ?? '').toUpperCase() === 'LLM' && record.file && record.methodName ? (
                          /* 巡检行 sourceLink 恒空 → file-content 回退（呈现设计 §7.5） */
                          <Text>
                            源代码: <a href="#" onClick={(e) => { e.preventDefault(); viewPatrolSource(record); }} style={ps.link}>
                              查看源码
                            </a>
                          </Text>
                        ) : null}
                      </Space>
                    </div>
                  </Space>
                </div>
              )
            }}
            scroll={{ x: 'max-content' }}
          />
        )}
      </Card>

      <Modal
        title="添加漏洞"
        open={isCreateModalVisible}
        onCancel={() => setIsCreateModalVisible(false)}
        onOk={createVulnerability}
        confirmLoading={isCreating}
        okText="保存"
        cancelText="取消"
        width={760}
      >
        <Form form={form} layout="vertical" initialValues={{ severity: 'MEDIUM', status: 'open', line: 1, columnNumber: 1 }}>
          <Form.Item name="projectId" label="所属项目" rules={[{ required: true, message: '请选择所属项目' }]}>
            <Select placeholder="请选择项目">
              {projects.map(project => (
                <Option key={project.id} value={project.id}>{project.name}</Option>
              ))}
            </Select>
          </Form.Item>
          <Form.Item name="type" label="漏洞类型" rules={[{ required: true, message: '请输入漏洞类型' }]}>
            <Input placeholder="例如：SQL Injection" />
          </Form.Item>
          <Form.Item name="file" label="文件路径" rules={[{ required: true, message: '请输入文件路径' }]}>
            <Input placeholder="src/main/java/..." />
          </Form.Item>
          <Space style={{ width: '100%' }} size="middle">
            <Form.Item name="line" label="行号" style={{ flex: 1 }}>
              <Input type="number" min={1} />
            </Form.Item>
            <Form.Item name="columnNumber" label="列号" style={{ flex: 1 }}>
              <Input type="number" min={1} />
            </Form.Item>
            <Form.Item name="severity" label="严重程度" style={{ flex: 1 }} rules={[{ required: true }]}>
              <Select>
                <Option value="CRITICAL">严重</Option>
                <Option value="HIGH">高</Option>
                <Option value="MEDIUM">中</Option>
                <Option value="LOW">低</Option>
              </Select>
            </Form.Item>
            <Form.Item name="status" label="状态" style={{ flex: 1 }} rules={[{ required: true }]}>
              <Select>
                <Option value="open">未处理</Option>
                <Option value="fixed">已修复</Option>
                <Option value="ignored">已忽略</Option>
              </Select>
            </Form.Item>
          </Space>
          <Form.Item name="description" label="漏洞描述" rules={[{ required: true, message: '请输入漏洞描述' }]}>
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item name="recommendation" label="修复建议" rules={[{ required: true, message: '请输入修复建议' }]}>
            <Input.TextArea rows={3} />
          </Form.Item>
        </Form>
      </Modal>

      {/* 源码查看模态框 */}
      <Modal
        title={`查看源码 - ${sourceCodeFileName} (第${sourceCodeLineNumber}行)`}
        open={isSourceCodeModalVisible}
        onCancel={handleCloseModal}
        footer={null}
        width={800}
      >
        <div style={{ padding: '16px' }}>
          {isLoadingSourceCode ? (
            <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: 200 }}>
              <Spin size="large" />
            </div>
          ) : (
            <pre style={{
              background: tokens.code.bg,
              color: tokens.color.text.primary,
              padding: '16px',
              borderRadius: '4px',
              maxHeight: '500px',
              overflowY: 'auto',
              fontSize: '14px',
              lineHeight: '1.5',
              border: `1px solid ${tokens.color.border.default}`,
            }}>
              <code>{sourceCode}</code>
            </pre>
          )}
        </div>
      </Modal>
    </div>
  );
};

export default Vulnerabilities;
