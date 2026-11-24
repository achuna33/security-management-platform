import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Tabs,
  Button,
  Breadcrumb,
  Dropdown,
  Typography,
  Space,
  Tag,
  Skeleton,
  Spin,
  message,
} from 'antd';
import {
  AuditOutlined,
  SafetyOutlined,
  ExclamationCircleOutlined,
  AlertOutlined,
  InfoCircleOutlined,
  DashboardOutlined,
  RadarChartOutlined,
  UploadOutlined,
  DownOutlined,
  FileProtectOutlined,
  RobotOutlined,
  EyeOutlined,
  LoadingOutlined,
} from '@ant-design/icons';
import {
  getAiConclusionTagPropsFromRecord,
  useHitDefectsAudit,
  type HitDefectsDonePayload,
  type HitDefectsModelSnapshot,
  type HitDefectsSavedPayload,
} from '../hooks/useHitDefectsAudit';
import { getRiskTagStyle, getTypeTagStyle } from '../themes/riskStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { buildVulnOpsUrl } from '../utils/vulnOpsNavigation';
import { hasMenu } from '../utils/authz';
import { useVulnOpsIntegration } from '../contexts/VulnOpsIntegrationContext';
import {
  isVulnOpsIntegrationReady,
  VULN_OPS_INTEGRATION_REQUIRED_TIP,
} from '../config/vulnOps';
import {
  countDefectsForTypeGroup,
  formatVulnerabilityType,
  getVulnerabilityTypeLabel,
  matchesVulnerabilityTypeGroup,
  resolveVulnerabilityTypeGroupKey,
} from '../utils/vulnerabilityTypeDisplay';
import {
  countActiveDefectFilters,
  EMPTY_DEFECT_FILTERS,
  filterDefects,
  INPUT_SOURCE_MARK_META,
  inputSourceCategoryLabel,
  normalizeInputSourceMark,
  type DefectFilterState,
} from '../utils/defectFilters';
import { get } from '../utils/api';
import { fetchAuditDetail, clearAuditDetailCache } from '../utils/auditDetailCache';
import BatchReportModal from '../components/BatchReportModal';
import BlackboardSummaryBadge from '../components/BlackboardSummaryBadge';
import {
  extractAiAuditConclusion,
  extractReviewReasonCode,
  hasAiAuditContent,
  REVIEW_REASON_LABELS,
} from '../utils/aiAuditContent';
import { buildDefectAuditUserQuestion } from '../utils/defectPanelHistory';
import {
  buildSourceCacheKey,
  getCachedContentForClass,
  getCachedSource,
  setCachedSource,
} from '../utils/sourceCodeCache';
import VulnerabilityAiAuditDrawer, {
  type AuditPathScope,
} from '../components/VulnerabilityAiAuditDrawer';
import { callGraphPathKey } from '../utils/defectLocation';
import CodeAuditPage from './CodeAuditPage';
import DefectAuditContent from './DefectAuditContent';
import ProjectVulnerabilityList from './ProjectVulnerabilityList';
import ProjectComponentVulnList from './ProjectComponentVulnList';
import ProjectFindingsBoard from './ProjectFindingsBoard';
import EntryPatrolCoveragePanel from '../components/entryPatrol/EntryPatrolCoveragePanel';
import PatrolSummaryStrip from '../components/entryPatrol/PatrolSummaryStrip';
import { analysisEngineLabel, ENGINE_OPTIONS } from '../utils/analysisEngine';
import type { DefectAuditRecord, DefectTypeOption, SastRuleType } from '../types/defectAudit';
import { resolveDefectDisplayLocation } from '../utils/defectLocation';

const { Title, Text } = Typography;

/**
 * 按漏洞类型累计行数（键口径与侧栏类型计数一致：ruleType 优先）。
 * 项目关闭 AI 审计时需 LLM 鉴别的 SAST 候选在数据入口剔除，服务端类型计数随之失真，
 * 改为按可见行本地累计。
 */
const addRowsByType = (
  counts: Record<string, number>,
  rows: DefectAuditRecord[]
): Record<string, number> => {
  const next = { ...counts };
  rows.forEach((row) => {
    const key = String(row.ruleType || row.type || 'unknown');
    next[key] = (next[key] || 0) + 1;
  });
  return next;
};

const DefectAuditLoading: React.FC<{ tokens: ReturnType<typeof useThemeTokens> }> = ({ tokens }) => (
  <div
    style={{
      minHeight: 520,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '48px 20px',
      borderRadius: 12,
      border: `1px solid ${tokens.color.border.default}`,
      background: tokens.color.bg.elevated,
      boxShadow: tokens.effect.shadowSm,
    }}
  >
    <div style={{ width: 'min(720px, 100%)' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 24 }}>
        <Spin size="large" />
        <div>
          <div style={{ fontSize: 16, fontWeight: 600, color: tokens.color.text.primary }}>
            正在加载漏洞审计数据
          </div>
          <div style={{ marginTop: 4, fontSize: 13, color: tokens.color.text.tertiary }}>
            正在等待后端返回扫描结果，请稍候...
          </div>
        </div>
      </div>
      <Skeleton active paragraph={{ rows: 6 }} title={{ width: '38%' }} />
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 12, marginTop: 26 }}>
        {[0, 1, 2, 3].map((item) => (
          <div
            key={item}
            style={{
              height: 88,
              borderRadius: 10,
              border: `1px solid ${tokens.color.border.default}`,
              background: tokens.color.bg.muted,
            }}
          />
        ))}
      </div>
    </div>
  </div>
);

export type FetchSourceCodeOptions = {
  methodName?: string;
  calleeLogicalId?: string;
  primaryLine?: number;
  /** 强制重新请求（跳过 LRU / 同 class 复用） */
  forceRefresh?: boolean;
  /**
   * 归档内真实文件路径（后端 entryName 直读）。
   * C# 等源码项目 className 是类名片段、按 FQN 检索必然落空，须带路径直读条目。
   */
  entryName?: string;
};

type ProjectConfigLite = {
  detectionMethod?: string;
  fileUuid?: string;
  sdkSourceSearchEnabled?: boolean;
};

const DefectAudit: React.FC = () => {
  const tokens = useThemeTokens();
  // 获取URL参数
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  // 深链一次性初始化：?tab=entry-patrol（AI 审计页巡检会话/批次面板跳入）
  const [mainTab, setMainTab] = useState(
    () => (typeof window !== 'undefined'
      && new URLSearchParams(window.location.search).get('tab') === 'entry-patrol')
      ? 'entry-patrol' : 'defect');
  const [activeTab, setActiveTab] = useState('all');
  const [defects, setDefects] = useState<DefectAuditRecord[]>([]);
  const [filteredDefects, setFilteredDefects] = useState<DefectAuditRecord[]>([]);
  const [filters, setFilters] = useState<DefectFilterState>(EMPTY_DEFECT_FILTERS);
  const [isFilterVisible, setIsFilterVisible] = useState(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [hasLoadedDefects, setHasLoadedDefects] = useState<boolean>(false);
  const [defectTypes, setDefectTypes] = useState<DefectTypeOption[]>([{ value: 'all', label: '所有', count: 0 }]);
  const [totalDefects, setTotalDefects] = useState<number>(0);
  // 项目 AI 审计总开关（后端随列表下发；缺省按开启）：关闭时在数据入口剔除需 LLM 鉴别的 SAST 候选
  const [aiAuditEnabled, setAiAuditEnabled] = useState(true);
  const [componentSummary, setComponentSummary] = useState<{
    totalComponents?: number;
    totalComponentVulns?: number;
  }>({ totalComponents: 0, totalComponentVulns: 0 });
  const [scanScope, setScanScope] = useState<{ taskId?: number; engine?: string; scanFinishedAt?: string | null }>({});
  const [selectedVulnerability, setSelectedVulnerability] = useState<DefectAuditRecord | null>(null);
  const [defectTypeCollapseKeys, setDefectTypeCollapseKeys] = useState<string[]>([]);
  const [autoExpandedDefectTypes, setAutoExpandedDefectTypes] = useState(false);
  const [codeCollapseKeys, setCodeCollapseKeys] = useState<string[]>(['code-content']);
  const [rightTabKey, setRightTabKey] = useState<string>('summary');
  const [sourceCode, setSourceCode] = useState<string>('');
  /** 源码加载失败原因（null=正常）；非空时代码面板渲染错误态而非把报错文案当源码展示 */
  const [sourceLoadError, setSourceLoadError] = useState<string | null>(null);
  /** 当前代码面板对应的类名/Go 文件路径（供「跳转到定义」等按当前文件解析） */
  const [currentSourceClass, setCurrentSourceClass] = useState<string | null>(null);
  const [projectConfig, setProjectConfig] = useState<ProjectConfigLite | null>(null);
  // 页头项目身份：入口带参（AI 审计页跳转/版本管理）直接用；缺 projectName 的入口（代码扫描页/任务页）按 ID 反查，
  // 保证落地后能看出当前审计的是哪个项目
  const [projectIdentity, setProjectIdentity] = useState<{ name?: string; systemName?: string }>({});
  const [vulnerabilityTypes, setVulnerabilityTypes] = useState<SastRuleType[]>([]);
  const [byTypeStats, setByTypeStats] = useState<Record<string, number>>({});
  const [auditDrawerOpen, setAuditDrawerOpen] = useState(false);
  const [auditPathScope, setAuditPathScope] = useState<AuditPathScope | null>(null);
  const [auditingDefectId, setAuditingDefectId] = useState<number | null>(null);
  const [auditPhase, setAuditPhase] = useState<string>('');
  const [syncingDefectId, setSyncingDefectId] = useState<number | null>(null);
  const [refreshingDefectId, setRefreshingDefectId] = useState<number | null>(null);
  const [lastAuditIssue, setLastAuditIssue] = useState('');
  /** 路径级落库后递增，驱动抽屉覆盖展示最新路径结果与对话 */
  const [pathAuditRevision, setPathAuditRevision] = useState(0);
  const [lastPathSaved, setLastPathSaved] = useState<HitDefectsSavedPayload | null>(null);
  const auditingDefectIdRef = useRef<number | null>(null);
  const loadedDefectQueryKeyRef = useRef<string>('');
  /** 渐进加载：首页渲染后剩余页后台补齐的进度（null=已全部加载）。 */
  const [defectsLoadProgress, setDefectsLoadProgress] = useState<{ loaded: number; total: number } | null>(null);
  /** 拉取代际号：查询条件变化时旧的后台补页循环作废。 */
  const defectsFetchGenerationRef = useRef(0);
  /** callGraph 按需加载：in-flight 去重与失败缓存。 */
  const callGraphInFlightRef = useRef(new Map<number, Promise<string>>());
  const callGraphFailedIdsRef = useRef(new Set<number>());
  /**
   * AI 审计详情按需加载（内存整改 P2-D1）：分页列表行后端剥离了 aiAuditResult/httpRequests，
   * 选中漏洞时经 /audit-detail 补齐（LRU 16 条，缓存命中零请求）。
   * 已带全文的记录（页内审计回写/单条刷新/全量模式）跳过；仅当确有缺失才拉。
   */
  const auditDetailInFlightRef = useRef(new Set<number>());
  useEffect(() => {
    const defectId = selectedVulnerability?.id;
    if (defectId == null || !Number.isFinite(defectId)) return;
    const rec = selectedVulnerability as DefectAuditRecord;
    // 已带全文（页内审计回写/单条刷新/全量模式）跳过；无审计痕迹的行仍拉一次（可能有 httpRequests 请求包）
    const hasFull = rec.aiAuditResult != null || (rec.httpRequests != null && rec.httpRequests.length > 0);
    if (hasFull) return;
    if (auditDetailInFlightRef.current.has(defectId)) return;
    auditDetailInFlightRef.current.add(defectId);
    void fetchAuditDetail(defectId, get)
      .then((detail) => {
        if (detail == null) return;
        setSelectedVulnerability((prev) => (prev?.id === defectId ? { ...prev, ...detail } : prev));
        setDefects((prev) => prev.map((d) => (d.id === defectId ? { ...d, ...detail } : d)));
      })
      .catch(() => { /* 详情拉取失败不阻断选中展示 */ })
      .finally(() => { auditDetailInFlightRef.current.delete(defectId); });
  }, [selectedVulnerability]);
  /** 当前展示源码元信息；decompiled=true 表示内容来自 .class 反编译——图行号是字节码行号，与展示文本错位 */
  const loadedSourceRef = useRef<
    { projectId: string; className: string; content: string; decompiled: boolean } | null
  >(null);

  const sourceProjectMode = projectConfig?.detectionMethod === 'Git拉取';
  const defectQueryKey = useMemo(() => {
    const projectId = searchParams.get('projectId') || '';
    const taskId = searchParams.get('taskId') || '';
    const engine = searchParams.get('engine') || '';
    return `${projectId}|${taskId}|${engine}`;
  }, [searchParams]);

  useEffect(() => {
    const projectId = searchParams.get('projectId');
    if (!projectId) {
      setProjectConfig(null);
      return;
    }
    let cancelled = false;
    get<ProjectConfigLite>(`/api/project-configs/project/${projectId}`)
      .then((data) => {
        if (!cancelled) {
          setProjectConfig(data || null);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setProjectConfig(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [searchParams]);

  useEffect(() => {
    const projectId = searchParams.get('projectId');
    const projectNameParam = searchParams.get('projectName');
    const systemNameParam = searchParams.get('systemName');
    if (!projectId) {
      setProjectIdentity({});
      return;
    }
    if (projectNameParam) {
      setProjectIdentity({ name: projectNameParam, systemName: systemNameParam ?? undefined });
      return;
    }
    let cancelled = false;
    get<{ name?: string }>(`/api/projects/${projectId}`)
      .then((project) => {
        if (!cancelled) setProjectIdentity({ name: project?.name || undefined, systemName: systemNameParam ?? undefined });
      })
      .catch(() => {
        if (!cancelled) setProjectIdentity({ systemName: systemNameParam ?? undefined });
      });
    return () => {
      cancelled = true;
    };
  }, [searchParams]);

  const applySourceContent = useCallback(
    (projectId: string, className: string, content: string, decompiled = false) => {
      const next = content || '暂无代码内容';
      const loaded = loadedSourceRef.current;
      if (
        loaded &&
        loaded.projectId === projectId &&
        loaded.className === className &&
        loaded.content === next
      ) {
        return false;
      }
      loadedSourceRef.current = { projectId, className, content: next, decompiled };
      setSourceCode(next);
      setCurrentSourceClass(className);
      setSourceLoadError(null);
      return true;
    },
    []
  );

  const fetchSourceCode = async (
    projectId: string,
    className: string,
    options?: FetchSourceCodeOptions | string
  ): Promise<number> => {
    const resolvedOptions: FetchSourceCodeOptions =
      typeof options === 'string' ? { methodName: options } : options ?? {};
    const cacheKey = buildSourceCacheKey({
      projectId,
      className,
      methodName: resolvedOptions.methodName,
      calleeLogicalId: resolvedOptions.calleeLogicalId,
      entryName: resolvedOptions.entryName,
    });

    try {
      if (!resolvedOptions.forceRefresh) {
        const exact = getCachedSource(cacheKey);
        if (exact) {
          applySourceContent(projectId, className, exact.content, exact.decompiled);
          return exact.callSiteLine;
        }

        // 同 class 已加载：调用链跳转优先复用正文，只更新高亮。
        // entryName 直读（类名片段）时同 className 可能对应不同文件，不复用
        const loaded = loadedSourceRef.current;
        if (
          loaded &&
          !resolvedOptions.entryName &&
          loaded.projectId === projectId &&
          loaded.className === className
        ) {
          // 无 calleeLogicalId 时可用前端按方法名定位次高亮，无需再拉整文件
          if (!resolvedOptions.calleeLogicalId) {
            return 0;
          }
          // 需要后端 callSiteLine：继续请求，但下方 apply 会跳过相同 content
        }

        const classCached =
          !resolvedOptions.entryName && getCachedContentForClass(projectId, className);
        if (classCached && !resolvedOptions.calleeLogicalId) {
          applySourceContent(projectId, className, classCached.content, classCached.decompiled);
          setCachedSource(cacheKey, {
            content: classCached.content,
            callSiteLine: 0,
            decompiled: classCached.decompiled,
          });
          return 0;
        }
        if (classCached && resolvedOptions.calleeLogicalId) {
          // 先展示缓存正文，后台补 callSiteLine
          applySourceContent(projectId, className, classCached.content, classCached.decompiled);
        }
      }

      const params = new URLSearchParams({
        projectId,
        className,
      });
      if (sourceProjectMode) {
        params.set('sourceProject', 'true');
      }
      if (resolvedOptions.methodName) {
        params.set('methodName', resolvedOptions.methodName);
      }
      if (resolvedOptions.calleeLogicalId) {
        params.set('calleeLogicalId', resolvedOptions.calleeLogicalId);
      }
      if (resolvedOptions.primaryLine && resolvedOptions.primaryLine > 0) {
        params.set('primaryLine', String(resolvedOptions.primaryLine));
      }
      if (resolvedOptions.entryName) {
        params.set('entryName', resolvedOptions.entryName);
      }
      const token = localStorage.getItem('token');
      const response = await fetch(
        `/api/code-inspect/file-content?${params.toString()}`,
        token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
      );
      if (!response.ok) {
        // 先按文本读再尝试 JSON：直接 json() 时纯文本 body 解析失败后流已被消费，错误详情会丢
        const raw = await response.text().catch(() => '');
        let detail = '';
        try {
          const errorData = raw ? JSON.parse(raw) : null;
          detail = errorData?.message || errorData?.error || '';
        } catch {
          detail = raw;
        }
        throw new Error(detail || `获取源代码失败，状态码: ${response.status}`);
      }
      const data = await response.json();
      const content = data.content || '暂无代码内容';
      const callSiteLine =
        typeof data.callSiteLine === 'number'
          ? data.callSiteLine
          : typeof data.callSiteLine === 'string'
            ? parseInt(data.callSiteLine, 10)
            : 0;
      const normalizedCallSite = callSiteLine > 0 ? callSiteLine : 0;
      const decompiled = data.decompiled === true;
      setCachedSource(cacheKey, { content, callSiteLine: normalizedCallSite, decompiled });
      // 同步一份无 method 维度的 class 级缓存，便于后续跳转复用正文
      setCachedSource(
        buildSourceCacheKey({ projectId, className }),
        { content, callSiteLine: 0, decompiled }
      );
      applySourceContent(projectId, className, content, decompiled);
      return normalizedCallSite;
    } catch (error) {
      console.error('获取源代码失败:', error);
      const messageText = error instanceof Error ? error.message : '获取源代码失败';
      // 报错文案不进代码面板正文：真正置空内容（不走 applySourceContent 的
      // “空串 → 暂无代码内容”占位兜底，否则占位文案是真值、错误框分支永远不可达），
      // 记录错误态后由 DefectAuditContent 的 sourceLoadError 分支渲染错误详情
      loadedSourceRef.current = { projectId, className, content: '', decompiled: false };
      setSourceCode('');
      setCurrentSourceClass(className);
      setSourceLoadError(`${messageText}（${className}）`);
      return 0;
    }
  };

  // 获取漏洞类型
  const fetchVulnerabilityTypes = async () => {
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(
        '/api/sast-rules/types',
        token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
      );
      if (!response.ok) {
        throw new Error('获取漏洞类型失败');
      }
      const data = await response.json() as { success?: boolean; data?: SastRuleType[] };
      if (data.success) {
        const types = data.data ?? [];
        setVulnerabilityTypes(types);
      }
    } catch (error) {
      console.error('获取漏洞类型失败:', error);
    }
  };

  /** 漏洞列表分页页大小（首页秒开 + 后台补页）。 */
  const DEFECTS_PAGE_SIZE = 500;

  const fetchDefectsPage = async (
    projectId: string,
    params: URLSearchParams,
    page: number,
    size: number,
  ) => {
    const query = new URLSearchParams({ projectId, page: String(page), size: String(size) });
    const requestedTaskId = params.get('taskId');
    const requestedEngine = params.get('engine');
    if (requestedTaskId) query.set('taskId', requestedTaskId);
    if (requestedEngine) query.set('engine', requestedEngine);
    // finding 级去重（16678/16652 案例）：同漏洞编号的多条链路行折叠为代表行+链数标注，
    // 选中代表行时 callGraph 聚合兄弟链为多路径子行
    query.set('groupByFinding', 'true');
    const token = localStorage.getItem('token');
    const response = await fetch(
      `/api/defects?${query.toString()}`,
      token ? { headers: { Authorization: `Bearer ${token}` } } : undefined,
    );
    if (!response.ok) {
      throw new Error('获取漏洞数据失败');
    }
    return await response.json() as {
      taskId?: number;
      engine?: string;
      scanFinishedAt?: string | null;
      total?: number;
      byType?: Record<string, number>;
      defects?: DefectAuditRecord[];
      componentSummary?: { totalComponents?: number; totalComponentVulns?: number };
      /** 项目 AI 审计总开关（后端下发，缺省按开启） */
      aiAuditEnabled?: boolean;
    };
  };

  const formatDefectRows = (items: DefectAuditRecord[]): DefectAuditRecord[] =>
    items.map((item) => {
      const displayLocation = resolveDefectDisplayLocation(item);
      return {
        id: item.id,
        projectId: item.projectId,
        type: item.ruleType || item.type,
        ruleType: item.ruleType,
        severity: item.severity,
        risk: item.severity === 'CRITICAL' ? '高风险' :
              item.severity === 'HIGH' ? '高风险' :
              item.severity === 'MEDIUM' ? '中风险' : '低风险',
        name: item.name,
        title: item.ruleName || item.name,
        location: displayLocation.displayLocation,
        status: item.status,
        className: item.className,
        lineNumber: item.lineNumber,
        methodName: item.methodName,
        file: item.file,
        recommendation: item.recommendation,
        sourceLink: item.sourceLink,
        callGraph: item.callGraph,
        createTime: item.createTime,
        hit: item.hit,
        proofStatus: item.proofStatus,
        confidenceScore: item.confidenceScore,
        pathTotal: item.pathTotal,
        pathCompleted: item.pathCompleted,
        pathSinkConfirmed: item.pathSinkConfirmed,
        chainCount: item.chainCount,
        findingFingerprint: item.findingFingerprint,
        aiAuditConclusion: item.aiAuditConclusion,
        // 内存整改 P2-D1：分页行后端已剥离 aiAuditResult（选中时按需拉取），
        // 此处保留字段透传是为了兼容全量/单条刷新等仍带全文的来源
        aiAuditResult: item.aiAuditResult,
        reviewReasonCode: item.reviewReasonCode,
        aiAuditModelAudit: item.aiAuditModelAudit,
        aiAuditModelAuditProvider: item.aiAuditModelAuditProvider,
        aiAuditModelRag: item.aiAuditModelRag,
        aiAuditModelRagProvider: item.aiAuditModelRagProvider,
        discoverySource: item.discoverySource,
        findingId: item.findingId,
        vulnNo: item.vulnNo,
        aiSuggestedStatus: item.aiSuggestedStatus,
        diffStatus: item.diffStatus,
        entryReach: item.entryReach,
        httpRequests: item.httpRequests,
        routeEvidence: item.routeEvidence,
        httpRequestStatus: item.httpRequestStatus,
        inputSourceMark: item.inputSourceMark,
        inputSourceCategories: item.inputSourceCategories,
        requiresLlmScreening: item.requiresLlmScreening,
      };
    });

  const fetchDefects = useCallback(async () => {
    const projectId = searchParams.get('projectId');
    if (!projectId) {
      loadedDefectQueryKeyRef.current = defectQueryKey;
      setHasLoadedDefects(true);
      return;
    }

    const isFirstLoadForQuery = loadedDefectQueryKeyRef.current !== defectQueryKey;
    if (isFirstLoadForQuery) {
      setHasLoadedDefects(false);
      // 新查询 = 新数据集：按需详情缓存与 callGraph 失败缓存一并作废
      clearAuditDetailCache();
      callGraphFailedIdsRef.current.clear();
    }
    setLoading(true);
    // 渐进加载代际号：查询条件变化或重新拉取时，旧的后台补页循环立即作废
    const generation = ++defectsFetchGenerationRef.current;
    try {
      // 大结果集（依赖入包后单任务可达万级）改分页拉取：首页先渲染，剩余页后台顺序补齐
      const firstPage = await fetchDefectsPage(projectId, searchParams, 0, DEFECTS_PAGE_SIZE);
      if (defectsFetchGenerationRef.current !== generation) return;
      // 漏洞甄别口径（工作区只应用「LLM 未开启时隐藏」）：项目关闭 AI 审计时，需 LLM 鉴别的
      // SAST 候选（控制缺失型）在数据入口剔除——列表、类型计数、总数都从同一份 defects 派生，
      // 源头剔除后下游自洽。开启后工作区保留全量：它是重审与人工判定的唯一入口。
      const llmEnabled = firstPage.aiAuditEnabled !== false;
      setAiAuditEnabled(llmEnabled);
      const screeningVisible = (rows: DefectAuditRecord[]) =>
        llmEnabled ? rows : rows.filter((item) => !item.requiresLlmScreening);
      const fetchedFirstPage = formatDefectRows(firstPage.defects ?? []);
      const formattedDefects = screeningVisible(fetchedFirstPage);

      setScanScope({
        taskId: typeof firstPage.taskId === 'number' ? firstPage.taskId : undefined,
        engine: typeof firstPage.engine === 'string' ? firstPage.engine : searchParams.get('engine') || undefined,
        scanFinishedAt: typeof firstPage.scanFinishedAt === 'string' ? firstPage.scanFinishedAt : null,
      });
      setAutoExpandedDefectTypes(false);

      // 更新总缺陷数量（关闭 AI 审计时服务端总数含被剔除的候选，按可见行计）
      setTotalDefects(llmEnabled ? (firstPage.total ?? formattedDefects.length) : formattedDefects.length);

      if (firstPage.componentSummary) {
        setComponentSummary({
          totalComponents: firstPage.componentSummary.totalComponents ?? 0,
          totalComponentVulns: firstPage.componentSummary.totalComponentVulns ?? 0,
        });
      }

      setByTypeStats(llmEnabled ? (firstPage.byType || {}) : addRowsByType({}, formattedDefects));

      setDefects(formattedDefects);
      setSelectedVulnerability((prev) => {
        if (!prev) return prev;
        return formattedDefects.find((item) => item.id === prev.id) ?? prev;
      });

      const total = firstPage.total ?? fetchedFirstPage.length;
      if (fetchedFirstPage.length < total) {
        // 进度按服务端原始行数计（被甄别口径剔除的行也计入已加载），补齐判定才不会悬停
        setDefectsLoadProgress({ loaded: fetchedFirstPage.length, total });
        void (async () => {
          let loaded = fetchedFirstPage.length;
          const totalPages = Math.ceil(total / DEFECTS_PAGE_SIZE);
          // 内存整改 P2-D2：补页攒批提交——每 2 页（或 500ms）合并一次 setDefects，
          // 每页到达触发的 O(n) 派生级联（filterDefects×7/parse/Map 重建）次数 ÷N
          let batchBuffer: DefectAuditRecord[] = [];
          let batchTimer: number | null = null;
          const flushBatch = () => {
            if (batchTimer != null) {
              window.clearTimeout(batchTimer);
              batchTimer = null;
            }
            if (batchBuffer.length === 0) return;
            const pending = batchBuffer;
            batchBuffer = [];
            setDefects((prev) => prev.concat(pending));
          };
          try {
            for (let page = 1; page < totalPages; page++) {
              if (defectsFetchGenerationRef.current !== generation) return;
              const next = await fetchDefectsPage(projectId, searchParams, page, DEFECTS_PAGE_SIZE);
              if (defectsFetchGenerationRef.current !== generation) return;
              const fetched = formatDefectRows(next.defects ?? []);
              if (!fetched.length) break;
              const more = screeningVisible(fetched);
              batchBuffer.push(...more);
              loaded += fetched.length;
              if (!llmEnabled) {
                setTotalDefects((prev) => prev + more.length);
                if (more.length) {
                  setByTypeStats((prev) => addRowsByType(prev, more));
                }
              }
              setDefectsLoadProgress({ loaded, total });
              if (batchBuffer.length >= DEFECTS_PAGE_SIZE * 2) {
                flushBatch();
              } else if (batchTimer == null) {
                batchTimer = window.setTimeout(flushBatch, 500);
              }
            }
          } finally {
            if (defectsFetchGenerationRef.current === generation) {
              flushBatch();
              setDefectsLoadProgress(null);
            }
          }
        })();
      } else {
        setDefectsLoadProgress(null);
      }
    } catch (error) {
      console.error('获取缺陷数据失败:', error);
    } finally {
      loadedDefectQueryKeyRef.current = defectQueryKey;
      setHasLoadedDefects(true);
      setLoading(false);
    }
  }, [defectQueryKey, searchParams]);

  useEffect(() => {
    void fetchDefects();
  }, [fetchDefects]);

  // 扫描任务到达终态后旧任务数据已被覆盖清理，必须重新解析 scanScope，
  // 否则“项目漏洞列表/组件漏洞/运营看板”仍固定在旧 taskId 上展示空数据
  const handleScanTaskSettled = useCallback(() => {
    void fetchDefects();
  }, [fetchDefects]);

  const openAiAuditDrawer = useCallback((record: DefectAuditRecord) => {
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
  }, []);

  const applyAiAuditToDefect = useCallback((payload: HitDefectsSavedPayload) => {
    const defectId = payload.defectId;
    const savedDefect = payload.defect as Partial<DefectAuditRecord> | undefined;
    const conclusion =
      payload.aiAuditConclusion?.trim() ||
      extractAiAuditConclusion(payload.aiAuditResult, null) ||
      undefined;
    const patch = (d: DefectAuditRecord): DefectAuditRecord =>
      d.id === defectId
        ? {
            ...d,
            ...savedDefect,
            aiAuditResult: payload.aiAuditResult ?? savedDefect?.aiAuditResult ?? d.aiAuditResult,
            aiAuditConclusion: conclusion ?? d.aiAuditConclusion,
            // 轻字段同步（P2-D1）：回写后列表行复核标签不依赖拉取全文
            reviewReasonCode: extractReviewReasonCode(payload.aiAuditResult, conclusion) ?? d.reviewReasonCode,
            type: savedDefect?.type || savedDefect?.ruleType || d.type,
            ruleType: savedDefect?.ruleType || savedDefect?.type || d.ruleType,
          }
        : d;
    setDefects((prev) => prev.map(patch));
    setSelectedVulnerability((prev) => (prev ? patch(prev) : prev));
  }, []);

  const refreshDefectById = useCallback(async (defectId: number, options?: { retries?: number; silent?: boolean }) => {
    const retries = options?.retries ?? 0;
    const silent = options?.silent ?? true;
    try {
      const latest = await get<Partial<DefectAuditRecord>>(`/api/vulnerabilities/${defectId}`);
      const normalized = {
        ...latest,
        type: latest?.type || latest?.ruleType,
        ruleType: latest?.ruleType || latest?.type || '',
      };
      const hasAuditResult = hasAiAuditContent(normalized.aiAuditResult, normalized.aiAuditConclusion);
      if (!hasAuditResult && retries > 0) {
        await new Promise((resolve) => window.setTimeout(resolve, 500));
        await refreshDefectById(defectId, { retries: retries - 1, silent });
        return;
      }
      setDefects((prev) => prev.map((item) => (item.id === defectId ? { ...item, ...normalized } : item)));
      setSelectedVulnerability((prev) => (prev?.id === defectId ? { ...prev, ...normalized } : prev));
      if (!silent) {
        message.success(hasAuditResult ? '已同步最新 AI 审计结果' : '已刷新漏洞数据');
      }
    } catch {
      if (retries > 0) {
        await new Promise((resolve) => window.setTimeout(resolve, 500));
        await refreshDefectById(defectId, { retries: retries - 1, silent });
        return;
      }
      await fetchDefects();
      if (!silent) {
        message.warning('刷新结果失败，已回退为全量刷新');
      }
    }
  }, [fetchDefects]);

  const {
    start: startHitDefectsAudit,
    running: singleAuditRunning,
    progress: singleAuditProgress,
  } = useHitDefectsAudit({
    useLayoutPanel: true,
    onProgress: ({ phase }) => {
      if (phase) setAuditPhase(phase);
    },
    onSaved: (payload) => {
      applyAiAuditToDefect(payload);
      setLastAuditIssue('');
    },
    onPathSaved: (payload) => {
      setLastPathSaved(payload);
      setPathAuditRevision((n) => n + 1);
      setLastAuditIssue('');
    },
    onFailedEvent: ({ defectId, message, code }) => {
      if (defectId == null || auditingDefectIdRef.current === defectId) {
        setLastAuditIssue(code ? `${message} (${code})` : message);
      }
    },
    onSkippedEvent: ({ defectId, message, code }) => {
      if (defectId == null || auditingDefectIdRef.current === defectId) {
        setLastAuditIssue(code ? `已跳过：${message} (${code})` : `已跳过：${message}`);
      }
    },
    onComplete: (payload?: HitDefectsDonePayload) => {
      setAuditPhase('');
      const targetId = auditingDefectIdRef.current;
      auditingDefectIdRef.current = null;
      setAuditingDefectId(null);
      setSyncingDefectId(targetId ?? null);
      if (payload?.failedCount && payload.failedCount > 0) {
        message.error('该漏洞 AI 审计失败，请查看 AI 面板详情后重试');
        setSyncingDefectId(null);
      } else if (payload?.skippedCount && payload.skippedCount > 0 && (payload.processed ?? 0) === 0) {
        message.warning('该漏洞被跳过（可能缺少调用链/代码帧），未生成结论');
        setSyncingDefectId(null);
      } else if ((payload?.processed ?? 0) > 0) {
        message.success('单漏洞 AI 审计完成，正在同步结果');
      } else {
        message.info('未找到可审计的漏洞条目');
        setSyncingDefectId(null);
      }
      if (targetId != null) {
        void refreshDefectById(targetId, { retries: 4, silent: true }).finally(() => {
          setPathAuditRevision((n) => n + 1);
          setSyncingDefectId((current) => (current === targetId ? null : current));
        });
      } else {
        void fetchDefects().finally(() => setSyncingDefectId(null));
      }
    },
    onError: (msg) => {
      setAuditPhase('');
      auditingDefectIdRef.current = null;
      setAuditingDefectId(null);
      setSyncingDefectId(null);
      message.error(msg || '单漏洞 AI 审计失败');
    },
  });

  const handleRefreshAudit = useCallback(async (record: DefectAuditRecord) => {
    setRefreshingDefectId(record.id);
    try {
      await refreshDefectById(record.id, { retries: 2, silent: false });
      setPathAuditRevision((n) => n + 1);
    } finally {
      setRefreshingDefectId((current) => (current === record.id ? null : current));
    }
  }, [refreshDefectById]);

  const resolveOngoingAuditDefect = useCallback(
    (fallback: DefectAuditRecord) => {
      if (auditingDefectId == null) return fallback;
      return defects.find((d) => Number(d.id) === auditingDefectId) ?? fallback;
    },
    [auditingDefectId, defects]
  );

  const launchSingleAiAudit = useCallback((
    record: DefectAuditRecord,
    modelSnapshot?: HitDefectsModelSnapshot,
    pathScope?: AuditPathScope | null,
  ) => {
    const projectId = searchParams.get('projectId');
    if (!projectId) {
      message.warning('请先选择项目');
      return;
    }
    if (singleAuditRunning) {
      // 已有进行中的审计：打开抽屉展示进度，不重复发起
      message.info('已有审计正在进行，已切换到其进度；待完成后再用新模型重新审计');
      setSelectedVulnerability(resolveOngoingAuditDefect(record));
      setAuditDrawerOpen(true);
      return;
    }
    const systemId = searchParams.get('systemId');
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
    setLastAuditIssue('');
    setAuditPhase('workflow_sync');
    auditingDefectIdRef.current = Number(record.id);
    setAuditingDefectId(Number(record.id));
    void startHitDefectsAudit({
      projectId: String(projectId),
      systemId,
      defectIds: [record.id],
      pathId: pathScope?.pathId,
      pathKeyHash: pathScope?.pathKeyHash,
      force: true,
      skipAudited: false,
      concurrency: 1,
      scene: 'defect_audit',
      llmModelAudit: modelSnapshot?.llmModelAudit ?? undefined,
      llmModelAuditProvider: modelSnapshot?.llmModelAuditProvider ?? undefined,
      llmModelRag: modelSnapshot?.llmModelRag ?? undefined,
      llmModelRagProvider: modelSnapshot?.llmModelRagProvider ?? undefined,
      userQuestion: buildDefectAuditUserQuestion(record),
    });
  }, [searchParams, singleAuditRunning, startHitDefectsAudit, resolveOngoingAuditDefect]);

  const startSingleAiAudit = useCallback((record: DefectAuditRecord) => {
    if (singleAuditRunning) {
      // 已有进行中的审计：打开抽屉展示进度，而非仅提示
      message.info('已有审计正在进行，已切换到其进度');
      setSelectedVulnerability(resolveOngoingAuditDefect(record));
      setAuditDrawerOpen(true);
      return;
    }
    setAuditPathScope(null);
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
    setLastAuditIssue('');
  }, [singleAuditRunning, resolveOngoingAuditDefect]);

  /**
   * 侧栏路径右键「AI 审计（仅此路径）」：
   * 先调路径接口（会按需物化），用与侧栏一致的路径 key 在 callGraphJson 上匹配出后端 pathId，
   * 再打开抽屉并限定审计范围到该路径；用户在抽屉内点「开始/重新审计」后仅审计此路径。
   */
  const startSinglePathAiAudit = useCallback(async (
    record: DefectAuditRecord,
    pathKey: string,
    displayIndex?: number,
  ) => {
    if (singleAuditRunning) {
      message.info('已有审计正在进行，已切换到其进度');
      setSelectedVulnerability(resolveOngoingAuditDefect(record));
      setAuditDrawerOpen(true);
      return;
    }
    let scope: AuditPathScope | null = null;
    // 即时反馈：路径定位要请求后端（数据库忙时可达数十秒），无 loading 表现为「点了没反应」
    const loadingKey = `path-scope-${record.id}`;
    message.loading({ content: '正在定位该调用链路径…', key: loadingKey, duration: 0 });
    try {
      const data = await get<{
        paths?: Array<{
          pathId: number;
          pathIndex?: number;
          pathKeyHash?: string;
          callGraphJson?: string;
        }>;
      }>(`/api/ai-audit/defects/${encodeURIComponent(String(record.id))}/paths`);
      const paths = Array.isArray(data?.paths) ? data.paths : [];
      const matched =
        paths.find((path) => {
          if (!path.callGraphJson) return false;
          try {
            return callGraphPathKey(JSON.parse(path.callGraphJson)) === pathKey;
          } catch {
            return false;
          }
        }) ?? null;
      if (matched) {
        scope = {
          pathId: matched.pathId,
          pathIndex: matched.pathIndex,
          pathKeyHash: matched.pathKeyHash,
          displayIndex: displayIndex ?? matched.pathIndex,
        };
      }
    } catch {
      scope = null;
    }
    if (!scope) {
      message.warning('未能定位该调用链路径，请尝试右键漏洞行选择「AI 审计（全部路径）」');
      message.destroy(loadingKey);
      return;
    }
    message.destroy(loadingKey);
    setAuditPathScope(scope);
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
    setLastAuditIssue('');
  }, [singleAuditRunning, resolveOngoingAuditDefect]);

  const closeAuditDrawer = useCallback(() => {
    setAuditDrawerOpen(false);
    setAuditPathScope(null);
    setLastPathSaved(null);
  }, []);

  // 过滤缺陷：高级筛选 + 类型分组（SQL_INJECTION 等引擎类型归入 injection 等子分类）
  const advancedFilteredDefects = useMemo(
    () => filterDefects(defects, filters),
    [defects, filters]
  );

  const activeFilterCount = useMemo(() => countActiveDefectFilters(filters), [filters]);

  useEffect(() => {
    let result = [...advancedFilteredDefects];

    if (activeTab !== 'all') {
      result = result.filter((defect) =>
        matchesVulnerabilityTypeGroup(defect.ruleType || defect.type, activeTab)
      );
    }

    setFilteredDefects(result);
  }, [activeTab, advancedFilteredDefects]);

  // 当前选中项被筛掉时清空选择，避免右侧仍展示无关漏洞
  const selectedDefectId = selectedVulnerability?.id;
  useEffect(() => {
    if (selectedDefectId == null) return;
    const stillVisible = advancedFilteredDefects.some(
      (defect) => defect.id === selectedDefectId
    );
    if (!stillVisible) {
      setSelectedVulnerability(null);
      setRightTabKey('summary');
    }
  }, [advancedFilteredDefects, selectedDefectId]);

  // callGraph 按需加载：列表行不再携带（单行 30KB+），选中漏洞时单条拉取回填记录，
  // 侧栏路径展开 / 跳转导航 / 路径选择等消费方自动可见
  useEffect(() => {
    if (selectedDefectId == null) return;
    const current = selectedVulnerability;
    if (!current || current.callGraph || callGraphFailedIdsRef.current.has(selectedDefectId)) return;
    let cancelled = false;
    const existing = callGraphInFlightRef.current.get(selectedDefectId);
    const load = existing ?? (async () => {
      try {
        const token = localStorage.getItem('token');
        // includeSiblingChains：finding 级去重后代表行聚合兄弟链为多路径子行展示
        const res = await fetch(`/api/defects/${selectedDefectId}/callGraph?includeSiblingChains=1`,
          token ? { headers: { Authorization: `Bearer ${token}` } } : undefined);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const body = await res.json() as { id?: number; callGraph?: string };
        return body.callGraph ?? '';
      } finally {
        callGraphInFlightRef.current.delete(selectedDefectId);
      }
    })();
    callGraphInFlightRef.current.set(selectedDefectId, load);
    void load.then((callGraph) => {
      if (cancelled) return;
      if (!callGraph) {
        // 无调用图（或拉取失败）记录后不再重试，避免选中即打请求
        callGraphFailedIdsRef.current.add(selectedDefectId);
        return;
      }
      setDefects((prev) =>
        prev.map((d) => (d.id === selectedDefectId ? { ...d, callGraph } : d)),
      );
      setSelectedVulnerability((prev) =>
        prev && prev.id === selectedDefectId ? { ...prev, callGraph } : prev,
      );
    }).catch(() => {
      if (!cancelled) callGraphFailedIdsRef.current.add(selectedDefectId);
    });
    return () => {
      cancelled = true;
    };
  }, [selectedDefectId, selectedVulnerability]);

  // 侧边栏子分类：每个类型分组只展示一个条目（随高级筛选变化）
  useEffect(() => {
    const hasAdvancedFilters = activeFilterCount > 0;
    const sourceForCounts = hasAdvancedFilters ? advancedFilteredDefects : defects;
    const filteredByType: Record<string, number> = {};
    sourceForCounts.forEach((defect) => {
      const key = String(defect.ruleType || defect.type || 'unknown');
      filteredByType[key] = (filteredByType[key] || 0) + 1;
    });
    const scopedTotal = hasAdvancedFilters
      ? advancedFilteredDefects.length
      : totalDefects;

    // 字典与引擎细粒度类型是多对一映射（如 CODE_EXECUTION、REFLECTION_INJECTION、
    // DYNAMIC_CLASSLOAD 同属「命令执行漏洞」分组）：侧栏按分组去重，每组一个条目、
    // 计数为分组总数，否则同一条漏洞会在多个类型条目下重复展示，子项合计大于「所有」。
    const byTypeCounts = hasAdvancedFilters ? filteredByType : byTypeStats;
    const groupEntryMap = new Map<string, DefectTypeOption>();
    const addGroupEntry = (rawType: string | null | undefined) => {
      const value = String(rawType || '').trim();
      if (!value) {
        return;
      }
      const groupKey = resolveVulnerabilityTypeGroupKey(value);
      if (groupEntryMap.has(groupKey)) {
        return;
      }
      const count = countDefectsForTypeGroup(byTypeCounts, value);
      if (count <= 0) {
        return;
      }
      groupEntryMap.set(groupKey, {
        value: groupKey,
        label: getVulnerabilityTypeLabel(groupKey),
        count,
      });
    };
    vulnerabilityTypes.forEach((type) => addGroupEntry(type.typeName));
    Object.keys(byTypeCounts).forEach((rawType) => addGroupEntry(rawType));

    const updatedDefectTypes = [
      { value: 'all', label: '所有', count: scopedTotal },
      ...Array.from(groupEntryMap.values()),
    ];
    setDefectTypes(updatedDefectTypes);
  }, [
    vulnerabilityTypes,
    byTypeStats,
    totalDefects,
    advancedFilteredDefects,
    defects,
    activeFilterCount,
  ]);

  useEffect(() => {
    if (autoExpandedDefectTypes) {
      return;
    }
    const nonEmptyTypeKeys = defectTypes
      .filter((type) => type.value !== 'all' && type.count > 0)
      .map((type) => type.value);
    if (nonEmptyTypeKeys.length > 0) {
      // Keep one bounded navigation list visible by default. Users can open
      // another category when they need a narrower view.
      setDefectTypeCollapseKeys(['all']);
      setActiveTab('all');
      setAutoExpandedDefectTypes(true);
    }
  }, [autoExpandedDefectTypes, defectTypes]);

  // 组件加载时获取漏洞类型
  useEffect(() => {
    fetchVulnerabilityTypes();
  }, []);

  // 表格列配置
  const columns = [
    {
      title: '漏洞编号',
      dataIndex: 'vulnNo',
      key: 'vulnNo',
      width: 165,
      render: (vulnNo: string | undefined, record: DefectAuditRecord) => (
        <Text
          copyable={vulnNo ? { text: vulnNo } : undefined}
          style={{ fontSize: 12, fontFamily: 'monospace', color: tokens.color.text.tertiary }}
        >
          {vulnNo || (record.findingId ? `#${record.findingId}` : `#${record.id}`)}
        </Text>
      )
    },
    {
      title: '来源',
      dataIndex: 'discoverySource',
      key: 'discoverySource',
      width: 74,
      render: (source: string | null | undefined) => {
        // TODO-159：三态 SAST/LLM/HYBRID（HYBRID=SAST 与 LLM 双源同 sink 合并，证据并集）
        const value = (source ?? 'SAST').trim().toUpperCase() || 'SAST';
        const meta = value === 'HYBRID'
          ? { color: 'gold', label: 'HYBRID', tip: 'SAST 与 LLM 双源命中合并（证据并集）' }
          : value === 'LLM'
            ? { color: 'purple', label: 'LLM', tip: 'LLM Agent 巡检发现' }
            : { color: 'blue', label: 'SAST', tip: 'SAST 规则引擎发现' };
        return (
          <Tag
            color={meta.color}
            style={{ fontSize: 10, padding: '0 5px', margin: 0 }}
            title={meta.tip}
          >
            {meta.label}
          </Tag>
        );
      }
    },
    {
      title: '漏洞类型',
      dataIndex: 'type',
      key: 'type',
      width: 120,
        render: (type: string) => {
        const displayType = formatVulnerabilityType(type, { includeCategory: true });
        const highRiskTypes = ['注入攻击', '注入漏洞 / SQL注入', '跨站脚本', '认证漏洞', 'XML外部实体', '不安全的反序列化'];
        const mediumRiskTypes = ['敏感数据暴露', '访问控制漏洞', '安全配置错误', '使用含有已知漏洞的组件'];

        let color = 'blue';
        if (highRiskTypes.includes(displayType) || highRiskTypes.includes(type)) color = 'red';
        else if (mediumRiskTypes.includes(displayType) || mediumRiskTypes.includes(type)) color = 'orange';

        return (
          <Tag style={{ ...getTypeTagStyle(tokens, color), fontSize: 11, padding: '0 6px' }}>
            {displayType}
          </Tag>
        );
      }
    },
    {
      title: '风险等级',
      dataIndex: 'risk',
      key: 'risk',
      width: 90,
      render: (risk: string) => (
        <Tag style={{ ...getRiskTagStyle(tokens, risk), fontSize: 11, padding: '0 6px' }}>
          {risk === '高风险' ? <ExclamationCircleOutlined style={{ marginRight: 3 }} /> :
           risk === '中风险' ? <AlertOutlined style={{ marginRight: 3 }} /> :
           <InfoCircleOutlined style={{ marginRight: 3 }} />}
          {risk}
        </Tag>
      )
    },
    {
      title: '输入源',
      dataIndex: 'inputSourceMark',
      key: 'inputSourceMark',
      width: 110,
      render: (_: string, record: DefectAuditRecord) => {
        const mark = normalizeInputSourceMark(record.inputSourceMark);
        if (mark === 'NOT_APPLICABLE') {
          return <Text type="secondary" style={{ fontSize: 11 }}>不适用</Text>;
        }
        const meta = INPUT_SOURCE_MARK_META[mark];
        const categories = (record.inputSourceCategories ?? [])
          .filter(Boolean)
          .map(inputSourceCategoryLabel)
          .join(' + ');
        return (
          <Tag
            color={meta.color}
            style={{ fontSize: 11, padding: '0 6px', borderRadius: 4, margin: 0 }}
            title={categories ? `${meta.label}：${categories}` : meta.title}
          >
            {categories ? `${meta.label} · ${categories}` : meta.label}
          </Tag>
        );
      }
    },
    {
      title: '漏洞标题',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (title: string) => (
        <Text style={{ fontSize: 12 }} ellipsis={{ tooltip: title }}>{title}</Text>
      )
    },
    {
      title: '位置',
      dataIndex: 'location',
      key: 'location',
      ellipsis: true,
      render: (location: string) => (
        <Text style={{ fontSize: 11, color: tokens.color.text.tertiary, fontFamily: 'monospace' }} ellipsis={{ tooltip: location }}>{location}</Text>
      )
    },
    {
      title: 'AI 结论',
      dataIndex: 'aiAuditConclusion',
      key: 'aiAuditConclusion',
      width: 110,
      render: (_conclusion: string, record: DefectAuditRecord) => {
        // 单漏洞审计进行中：该行 AI 结论位转圈提示，点击可打开进度抽屉
        if (singleAuditRunning && auditingDefectId === record.id) {
          return (
            <Tag
              icon={<LoadingOutlined spin />}
              color="processing"
              style={{ fontSize: 11, padding: '0 6px', borderRadius: 4, maxWidth: 100, cursor: 'pointer' }}
              onClick={() => openAiAuditDrawer(record)}
            >
              审计中
            </Tag>
          );
        }
        // 审计完成后的结果回读阶段：结论尚未落行，保留动画避免闪回旧结论
        if (syncingDefectId === record.id) {
          return (
            <Tag
              icon={<LoadingOutlined spin />}
              color="processing"
              style={{ fontSize: 11, padding: '0 6px', borderRadius: 4, maxWidth: 100, cursor: 'pointer' }}
              onClick={() => openAiAuditDrawer(record)}
            >
              同步中
            </Tag>
          );
        }
        const resolved = getAiConclusionTagPropsFromRecord(record.aiAuditResult, record.aiAuditConclusion);
        // 复核分桶（TODO-121 S5c 透出）：复核 Tag 下追加分桶原因，四类可分流处理；
        // P2 后分页行无 aiAuditResult，优先行上轻量 reviewReasonCode（后端提取，同契约）
        const reasonCode = record.aiAuditResult
          ? extractReviewReasonCode(record.aiAuditResult, record.aiAuditConclusion)
          : record.reviewReasonCode;
        const reasonLabel = reasonCode ? REVIEW_REASON_LABELS[reasonCode] || reasonCode : null;
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, alignItems: 'flex-start' }}>
            <Tag
              color={resolved.color}
              style={{ fontSize: 11, padding: '0 6px', borderRadius: 4, maxWidth: 100, cursor: 'pointer' }}
              title={resolved.label}
              onClick={() => openAiAuditDrawer(record)}
            >
              {resolved.label}
            </Tag>
            {reasonLabel && (
              <Tag
                color="default"
                style={{ fontSize: 10, padding: '0 4px', borderRadius: 4, lineHeight: '16px', marginInlineEnd: 0 }}
                title={`复核原因分桶：${reasonCode}——送码未解析/补码用尽（可修）、证据缺口（静态边界）、模型未决、解析失败、路径审计失败（基础设施，重审可解）`}
              >
                {reasonLabel}
              </Tag>
            )}
          </div>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 80,
      render: (status: string) => (
        <Tag style={{ color: tokens.color.text.tertiary, background: tokens.color.bg.muted, border: `1px solid ${tokens.color.border.default}`, borderRadius: 4, fontSize: 11, padding: '0 6px' }}>
          {status || 'open'}
        </Tag>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 110,
      render: (_: unknown, record: DefectAuditRecord) => (
        <Space size={6}>
          <Button
            type="primary"
            size="small"
            icon={<RobotOutlined />}
            loading={singleAuditRunning && auditingDefectId === record.id}
            disabled={singleAuditRunning && auditingDefectId !== record.id}
            style={{ fontSize: 11, height: 24, padding: '0 8px' }}
            onClick={() => void startSingleAiAudit(record)}
          >
            审计
          </Button>
          <Button
            size="small"
            icon={<EyeOutlined />}
            style={{ fontSize: 11, height: 24, padding: '0 8px' }}
            onClick={() => openAiAuditDrawer(record)}
          >
            详情
          </Button>
        </Space>
      )
    }
  ];

  const projectId = searchParams.get('projectId');
  const projectName = searchParams.get('projectName');
  const { configured: vulnOpsConfigured, loading: vulnOpsIntegrationLoading } = useVulnOpsIntegration();
  const hasVulnOpsMenu = hasMenu('vuln_ops') || hasMenu('vuln_ops_vulnerabilities');
  const canOpenVulnOps = hasVulnOpsMenu
    && isVulnOpsIntegrationReady(vulnOpsIntegrationLoading, vulnOpsConfigured);

  const handleOpenVulnOps = () => {
    if (!canOpenVulnOps) {
      message.warning(VULN_OPS_INTEGRATION_REQUIRED_TIP);
      return;
    }
    navigate(buildVulnOpsUrl({
      projectId,
      projectName,
      targetPath: '/vulnerabilities',
    }));
  };

  return (
    <div style={{ padding: '24px' }}>
      {/* 页头 */}
      <div style={{ marginBottom: 20 }}>
        {/* 位置感用面包屑提供，替代语义不明的「返回」（UX 整改 #11） */}
        <Breadcrumb
          style={{ marginBottom: 10, fontSize: 12 }}
          items={[
            {
              title: (
                <a
                  onClick={(e) => {
                    e.preventDefault();
                    navigate('/system-management');
                  }}
                >
                  应用系统
                </a>
              ),
            },
            {
              title: <span>漏洞审计{scanScope.taskId ? ` · 任务 #${scanScope.taskId}` : ''}</span>,
            },
          ]}
        />
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={{
              width: 40,
              height: 40,
              background: tokens.color.interactive.selectedBg,
              borderRadius: 10,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}>
              <AuditOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
            </div>
            <div>
              <Title level={4} style={{ fontWeight: 600, margin: 0, color: tokens.color.text.primary, lineHeight: 1.4 }}>
                漏洞审计
              </Title>
              <Space size={6} wrap>
                <Text type="secondary" style={{ fontSize: 12 }}>代码安全扫描与漏洞分析</Text>
                {/* 项目身份：从 AI 审计页等工作流跳入时必须能看出当前审的是哪个项目（含 0 数据场景） */}
                {(projectIdentity.name || projectId) && (
                  <Tag
                    color="geekblue"
                    style={{ margin: 0 }}
                    title={[
                      projectId ? `项目 #${projectId}` : null,
                      projectIdentity.systemName ? `系统 ${projectIdentity.systemName}` : null,
                    ].filter(Boolean).join(' · ')}
                  >
                    {projectIdentity.name || `项目 #${projectId}`}
                  </Tag>
                )}
                {/* 引擎标签可点选切换：改写 engine 查询参数后按新引擎重新解析任务（UX 整改 #15） */}
                <Dropdown
                  trigger={['click']}
                  menu={{
                    items: ENGINE_OPTIONS.map((option) => ({ key: option.value, label: option.label })),
                    selectable: true,
                    selectedKeys: [
                      ENGINE_OPTIONS.find(
                        (option) =>
                          option.value === scanScope.engine ||
                          option.label === analysisEngineLabel(scanScope.engine)
                      )?.value ?? '',
                    ],
                    onClick: ({ key }) => {
                      const next = new URLSearchParams(searchParams);
                      next.set('engine', key);
                      // 切引擎后旧 taskId 不再适用，交由后端按引擎解析最新成功任务
                      next.delete('taskId');
                      setSearchParams(next);
                    },
                  }}
                >
                  <Tag color="processing" style={{ margin: 0, cursor: 'pointer' }}>
                    {analysisEngineLabel(scanScope.engine)} <DownOutlined style={{ fontSize: 10 }} />
                  </Tag>
                </Dropdown>
                {scanScope.scanFinishedAt && (
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    扫描于 {scanScope.scanFinishedAt.replace('T', ' ').slice(0, 16)}
                  </Text>
                )}
                {scanScope.taskId && (
                  <Text type="secondary" style={{ fontSize: 12 }}>任务 #{scanScope.taskId}</Text>
                )}
              </Space>
            </div>
          </div>
          <Space size={8}>
            {/* TODO-095 黑板入口：已选漏洞→链视角；未选→项目黑板总览（全部漏洞一张图） */}
            <BlackboardSummaryBadge
              onClick={() => {
                const pid = searchParams.get('projectId');
                if (!selectedVulnerability?.id) {
                  navigate(pid ? `/blackboard?projectId=${pid}` : '/blackboard');
                  return;
                }
                const query = pid
                  ? `?defectId=${selectedVulnerability.id}&projectId=${pid}`
                  : `?defectId=${selectedVulnerability.id}`;
                navigate(`/blackboard-chain${query}`, {
                  state: {
                    defect: {
                      label: `${selectedVulnerability.methodName ?? selectedVulnerability.name ?? ''} #${selectedVulnerability.id}`,
                      severity: selectedVulnerability.severity,
                      file: selectedVulnerability.file,
                      line: selectedVulnerability.line,
                    },
                  },
                });
              }}
            />
            {/* 审计完成后当场回看总结 MD（TODO-081 系列入口前移） */}
            <BatchReportModal projectId={searchParams.get('projectId')} />
            {hasVulnOpsMenu && (
              <Button
                type="primary"
                icon={<FileProtectOutlined />}
                disabled={!canOpenVulnOps}
                title={canOpenVulnOps ? undefined : VULN_OPS_INTEGRATION_REQUIRED_TIP}
                onClick={handleOpenVulnOps}
              >
                进入漏洞运营
              </Button>
            )}
          </Space>
        </div>
      </div>

      {/* TODO-226 / W0-3：入口巡检摘要带——巡检发现不属于扫描任务，列表页需能看出巡检跑过、跑出了什么 */}
      {projectId && (
        <PatrolSummaryStrip projectId={projectId} onOpenPatrol={() => setMainTab('entry-patrol')} />
      )}

      <Tabs
        activeKey={mainTab}
        onChange={(key) => {
          setMainTab(key);
          // 非“代码审计”tab 都依赖 scanScope 圈定数据范围，进入时重新解析最新成功任务
          if (key !== 'code') {
            fetchDefects();
          }
        }}
        style={{ marginBottom: '24px' }}
        items={[
          {
            key: 'code',
            label: <span><UploadOutlined style={{ marginRight: 6 }} />代码扫描</span>,
            children: <CodeAuditPage onScanTaskSettled={handleScanTaskSettled} onViewAuditResult={() => setMainTab('defect')} />,
          },
          {
            key: 'defect',
            label: <span><AuditOutlined style={{ marginRight: 6 }} />漏洞审计</span>,
            children: !hasLoadedDefects ? (
              <DefectAuditLoading tokens={tokens} />
            ) : (
              <DefectAuditContent
                searchParams={searchParams}
                setActiveTab={setActiveTab}
                defectTypeCollapseKeys={defectTypeCollapseKeys}
                setDefectTypeCollapseKeys={setDefectTypeCollapseKeys}
                codeCollapseKeys={codeCollapseKeys}
                setCodeCollapseKeys={setCodeCollapseKeys}
                defectTypes={defectTypes}
                defects={advancedFilteredDefects}
                allDefects={defects}
                filters={filters}
                setFilters={setFilters}
                isFilterVisible={isFilterVisible}
                setIsFilterVisible={setIsFilterVisible}
                activeFilterCount={activeFilterCount}
                aiAuditEnabled={aiAuditEnabled}
                setSelectedVulnerability={setSelectedVulnerability}
                setRightTabKey={setRightTabKey}
                fetchSourceCode={fetchSourceCode}
                loadedSourceRef={loadedSourceRef}
                currentSourceClass={currentSourceClass}
                selectedVulnerability={selectedVulnerability}
                columns={columns}
                filteredDefects={filteredDefects}
                defectsLoadProgress={defectsLoadProgress}
                loading={loading}
                rightTabKey={rightTabKey}
                totalDefects={totalDefects}
                setDefects={setDefects}
                sourceCode={sourceCode}
                sourceLoadError={sourceLoadError}
                componentSummary={componentSummary}
                taskId={scanScope.taskId}
                engine={scanScope.engine}
                onStartAiAudit={startSingleAiAudit}
                onStartPathAiAudit={startSinglePathAiAudit}
              />
            ),
          },
          {
            key: 'component-vulns',
            label: <span><SafetyOutlined style={{ marginRight: 6 }} />组件风险</span>,
            children: <ProjectComponentVulnList taskId={scanScope.taskId} engine={scanScope.engine} />,
          },
          {
            key: 'project-vulns',
            label: <span><UploadOutlined style={{ marginRight: 6 }} />漏洞列表</span>,
            children: (
              <ProjectVulnerabilityList
                taskId={scanScope.taskId}
                engine={scanScope.engine}
                active={mainTab === 'project-vulns'}
              />
            ),
          },
          {
            key: 'ops-board',
            label: <span><DashboardOutlined style={{ marginRight: 6 }} />漏洞运营</span>,
            children: <ProjectFindingsBoard taskId={scanScope.taskId} engine={scanScope.engine} />,
          },
          {
            key: 'entry-patrol',
            label: <span><RadarChartOutlined style={{ marginRight: 6 }} />入口巡检</span>,
            children: (
              <EntryPatrolCoveragePanel
                projectId={Number(searchParams.get('projectId'))}
                initialLogicalId={searchParams.get('entry')}
              />
            ),
          },
        ]}
      />

      <VulnerabilityAiAuditDrawer
        open={auditDrawerOpen}
        onClose={closeAuditDrawer}
        record={selectedVulnerability}
        projectId={projectId}
        auditState={
          selectedVulnerability != null && auditingDefectId === selectedVulnerability.id
            ? 'auditing'
            : selectedVulnerability != null && syncingDefectId === selectedVulnerability.id
              ? 'syncing'
              : 'idle'
        }
        auditProgress={singleAuditProgress}
        auditPhase={auditPhase}
        onStartAudit={(record, modelSnapshot, pathScope) => launchSingleAiAudit(record, modelSnapshot, pathScope ?? auditPathScope)}
        onRefreshAudit={(record) => void handleRefreshAudit(record)}
        refreshingAudit={selectedVulnerability != null && refreshingDefectId === selectedVulnerability.id}
        auditIssue={selectedVulnerability != null && lastAuditIssue ? lastAuditIssue : undefined}
        pathScope={auditPathScope}
        pathAuditRevision={pathAuditRevision}
        lastPathSaved={lastPathSaved}
      />
    </div>
  );
};

export default DefectAudit;
