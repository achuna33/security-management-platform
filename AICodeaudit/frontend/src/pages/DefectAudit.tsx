import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useLiveSearchParams } from '../hooks/useLiveSearchParams';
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
  Empty,
  Drawer,
  Alert,
  message,
  notification,
} from 'antd';
import {
  AuditOutlined,
  ExclamationCircleOutlined,
  AlertOutlined,
  InfoCircleOutlined,
  DashboardOutlined,
  ProfileOutlined,
  DownOutlined,
  FileTextOutlined,
  FileProtectOutlined,
  RedoOutlined,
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
import { getSeverityTagStyle, getTypeTagStyle } from '../themes/riskStyles';
import { severityLabel } from '../utils/severityDisplay';
import { sortByPriority } from '../utils/defectSort';
import { vulnerabilityStatusLabel, vulnerabilityStatusTagColor } from '../utils/vulnerabilityStatus';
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
import { formatReviewReason, reviewBucketLabel, reviewBucketOf } from '../utils/reviewReason';
import { get } from '../utils/api';
import { clearAuditDetailCache } from '../utils/auditDetailCache';
import { findScreeningHiddenRow, keepPulledScreeningHidden, splitByScreening } from '../utils/defectScreening';
import { useAuditDetailPrefetch } from '../hooks/useAuditDetailPrefetch';
import BatchReportModal from '../components/BatchReportModal';
import VulnerabilityReportExportModal from '../components/VulnerabilityReportExportModal';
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
import { emptyLocateMeta, parseLocateMeta, type SourceLocateMeta } from '../utils/methodLocation';
import VulnerabilityAiAuditDrawer, {
  type AuditPathScope,
} from '../components/VulnerabilityAiAuditDrawer';
import { callGraphPathKey } from '../utils/defectLocation';
import CodeAuditPage from './CodeAuditPage';
import DefectAuditContent from './DefectAuditContent';
import ProjectComponentVulnList from './ProjectComponentVulnList';
import ScanOverview from './ScanOverview';
import WorkQueue from './WorkQueue';
import EntryPatrolCoveragePanel from '../components/entryPatrol/EntryPatrolCoveragePanel';
import { analysisEngineLabel } from '../utils/analysisEngine';
import { normalizeSeverity } from '../utils/severityDisplay';
import { useFindingScope } from '../hooks/useFindingScope';
import { syncToVulnOps } from '../api/findings';
import type { QueueFilters } from '../components/finding/queue/queueTypes';
import type { DefectAuditRecord, DefectTypeOption, SastRuleType } from '../types/defectAudit';
import { resolveDefectDisplayLocation } from '../utils/defectLocation';
import type { AiEvidenceRef } from '../components/finding/detail/aiConclusionModel';
import { describeLocateParams, parseLocateTarget, type LocateTarget } from '../utils/defectAuditDeepLink';
import EvidencePager from '../components/finding/EvidencePager';
import {
  AUTO_NEXT_DISPOSITIONS,
  isTypingTarget,
  nextNavItem,
  prevNavItem,
  type EvidenceNav,
  type EvidenceNavItem,
} from '../utils/evidenceNav';
import {
  DEV_VIEW_CODE,
  TAB_ALIASES,
  readLocationParams,
  resolveLanding,
  type AuditViewKey,
  type PanelKey,
} from '../utils/defectAuditLanding';
import {
  AI_AUDIT_IN_FLIGHT_CODE, describeIncompleteBatch, isNamedAuditOutOfScope, namedAuditOutOfScopeText,
} from '../utils/aiAuditSettleNotice';

const { Title, Text } = Typography;

type QueuePreset = {
  group?: string | null;
  scope?: 'task' | 'all';
  /** 进入队列时顺带应用的筛选（如「结论可能过期」）；不传即不限定。 */
  filters?: Partial<QueueFilters>;
  /** 进队列即打开的漏洞（组件风险页「处置…」）；nonce 变化即重新打开 */
  openFinding?: { id: number; nonce: number };
  nonce: number;
};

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
  /** 调用方方法 logicalId：混淆类同名重载多时，后端据此把调用点定位限定到对应重载 */
  callerLogicalId?: string;
  primaryLine?: number;
  /** 强制重新请求（跳过 LRU / 同 class 复用） */
  forceRefresh?: boolean;
  /**
   * 归档内真实文件路径（后端 entryName 直读）。
   * C# 等源码项目 className 是类名片段、按 FQN 检索必然落空，须带路径直读条目。
   */
  entryName?: string;
  /** 每次返回（含缓存命中）都回调调用点定位元数据：匹配级别 / 未定位时的同名调用，供界面如实提示 */
  onMeta?: (meta: SourceLocateMeta) => void;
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
  const [searchParams, setSearchParams] = useLiveSearchParams();
  // 深链一次性初始化：?tab= 取页签键（旧键按别名落到现在的页签和面板）；缺省落「概览」。
  // 带 ?findingId= 的链接直接进「漏洞」页并打开这条漏洞的证据。
  const [landing] = useState(() => resolveLanding(readLocationParams()));
  /**
   * 当前页签只认地址（缺省 = 概览）：切页签就是改地址。这样「漏洞」页的队列挂载时，地址里一定已经带着 tab，
   * 它随后写入的分组 / 范围 / 排序不会把 tab 冲掉（否则刷新后落回概览）。
   */
  const mainTab: AuditViewKey = resolveLanding(searchParams).view;
  const mainTabRef = useRef(mainTab);
  mainTabRef.current = mainTab;
  /** 当前打开的面板（扫描 / 证据 / 组件清单 / 巡检覆盖），一次只开一个；同步到地址的 panel 参数 */
  const [panel, setPanelState] = useState<PanelKey | null>(landing.panel ?? null);
  const panelRef = useRef(panel);
  panelRef.current = panel;
  /** 巡检覆盖的深链筛选（?verdict=review、?entry=…）：只在面板第一次打开时用，用过即清 */
  const [patrolDeepLink, setPatrolDeepLink] = useState(() => ({
    verdict: readLocationParams().get('verdict'),
    entry: readLocationParams().get('entry'),
  }));
  /** 工作队列的初始定位（来自概览分组或旧页签别名）；nonce 变化即重新应用 */
  const [queuePreset, setQueuePreset] = useState<QueuePreset>(() => {
    const alias = TAB_ALIASES[readLocationParams().get('tab') ?? ''];
    return alias?.scope ? { scope: alias.scope, nonce: 1 } : { nonce: 0 };
  });
  const [initialLocate] = useState<LocateTarget | null>(() => parseLocateTarget(readLocationParams()));
  /** 深链定位目标：在已加载的漏洞行里解析出快照行后，转成 locateRequest 交给详情面板 */
  const locateTargetRef = useRef<LocateTarget | null>(null);
  const locateTickRef = useRef(0);
  /**
   * 被甄别口径隐藏的行（项目关闭 AI 审计时的需 LLM 鉴别候选）：结果列表不列，「漏洞」页的队列
   * 却照样列出——打开它的证据时从这里补回。pulled 记着已补回的，刷新后继续留在列表里。
   */
  const screeningHiddenRef = useRef<DefectAuditRecord[]>([]);
  const pulledScreeningHiddenRef = useRef<Set<number>>(new Set());
  const [locateTick, setLocateTick] = useState(0);
  const [locateRequest, setLocateRequest] = useState<{ defectId: number; nonce: number } | null>(null);
  /** 证据面板的连续处置：队列给出的顺序与当前位置；没有顺序（如深链直接打开）时为 null */
  const [evidenceNav, setEvidenceNav] = useState<EvidenceNav | null>(null);
  const evidenceNavRef = useRef<EvidenceNav | null>(null);
  evidenceNavRef.current = evidenceNav;
  /** 证据面板里处置成功后递增：「漏洞」页的队列据此刷新（它有自己的一份范围数据） */
  const [queueRefreshToken, setQueueRefreshToken] = useState(0);
  const evidenceBodyRef = useRef<HTMLDivElement | null>(null);
  /** AI 审计抽屉里点「对应路径 ③」：转成路径选中请求交给缺陷细节分析（nonce 变化即选中一次） */
  const [pathSelectRequest, setPathSelectRequest] = useState<{ defectId: number; pathKey: string; hopIndex?: number; nonce: number } | null>(null);
  /** AI 审计抽屉里点链级证据位置：转成证据定位请求交给缺陷细节分析的代码面板（nonce 变化即定位一次） */
  const [evidenceLocateRequest, setEvidenceLocateRequest] = useState<{ ref: AiEvidenceRef; nonce: number } | null>(null);
  /** 漏洞报告导出弹窗、批次审计报告弹窗（页头「报告」下拉的两个入口） */
  const [reportOpen, setReportOpen] = useState(false);
  const [batchReportOpen, setBatchReportOpen] = useState(false);
  /** 发出定位请求后的让路窗口：此间不执行"选中项被筛掉时清空" */
  const locateGuardRef = useRef(0);
  /** 漏洞行是否已对当前查询全量加载（只取了首页时进工作台要补拉） */
  const fullyLoadedQueryKeyRef = useRef('');
  /** 供不依赖 searchParams 身份的回调读取：切页签会改 URL 的 tab 参数，不应触发重拉漏洞 */
  const searchParamsRef = useRef(searchParams);
  searchParamsRef.current = searchParams;
  useEffect(() => {
    if (initialLocate) locateTargetRef.current = initialLocate;
  }, [initialLocate]);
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
  // 初值为 null：数据到达前不传给概览，避免把默认的 0 当成"组件风险 0"
  const [componentSummary, setComponentSummary] = useState<{
    totalComponents?: number;
    totalComponentVulns?: number;
  } | null>(null);
  const [scanScope, setScanScope] = useState<{ taskId?: number; engine?: string; scanFinishedAt?: string | null }>({});
  const [selectedVulnerability, setSelectedVulnerability] = useState<DefectAuditRecord | null>(null);
  const [defectTypeCollapseKeys, setDefectTypeCollapseKeys] = useState<string[]>([]);
  const [autoExpandedDefectTypes, setAutoExpandedDefectTypes] = useState(false);
  const [codeCollapseKeys, setCodeCollapseKeys] = useState<string[]>(['code-content']);
  const [rightTabKey, setRightTabKey] = useState<string>('summary');
  const [sourceCode, setSourceCode] = useState<string>('');
  /** 源码加载失败原因（null=正常）；非空时代码面板渲染错误态而非把报错文案当源码展示 */
  const [sourceLoadError, setSourceLoadError] = useState<string | null>(null);
  /** 源码正在向后端获取（缓存未命中时；首次反编译可达十几秒）——代码面板据此显示加载态 */
  const [sourceLoading, setSourceLoading] = useState(false);
  const sourceLoadingCountRef = useRef(0);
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
  /** 本轮审计最近一次「跳过」事件的原因码：收尾提示据此区分互斥跳过与缺少调用链/代码帧。 */
  const lastSkipCodeRef = useRef<string | null>(null);
  const loadedDefectQueryKeyRef = useRef<string>('');
  /** 渐进加载：首页渲染后剩余页后台补齐的进度（null=已全部加载）。 */
  const [defectsLoadProgress, setDefectsLoadProgress] = useState<{ loaded: number; total: number } | null>(null);
  /** 拉取代际号：查询条件变化时旧的后台补页循环作废。 */
  const defectsFetchGenerationRef = useRef(0);
  /** callGraph 按需加载：in-flight 去重与失败缓存。 */
  const callGraphInFlightRef = useRef(new Map<number, Promise<string>>());
  const callGraphFailedIdsRef = useRef(new Set<number>());
  // AI 审计详情按需补拉（LRU 缓存）；选中的漏洞没有 AI 结论和请求包时只拉一次（见 useAuditDetailPrefetch）
  const auditDetailFetchedRef = useAuditDetailPrefetch({
    record: selectedVulnerability,
    setDefects,
    setSelectedVulnerability,
  });
  /** 当前展示源码元信息；decompiled=true 表示内容来自 .class 反编译——图行号是字节码行号，与展示文本错位 */
  const loadedSourceRef = useRef<
    { projectId: string; className: string; content: string; decompiled: boolean } | null
  >(null);

  const sourceProjectMode = projectConfig?.detectionMethod === 'Git拉取' || projectConfig?.detectionMethod === 'SVN拉取';
  const defectQueryKey = useMemo(() => {
    const projectId = searchParams.get('projectId') || '';
    const taskId = searchParams.get('taskId') || '';
    const engine = searchParams.get('engine') || '';
    return `${projectId}|${taskId}|${engine}`;
  }, [searchParams]);

  // 工作台摘要同源（结果体验 v2 §8.3）：「检测结果摘要」的一行数字与扫描概览「本次扫描检出」
  // 读同一份台账范围（task 范围、source === 'task' 的行）。这里只取数字，处置仍在工作队列。
  const summaryProjectId = searchParams.get('projectId');
  const taskScope = useFindingScope({
    projectId: summaryProjectId ? Number(summaryProjectId) : null,
    taskId: scanScope.taskId ?? null,
    scope: 'task',
    active: panel === 'evidence',
  });
  const taskDetection = useMemo(() => {
    const ready = taskScope.mode === 'client' && !taskScope.loading && taskScope.error == null;
    const rows = taskScope.rows.filter((row) => row.source === 'task');
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const row of rows) {
      const key = normalizeSeverity(row.severity);
      if (key === 'CRITICAL') counts.critical += 1;
      else if (key === 'HIGH') counts.high += 1;
      else if (key === 'MEDIUM' || key === 'MODERATE') counts.medium += 1;
      else if (key === 'LOW') counts.low += 1;
    }
    return { ready, total: rows.length, ...counts };
  }, [taskScope.mode, taskScope.loading, taskScope.error, taskScope.rows]);

  // 详情「待通报」的主按钮：通报是项目级动作（一次推送本项目全部已确认的漏洞），结果按返回的条数如实提示
  const notifyToVulnOps = useCallback(async () => {
    const pid = searchParams.get('projectId');
    if (!pid) return;
    const result = await syncToVulnOps(pid);
    const synced = result?.findingCount ?? 0;
    const failed = result?.failed ?? 0;
    const partial = result?.partial ?? 0;
    if (failed > 0) {
      message.warning(
        `通报完成：已通报 ${synced} 条，失败 ${failed} 条${partial > 0 ? `，部分通报 ${partial} 条` : ''}；失败的条目会自动重试，也可以稍后再通报`
      );
    } else {
      message.success(
        `已通报 ${synced} 条${result?.skipped ? `，跳过 ${result.skipped} 条（未确认或不属于可通报的类型）` : ''}`
      );
    }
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
      callerLogicalId: resolvedOptions.callerLogicalId,
    });
    const emitMeta = (entry: { callSiteLine: number; decompiled: boolean; locateMeta?: SourceLocateMeta }) => {
      if (!resolvedOptions.onMeta) return;
      resolvedOptions.onMeta(
        entry.locateMeta ?? { ...emptyLocateMeta(entry.decompiled), callSiteLine: entry.callSiteLine }
      );
    };
    let counted = false;
    let fetchStartedAt = 0;

    try {
      if (!resolvedOptions.forceRefresh) {
        const exact = getCachedSource(cacheKey);
        if (exact) {
          applySourceContent(projectId, className, exact.content, exact.decompiled);
          emitMeta(exact);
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
            emitMeta({ callSiteLine: 0, decompiled: loaded.decompiled });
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
          emitMeta({ callSiteLine: 0, decompiled: classCached.decompiled });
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
      if (resolvedOptions.callerLogicalId) {
        params.set('callerLogicalId', resolvedOptions.callerLogicalId);
      }
      if (resolvedOptions.primaryLine && resolvedOptions.primaryLine > 0) {
        params.set('primaryLine', String(resolvedOptions.primaryLine));
      }
      if (resolvedOptions.entryName) {
        params.set('entryName', resolvedOptions.entryName);
      }
      const token = localStorage.getItem('token');
      // 真正向后端取（缓存未命中）才算一次加载：用于加载态与耗时留痕；缓存命中的提前返回不经过这里
      fetchStartedAt = performance.now();
      sourceLoadingCountRef.current += 1;
      counted = true;
      setSourceLoading(true);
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
      const locateMeta: SourceLocateMeta = {
        callSiteLine: normalizedCallSite,
        ...parseLocateMeta(data),
        decompiled,
      };
      setCachedSource(cacheKey, { content, callSiteLine: normalizedCallSite, decompiled, locateMeta });
      // 同步一份无 method 维度的 class 级缓存，便于后续跳转复用正文
      setCachedSource(
        buildSourceCacheKey({ projectId, className }),
        { content, callSiteLine: 0, decompiled }
      );
      applySourceContent(projectId, className, content, decompiled);
      resolvedOptions.onMeta?.(locateMeta);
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
      resolvedOptions.onMeta?.(emptyLocateMeta(false));
      return 0;
    } finally {
      if (counted) {
        sourceLoadingCountRef.current = Math.max(0, sourceLoadingCountRef.current - 1);
        if (sourceLoadingCountRef.current === 0) setSourceLoading(false);
        // 取源码耗时留痕（DevTools → Performance 里按名称 source-fetch 可见）：区分首次反编译与缓存后的耗时
        performance.measure(`source-fetch ${className}`, { start: fetchStartedAt, end: performance.now() });
      }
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
        resolutionType: item.resolutionType,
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

  /** 需要全量漏洞快照行的场景：开发入口的代码扫描页，或证据面板打开时（要在全部行里定位并展示证据） */
  const needsFullRows = useCallback(
    () => mainTabRef.current === DEV_VIEW_CODE || panelRef.current === 'evidence',
    []
  );

  /**
   * 拉取漏洞快照行。full=false 时只取首页：扫描概览与工作队列读的是台账数据，
   * 不需要把一个任务上万个快照行全部拉下来；进入工作台时再按需补全。
   */
  const fetchDefects = useCallback(async (options?: { full?: boolean }) => {
    const full = options?.full ?? needsFullRows();
    const params = searchParamsRef.current;
    const projectId = params.get('projectId');
    if (!projectId) {
      loadedDefectQueryKeyRef.current = defectQueryKey;
      fullyLoadedQueryKeyRef.current = defectQueryKey;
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
      const firstPage = await fetchDefectsPage(projectId, params, 0, DEFECTS_PAGE_SIZE);
      if (defectsFetchGenerationRef.current !== generation) return;
      // 漏洞甄别口径（工作区只应用「LLM 未开启时隐藏」）：项目关闭 AI 审计时，需 LLM 鉴别的
      // SAST 候选（控制缺失型）不进列表——列表、类型计数、总数都从同一份 defects 派生，
      // 源头剔除后下游自洽。开启后工作区保留全量：它是重审与人工判定的唯一入口。
      const llmEnabled = firstPage.aiAuditEnabled !== false;
      setAiAuditEnabled(llmEnabled);
      // 被口径隐藏的行另存一份而不是丢弃：队列里看得到它们，「看证据」时按需补回（见深链定位）
      const screeningHidden: DefectAuditRecord[] = [];
      const screeningVisible = (rows: DefectAuditRecord[]): DefectAuditRecord[] => {
        const split = splitByScreening(rows, llmEnabled);
        screeningHidden.push(...split.hidden);
        return split.visible;
      };
      const fetchedFirstPage = formatDefectRows(firstPage.defects ?? []);
      const formattedDefects = screeningVisible(fetchedFirstPage);
      screeningHiddenRef.current = screeningHidden;

      setScanScope({
        taskId: typeof firstPage.taskId === 'number' ? firstPage.taskId : undefined,
        engine: typeof firstPage.engine === 'string' ? firstPage.engine : params.get('engine') || undefined,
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

      // 之前因「看证据」补回的隐藏行换成新数据继续留着：证据抽屉正开着它，掉了选中就被清空
      const pulledHidden = keepPulledScreeningHidden(screeningHidden, pulledScreeningHiddenRef.current);
      pulledScreeningHiddenRef.current = pulledHidden.ids;
      setDefects(pulledHidden.rows.length > 0 ? [...formattedDefects, ...pulledHidden.rows] : formattedDefects);
      // 行被服务端数据整体替换后不带详情字段：已拉过的记录作废，选中的那条会重新补拉一次
      auditDetailFetchedRef.current.clear();
      setSelectedVulnerability((prev) => {
        if (!prev) return prev;
        return formattedDefects.find((item) => item.id === prev.id)
          ?? pulledHidden.rows.find((item) => item.id === prev.id)
          ?? prev;
      });

      const total = firstPage.total ?? fetchedFirstPage.length;
      if (!full) {
        // 只取首页：标记"未全量"，进工作台时补拉
        fullyLoadedQueryKeyRef.current = '';
        setDefectsLoadProgress(null);
        return;
      }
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
              const next = await fetchDefectsPage(projectId, params, page, DEFECTS_PAGE_SIZE);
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
      if (defectsFetchGenerationRef.current === generation) {
        console.error('获取漏洞数据失败:', error);
      }
    } finally {
      // 只有一次仍然有效的拉取才能收尾：开发模式会连跑两次挂载副作用，先返回的那次已作废，
      // 若也把"已加载"置位，深链定位会在真实数据到达前误判为"找不到"
      if (defectsFetchGenerationRef.current === generation) {
        loadedDefectQueryKeyRef.current = defectQueryKey;
        if (full) fullyLoadedQueryKeyRef.current = defectQueryKey;
        setHasLoadedDefects(true);
        setLoading(false);
      }
    }
  }, [defectQueryKey, needsFullRows, auditDetailFetchedRef]);

  useEffect(() => {
    void fetchDefects();
  }, [fetchDefects]);

  // 扫描任务到达终态后旧任务数据已被覆盖清理，必须重新解析 scanScope，
  // 否则“项目漏洞列表/组件漏洞/运营看板”仍固定在旧 taskId 上展示空数据
  const handleScanTaskSettled = useCallback(() => {
    void fetchDefects();
  }, [fetchDefects]);

  /** 只开 / 关面板，不切页签；地址的 panel 参数跟着走，巡检深链的筛选参数随面板关闭一起摘掉 */
  const setPanel = useCallback((next: PanelKey | null) => {
    panelRef.current = next;
    setPanelState(next);
    setSearchParams((prev) => {
      const params = new URLSearchParams(prev);
      if (next) {
        params.set('panel', next);
      } else {
        params.delete('panel');
        params.delete('verdict');
        params.delete('entry');
        // 制品参数只给扫描面板用，面板关了就摘掉；findingId 只描述打开着的那条漏洞
        params.delete('fileUuid');
        params.delete('findingId');
      }
      return params;
    }, { replace: true });
  }, [setSearchParams]);

  /**
   * 切页签：同步到 URL 的 tab 参数（概览是默认落点，不写 tab）；可顺带打开 / 关闭面板，地址一次写好。
   * 证据面板跟着「漏洞」页走，切到概览时自动关；证据面板需要全量漏洞行，没取全时补拉。
   */
  const switchTab = useCallback((rawKey: string, options?: { panel?: PanelKey | null }) => {
    const alias = TAB_ALIASES[rawKey];
    const key: AuditViewKey = alias ? alias.tab : (rawKey as AuditViewKey);
    if (alias?.scope) {
      setQueuePreset((prev) => ({ ...prev, scope: alias.scope, group: null, nonce: prev.nonce + 1 }));
    }
    const nextPanel = options
      ? options.panel ?? null
      : key === 'overview' && panelRef.current === 'evidence'
        ? null
        : panelRef.current;
    panelRef.current = nextPanel;
    setPanelState(nextPanel);
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (key === 'overview') {
        next.delete('tab');
      } else {
        next.set('tab', key);
      }
      if (nextPanel) {
        next.set('panel', nextPanel);
      } else {
        next.delete('panel');
      }
      return next;
    }, { replace: true });
    if (needsFullRows() && fullyLoadedQueryKeyRef.current !== defectQueryKey) {
      void fetchDefects({ full: true });
    }
  }, [defectQueryKey, fetchDefects, needsFullRows, setSearchParams]);

  /** 概览分组 → 工作队列并定位到该分组 */
  const openQueueGroup = useCallback((group: string) => {
    setQueuePreset((prev) => ({ ...prev, group, scope: prev.scope ?? 'task', filters: undefined, nonce: prev.nonce + 1 }));
    switchTab('queue');
  }, [switchTab]);

  /** 概览「结论可能过期 · 重审」→ 工作队列并带上「结论可能过期」筛选 */
  const openStaleReview = useCallback(() => {
    setQueuePreset((prev) => ({ ...prev, group: null, scope: prev.scope ?? 'task', filters: { stale: true }, nonce: prev.nonce + 1 }));
    switchTab('queue');
  }, [switchTab]);

  /** 全部台账（工作队列 all 范围、列表视图） */
  const openLedger = useCallback(() => {
    setQueuePreset((prev) => ({ group: null, scope: 'all', filters: undefined, openFinding: undefined, nonce: prev.nonce + 1 }));
    switchTab('queue');
  }, [switchTab]);

  /**
   * 组件风险页的「处置…」：进工作队列并直接打开该漏洞的详情抽屉。
   * 那里原先的四个状态按钮直接写台账（无理由、无守卫）；现在处置一律走队列统一的弹窗。
   */
  const openQueueAtFinding = useCallback((findingId: number) => {
    setQueuePreset((prev) => ({
      group: null,
      scope: 'all',
      filters: undefined,
      openFinding: { id: findingId, nonce: prev.nonce + 1 },
      nonce: prev.nonce + 1,
    }));
    switchTab('queue', { panel: null });
  }, [switchTab]);

  /**
   * 工作队列 / 概览的「看证据」：到「漏洞」页打开证据面板，并在全部漏洞行里定位到该漏洞。
   * 队列同时给出它当前的顺序时，面板带「上一条 / 下一条」。
   */
  const openAudit = useCallback((target: LocateTarget, nav?: EvidenceNav) => {
    setEvidenceNav(nav ?? null);
    locateTargetRef.current = { findingId: target.findingId ?? null, snapshotId: target.snapshotId ?? null };
    locateTickRef.current += 1;
    setLocateTick(locateTickRef.current);
    switchTab('queue', { panel: 'evidence' });
  }, [switchTab]);

  // 「扫描完成」的通知常驻在右上角，会压住证据抽屉右上角的「上一条 / 下一条」；
  // 开始逐条看证据时把它收掉（它带的完整性提示在概览上仍有）
  useEffect(() => {
    if (panel === 'evidence') notification.destroy('scan-success');
  }, [panel]);

  /** 关证据面板：顺序一并清掉，下次打开从队列重新取 */
  const closeEvidence = useCallback(() => {
    setEvidenceNav(null);
    setPanel(null);
  }, [setPanel]);

  /**
   * 队列补交来的顺序（证据是按地址打开的，没经过「看证据」；或处置后队列重排）：
   * 抽样核对的顺序不动它；内容没变就不重设，免得多渲染一轮。
   */
  const adoptEvidenceNav = useCallback((nav: EvidenceNav) => {
    setEvidenceNav((prev) => {
      if (prev?.kind === 'sample') return prev;
      const same = prev?.kind === 'list'
        && prev.index === nav.index
        && prev.items.length === nav.items.length
        && prev.items.every((item, i) => item.findingId === nav.items[i].findingId && item.snapshotId === nav.items[i].snapshotId);
      return same ? prev : nav;
    });
  }, []);

  /** 证据面板翻到另一条：只换定位目标，面板不关 */
  const locateEvidenceItem = useCallback((nav: EvidenceNav, item: EvidenceNavItem, index: number) => {
    setEvidenceNav({ ...nav, index });
    locateTargetRef.current = { findingId: item.findingId, snapshotId: item.snapshotId };
    locateTickRef.current += 1;
    setLocateTick(locateTickRef.current);
  }, []);

  const goEvidence = useCallback((delta: -1 | 1): void => {
    const nav = evidenceNavRef.current;
    if (!nav || panelRef.current !== 'evidence') return;
    const item = delta < 0 ? prevNavItem(nav) : nextNavItem(nav);
    if (item) locateEvidenceItem(nav, item, nav.index + delta);
  }, [locateEvidenceItem]);

  /**
   * 证据面板里处置成功：队列跟着刷新；连续处置时自动打开下一条。
   * 已是最后一条就留在这一条，让人看到它处置后的状态。
   */
  const handleEvidenceDisposition = useCallback((findingId: number, kind: string): void => {
    setQueueRefreshToken((token) => token + 1);
    const nav = evidenceNavRef.current;
    if (!nav || nav.kind !== 'list' || !AUTO_NEXT_DISPOSITIONS.has(kind)) return;
    const item = nextNavItem(nav);
    if (item) locateEvidenceItem(nav, item, nav.index + 1);
  }, [locateEvidenceItem]);

  // 键盘翻页：J 下一条、K 上一条（与 vi 方向一致）；焦点在输入框里时不响应
  useEffect(() => {
    if (panel !== 'evidence' || !evidenceNav) return;
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      if (isTypingTarget(event.target)) return;
      const key = event.key.toLowerCase();
      if (key !== 'j' && key !== 'k') return;
      event.preventDefault();
      goEvidence(key === 'j' ? 1 : -1);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [panel, evidenceNav, goEvidence]);

  // 翻到另一条时面板内容从头看
  useEffect(() => {
    evidenceBodyRef.current?.parentElement?.scrollTo({ top: 0 });
  }, [locateTick]);

  /**
   * 页头 / 概览 / 队列的「重新扫描」：开了 AI 审计的项目，扫描在 AI 审计工作台发起，直接去工作台；
   * 否则打开扫描面板（上传、全量 / 增量、发起、进度、终止都在里面）。
   */
  const openRescan = useCallback(() => {
    if (aiAuditEnabled) {
      const params = new URLSearchParams();
      const pid = searchParamsRef.current.get('projectId');
      if (pid) params.set('projectId', pid);
      const systemId = searchParamsRef.current.get('systemId');
      if (systemId) params.set('systemId', systemId);
      const systemName = searchParamsRef.current.get('systemName') || projectIdentity.systemName;
      if (systemName) params.set('systemName', systemName);
      const name = searchParamsRef.current.get('projectName') || projectIdentity.name;
      if (name) params.set('projectName', name);
      navigate(`/ai-audit?${params.toString()}`);
      return;
    }
    setPanel('scan');
  }, [aiAuditEnabled, navigate, projectIdentity, setPanel]);

  /** 首扫空状态上传成功：把制品写进地址，打开扫描面板即可发起 */
  const handleArtifactUploaded = useCallback((filename: string) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      next.set('fileUuid', filename);
      return next;
    }, { replace: true });
    setPanel('scan');
  }, [setPanel, setSearchParams]);

  /** 概览的组件数字 → 组件清单面板 */
  const openComponents = useCallback(() => setPanel('components'), [setPanel]);
  /** 概览的巡检一行 → 巡检覆盖面板 */
  const openPatrol = useCallback(() => setPanel('patrol'), [setPanel]);

  // 深链用的是旧页签键时，初始化后把地址规范成现在的页签 + 面板（刷新、转发都不再依赖旧键）
  useEffect(() => {
    const raw = searchParamsRef.current.get('tab');
    if (!raw || !(raw in TAB_ALIASES)) return;
    const target = TAB_ALIASES[raw];
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      // 旧键落在「漏洞」页且链接指定了某条漏洞时，证据抽屉同样跟着开（落点解析同一口径）
      const evidenceFollows = target.tab === 'queue' && Boolean(next.get('findingId') || next.get('snapshotId'));
      if (target.panel || evidenceFollows) {
        next.set('panel', target.panel ?? 'evidence');
      } else {
        next.delete('panel');
      }
      if (target.tab === 'overview') {
        next.delete('tab');
      } else {
        next.set('tab', target.tab);
      }
      return next;
    }, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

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
      lastSkipCodeRef.current = code ?? null;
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
        message.warning(lastSkipCodeRef.current === AI_AUDIT_IN_FLIGHT_CODE
          ? '该漏洞正在被另一审计任务处理，本次已跳过，请等它结束后重试'
          : '该漏洞被跳过（可能缺少调用链/代码帧），未生成结论');
        setSyncingDefectId(null);
      } else if (payload?.status === 'failed') {
        // 目标本身审成功了，但批次没有完整收尾（如门禁未过）：结论照常同步，提示按真实终态给
        message.warning(`该漏洞已审计，但本批未完成：${describeIncompleteBatch(payload)}`);
      } else if (isNamedAuditOutOfScope(payload)) {
        // 点名没进候选（如该行不属于项目当前引擎的最近一次成功扫描任务）：一条都没审。
        // 不留下这句的话，抽屉会把上一次的问答当成这次的结果、标「已完成」
        message.warning(namedAuditOutOfScopeText());
        setLastAuditIssue(namedAuditOutOfScopeText());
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
  // 默认按严重程度降序、同级内 Web 输入源优先——此前按主键顺序展示，等于没有排序
  const advancedFilteredDefects = useMemo(
    () => sortByPriority(filterDefects(defects, filters)),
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
    // 深链定位进行中（目标尚未解析，或刚发出定位请求）：目标行可能还不在筛选结果里，先不清空
    if (locateTargetRef.current || Date.now() < locateGuardRef.current) return;
    const stillVisible = advancedFilteredDefects.some(
      (defect) => defect.id === selectedDefectId
    );
    if (!stillVisible) {
      setSelectedVulnerability(null);
      setRightTabKey('summary');
    }
  }, [advancedFilteredDefects, selectedDefectId]);

  // 深链定位：在已加载的漏洞行里找到目标，交给详情面板选中并展开（优先按快照行 id，其次按台账 id）
  useEffect(() => {
    void locateTick;
    const target = locateTargetRef.current;
    if (!target) return;
    const bySnapshot = target.snapshotId != null
      ? defects.find((d) => d.id === target.snapshotId)
      : undefined;
    const byFinding = target.findingId != null
      ? defects.find((d) => d.findingId === target.findingId)
      : undefined;
    // findingId 里填了快照行 id（参数类型填错）：也能对上，定位后说明一声
    const bySnapshotAsFinding = target.findingId != null
      ? defects.find((d) => d.id === target.findingId && d.findingId !== target.findingId)
      : undefined;
    // 队列里看得到、结果列表里被甄别口径隐藏的行：从另存的那份里找，找到就补回列表
    const byScreeningHidden = findScreeningHiddenRow(screeningHiddenRef.current, {
      findingId: target.findingId ?? null,
      snapshotId: target.snapshotId ?? null,
    });
    const hit = bySnapshot ?? byFinding ?? bySnapshotAsFinding ?? byScreeningHidden;
    if (hit) {
      locateTargetRef.current = null;
      locateGuardRef.current = Date.now() + 1500;
      if (hit === byScreeningHidden) {
        pulledScreeningHiddenRef.current.add(hit.id);
        setDefects((prev) => (prev.some((d) => d.id === hit.id) ? prev : [...prev, hit]));
      }
      setLocateRequest((prev) => ({ defectId: hit.id, nonce: (prev?.nonce ?? 0) + 1 }));
      // 地址不在这里改：选中后由下面的「地址同步」统一写成 findingId（规范成台账 id）并摘掉 snapshotId，
      // 两处同时写地址会以后写的为准，把对方刚摘掉的参数又带回去
      if (bySnapshotAsFinding && !bySnapshot && !byFinding) {
        message.info(`findingId=${target.findingId} 是快照行 id，不是漏洞台账 id；已按这条快照行定位（它的台账 id 是 ${hit.findingId ?? '空'}）`);
      }
      return;
    }
    // 全量加载完仍未找到：如实说明是哪个参数没对上，不假装定位成功
    if (
      hasLoadedDefects
      && !loading
      && defectsLoadProgress == null
      && fullyLoadedQueryKeyRef.current === defectQueryKey
      && panel === 'evidence'
    ) {
      locateTargetRef.current = null;
      message.info(
        `本次扫描结果里没有 ${describeLocateParams({ findingId: target.findingId ?? null, snapshotId: target.snapshotId ?? null })} 对应的漏洞：findingId 填漏洞编号里的数字（台账 id），snapshotId 填快照行 id；也可以到工作队列按漏洞编号查找`
      );
      // 同样摘掉定位参数，免得刷新后再提示一次
      if (searchParamsRef.current.has('findingId') || searchParamsRef.current.has('snapshotId')) {
        setSearchParams((prev) => {
          const next = new URLSearchParams(prev);
          next.delete('findingId');
          next.delete('snapshotId');
          return next;
        }, { replace: true });
      }
    }
  }, [defects, hasLoadedDefects, loading, defectsLoadProgress, defectQueryKey, panel, locateTick, setSearchParams, setDefects]);

  // 选中漏洞后把 findingId、tab 写进地址（replace）：刷新或把地址发给别人都能回到同一条漏洞。
  // snapshotId 只用于一次性定位，选中后由 findingId 表达，这里统一摘掉；
  // 定位进行中不动 findingId；没有选中（被筛掉 / 手动取消）时摘掉
  const selectedFindingId = selectedVulnerability?.findingId ?? null;
  useEffect(() => {
    if (panel !== 'evidence') return;
    const build = (prev: URLSearchParams): URLSearchParams => {
      const next = new URLSearchParams(prev);
      next.delete('snapshotId');
      if (selectedFindingId == null) {
        if (!locateTargetRef.current) next.delete('findingId');
      } else {
        next.set('findingId', String(selectedFindingId));
        next.set('tab', 'queue');
      }
      return next;
    };
    // 没变就不写：连续翻页时每次只改一个参数，不与队列的地址同步互相覆盖
    if (build(searchParamsRef.current).toString() === searchParamsRef.current.toString()) return;
    setSearchParams((prev) => build(prev), { replace: true });
  }, [selectedFindingId, panel, setSearchParams]);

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
          ? { color: 'gold', label: '双源合并', tip: '扫描引擎与入口巡检在同一处代码都有结论，证据合并展示' }
          : value === 'LLM'
            ? { color: 'purple', label: '入口巡检', tip: '入口巡检（AI）发现' }
            : { color: 'blue', label: 'SAST 规则', tip: '扫描引擎规则发现' };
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
      // 严重程度统一词表与配色（severityLabel / getSeverityTagStyle）：
      // 此前叫「风险等级」、写成 高风险/中风险/低风险，且把 CRITICAL 并进「高风险」
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 90,
      render: (severity: string) => {
        const label = severityLabel(severity);
        return (
          <Tag style={{ ...getSeverityTagStyle(tokens, severity), fontSize: 11, padding: '0 6px' }}>
            {label === '严重' || label === '高危' ? <ExclamationCircleOutlined style={{ marginRight: 3 }} /> :
             label === '中危' ? <AlertOutlined style={{ marginRight: 3 }} /> :
             <InfoCircleOutlined style={{ marginRight: 3 }} />}
            {label}
          </Tag>
        );
      }
    },
    {
      title: '可达性',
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
        // 复合码（如 PATH_AUDIT_FAILED[STREAM_ERROR]）整键查不到：主码取分号与方括号之前
        const reasonMain = reasonCode ? (reasonCode.split(';')[0].trim().split('[')[0].trim()) : '';
        const reasonLabel = reasonCode
          ? (REVIEW_REASON_LABELS[reasonMain] || reviewBucketLabel(reviewBucketOf(reasonCode)))
          : null;
        const reasonBucket = reasonCode ? reviewBucketLabel(reviewBucketOf(reasonCode)) : null;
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
                title={reasonCode ? `${reasonBucket}：${formatReviewReason(reasonCode)}` : undefined}
              >
                {reasonLabel}
              </Tag>
            )}
          </div>
        );
      },
    },
    {
      title: '处理状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      // 状态用统一词表（此前直接显示 open / confirmed 等英文原值）
      render: (status: string | undefined, record: DefectAuditRecord) => (
        <Tag
          color={vulnerabilityStatusTagColor(record.status)}
          style={{ fontSize: 11, padding: '0 6px', borderRadius: 4, margin: 0 }}
        >
          {vulnerabilityStatusLabel(record.status)}
        </Tag>
      )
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
          {/* 「详情」按行触发（打开的是本行的 AI 审计，不是左栏当前选中的漏洞）：按钮上说明清楚 */}
          <Button
            size="small"
            icon={<EyeOutlined />}
            title="打开本行漏洞的 AI 审计内容（不是左栏当前选中的那条）"
            aria-label="详情：打开本行漏洞的 AI 审计内容"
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
                {/* 引擎跟项目配置走，这里只读显示；按别的引擎看结果走地址参数 engine，不在页头切换 */}
                <Tag color="processing" style={{ margin: 0 }}>{analysisEngineLabel(scanScope.engine)}</Tag>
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
          <Space size={8} wrap>
            {/* 扫描发起：开了 AI 审计的项目直达 AI 审计工作台，否则打开扫描面板（上传 / 发起 / 进度 / 终止） */}
            <Button icon={<RedoOutlined />} onClick={openRescan}>
              {scanScope.taskId ? '重新扫描' : '开始扫描'}
            </Button>
            {/* 两个报告入口收成一个「报告」：里面说清楚是哪一种 */}
            <Dropdown
              menu={{
                items: [
                  {
                    key: 'export',
                    icon: <FileTextOutlined />,
                    label: '导出漏洞报告（Word）',
                    onClick: () => setReportOpen(true),
                  },
                  {
                    key: 'batch',
                    icon: <AuditOutlined />,
                    label: '批次审计报告（AI 审计总结）',
                    onClick: () => setBatchReportOpen(true),
                  },
                ],
              }}
            >
              <Button icon={<FileTextOutlined />}>
                报告 <DownOutlined />
              </Button>
            </Dropdown>
            {/* 漏洞运营是另一个系统：留在页头做次要入口，不占主按钮 */}
            {hasVulnOpsMenu && (
              <Button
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

      <Tabs
        activeKey={mainTab}
        onChange={(key) => switchTab(key)}
        style={{ marginBottom: '24px' }}
        items={[
          {
            // 扫描完成后的结果首屏：扫全了吗、多少、先看哪组（默认落点）
            key: 'overview',
            label: <span><DashboardOutlined style={{ marginRight: 6 }} />概览</span>,
            children: projectId ? (
              <ScanOverview
                projectId={Number(projectId)}
                taskId={scanScope.taskId}
                engine={scanScope.engine}
                projectName={projectIdentity.name}
                systemName={projectIdentity.systemName}
                scanFinishedAt={scanScope.scanFinishedAt}
                componentSummary={componentSummary ?? undefined}
                active={mainTab === 'overview'}
                aiAuditEnabled={aiAuditEnabled}
                onArtifactUploaded={handleArtifactUploaded}
                onOpenGroup={openQueueGroup}
                onOpenLedger={openLedger}
                onOpenAudit={openAudit}
                onStartScan={openRescan}
                onOpenStaleReview={openStaleReview}
                onOpenComponents={openComponents}
                onOpenPatrol={openPatrol}
              />
            ) : (
              <Empty description="请先选择项目" style={{ padding: 48 }} />
            ),
          },
          {
            // 「漏洞」页：原工作队列，承接原「漏洞列表」「漏洞运营」两个页签（旧键作别名跳转）
            key: 'queue',
            label: <span><ProfileOutlined style={{ marginRight: 6 }} />漏洞</span>,
            children: projectId ? (
                <WorkQueue
                  projectId={Number(projectId)}
                  taskId={scanScope.taskId}
                  engine={scanScope.engine}
                  active={mainTab === 'queue'}
                  initialGroup={queuePreset.group ?? null}
                  refreshToken={queueRefreshToken}
                  initialScope={queuePreset.scope}
                  initialFilters={queuePreset.filters}
                  initialOpenFinding={queuePreset.openFinding ?? null}
                  onOpenAudit={openAudit}
                  onEvidenceNavReady={adoptEvidenceNav}
                  onOpenOverview={() => switchTab('overview')}
                  onRequestScan={openRescan}
                />

            ) : (
              <Empty description="请先选择项目" style={{ padding: 48 }} />
            ),
          },
        ]}
      />

      {/* 开发入口（?tab=code）：完整的代码扫描页（源码工作区、AST、调用图检视），不在导航里 */}
      {mainTab === DEV_VIEW_CODE && (
        <>
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 12 }}
            message="开发入口：完整的代码扫描页（源码工作区、AST 与调用图检视）。日常的扫描发起在页头「重新扫描」。"
          />
          <CodeAuditPage onScanTaskSettled={handleScanTaskSettled} onViewAuditResult={() => switchTab('overview')} />
        </>
      )}

      {projectId && (
        <VulnerabilityReportExportModal
          open={reportOpen}
          onClose={() => setReportOpen(false)}
          scope={{
            projectId: Number(projectId),
            taskId: scanScope.taskId,
            engine: scanScope.engine,
            label: projectIdentity.name || `项目 #${projectId}`,
          }}
          typeOptions={defectTypes
            .filter((item) => item.value !== 'all')
            .map((item) => ({ label: item.label, value: item.value }))}
        />
      )}

      {/* 扫描面板：上传、全量 / 增量、发起、进度、终止；扫描完成自动去看结果 */}
      <Drawer
        title={scanScope.taskId ? '重新扫描' : '上传代码并开始扫描'}
        open={panel === 'scan'}
        onClose={() => setPanel(null)}
        width={760}
        destroyOnHidden
      >
        <CodeAuditPage
          scanOnly
          onScanTaskSettled={handleScanTaskSettled}
          onViewAuditResult={() => {
            setPanel(null);
            switchTab('overview');
          }}
        />
      </Drawer>

      {/* 证据面板：在「漏洞」页打开一条，右侧就是代码、调用链与 AI 结论，就地处置。
          不带遮罩——它就是「漏洞」页的右半边，列表还在后面；关闭回到原处 */}
      <Drawer
        title="漏洞证据"
        open={panel === 'evidence'}
        onClose={closeEvidence}
        width="min(1240px, 94vw)"
        mask={false}
        destroyOnHidden
        styles={{ body: { paddingTop: 12 } }}
        extra={
          evidenceNav && evidenceNav.items.length > 1 ? (
            <EvidencePager nav={evidenceNav} onPrev={() => goEvidence(-1)} onNext={() => goEvidence(1)} />
          ) : undefined
        }
        // 批量处置前的抽样核对：面板要叠在处置弹窗之上
        zIndex={evidenceNav?.kind === 'sample' ? 1100 : undefined}
      >
        <div ref={evidenceBodyRef}>
        {!hasLoadedDefects ? (
          <DefectAuditLoading tokens={tokens} />
        ) : (
            <DefectAuditContent
              variant="evidence"
              onDispositionChanged={handleEvidenceDisposition}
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
              sourceLoading={sourceLoading}
              componentSummary={componentSummary}
              taskId={scanScope.taskId}
              engine={scanScope.engine}
              onOpenOpsBoard={openLedger}
              onRequestScan={openRescan}
              onOpenOverview={() => switchTab('overview')}
              onOpenQueue={() => switchTab('queue')}
              detectionSummary={taskDetection}
              notifyApplicable={taskScope.notifyApplicable}
              onNotify={notifyToVulnOps}
              locateRequest={locateRequest}
              pathSelectRequest={pathSelectRequest}
              evidenceLocateRequest={evidenceLocateRequest}
              onStartAiAudit={startSingleAiAudit}
              onStartPathAiAudit={startSinglePathAiAudit}
            />

        )}
        </div>
      </Drawer>

      {/* 组件清单：从概览的组件数字点进来；处置一律走「漏洞」页统一的弹窗 */}
      <Drawer
        title="组件漏洞"
        open={panel === 'components'}
        onClose={() => setPanel(null)}
        width="min(1240px, 94vw)"
        destroyOnHidden
        styles={{ body: { paddingTop: 12 } }}
      >
        <ProjectComponentVulnList
          taskId={scanScope.taskId}
          engine={scanScope.engine}
          onDispose={(findingId) => openQueueAtFinding(findingId)}
        />
      </Drawer>

      {/* 巡检覆盖：从概览的巡检一行点进来（批次、漏斗、逐入口论证、采信 / 驳回都在） */}
      <Drawer
        title="入口巡检覆盖"
        open={panel === 'patrol'}
        onClose={() => setPanel(null)}
        width="min(1240px, 94vw)"
        destroyOnHidden
        styles={{ body: { paddingTop: 12 } }}
        afterOpenChange={(open) => {
          // 深链的筛选只在第一次打开时生效
          if (open) setPatrolDeepLink({ verdict: null, entry: null });
        }}
      >
        <EntryPatrolCoveragePanel
          projectId={Number(projectId)}
          initialLogicalId={patrolDeepLink.entry}
          initialVerdict={patrolDeepLink.verdict}
        />
      </Drawer>

      {/* 受控的批次审计报告：入口在页头「报告」下拉里 */}
      <BatchReportModal
        projectId={projectId}
        hideTrigger
        open={batchReportOpen}
        onClose={() => setBatchReportOpen(false)}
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
        onSelectChainPath={(defectId, pathKey, _displayIndex, nodeIndex) => {
          setPathSelectRequest((prev) => ({
            defectId,
            pathKey,
            // 抽屉画布里点的是某个节点时，定位到该节点；只点「对应路径」时停在路径第一跳
            hopIndex: nodeIndex ?? 0,
            nonce: (prev?.nonce ?? 0) + 1,
          }));
          // 抽屉有遮罩：关掉才能看到缺陷细节分析里选中的路径
          closeAuditDrawer();
        }}
        onLocateEvidence={(ref) => {
          setEvidenceLocateRequest((prev) => ({ ref, nonce: (prev?.nonce ?? 0) + 1 }));
          // 同上：定位结果在抽屉遮罩下面的代码面板里
          closeAuditDrawer();
        }}
      />
    </div>
  );
};

export default DefectAudit;
