import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { extractAiAuditConclusion } from '../utils/aiAuditContent';
import {
  callGraphNodeCompactDisplayName,
  callGraphPathKey,
  callGraphPathNodes,
  resolveCallGraphForPath,
  selectLongestCallGraph,
  type CallGraphRecord,
} from '../utils/callGraphPaths';
import {
  CHAIN_VERDICT_META,
  REFUTE_REASON_LABELS,
  chainEvidenceText,
  matchChainDisposition,
  summarizeChainDispositions,
  type ChainDispositionView,
} from '../utils/chainDispositions';
import { PartitionOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { useHitDefectsAudit } from '../hooks/useHitDefectsAudit';
import {
  Card,
  Tabs,
  Table,
  Button,
  Typography,
  Space,
  Tag,
  Row,
  Col,
  Badge,
  Collapse,
  Dropdown,
  Tooltip,
  message,
  Input,
  Select,
  Checkbox,
  Popover,
} from 'antd';
import {
  AuditOutlined,
  SafetyOutlined,
  FileTextOutlined,
  ClockCircleOutlined,
  CodeOutlined,
  LeftOutlined,
  RightOutlined,
  FilterOutlined,
  SearchOutlined,
  SettingOutlined,
  DownOutlined,
} from '@ant-design/icons';
import CodeBlock from '../components/CodeBlock';
import AiAuditSummaryCard from '../components/AiAuditSummaryCard';
import HttpRequestTemplatePanel from '../components/HttpRequestTemplatePanel';
import DefectSidebarVirtualList, {
  type DefectSidebarItem,
  type DefectSidebarPath,
} from '../components/DefectSidebarVirtualList';
import VirtualizedCodeViewer from '../components/VirtualizedCodeViewer';
import { get, put } from '../utils/api';
import { hasPermission } from '../utils/authz';
import {
  VULNERABILITY_STATUS_OPTIONS,
  vulnerabilityStatusLabel,
} from '../utils/vulnerabilityStatus';
import {
  formatVulnerabilityType,
  getVulnerabilityTypeLabel,
  matchesVulnerabilityTypeGroup,
} from '../utils/vulnerabilityTypeDisplay';
import {
  AI_CONCLUSION_FILTER_OPTIONS,
  DISCOVERY_SOURCE_FILTER_OPTIONS,
  EMPTY_DEFECT_FILTERS,
  HIT_FILTER_OPTIONS,
  SEVERITY_FILTER_OPTIONS,
  classifyAiConclusion,
  classifyHit,
  filterDefects,
  type DefectFilterState,
} from '../utils/defectFilters';
import {
  DEFAULT_DEFECT_ADVANCED_FILTER_KEYS,
  DEFAULT_DEFECT_QUICK_FILTER_KEYS,
  DEFECT_ADVANCED_FILTER_OPTIONS,
  DEFECT_QUICK_FILTER_OPTIONS,
  loadPreferenceKeys,
  savePreferenceKeys,
  type DefectAdvancedFilterKey,
  type DefectQuickFilterKey,
} from '../utils/defectListPreferences';
import { useDefectAuditStyles, useThemeStyles } from '../hooks/useDefectAuditStyles';
import type { ThemeTokens } from '../themes/types';
import type { DefectAuditRecord, DefectTypeOption } from '../types/defectAudit';
import type { ColumnsType } from 'antd/es/table';
import {
  offsetFromPoint,
  resolveNavigateTarget,
  type NavigateTarget,
} from '../utils/javaSymbolNavigate';
import { resolveDefectDisplayLocation, displayVulnerabilityMethod, isFileScopeMethod } from '../utils/defectLocation';
import {
  findMethodDefinitionLine,
  jvmParamTypesOf,
} from '../utils/methodLocation';
import { VERDICT_META, confidenceGrade, confidencePercent, resolveFindingVerdict } from '../utils/verdictDisplay';

const { Text } = Typography;

/** Go 源文件路径（缺陷页代码面板对 Go 文件按归档路径加载） */
const isGoSourcePath = (path: string | null | undefined): boolean =>
  !!path && path.toLowerCase().endsWith('.go');

/** 大文件虚拟视图的语法着色语言（refractor 注册名），按当前源文件类型解析 */
const resolveViewerLanguage = (path: string | null | undefined): string => {
  const lower = (path || '').toLowerCase();
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.php')) return 'php';
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'typescript';
  if (lower.endsWith('.js') || lower.endsWith('.jsx')) return 'javascript';
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.c') || lower.endsWith('.h')) return 'c';
  if (lower.endsWith('.cc') || lower.endsWith('.cpp') || lower.endsWith('.cxx')
    || lower.endsWith('.hpp') || lower.endsWith('.hh') || lower.endsWith('.hxx')) return 'cpp';
  return 'java';
};

/** UTF-16 code-unit 偏移 → UTF-8 字节偏移（Worker go/parser 按字节定位 token） */
const goByteOffset = (content: string, utf16Offset: number): number =>
  new TextEncoder().encode(content.slice(0, utf16Offset)).length;

/** 「跳转到定义」目标：Java 走 javaSymbolNavigate 启发式；Go 记录字节偏移交由后端解析 */
type DefectGotoTarget =
  | NavigateTarget
  | { kind: 'go-symbol'; byteOffset: number };

/** /api/files/go-definition 响应（Server 聚合 Worker symbol-at + Neo4j 消歧） */
type GoDefinitionResponse = {
  found?: boolean;
  sameFile?: boolean;
  entryName?: string;
  line?: number;
  symbol?: string;
  kind?: string;
  reason?: string;
  message?: string;
  candidates?: { name?: string; receiverType?: string | null; file?: string; packageName?: string | null }[];
};

const vulnerabilityStatusDotColor = (status: string | undefined, tokens: ThemeTokens): string => {
  switch (status) {
    case 'confirmed':
      return tokens.color.risk.high.fg;
    case 'false_positive':
      return tokens.color.text.tertiary;
    case 'fixed':
      return tokens.color.status.success;
    case 'ignored':
      return tokens.color.text.tertiary;
    case 'risk_accepted':
      return tokens.color.status.warning;
    default:
      return tokens.color.primary;
  }
};

type DefectAuditMetrics = {
  detectionDetails?: {
    startTime?: string;
    endTime?: string;
    duration?: string;
    executableLines?: number;
    totalLines?: number;
    openComponents?: number;
    vulnerabilities?: number;
  };
  auditStatus?: {
    total?: number;
    audited?: number;
    pending?: number;
    falsePositive?: number;
    confirmed?: number;
  };
};

type DefectAuditContentProps = {
  searchParams: URLSearchParams;
  setActiveTab: (value: string) => void;

  defectTypeCollapseKeys: string[];
  setDefectTypeCollapseKeys: (keys: string[]) => void;
  codeCollapseKeys: string[];
  setCodeCollapseKeys: (keys: string[]) => void;

  defectTypes: DefectTypeOption[];
  /** 经高级筛选后的缺陷（侧边栏 / 摘要统计） */
  defects: DefectAuditRecord[];
  /** 未筛选的全量缺陷（筛选项候选用） */
  allDefects: DefectAuditRecord[];
  filters: DefectFilterState;
  setFilters: React.Dispatch<React.SetStateAction<DefectFilterState>>;
  isFilterVisible: boolean;
  setIsFilterVisible: React.Dispatch<React.SetStateAction<boolean>>;
  activeFilterCount: number;
  /** 项目 AI 审计总开关：关闭时不展示「批量重审复核项」（整批判定入口已被开关拒绝） */
  aiAuditEnabled: boolean;

  setSelectedVulnerability: React.Dispatch<React.SetStateAction<DefectAuditRecord | null>>;
  setRightTabKey: React.Dispatch<React.SetStateAction<string>>;
  fetchSourceCode: (
    projectId: string,
    className: string,
    options?: import('./DefectAudit').FetchSourceCodeOptions | string
  ) => Promise<number>;
  /** 当前展示源码元信息（同步可读）：decompiled=true 时图行号是字节码行号，与展示文本错位，只能文本锚定 */
  loadedSourceRef: React.MutableRefObject<
    | { projectId: string; className: string; content: string; decompiled: boolean }
    | null
  >;
  /** 当前代码面板对应的类名 / Go 文件路径（Go 跳转定义需要） */
  currentSourceClass: string | null;

  selectedVulnerability: DefectAuditRecord | null;

  columns: ColumnsType<DefectAuditRecord>;
  filteredDefects: DefectAuditRecord[];
  loading: boolean;
  /** 渐进加载进度（null=已全部加载）——列表头显示「已加载 x/y」。 */
  defectsLoadProgress?: { loaded: number; total: number } | null;

  rightTabKey: string;
  totalDefects: number;

  setDefects: React.Dispatch<React.SetStateAction<DefectAuditRecord[]>>;
  sourceCode: string;
  /** 源码加载失败原因（null=正常）；非空时代码面板渲染错误态，报错文案不混入代码正文 */
  sourceLoadError: string | null;
  componentSummary?: { totalComponents?: number; totalComponentVulns?: number };
  taskId?: number;
  engine?: string;
  /** 打开选中漏洞的 AI 审计抽屉（图2） */
  onStartAiAudit?: (record: DefectAuditRecord) => void;
  /** 打开选中漏洞单条调用链路径的 AI 审计抽屉（仅审计该路径） */
  onStartPathAiAudit?: (record: DefectAuditRecord, pathKey: string, displayIndex: number) => void;
};

// 区块标题组件
const SectionTitle: React.FC<{
  children: React.ReactNode;
  accentColor?: string;
  tokens: ThemeTokens;
}> = ({ children, accentColor, tokens }) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
    <span
      style={{
        width: 3,
        height: 16,
        background: accentColor ?? tokens.color.primary,
        borderRadius: 2,
        display: 'inline-block',
        flexShrink: 0,
      }}
    />
    <span style={{ fontSize: 14, fontWeight: 600, color: tokens.color.text.primary }}>{children}</span>
  </div>
);

// 信息行组件
const InfoRow: React.FC<{
  label: string;
  value: React.ReactNode;
  isLast?: boolean;
  highlight?: boolean;
  tokens: ThemeTokens;
}> = ({ label, value, isLast, highlight, tokens }) => (
  <div
    style={{
      display: 'flex',
      padding: '10px 16px',
      borderBottom: isLast ? 'none' : `1px solid ${tokens.color.border.divider}`,
      alignItems: 'flex-start',
    }}
  >
    <span style={{ width: 88, fontSize: 12, color: tokens.color.text.tertiary, flexShrink: 0, paddingTop: 1 }}>{label}</span>
    <span
      style={{
        fontSize: 12,
        color: highlight ? tokens.color.risk.high.fg : tokens.color.text.primary,
        flex: 1,
        wordBreak: 'break-all',
        lineHeight: 1.6,
      }}
    >
      {value}
    </span>
  </div>
);

type HighlightRole = 'primary' | 'secondary';

type HighlightTarget = {
  line: number;
  role: HighlightRole;
};

const LARGE_CODE_LINE_THRESHOLD = 1500;
const LARGE_CODE_CHAR_THRESHOLD = 120000;
const ULTRA_CODE_LINE_THRESHOLD = 5000;
const ULTRA_CODE_WINDOW_RADIUS = 200;

type PendingHighlight = {
  methodName: string;
  role: HighlightRole;
  afterLine?: number;
  /** 节点 logicalId 解析的参数简单类型名：同名重载消歧（a(List) vs a(JSONObject)） */
  paramTypes?: string[] | null;
};

const QUICK_FILTER_PRESETS: Array<{
  key: DefectQuickFilterKey;
  label: string;
  filters: Partial<DefectFilterState>;
}> = [
  {
    key: 'high-pending',
    label: '高危待处理',
    filters: {
      severities: ['CRITICAL', 'HIGH'],
      statuses: ['open', 'confirmed'],
    },
  },
  {
    key: 'unaudited',
    label: '未 AI 审查',
    filters: { aiConclusions: ['unaudited'] },
  },
  {
    key: 'taint-hit',
    label: '污点命中',
    filters: { hits: ['proven'] },
  },
  {
    key: 'ai-pending',
    label: 'AI 确认待处理',
    filters: {
      aiConclusions: ['vulnerable'],
      statuses: ['open', 'confirmed'],
    },
  },
  {
    key: 'suggestion-mismatch',
    label: '建议状态待确认',
    filters: { suggestionMismatch: true },
  },
  {
    key: 'multi-path',
    label: '多路径漏洞',
    filters: { pathMulti: true },
  },
  {
    key: 'partial-path',
    label: '部分路径走通',
    filters: { pathPartial: true },
  },
];

const filtersMatchPreset = (
  filters: DefectFilterState,
  partial: Partial<DefectFilterState>
): boolean => {
  const candidate = { ...EMPTY_DEFECT_FILTERS, ...partial };
  return (
    filters.keyword === candidate.keyword
    && filters.suggestionMismatch === candidate.suggestionMismatch
    && filters.ruleTypes.join('|') === candidate.ruleTypes.join('|')
    && filters.severities.join('|') === candidate.severities.join('|')
    && filters.statuses.join('|') === candidate.statuses.join('|')
    && filters.aiConclusions.join('|') === candidate.aiConclusions.join('|')
    && filters.hits.join('|') === candidate.hits.join('|')
    && filters.pathMulti === candidate.pathMulti
    && filters.pathPartial === candidate.pathPartial
  );
};

type CallGraphNodeInfo = {
  className: string;
  methodName: string;
  line: number;
  /** JVM 逻辑签名（含参数描述符）；同名重载定位消歧用，非 JVM 形态为空串 */
  logicalId: string;
  /** 节点源码文件归档路径（Go/PHP/C# 深度引擎节点携带；Java 节点常为空） */
  file: string;
};

/** C# 深度链节点 className 是纯类名片段（归档检索必然落空），须用节点源码路径直读条目。
 *  路径优先取 logicalId（csharp:<路径>#<方法>）：worker 链数据中节点 file 字段存在
 *  错抄为调用方文件的情况（logicalId 始终正确），file 仅作缺省兜底。 */
const csharpNodeEntryName = (hop: CallGraphNodeInfo): string | undefined => {
  if (!hop.logicalId.startsWith('csharp:')) {
    return undefined;
  }
  const marker = hop.logicalId.indexOf('#');
  const path =
    marker > 'csharp:'.length ? hop.logicalId.slice('csharp:'.length, marker) : '';
  return path || hop.file || undefined;
};

const findMethodLineInCode = (code: string, methodName: string, afterLine = 0): number =>
  // 旧口径保留：无参数期望的首个词边界命中（调用点也算）
  findMethodDefinitionLine(code, { methodName, afterLine });

const readPositiveInt = (value: unknown): number => {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) return value;
  if (typeof value === 'string') {
    const parsed = parseInt(value, 10);
    if (parsed > 0) return parsed;
  }
  return 0;
};

const resolveDefectLineNumber = (defect: {
  lineNumber?: number | string;
  location?: string;
}): number => {
  const parsedLine =
    typeof defect.lineNumber === 'number'
      ? defect.lineNumber
      : typeof defect.lineNumber === 'string'
        ? parseInt(defect.lineNumber, 10)
        : 0;
  if (parsedLine > 0) return parsedLine;
  if (defect.location) {
    const lineMatch = defect.location.match(/:(\d+)$/);
    if (lineMatch?.[1]) return parseInt(lineMatch[1], 10);
  }
  return 0;
};

const resolveNodeLineNumber = (properties: Record<string, unknown>): number => {
  for (const key of ['lineNumber', 'startLine', 'line']) {
    const value = properties[key];
    if (typeof value === 'number' && value > 0) return value;
    if (typeof value === 'string') {
      const parsed = parseInt(value, 10);
      if (parsed > 0) return parsed;
    }
  }
  return 0;
};

const extractCallGraphNodeInfo = (node: {
  properties?: Record<string, unknown>;
  name?: string;
} | null | undefined): CallGraphNodeInfo => {
  const properties = node?.properties || {};
  // 链节点契约统一：非 JVM 引擎节点带 language+file，取源码须用完整文件路径
  // （Go 包路径、PHP/C# 类名片段走 Java FQN 检索必然落空）；Java 节点维持 className。
  // 兼容存量 C# 链数据（无 language 标记）：csharpNodeEntryName 以 logicalId 兜底。
  const nodeLanguage =
    typeof properties.language === 'string' ? properties.language.toLowerCase() : '';
  const sourceFile =
    nodeLanguage && nodeLanguage !== 'java' && nodeLanguage !== 'jvm'
    && typeof properties.file === 'string' && properties.file
      ? properties.file
      : '';
  const className = sourceFile
    || (typeof properties.className === 'string' ? properties.className : '');
  return {
    className,
    methodName:
      (typeof properties.name === 'string' ? properties.name : '') || node?.name || '',
    line: resolveNodeLineNumber(properties),
    logicalId: typeof properties.logicalId === 'string' ? properties.logicalId : '',
    file: typeof properties.file === 'string' ? properties.file : '',
  };
};

/** 节点 logicalId → 参数简单类型名（非 JVM 描述符形态返回 null，不启用消歧）。 */
const paramTypesOfNodeLogicalId = (logicalId: string | null | undefined): string[] | null => {
  const raw = (logicalId || '').trim();
  return raw ? jvmParamTypesOf(raw) : null;
};

const findCallGraphHopForDefect = (
  defect: { className?: string; methodName?: string; file?: string },
  callGraph: { relationship?: string; [key: string]: unknown }
): number => {
  if (!callGraph.relationship) {
    return 0;
  }
  const nodeOrder = callGraph.relationship.split('->');
  const defectClass = defect.className || defect.file || '';
  const defectMethod = defect.methodName || '';
  const defectSimpleClass = defectClass.split('.').pop() || defectClass;

  for (let i = 0; i < nodeOrder.length; i++) {
    const node = callGraph[nodeOrder[i]] as {
      properties?: Record<string, unknown>;
      name?: string;
    } | undefined;
    if (!node) {
      continue;
    }
    const info = extractCallGraphNodeInfo(node);
    const nodeSimple = info.className.split('.').pop() || info.className;
    const classMatches =
      (defectClass !== '' && info.className === defectClass)
      || (defectSimpleClass !== '' && nodeSimple === defectSimpleClass);
    const methodMatches = !defectMethod || info.methodName === defectMethod;
    if (classMatches && methodMatches) {
      return i;
    }
  }
  return 0;
};

const toSidebarItem = (defect: {
  id: number;
  className?: string;
  file?: string;
  sourceLink?: string;
  methodName?: string;
  lineNumber?: number | string;
  location?: string;
  status?: string;
  callGraph?: string;
  type?: string;
  ruleType?: string;
  chainCount?: number | null;
}): DefectSidebarItem => {
  const location = resolveDefectDisplayLocation(defect);
  const typeCode = String(defect.ruleType || defect.type || '').trim();
  const typeLabel = typeCode ? getVulnerabilityTypeLabel(typeCode) : '';
  // PHP 顶层脚本无真实方法名：侧栏标题补中文类型，避免「所有」下列表只剩文件名
  const method = (location.methodName || '').trim().toLowerCase();
  const fileScope = !method || method === 'file-scope' || method === 'php-file-scope';
  let displayTitle = fileScope && typeLabel
    ? `${location.displayTitle} · ${typeLabel}`
    : location.displayTitle;
  // finding 级去重：同漏洞编号折叠后代表行标注链路数，用户可知一条记录含多条链
  const chainCount = Number(defect.chainCount);
  if (Number.isFinite(chainCount) && chainCount > 1) {
    displayTitle = `${displayTitle} ·${chainCount}链`;
  }
  return {
    id: defect.id,
    file: location.className,
    methodName: location.methodName,
    line: location.line,
    status: defect.status || 'open',
    shortClassName: location.simpleClassName,
    displayTitle,
    displaySubtitle: location.displaySubtitle,
  };
};

const DefectAuditContent: React.FC<DefectAuditContentProps> = (props) => {
  const s = useDefectAuditStyles();
  const tokens = useThemeStyles();
  const [highlightTargets, setHighlightTargets] = useState<HighlightTarget[]>([]);
  const [pendingHighlights, setPendingHighlights] = useState<PendingHighlight[]>([]);
  const [activeCallChainHop, setActiveCallChainHop] = useState<number | null>(null);
  const [selectedCallGraphPathKey, setSelectedCallGraphPathKey] = useState<string | null>(null);
  const [auditMetrics, setAuditMetrics] = useState<DefectAuditMetrics>({});
  const [codeWindowInfo, setCodeWindowInfo] = useState<{
    enabled: boolean;
    totalLines: number;
    startLine: number;
    endLine: number;
  } | null>(null);
  const codeContainerRef = useRef<HTMLDivElement>(null);
  const gotoTargetRef = useRef<DefectGotoTarget | null>(null);
  const {
    searchParams: currentSearchParams,
    fetchSourceCode: fetchSourceCodeForProject,
    sourceCode: currentSourceCode,
    loadedSourceRef,
  } = props;

  /**
   * 目标类内容是否为反编译产物（同步读 ref，跳转回调里没有重渲染可等）。
   * 反编译内容的行号与调用图/漏洞携带的字节码行号错位（如 sink 字节码 L1942
   * 在 CFR 输出中实际位于 L1441 附近），此时图行号不可用作高亮锚点，
   * 需退化为文本锚定：方法名定义行（pending 机制）或后端 AST 调用点行（callSiteLine）。
   */
  const isDecompiledSource = useCallback(
    (className?: string | null) => {
      const meta = loadedSourceRef.current;
      return !!meta && meta.decompiled && (!className || meta.className === className);
    },
    [loadedSourceRef]
  );

  /**
   * 图行号锚点是否可立即用于目标类：
   * - 已加载且非反编译 → true（行号与展示文本一致）
   * - 已加载且反编译 → false（字节码行号与 CFR 文本错位）
   * - 未加载（未知）→ false：先按方法名文本锚定，拉取完成后再升级精确行号，
   *   避免大文件慢拉取期间在旧内容上按字节码行号闪错位高亮
   */
  const graphLineUsableFor = useCallback(
    (className?: string | null): boolean => {
      const meta = loadedSourceRef.current;
      return !!meta && !!className && meta.className === className && !meta.decompiled;
    },
    [loadedSourceRef]
  );

  // 反编译文本锚定行登记：类::方法 → 该类反编译文本中的精确行。
  // 侧栏角标等展示位用它与代码块行号对齐（记录携带的是字节码行号，反编译场景错位）
  const [textAnchorByClassMethod, setTextAnchorByClassMethod] = useState<Map<string, number>>(
    new Map()
  );
  const textAnchorKey = (className?: string | null, methodName?: string | null) =>
    className && methodName
      ? `${String(className).trim().toLowerCase()}::${String(methodName).trim().toLowerCase()}`
      : null;
  const recordTextAnchor = useCallback(
    (className: string | null | undefined, methodName: string | null | undefined, line: number) => {
      if (!(line > 0)) return;
      const key = textAnchorKey(className, methodName);
      if (!key) return;
      setTextAnchorByClassMethod((prev) => {
        if (prev.get(key) === line) return prev;
        const next = new Map(prev);
        next.set(key, line);
        return next;
      });
    },
    []
  );
  // 任务/引擎切换后反编译产物可能变化，登记表随之失效
  useEffect(() => {
    setTextAnchorByClassMethod(new Map());
  }, [props.taskId, props.engine]);

  const lookupTextAnchor = useCallback(
    (className?: string | null, methodName?: string | null): number | null =>
      textAnchorByClassMethod.get(textAnchorKey(className, methodName) ?? '') ?? null,
    [textAnchorByClassMethod]
  );

  // 选中漏洞的侧栏角标行号：反编译类上有文本锚定时替代字节码行号
  const selectedSidebarLineOverride = useMemo(() => {
    const sv = props.selectedVulnerability;
    if (!sv) return null;
    return lookupTextAnchor(sv.className || sv.file, sv.methodName);
  }, [props.selectedVulnerability, lookupTextAnchor]);

  const handleCodeWindowModeChange = useCallback(
    (info: {
      enabled: boolean;
      totalLines: number;
      startLine: number;
      endLine: number;
    }) => {
      setCodeWindowInfo(info.enabled ? info : null);
    },
    []
  );

  useEffect(() => {
    const projectId = currentSearchParams.get('projectId');
    if (!projectId) {
      return;
    }
    let cancelled = false;
    const query = new URLSearchParams({ projectId });
    if (props.taskId) query.set('taskId', String(props.taskId));
    if (props.engine) query.set('engine', props.engine);
    get<DefectAuditMetrics & { detectionDetails?: DefectAuditMetrics['detectionDetails']; auditStatus?: DefectAuditMetrics['auditStatus'] }>(
      `/api/defects/audit?${query.toString()}`
    )
      .then((data) => {
        if (!cancelled) {
          setAuditMetrics({
            detectionDetails: data.detectionDetails,
            auditStatus: data.auditStatus,
          });
        }
      })
      .catch((error) => {
        console.error('获取运营指标失败:', error);
      });
    return () => {
      cancelled = true;
    };
  }, [currentSearchParams, props.taskId, props.engine]);

  const applyCodeHighlight = (
    primaryLine: number,
    primaryMethod?: string,
    secondary?: { line?: number; methodName?: string; afterLine?: number },
    options?: { callChainHop?: number | null; primaryParamTypes?: string[] | null }
  ) => {
    if (options?.callChainHop !== undefined) {
      setActiveCallChainHop(options.callChainHop);
    } else {
      setActiveCallChainHop(null);
    }

    const targets: HighlightTarget[] = [];
    const pending: PendingHighlight[] = [];

    if (primaryLine > 0) {
      targets.push({ line: primaryLine, role: 'primary' });
    } else if (primaryMethod) {
      pending.push({
        methodName: primaryMethod,
        role: 'primary',
        paramTypes: options?.primaryParamTypes ?? null,
      });
    }

    if (secondary) {
      const secondaryLine = secondary.line ?? 0;
      if (secondaryLine > 0) {
        targets.push({ line: secondaryLine, role: 'secondary' });
      } else if (secondary.methodName) {
        pending.push({
          methodName: secondary.methodName,
          role: 'secondary',
          afterLine: secondary.afterLine,
        });
      }
    }

    setHighlightTargets(targets);
    setPendingHighlights(pending);
  };

  const openCodePanel = () => {
    setRightTabKey('vulnerability-detail');
    setCodeCollapseKeys(['code-content']);
  };

  const handleCodeContextMenuCapture = useCallback(
    (event: React.MouseEvent) => {
      const container = codeContainerRef.current;
      if (!container || !currentSourceCode) {
        gotoTargetRef.current = null;
        return;
      }
      const offset = offsetFromPoint(container, event.clientX, event.clientY, currentSourceCode);
      if (offset == null) {
        gotoTargetRef.current = null;
        return;
      }
      if (isGoSourcePath(props.currentSourceClass)) {
        // Go：记录 UTF-8 字节偏移，交由 /api/files/go-definition 解析（Java 启发式对 Go 是假成功）
        gotoTargetRef.current = { kind: 'go-symbol', byteOffset: goByteOffset(currentSourceCode, offset) };
        return;
      }
      gotoTargetRef.current = resolveNavigateTarget(currentSourceCode, offset);
    },
    [currentSourceCode, props.currentSourceClass]
  );

  /** Go「跳转到定义」：Server 聚合（Worker symbol-at + Neo4j 消歧） */
  const handleGoToGoDefinition = useCallback(
    async (byteOffset: number) => {
      const projectId = currentSearchParams.get('projectId');
      const fileUuid = currentSearchParams.get('fileUuid');
      const entryName = props.currentSourceClass;
      if (!projectId || !fileUuid || !entryName) {
        message.warning('缺少 projectId / fileUuid / 当前文件信息，无法解析 Go 符号');
        return;
      }
      const params = new URLSearchParams({
        filename: fileUuid,
        entryName,
        offset: String(byteOffset),
        projectId,
      });
      try {
        const data = (await get(
          `/api/files/go-definition?${params.toString()}`
        )) as GoDefinitionResponse;
        if (data.found && data.sameFile && data.line) {
          applyCodeHighlight(data.line);
          return;
        }
        if (data.found && data.entryName && data.line) {
          await fetchSourceCodeForProject(projectId, data.entryName);
          applyCodeHighlight(data.line);
          return;
        }
        if (data.reason === 'ambiguous' && data.candidates?.length) {
          const detail = data.candidates
            .slice(0, 5)
            .map((item) => `${item.receiverType ? `${item.receiverType}.` : ''}${item.name}（${item.file}）`)
            .join('、');
          message.warning(`符号 ${data.symbol ?? ''} 存在多个定义：${detail}`);
          return;
        }
        message.info(
          data.message || '未找到该符号的定义（可能来自外部依赖、类型定义或未入图文件）'
        );
      } catch (err) {
        message.warning(`跳转失败：${err instanceof Error ? err.message : '未知错误'}`);
      }
    },
    [currentSearchParams, props.currentSourceClass, fetchSourceCodeForProject]
  );

  const handleGoToDefinition = useCallback(async () => {
    const target = gotoTargetRef.current;
    if (!target) {
      message.warning('请右键点击类名或方法名');
      return;
    }

    if (target.kind === 'go-symbol') {
      await handleGoToGoDefinition(target.byteOffset);
      return;
    }

    if (target.kind === 'same-file-method') {
      const line = findMethodLineInCode(currentSourceCode, target.methodName);
      if (line > 0) {
        applyCodeHighlight(line, target.methodName);
      } else {
        message.warning(`未找到方法：${target.methodName}`);
      }
      return;
    }

    const projectId = currentSearchParams.get('projectId');
    if (!projectId) {
      message.warning('缺少项目 ID，无法跳转定义');
      return;
    }

    const methodName = target.kind === 'class-method' ? target.methodName : undefined;
    applyCodeHighlight(0, methodName);
    const callSiteLine = await fetchSourceCodeForProject(projectId, target.className, {
      methodName,
    });
    if (callSiteLine > 0) {
      applyCodeHighlight(callSiteLine, methodName);
    }
  }, [currentSearchParams, currentSourceCode, fetchSourceCodeForProject, handleGoToGoDefinition]);

  const navigateCallChainHop = (
    projectId: string,
    callGraph: { relationship: string; [key: string]: unknown },
    hopIndex: number
  ) => {
    const nodeOrder = callGraph.relationship.split('->');
    const node = callGraph[nodeOrder[hopIndex]] as {
      properties?: Record<string, unknown>;
      name?: string;
    } | undefined;
    if (!node) {
      return;
    }
    const currentHop = extractCallGraphNodeInfo(node);
    const filePath = currentHop.className;
    if (!filePath) {
      return;
    }
    // 同名重载消歧：本跳方法定义行定位优先用 logicalId 的参数描述符
    const currentParamTypes = paramTypesOfNodeLogicalId(currentHop.logicalId);

    const nextNode = nodeOrder[hopIndex + 1]
      ? (callGraph[nodeOrder[hopIndex + 1]] as {
          properties?: Record<string, unknown>;
          name?: string;
        } | undefined)
      : null;
    const nextHop = extractCallGraphNodeInfo(nextNode);
    const nextLogicalId =
      typeof nextNode?.properties?.logicalId === 'string'
        ? nextNode.properties.logicalId
        : undefined;
    // 下一跳节点上的调用点行号（CALLS 边 line，"上一跳在何处调用它"），优先于一切猜测兜底
    const nextCallSiteLine = readPositiveInt(nextNode?.properties?.callSiteLine);

    // SINK 跳特判：共享逻辑 sink（如 Logger.error）无自有源码文件——
    // 打开调用方（上一跳）文件并高亮真实调用行，而不是展示取不到源码的库类名
    if (!nextNode && hopIndex > 0) {
      const callSiteLine = readPositiveInt(node.properties?.callSiteLine);
      const prevNode = callGraph[nodeOrder[hopIndex - 1]] as {
        properties?: Record<string, unknown>;
        name?: string;
      } | undefined;
      const prevHop = extractCallGraphNodeInfo(prevNode);
      if (callSiteLine > 0 && prevHop.className) {
        // sink 节点的 logicalId 交给后端在调用方源码里做 AST 调用点定位：
        // 反编译内容上行号错位，文本锚定是唯一可信的精确定位方式
        const sinkLogicalId =
          typeof node.properties?.logicalId === 'string'
            ? node.properties.logicalId
            : undefined;
        // 反编译或未加载完成：图行号不可信，先退化为方法名 pending 高亮
        const sinkGraphUsable = graphLineUsableFor(prevHop.className);
        const prevParamTypes = paramTypesOfNodeLogicalId(prevHop.logicalId);
        applyCodeHighlight(
          sinkGraphUsable ? callSiteLine : 0,
          prevHop.methodName || undefined,
          undefined,
          { callChainHop: hopIndex, primaryParamTypes: prevParamTypes }
        );
        openCodePanel();
        void fetchSourceCode(projectId, prevHop.className, {
          methodName: prevHop.methodName || undefined,
          calleeLogicalId: sinkLogicalId,
          primaryLine: prevHop.line > 0 ? prevHop.line : undefined,
          entryName: csharpNodeEntryName(prevHop),
        }).then((fetchedCallSiteLine) => {
          if (isDecompiledSource(prevHop.className)) {
            // 反编译：有 AST 调用点行则以它为主高亮；否则退化为方法名 pending（文本定位）
            recordTextAnchor(prevHop.className, prevHop.methodName, fetchedCallSiteLine);
            applyCodeHighlight(
              fetchedCallSiteLine > 0 ? fetchedCallSiteLine : 0,
              prevHop.methodName || undefined,
              undefined,
              { callChainHop: hopIndex, primaryParamTypes: prevParamTypes }
            );
          } else {
            applyCodeHighlight(
              callSiteLine,
              prevHop.methodName || undefined,
              undefined,
              { callChainHop: hopIndex, primaryParamTypes: prevParamTypes }
            );
          }
        });
        return;
      }
    }

    let secondaryMethod: string | undefined;
    if (nextHop.methodName && !nextLogicalId) {
      secondaryMethod = nextHop.methodName;
    }

    // 主锚点：已加载且非反编译时用节点行号；反编译或未加载时行号不可信，
    // 退化为方法名 pending（文本定位），拉取完成后按结果升级
    const hopGraphUsable = graphLineUsableFor(filePath);
    applyCodeHighlight(
      hopGraphUsable ? currentHop.line : 0,
      currentHop.methodName || undefined,
      nextHop.methodName && hopGraphUsable
        ? {
            line: nextCallSiteLine > 0 ? nextCallSiteLine : 0,
            methodName: secondaryMethod,
            afterLine: currentHop.line > 0 ? currentHop.line : 0,
          }
        : undefined,
      { callChainHop: hopIndex, primaryParamTypes: currentParamTypes }
    );

    openCodePanel();

    void fetchSourceCode(projectId, filePath, {
      methodName: currentHop.methodName || undefined,
      // 始终带上 callee logicalId：反编译场景它是唯一精确锚定手段（后端 AST 调用点定位）
      calleeLogicalId: nextLogicalId,
      primaryLine: currentHop.line > 0 ? currentHop.line : undefined,
      entryName: csharpNodeEntryName(currentHop),
    }).then((fetchedCallSiteLine) => {
      if (isDecompiledSource(filePath)) {
        // 反编译内容：调用表达式行（文本锚定）优先为主高亮；
        // 拿不到时同样不能用字节码行号，退化为方法名 pending（文本定位）
        recordTextAnchor(filePath, currentHop.methodName, fetchedCallSiteLine);
        applyCodeHighlight(
          fetchedCallSiteLine > 0 ? fetchedCallSiteLine : 0,
          currentHop.methodName || undefined,
          undefined,
          { callChainHop: hopIndex, primaryParamTypes: currentParamTypes }
        );
        return;
      }
      const resolvedCallSiteLine =
        nextCallSiteLine > 0 ? nextCallSiteLine : fetchedCallSiteLine;
      if (resolvedCallSiteLine > 0) {
        applyCodeHighlight(
          currentHop.line,
          currentHop.methodName || undefined,
          { line: resolvedCallSiteLine },
          { callChainHop: hopIndex, primaryParamTypes: currentParamTypes }
        );
      } else if (nextHop.methodName) {
        applyCodeHighlight(
          currentHop.line,
          currentHop.methodName || undefined,
          {
            methodName: nextHop.methodName,
            afterLine: currentHop.line > 0 ? currentHop.line : 0,
          },
          { callChainHop: hopIndex, primaryParamTypes: currentParamTypes }
        );
      } else if (currentHop.line > 0) {
        // 原始源码但拿不到调用点行：恢复节点自身行号作为主高亮
        applyCodeHighlight(
          currentHop.line,
          currentHop.methodName || undefined,
          undefined,
          { callChainHop: hopIndex, primaryParamTypes: currentParamTypes }
        );
      }
    });
  };

  const renderCallChain = (
    callGraph: { relationship: string; [key: string]: unknown },
    options?: { compact?: boolean; pathLabel?: string }
  ) => {
    const nodeOrder = callGraph.relationship.split('->');
    const compact = options?.compact === true;
    // S2：本路径的链级处置（节点 logicalId 序列一致才匹配，不强猜）
    const chainMatch = matchChainDisposition(
      nodeOrder.map((key) => {
        const node = callGraph[key] as { properties?: { logicalId?: unknown } } | undefined;
        return node?.properties?.logicalId ?? '';
      }),
      selectedChainDispositions,
    );
    return (
      <div>
        {options?.pathLabel && (
          <Text
            type="secondary"
            style={{
              display: 'block',
              marginBottom: 8,
              fontSize: 11,
              fontFamily: 'monospace',
              wordBreak: 'break-word',
            }}
          >
            {options.pathLabel}
          </Text>
        )}
        {chainMatch?.verdict && CHAIN_VERDICT_META[chainMatch.verdict as keyof typeof CHAIN_VERDICT_META] && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 8, flexWrap: 'wrap' }}>
            <Tag
              color={CHAIN_VERDICT_META[chainMatch.verdict as keyof typeof CHAIN_VERDICT_META].color}
              style={{ margin: 0 }}
            >
              链级处置：{CHAIN_VERDICT_META[chainMatch.verdict as keyof typeof CHAIN_VERDICT_META].label}
            </Tag>
            {chainMatch.verdict === 'REFUTED' && (
              <>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {REFUTE_REASON_LABELS[chainMatch.refuteReason ?? ''] ?? '已否决'}
                </Text>
                {(chainMatch.evidenceRefs ?? []).map((ref, i) => {
                  const text = chainEvidenceText(ref);
                  if (!text) return null;
                  return (
                    <Text
                      key={`${chainMatch.chainId}-ev-${i}`}
                      code
                      style={{ fontSize: 11, cursor: 'pointer' }}
                      onClick={() => {
                        navigator.clipboard.writeText(text).then(() => message.success('已复制证据位置')).catch(() => message.error('复制失败'));
                      }}
                    >
                      {text}
                    </Text>
                  );
                })}
              </>
            )}
            {chainMatch.verdict === 'INCONCLUSIVE' && chainMatch.note && (
              <Text type="secondary" style={{ fontSize: 11 }}>{chainMatch.note}</Text>
            )}
          </div>
        )}
        {nodeOrder.map((nodeKey: string, index: number) => {
          const isEndpoint = index === 0 || index === nodeOrder.length - 1;
          // 链序为 入口→sink；单节点链即 sink 本身（深度 0 路径），先判尾再判首
          const tagLabel =
            index === nodeOrder.length - 1 ? '污点源' : index === 0 ? '来源' : '跟踪';
          const node = callGraph[nodeKey] as {
            properties?: Record<string, unknown>;
            name?: string;
          } | undefined;

          if (!node) {
            return null;
          }

          const properties = node.properties || {};
          // 统一链节点契约：非 JVM 引擎节点带 language+file，展示与跳转用完整文件路径
          const nodeLanguage =
            typeof properties.language === 'string' ? properties.language.toLowerCase() : '';
          const nodeFile =
            typeof properties.file === 'string' && properties.file ? properties.file : '';
          const rawClassName =
            typeof properties.className === 'string' ? properties.className : '';
          const className =
            (nodeLanguage && nodeLanguage !== 'java' && nodeLanguage !== 'jvm' && nodeFile)
            || rawClassName
            || nodeFile
            || '';
          const methodName =
            (typeof properties.name === 'string' ? properties.name : '') || node.name || '';
          // 展示对齐 Java「类.方法」规则：文件作用域节点（JS/Go 顶层、PHP file-scope）
          // 的身份就是文件本身——显示文件叶名，不拼 Unknown.file-scope 字面量
          const methodIsFileScope = isFileScopeMethod(methodName);
          const classLeaf = className ? (className.split('/').pop() || className) : '';
          const displayText = !className
            ? (methodName && !methodIsFileScope ? methodName : '未知节点')
            : (methodIsFileScope || !methodName)
              ? classLeaf
              : `${className}.${methodName}`;
          const filePath = className || '';

          const handleNodeClick = () => {
            navigator.clipboard.writeText(displayText).then(() => {
              message.success('已复制');
            }).catch(() => {
              message.error('复制失败，请手动复制');
            });
            const projectId = searchParams.get('projectId');
            if (filePath && projectId) {
              navigateCallChainHop(projectId, callGraph, index);
            }
          };

          const isActivePrimaryHop = !compact && activeCallChainHop === index;
          const isActiveSecondaryHop =
            !compact && activeCallChainHop !== null && index === activeCallChainHop + 1;
          const nodeStyle = s.callChainNodeStyle({
            isActivePrimary: isActivePrimaryHop,
            isActiveSecondary: isActiveSecondaryHop,
            isEndpoint,
            endpointIndex: index,
          });
          const badgeStyle = s.callChainBadge({ isEndpoint, index });

          return (
            <div key={`${nodeKey}-${index}`}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  padding: compact ? '7px 9px' : '10px 12px',
                  borderRadius: 8,
                  cursor: filePath ? 'pointer' : 'default',
                  ...nodeStyle,
                  transition: 'background 0.15s',
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  handleNodeClick();
                }}
                onMouseEnter={(e) => {
                  if (filePath && !isActivePrimaryHop && !isActiveSecondaryHop) {
                    e.currentTarget.style.background = tokens.color.interactive.hoverBg;
                  }
                }}
                onMouseLeave={(e) => {
                  const reset = s.callChainNodeStyle({
                    isActivePrimary: isActivePrimaryHop,
                    isActiveSecondary: isActiveSecondaryHop,
                    isEndpoint,
                    endpointIndex: index,
                  });
                  e.currentTarget.style.background = reset.background as string;
                  e.currentTarget.style.border = reset.border as string;
                  e.currentTarget.style.boxShadow = reset.boxShadow as string;
                }}
              >
                <div
                  style={{
                    width: compact ? 20 : 22,
                    height: compact ? 20 : 22,
                    borderRadius: '50%',
                    ...badgeStyle,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    marginRight: 10,
                    flexShrink: 0,
                    fontSize: 11,
                    fontWeight: 600,
                  }}
                >
                  {index + 1}
                </div>
                <Text
                  ellipsis={{ tooltip: displayText }}
                  style={{
                    flex: 1,
                    minWidth: 0,
                    fontSize: compact ? 11 : 12,
                    color: isEndpoint
                      ? (index === 0 ? tokens.color.risk.high.fg : tokens.color.risk.medium.fg)
                      : tokens.color.text.secondary,
                    fontFamily: 'monospace',
                  }}
                >
                  {displayText}
                </Text>
                <Tag
                  style={{
                    borderRadius: 4,
                    fontSize: 11,
                    marginLeft: 8,
                    flexShrink: 0,
                    ...s.riskTag(isEndpoint ? (index === 0 ? 'high' : 'medium') : 'low'),
                  }}
                >
                  {tagLabel}
                </Tag>
              </div>
              {index < nodeOrder.length - 1 && <div style={s.connectorLine} />}
            </div>
          );
        })}
      </div>
    );
  };

  const handleDefectItemClick = (defect: DefectAuditRecord) => {
    const pageScrollTop = window.scrollY;
    setSelectedCallGraphPathKey(null);
    setSelectedVulnerability(defect);
    openCodePanel();
    window.requestAnimationFrame(() => {
      window.requestAnimationFrame(() => {
        window.scrollTo({ top: pageScrollTop, behavior: 'auto' });
      });
    });

    const projectId = searchParams.get('projectId');
    const className = defect.className || defect.file;
    if (!projectId || !className) {
      return;
    }

    if (defect.callGraph) {
      try {
        const callGraph = selectLongestCallGraph(JSON.parse(defect.callGraph) as CallGraphRecord);
        if (callGraph.relationship) {
          navigateCallChainHop(projectId, callGraph as { relationship: string; [key: string]: unknown }, 0);
          return;
        }
      } catch (error) {
        console.error('解析 callGraph 失败:', error);
      }
    } else if (defect.id != null) {
      // 分页行不携带 callGraph（大字段按需加载）：点击时单条拉取后再走链路导航，
      // 保证 calleeLogicalId 调用点锚定可用；父级的选中回填 effect 会另行补全记录。
      // includeSiblingChains：列表按 finding 去重后，代表行聚合兄弟链为多路径子行
      void (async () => {
        try {
          const token = localStorage.getItem('token');
          const res = await fetch(`/api/defects/${defect.id}/callGraph?includeSiblingChains=1`,
            token ? { headers: { Authorization: `Bearer ${token}` } } : undefined);
          if (res.ok) {
            const body = await res.json() as { callGraph?: string | null };
            const raw = typeof body.callGraph === 'string' && body.callGraph
              ? JSON.parse(body.callGraph) as CallGraphRecord
              : null;
            const longest = raw ? selectLongestCallGraph(raw) : null;
            if (longest?.relationship) {
              navigateCallChainHop(
                projectId,
                longest as unknown as { relationship: string; [key: string]: unknown },
                0
              );
              return;
            }
          }
        } catch {
          // 拉取失败走行号/方法名兜底
        }
        highlightDefectWithoutChain(defect, projectId, className);
      })();
      return;
    }

    highlightDefectWithoutChain(defect, projectId, className);
  };

  const highlightDefectWithoutChain = (
    defect: DefectAuditRecord,
    projectId: string,
    className: string
  ) => {
    const lineNumber = resolveDefectLineNumber(defect);
    // 反编译内容上漏洞行号是字节码行号，与展示文本错位；
    // 未加载完成前未知真伪——统一先退化为方法名文本锚定，拉取后再升级
    const graphUsable = graphLineUsableFor(className);
    applyCodeHighlight(graphUsable ? lineNumber : 0, defect.methodName || undefined);
    // C# 等源码项目：className 是类名片段（归档检索落空），用漏洞记录的真实文件路径直读
    const csharpEntryName =
      typeof defect.file === 'string' && /\.cs$/i.test(defect.file.trim())
        ? defect.file.trim()
        : undefined;
    void fetchSourceCode(projectId, className, {
      methodName: defect.methodName || undefined,
      entryName: csharpEntryName,
    }).then(() => {
      if (!graphUsable && !isDecompiledSource(className) && lineNumber > 0) {
        // 拉取结果为原始源码：升级为漏洞精确行号
        applyCodeHighlight(lineNumber, defect.methodName || undefined);
      }
    });
  };

  const {
    searchParams,
    setActiveTab,
    defectTypeCollapseKeys,
    setDefectTypeCollapseKeys,
    codeCollapseKeys,
    setCodeCollapseKeys,
    defectTypes,
    defects,
    allDefects,
    filters,
    setFilters,
    isFilterVisible,
    setIsFilterVisible,
    activeFilterCount,
    aiAuditEnabled,
    setSelectedVulnerability,
    setRightTabKey,
    fetchSourceCode,
    selectedVulnerability,
    columns,
    filteredDefects,
    loading,
    defectsLoadProgress,
    rightTabKey,
    totalDefects,
    setDefects,
  } = props;
  // G9：复核项定向批量重审（后台任务模式；桶筛选在服务端收窄候选）。
  // 入口从发现看板挪到这里：看板在 LLM 开启后只显示已鉴别条目，「需人工复核」行不再可见，
  // 而工作区保留全量——重审与人工判定都在这里进行
  const [reviewReauditing, setReviewReauditing] = useState(false);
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
  // S2/TODO-070 PR-3：选中漏洞的链级处置（拉取失败/无链不渲染——与现状一致）
  const [selectedChainDispositions, setSelectedChainDispositions] = useState<ChainDispositionView[] | null>(null);
  // AI 评审结果默认折叠（长 Markdown 不撑爆详情面板），展开状态不随切换漏洞重置
  const [aiResultCollapseKeys, setAiResultCollapseKeys] = useState<string[]>([]);
  // TODO-095 黑板链视角独立页导航
  const navigateToBlackboard = useNavigate();
  useEffect(() => {
    setSelectedChainDispositions(null);
    const defectId = selectedVulnerability?.id;
    if (!defectId) return;
    let cancelled = false;
    get<{ chains?: ChainDispositionView[] | null }>(`/api/ai-audit/defects/${defectId}/chains`)
      .then((data) => {
        if (!cancelled && data?.chains?.length) setSelectedChainDispositions(data.chains);
      })
      .catch(() => {
        // 链级处置不可用时不渲染（存量/开关关闭等价现状）
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVulnerability?.id]);

  const projectId = searchParams.get('projectId');
  const preferenceScope = projectId ? `defect-audit:${projectId}` : null;
  const advancedFilterPreferenceStorageKey = preferenceScope
    ? `${preferenceScope}:advanced-filters`
    : null;
  const quickFilterPreferenceStorageKey = preferenceScope
    ? `${preferenceScope}:quick-filters`
    : null;

  const [visibleAdvancedFilterKeys, setVisibleAdvancedFilterKeys] = useState<DefectAdvancedFilterKey[]>(
    DEFAULT_DEFECT_ADVANCED_FILTER_KEYS
  );
  const [visibleQuickFilterKeys, setVisibleQuickFilterKeys] = useState<DefectQuickFilterKey[]>(
    DEFAULT_DEFECT_QUICK_FILTER_KEYS
  );

  useEffect(() => {
    setVisibleAdvancedFilterKeys(
      loadPreferenceKeys(
        advancedFilterPreferenceStorageKey,
        DEFECT_ADVANCED_FILTER_OPTIONS.map((item) => item.key),
        DEFAULT_DEFECT_ADVANCED_FILTER_KEYS
      )
    );
    setVisibleQuickFilterKeys(
      loadPreferenceKeys(
        quickFilterPreferenceStorageKey,
        DEFECT_QUICK_FILTER_OPTIONS.map((item) => item.key),
        DEFAULT_DEFECT_QUICK_FILTER_KEYS
      )
    );
  }, [advancedFilterPreferenceStorageKey, quickFilterPreferenceStorageKey]);

  const updateVisibleAdvancedFilterKeys = useCallback(
    (nextKeys: DefectAdvancedFilterKey[]) => {
      if (nextKeys.length === 0) {
        message.warning('至少保留一个筛选项');
        return;
      }
      setVisibleAdvancedFilterKeys(nextKeys);
      savePreferenceKeys(
        advancedFilterPreferenceStorageKey,
        nextKeys,
        DEFECT_ADVANCED_FILTER_OPTIONS.map((item) => item.key)
      );
    },
    [advancedFilterPreferenceStorageKey]
  );

  const updateVisibleQuickFilterKeys = useCallback(
    (nextKeys: DefectQuickFilterKey[]) => {
      setVisibleQuickFilterKeys(nextKeys);
      savePreferenceKeys(
        quickFilterPreferenceStorageKey,
        nextKeys,
        DEFECT_QUICK_FILTER_OPTIONS.map((item) => item.key)
      );
    },
    [quickFilterPreferenceStorageKey]
  );

  const showAdvancedFilter = useCallback(
    (key: DefectAdvancedFilterKey) => visibleAdvancedFilterKeys.includes(key),
    [visibleAdvancedFilterKeys]
  );

  const filterSettingsContent = (
    <div style={{ width: 260 }}>
      <Text strong style={{ display: 'block', marginBottom: 8, fontSize: 13 }}>
        高级筛选项
      </Text>
      <Text type="secondary" style={{ display: 'block', marginBottom: 8, fontSize: 12 }}>
        勾选「高级筛选」面板中显示的条件
      </Text>
      <Checkbox.Group
        value={visibleAdvancedFilterKeys}
        onChange={(values) => {
          const nextKeys = values.filter(
            (value): value is DefectAdvancedFilterKey =>
              typeof value === 'string'
              && DEFECT_ADVANCED_FILTER_OPTIONS.some((option) => option.key === value)
          );
          updateVisibleAdvancedFilterKeys(nextKeys);
        }}
        style={{ width: '100%', marginBottom: 16 }}
      >
        <Space direction="vertical" size={6}>
          {DEFECT_ADVANCED_FILTER_OPTIONS.map((option) => (
            <Checkbox key={option.key} value={option.key}>
              {option.label}
            </Checkbox>
          ))}
        </Space>
      </Checkbox.Group>

      <Text strong style={{ display: 'block', marginBottom: 8, fontSize: 13 }}>
        快捷筛选
      </Text>
      <Text type="secondary" style={{ display: 'block', marginBottom: 8, fontSize: 12 }}>
        勾选工具栏快捷筛选按钮（可全部关闭）
      </Text>
      <Checkbox.Group
        value={visibleQuickFilterKeys}
        onChange={(values) => {
          const nextKeys = values.filter(
            (value): value is DefectQuickFilterKey =>
              typeof value === 'string'
              && DEFECT_QUICK_FILTER_OPTIONS.some((option) => option.key === value)
          );
          updateVisibleQuickFilterKeys(nextKeys);
        }}
        style={{ width: '100%' }}
      >
        <Space direction="vertical" size={6}>
          {DEFECT_QUICK_FILTER_OPTIONS.map((option) => (
            <Checkbox key={option.key} value={option.key}>
              {option.label}
            </Checkbox>
          ))}
        </Space>
      </Checkbox.Group>

      <div
        style={{
          display: 'flex',
          justifyContent: 'flex-end',
          marginTop: 12,
          paddingTop: 10,
          borderTop: `1px solid ${tokens.color.border.divider}`,
        }}
      >
        <Button
          type="link"
          size="small"
          onClick={() => {
            updateVisibleAdvancedFilterKeys(DEFAULT_DEFECT_ADVANCED_FILTER_KEYS);
            updateVisibleQuickFilterKeys(DEFAULT_DEFECT_QUICK_FILTER_KEYS);
          }}
        >
          恢复默认
        </Button>
      </div>
    </div>
  );

  const ruleTypeOptions = useMemo(() => {
    const uniqueTypes = Array.from(
      new Set(
        allDefects
          .map((item) => item.ruleType || item.type)
          .filter((item): item is string => Boolean(item))
      )
    );
    return uniqueTypes.map((type) => ({
      label: getVulnerabilityTypeLabel(type),
      value: type,
    }));
  }, [allDefects]);

  // 快捷芯片的实时命中数：点按前先看到每个范围还剩多少待处理。
  // 内存整改 P2-D3：单遍累计——原实现每个预设各跑一次全量 filterDefects（O(7n)），
  // 万级数据下每次 defects 数组身份变化（补页/回写）都重算 7 遍；改为每条记录
  // 一次性评估全部预设维度（判定逻辑与 filterDefects/classifyAiConclusion 同源）
  const scopeCounts = useMemo(() => {
    const counts = {} as Record<DefectQuickFilterKey, number>;
    const enabled = QUICK_FILTER_PRESETS.filter((preset) => visibleQuickFilterKeys.includes(preset.key));
    if (enabled.length === 0) return counts;
    for (const preset of enabled) counts[preset.key] = 0;
    for (const item of allDefects) {
      const severity = (item.severity || '').toUpperCase();
      const status = item.status || 'open';
      const conclusion = classifyAiConclusion(item);
      const hitClass = classifyHit(item.hit, item.proofStatus);
      const pathTotal = item.pathTotal ?? null;
      const pathCompleted = item.pathCompleted ?? null;
      for (const preset of enabled) {
        let match = true;
        if (preset.filters.severities?.length) match = match && preset.filters.severities.includes(severity);
        if (match && preset.filters.statuses?.length) match = match && preset.filters.statuses.includes(status);
        if (match && preset.filters.aiConclusions?.length) match = match && preset.filters.aiConclusions.includes(conclusion);
        if (match && preset.filters.hits?.length) match = match && preset.filters.hits.includes(hitClass);
        if (match && preset.filters.suggestionMismatch) {
          match = match && Boolean(item.aiSuggestedStatus && item.aiSuggestedStatus !== status);
        }
        // 与 filterDefects 同口径：无路径统计（存量/无证据）不匹配多路径/部分路径
        if (match && preset.filters.pathMulti) match = match && (pathTotal ?? 0) > 1;
        if (match && preset.filters.pathPartial) {
          match = match && (pathCompleted ?? 0) > 0 && (pathCompleted ?? 0) < (pathTotal ?? 0);
        }
        if (match) counts[preset.key] += 1;
      }
    }
    return counts;
  }, [allDefects, visibleQuickFilterKeys]);

  // 状态条上的活动条件令牌：每个条件可单独移除
  const activeFilterTokens = useMemo(() => {
    const tokens: Array<{ key: string; label: string; clear: () => void }> = [];
    const keyword = filters.keyword.trim();
    if (keyword) {
      tokens.push({
        key: 'keyword',
        label: `关键词「${keyword}」`,
        clear: () => setFilters((prev) => ({ ...prev, keyword: '' })),
      });
    }
    filters.ruleTypes.forEach((value) => {
      tokens.push({
        key: `ruleType:${value}`,
        label: getVulnerabilityTypeLabel(value) || value,
        clear: () => setFilters((prev) => ({
          ...prev,
          ruleTypes: prev.ruleTypes.filter((item) => item !== value),
        })),
      });
    });
    filters.severities.forEach((value) => {
      tokens.push({
        key: `severity:${value}`,
        label: SEVERITY_FILTER_OPTIONS.find((item) => item.value === value)?.label ?? value,
        clear: () => setFilters((prev) => ({
          ...prev,
          severities: prev.severities.filter((item) => item !== value),
        })),
      });
    });
    filters.statuses.forEach((value) => {
      tokens.push({
        key: `status:${value}`,
        label: VULNERABILITY_STATUS_OPTIONS.find((item) => item.key === value)?.label ?? value,
        clear: () => setFilters((prev) => ({
          ...prev,
          statuses: prev.statuses.filter((item) => item !== value),
        })),
      });
    });
    filters.aiConclusions.forEach((value) => {
      tokens.push({
        key: `aiConclusion:${value}`,
        label: AI_CONCLUSION_FILTER_OPTIONS.find((item) => item.value === value)?.label ?? value,
        clear: () => setFilters((prev) => ({
          ...prev,
          aiConclusions: prev.aiConclusions.filter((item) => item !== value),
        })),
      });
    });
    filters.hits.forEach((value) => {
      tokens.push({
        key: `hit:${value}`,
        label: HIT_FILTER_OPTIONS.find((item) => item.value === value)?.label ?? value,
        clear: () => setFilters((prev) => ({
          ...prev,
          hits: prev.hits.filter((item) => item !== value),
        })),
      });
    });
    filters.discoverySources.forEach((value) => {
      tokens.push({
        key: `discoverySource:${value}`,
        label: DISCOVERY_SOURCE_FILTER_OPTIONS.find((item) => item.value === value)?.label ?? value,
        clear: () => setFilters((prev) => ({
          ...prev,
          discoverySources: prev.discoverySources.filter((item) => item !== value),
        })),
      });
    });
    if (filters.suggestionMismatch) {
      tokens.push({
        key: 'suggestionMismatch',
        label: '建议状态不一致',
        clear: () => setFilters((prev) => ({ ...prev, suggestionMismatch: false })),
      });
    }
    if (filters.pathMulti) {
      tokens.push({
        key: 'pathMulti',
        label: '多路径漏洞',
        clear: () => setFilters((prev) => ({ ...prev, pathMulti: false })),
      });
    }
    if (filters.pathPartial) {
      tokens.push({
        key: 'pathPartial',
        label: '部分路径走通',
        clear: () => setFilters((prev) => ({ ...prev, pathPartial: false })),
      });
    }
    return tokens;
  }, [filters, setFilters]);

  const resetFilters = useCallback(() => {
    setFilters(EMPTY_DEFECT_FILTERS);
  }, [setFilters]);

  const applyQuickFilter = useCallback(
    (partial: Partial<DefectFilterState>) => {
      setFilters({
        ...EMPTY_DEFECT_FILTERS,
        ...partial,
      });
      setActiveTab('all');
      setDefectTypeCollapseKeys(['all']);
    },
    [setActiveTab, setDefectTypeCollapseKeys, setFilters]
  );

  const defectsById = useMemo(() => {
    const map = new Map<number, (typeof defects)[number]>();
    defects.forEach((defect) => {
      map.set(defect.id, defect);
    });
    return map;
  }, [defects]);

  /** callGraph 侧栏解析缓存（P2-D3）：defectId → { 原始字符串引用, 解析产物 }，引用不变复用 */
  const callGraphParseCacheRef = useRef(new Map<number, { source: string; paths: DefectSidebarPath[] | null }>());

  const sidebarPathsByDefectId = useMemo(() => {
    const result = new Map<number, DefectSidebarPath[]>();
    defects.forEach((defect) => {
      if (!defect.callGraph) return;
      // 内存整改 P2-D3：按 defectId 缓存解析结果（callGraph 字符串引用未变即复用）——
      // defects 数组身份每次补页/回写都会变化，逐条 30KB+ JSON.parse 是 O(n) 重算热点
      const cached = callGraphParseCacheRef.current.get(defect.id);
      if (cached && cached.source === defect.callGraph) {
        if (cached.paths) result.set(defect.id, cached.paths);
        return;
      }
      try {
        const rawCallGraph = JSON.parse(defect.callGraph) as CallGraphRecord;
        if (!rawCallGraph.mapperCallerGraph?.chains?.length) {
          callGraphParseCacheRef.current.set(defect.id, { source: defect.callGraph, paths: null });
          return;
        }
        const candidates = [
          rawCallGraph,
          ...rawCallGraph.mapperCallerGraph.chains,
        ].filter((candidate) => Boolean(candidate?.relationship));
        const unique = new Map<string, CallGraphRecord>();
        candidates.forEach((candidate) => {
          const key = callGraphPathKey(candidate);
          if (key && !unique.has(key)) unique.set(key, candidate);
        });
        const paths = Array.from(unique.values());
        const longest = selectLongestCallGraph(rawCallGraph);
        const longestKey = callGraphPathKey(longest);
        const sidebarPaths = paths.map((path) => {
          const nodes = callGraphPathNodes(path);
          const firstNode = nodes[0] || '';
          const lastNode = nodes[nodes.length - 1] || '';
          return {
            key: callGraphPathKey(path),
            label: `${callGraphNodeCompactDisplayName(path, firstNode)} -> ${callGraphNodeCompactDisplayName(path, lastNode)}`,
            subtitle: `${nodes.length} 个节点${callGraphPathKey(path) === longestKey ? ' · 最长调用链' : ''}`,
          };
        }).sort((left, right) => {
          if (left.key === longestKey) return -1;
          if (right.key === longestKey) return 1;
          return left.key.localeCompare(right.key);
        });
        callGraphParseCacheRef.current.set(defect.id, { source: defect.callGraph, paths: sidebarPaths });
        result.set(defect.id, sidebarPaths);
      } catch {
        // 单条漏洞的调用图异常不影响侧栏其它内容。
      }
    });
    return result;
  }, [defects]);

  const sidebarItemsByType = useMemo(() => {
    const allItems: DefectSidebarItem[] = [];
    const itemsByDefectType = new Map<string, DefectSidebarItem[]>();

    defects.forEach((defect) => {
      const item = toSidebarItem(defect);
      allItems.push(item);
      const rawType = String(defect.ruleType || defect.type || 'unknown');
      const bucket = itemsByDefectType.get(rawType);
      if (bucket) {
        bucket.push(item);
      } else {
        itemsByDefectType.set(rawType, [item]);
      }
    });

    return { allItems, itemsByDefectType };
  }, [defects]);

  const getSidebarItemsForType = useCallback(
    (typeValue: string): DefectSidebarItem[] => {
      if (typeValue === 'all') {
        return sidebarItemsByType.allItems;
      }
      const items: DefectSidebarItem[] = [];
      sidebarItemsByType.itemsByDefectType.forEach((typeItems, rawType) => {
        if (matchesVulnerabilityTypeGroup(rawType, typeValue)) {
          items.push(...typeItems);
        }
      });
      return items;
    },
    [sidebarItemsByType]
  );

  const severityCounts = useMemo(() => {
    let high = 0;
    let medium = 0;
    let low = 0;
    defects.forEach((d) => {
      const severity = String(d.severity || '').toUpperCase();
      if (severity === 'CRITICAL' || severity === 'HIGH') high += 1;
      else if (severity === 'MEDIUM') medium += 1;
      else low += 1;
    });
    return { high, medium, low, total: defects.length };
  }, [defects]);

  const canUpdateStatus = hasPermission('vulnerability:update_status');

  const statusDotColor = useCallback(
    (status: string | undefined) => vulnerabilityStatusDotColor(status, tokens),
    [tokens]
  );

  const handleCollapseChange = useCallback(
    (keys: string | string[]) => {
      const nextKeys = (Array.isArray(keys) ? keys : [keys]).filter(Boolean);
      setDefectTypeCollapseKeys(nextKeys.slice(-1));
    },
    [setDefectTypeCollapseKeys]
  );

  const handleSidebarPathSelect = (defectId: number, pathKey: string) => {
    const defect = defectsById.get(defectId);
    if (!defect?.callGraph) return;

    try {
      const rawCallGraph = JSON.parse(defect.callGraph) as CallGraphRecord;
      const selectedPath = resolveCallGraphForPath(rawCallGraph, pathKey);
      if (!selectedPath.relationship) return;

      setSelectedVulnerability(defect);
      setSelectedCallGraphPathKey(pathKey);
      const projectId = searchParams.get('projectId');
      if (projectId) {
        navigateCallChainHop(
          projectId,
          selectedPath as { relationship: string; [key: string]: unknown },
          0
        );
      }
    } catch (error) {
      console.error('解析调用路径失败:', error);
    }
  };

  const parseSelectedCallGraph = (): { relationship: string; [key: string]: unknown } | null => {
    if (!selectedVulnerability?.callGraph) {
      return null;
    }
    try {
      const callGraph = resolveCallGraphForPath(
        JSON.parse(selectedVulnerability.callGraph) as CallGraphRecord,
        selectedCallGraphPathKey
      );
      if (callGraph.relationship) {
        return callGraph as { relationship: string; [key: string]: unknown };
      }
    } catch {
      // ignore parse errors
    }
    return null;
  };

  const selectedCallGraph = parseSelectedCallGraph();
  const selectedCallGraphKey = selectedCallGraph
    ? callGraphPathKey(selectedCallGraph as CallGraphRecord)
    : null;
  const callChainHopCount = selectedCallGraph
    ? selectedCallGraph.relationship.split('->').length
    : 0;
  const currentCallChainHop =
    activeCallChainHop ??
    (selectedCallGraph && selectedVulnerability
      ? findCallGraphHopForDefect(selectedVulnerability, selectedCallGraph)
      : null);
  const canNavigatePrevHop =
    selectedCallGraph !== null
    && currentCallChainHop !== null
    && currentCallChainHop > 0;
  const canNavigateNextHop =
    selectedCallGraph !== null
    && currentCallChainHop !== null
    && currentCallChainHop + 1 < callChainHopCount;

  const handlePrevHop = () => {
    const projectId = searchParams.get('projectId');
    if (!projectId || !selectedCallGraph || currentCallChainHop === null) {
      return;
    }
    const prevHopIndex = currentCallChainHop - 1;
    if (prevHopIndex < 0) {
      message.info('已是调用栈第一跳');
      return;
    }
    navigateCallChainHop(projectId, selectedCallGraph, prevHopIndex);
  };

  const handleNextHop = () => {
    const projectId = searchParams.get('projectId');
    if (!projectId || !selectedCallGraph || currentCallChainHop === null) {
      return;
    }
    const nextHopIndex = currentCallChainHop + 1;
    if (nextHopIndex >= callChainHopCount) {
      message.info('已是调用栈最后一跳');
      return;
    }
    navigateCallChainHop(projectId, selectedCallGraph, nextHopIndex);
  };

  const updateVulnerabilityStatus = async (id: number, status: string) => {
    if (!hasPermission('vulnerability:update_status')) {
      message.warning('无权限修改漏洞状态');
      return;
    }
    try {
      const updated = await put<{ status?: string }>(`/api/vulnerabilities/${id}/status`, { status });
      const nextStatus = updated?.status ?? status;
      setDefects((prev) => prev.map((d) => (d.id === id ? { ...d, status: nextStatus } : d)));
      if (selectedVulnerability?.id === id) {
        setSelectedVulnerability((prev: typeof selectedVulnerability) =>
          prev ? { ...prev, status: nextStatus } : prev
        );
      }
      message.success(`已标记为「${vulnerabilityStatusLabel(nextStatus)}」`);
    } catch (error) {
      const msg = error instanceof Error ? error.message : '';
      message.error(`更新漏洞状态失败${msg ? `: ${msg}` : ''}`);
    }
  };

  useEffect(() => {
    if (!currentSourceCode || pendingHighlights.length === 0) return;

    const resolved: HighlightTarget[] = [];
    const stillPending: PendingHighlight[] = [];

    let resolvedPrimaryLine =
      highlightTargets.find((target) => target.role === 'primary')?.line ?? 0;

    pendingHighlights
      .filter((pending) => pending.role === 'primary')
      .forEach((pending) => {
        // 重载消歧：pending 携带 logicalId 参数类型时按参数个数/类型选定义行，
        // 否则保持旧口径（首个词边界命中）
        const line = findMethodDefinitionLine(currentSourceCode, {
          methodName: pending.methodName,
          paramTypes: pending.paramTypes ?? null,
        });
        if (line > 0) {
          resolved.push({ line, role: 'primary' });
          resolvedPrimaryLine = line;
        } else {
          stillPending.push(pending);
        }
      });

    pendingHighlights
      .filter((pending) => pending.role === 'secondary')
      .forEach((pending) => {
        const afterLine = pending.afterLine ?? resolvedPrimaryLine;
        const line = findMethodLineInCode(currentSourceCode, pending.methodName, afterLine);
        if (line > 0) {
          resolved.push({ line, role: 'secondary' });
        } else {
          stillPending.push(pending);
        }
      });

    if (resolved.length > 0) {
      setHighlightTargets((prev) => {
        const resolvedRoles = new Set(resolved.map((target) => target.role));
        const kept = prev.filter((target) => !resolvedRoles.has(target.role));
        return [...kept, ...resolved];
      });
    }
    if (stillPending.length !== pendingHighlights.length || resolved.length > 0) {
      setPendingHighlights(stillPending);
    }
    // highlightTargets 仅用于读取已解析的主行号，不参与触发二次解析
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentSourceCode, pendingHighlights]);

  const highlightTargetMap = useMemo(() => {
    const map = new Map<number, HighlightRole>();
    highlightTargets.forEach((target) => {
      if (target.line > 0) {
        map.set(target.line, target.role);
      }
    });
    return map;
  }, [highlightTargets]);

  const sourceCodeMetrics = useMemo(() => {
    if (!currentSourceCode) {
      return { lineCount: 0, charCount: 0 };
    }
    let lineCount = 1;
    for (let i = 0; i < currentSourceCode.length; i += 1) {
      if (currentSourceCode.charCodeAt(i) === 10) {
        lineCount += 1;
      }
    }
    return { lineCount, charCount: currentSourceCode.length };
  }, [currentSourceCode]);

  const shouldUseVirtualizedCodeViewer =
    sourceCodeMetrics.lineCount > LARGE_CODE_LINE_THRESHOLD ||
    sourceCodeMetrics.charCount > LARGE_CODE_CHAR_THRESHOLD;

  const isUltraLargeCode =
    sourceCodeMetrics.lineCount > ULTRA_CODE_LINE_THRESHOLD;

  const primaryHighlightLine =
    highlightTargets.find((target) => target.role === 'primary')?.line ?? 0;

  // 跳转定位（普通渲染模式）：等待高亮行渲染出来后把容器滚动到居中。
  // 旧实现只在依赖变化时试一次（固定 150ms），多类场景下永久错过：
  // 1) 源码异步拉取 / react-syntax-highlighter 大文件高亮渲染超过该窗口，目标行尚不存在；
  // 2) 同文件同行跳转（帧跳→sink 跳）行号不变，且 fetchSourceCode 缓存短路不更新
  //    sourceCode，effect 依赖完全不变、不再重跑；
  // 3) 非 sink 跳节点自身无行号时主高亮走 pending（方法名文本定位），可见高亮
  //    是 secondary（调用点行）——只认 primary 会永不定位。
  // 整改：以「跳转意图」（activeCallChainHop / highlightTargets 引用）为触发信号，
  // 有界重试直至目标行出现再定位（primary 优先、secondary 兜底）；文件切换先复位
  // scrollTop，杜绝上一文件的滚动残留。
  useEffect(() => {
    if (shouldUseVirtualizedCodeViewer) return;
    const container = codeContainerRef.current;
    if (container) {
      container.scrollTop = 0;
    }
    if (!highlightTargets.some((target) => target.line > 0)) return;
    let attempts = 0;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const locate = () => {
      if (cancelled) return;
      const c = codeContainerRef.current;
      const el = (c?.querySelector('[data-line-highlight="primary"]')
        ?? c?.querySelector('[data-line-highlight="secondary"]')) as HTMLElement | null;
      if (c && el) {
        const containerRect = c.getBoundingClientRect();
        const lineRect = el.getBoundingClientRect();
        const centeredTop =
          c.scrollTop
          + lineRect.top
          - containerRect.top
          - (c.clientHeight - lineRect.height) / 2;
        // auto：确定性瞬时定位（与虚拟渲染模式一致），避免 smooth 长距离滚动时长不可控
        c.scrollTo({ top: Math.max(0, centeredTop), behavior: 'auto' });
        return;
      }
      attempts += 1;
      if (attempts < 30) {
        timer = setTimeout(locate, 100);
      }
    };
    timer = setTimeout(locate, 150);
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [shouldUseVirtualizedCodeViewer, currentSourceCode, activeCallChainHop, highlightTargets]);

  const highCount = severityCounts.high;
  const mediumCount = severityCounts.medium;
  const lowCount = severityCounts.low;

  // card styles from theme
  const cardStyle = s.card;

  return (
    <>
    <Row className="defect-audit-workbench" gutter={[20, 20]}>
      {/* 左侧：缺陷审计视图 */}
      <Col xs={24} xl={8}>
        <Card
          style={cardStyle}
          styles={{ header: s.cardHeader, body: { padding: '16px 20px' } }}
          title={
            <SectionTitle tokens={tokens}>漏洞审计视图</SectionTitle>
          }
        >
          {/* 筛选条件：搜索 → 快捷范围芯片 → 高级抽屉 → 状态反馈条 */}
          <div className="defect-audit-filter-block">
            <Input
              allowClear
              size="small"
              placeholder="搜索名称/类型/文件/方法/编号"
              prefix={<SearchOutlined />}
              value={filters.keyword}
              onChange={(e) => setFilters((prev) => ({ ...prev, keyword: e.target.value }))}
            />

            {visibleQuickFilterKeys.length > 0 && (
              <div className="defect-filter-scope">
                <div className="defect-filter-scope-rail">
                  {QUICK_FILTER_PRESETS.filter((preset) =>
                    visibleQuickFilterKeys.includes(preset.key)
                  ).map((preset) => {
                    const active = filtersMatchPreset(filters, preset.filters);
                    const count = scopeCounts[preset.key] ?? 0;
                    const chipClass = [
                      'defect-scope-chip',
                      active ? 'is-active' : '',
                      preset.key === 'high-pending' ? 'is-risk' : '',
                      count === 0 && !active ? 'is-empty' : '',
                    ]
                      .filter(Boolean)
                      .join(' ');
                    return (
                      <button
                        key={preset.key}
                        type="button"
                        className={chipClass}
                        aria-pressed={active}
                        title={active ? '点击取消该范围' : '点击按此范围筛选'}
                        onClick={() => (active ? resetFilters() : applyQuickFilter(preset.filters))}
                      >
                        <span className="defect-scope-chip__label">{preset.label}</span>
                        <span className="defect-scope-chip__count">
                          {count > 9999 ? '9999+' : count}
                        </span>
                      </button>
                    );
                  })}
                </div>
                <Popover
                  trigger="click"
                  placement="bottomRight"
                  title="筛选配置"
                  content={filterSettingsContent}
                >
                  <Button
                    className="defect-filter-scope-gear"
                    size="small"
                    type="text"
                    icon={<SettingOutlined />}
                    aria-label="筛选配置"
                  />
                </Popover>
              </div>
            )}

            {aiAuditEnabled && projectId && (
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <Tooltip title="对本项目全部「需要人工复核」缺陷按复核分桶定向重审（含审计失败兜底 PATH_AUDIT_FAILED；服务端只筛复核行，不影响其他结论）">
                  <Button
                    size="small"
                    loading={reviewReauditing || reviewReaudit.running}
                    onClick={() => {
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
              </div>
            )}

            <div className="defect-filter-drawer">
              <button
                type="button"
                className="defect-filter-drawer__head"
                aria-expanded={isFilterVisible}
                onClick={() => setIsFilterVisible((prev) => !prev)}
              >
                <FilterOutlined className="defect-filter-drawer__icon" />
                <span className="defect-filter-drawer__title">高级筛选</span>
                {activeFilterCount > 0 && (
                  <span className="defect-filter-drawer__badge">{activeFilterCount}</span>
                )}
                <DownOutlined className="defect-filter-drawer__chevron" />
              </button>

              {isFilterVisible && (
                <div className="defect-filter-drawer__body">
                  {showAdvancedFilter('ruleTypes') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">漏洞类型</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部类型"
                        value={filters.ruleTypes}
                        options={ruleTypeOptions}
                        onChange={(value) => setFilters((prev) => ({ ...prev, ruleTypes: value }))}
                      />
                    </div>
                  )}
                  {showAdvancedFilter('severities') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">严重程度</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部程度"
                        value={filters.severities}
                        options={SEVERITY_FILTER_OPTIONS}
                        onChange={(value) => setFilters((prev) => ({ ...prev, severities: value }))}
                      />
                    </div>
                  )}
                  {showAdvancedFilter('statuses') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">处理状态</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部状态"
                        value={filters.statuses}
                        options={VULNERABILITY_STATUS_OPTIONS.map((item) => ({
                          label: item.label,
                          value: item.key,
                        }))}
                        onChange={(value) => setFilters((prev) => ({ ...prev, statuses: value }))}
                      />
                    </div>
                  )}
                  {showAdvancedFilter('aiConclusions') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">AI 结论</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部结论"
                        value={filters.aiConclusions}
                        options={AI_CONCLUSION_FILTER_OPTIONS}
                        onChange={(value) => setFilters((prev) => ({ ...prev, aiConclusions: value }))}
                      />
                    </div>
                  )}
                  {showAdvancedFilter('hits') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">分析判定</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部判定"
                        value={filters.hits}
                        options={HIT_FILTER_OPTIONS}
                        onChange={(value) => setFilters((prev) => ({ ...prev, hits: value }))}
                      />
                    </div>
                  )}
                  {showAdvancedFilter('suggestionMismatch') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">建议状态</span>
                      <Select
                        allowClear
                        size="small"
                        placeholder="不限"
                        value={filters.suggestionMismatch ? 'mismatch' : undefined}
                        options={[{ label: '与当前状态不一致', value: 'mismatch' }]}
                        onChange={(value) =>
                          setFilters((prev) => ({ ...prev, suggestionMismatch: value === 'mismatch' }))
                        }
                      />
                    </div>
                  )}
                  {showAdvancedFilter('discoverySources') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">发现来源</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部来源"
                        value={filters.discoverySources}
                        options={DISCOVERY_SOURCE_FILTER_OPTIONS}
                        onChange={(value) => setFilters((prev) => ({ ...prev, discoverySources: value }))}
                      />
                    </div>
                  )}
                  <div className="defect-filter-drawer__foot">
                    <Button size="small" onClick={resetFilters}>
                      重置筛选
                    </Button>
                  </div>
                </div>
              )}
            </div>

            <div className="defect-filter-statusbar">
              <span className="defect-filter-statusbar__hit">
                {activeFilterCount > 0 ? (
                  <>
                    命中 <b>{defects.length}</b>
                    <span className="defect-filter-statusbar__total"> / {totalDefects}</span>
                  </>
                ) : (
                  <>共 <b>{totalDefects}</b> 条漏洞</>
                )}
              </span>
              {activeFilterTokens.length > 0 && (
                <div className="defect-filter-statusbar__tokens">
                  {activeFilterTokens.map((token) => (
                    <Tag
                      key={token.key}
                      className="defect-filter-token"
                      closable
                      onClose={token.clear}
                    >
                      {token.label}
                    </Tag>
                  ))}
                  <Button
                    type="link"
                    size="small"
                    className="defect-filter-clear-all"
                    onClick={resetFilters}
                  >
                    清除全部
                  </Button>
                </div>
              )}
            </div>
          </div>

          {/* 缺陷类型选择 */}
          <div style={{ marginBottom: 20 }}>
            <Text
              style={{
                fontSize: 12,
                color: tokens.color.text.tertiary,
                marginBottom: 10,
                display: 'block',
                fontWeight: 500,
                letterSpacing: 0.3,
              }}
            >
              漏洞类型
            </Text>
            <div className="defect-audit-type-scroll">
            <Collapse
              accordion
              activeKey={defectTypeCollapseKeys[0]}
              onChange={handleCollapseChange}
              style={{ width: '100%', background: 'transparent', border: 'none' }}
              className="defect-type-collapse"
              items={defectTypes.map((type) => {
                const isAllType = type.value === 'all';
                const sidebarItems = getSidebarItemsForType(type.value);

                return {
                  key: type.value,
                  label: (
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          padding: '2px 0',
                          cursor: 'pointer',
                        }}
                        onClick={() => setActiveTab(type.value)}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span style={{ color: isAllType ? tokens.color.primary : tokens.color.text.tertiary, fontSize: 13 }}>
                            {isAllType ? <AuditOutlined /> : <SafetyOutlined />}
                          </span>
                          <span style={{ fontSize: 13, color: tokens.color.text.primary }}>{type.label}</span>
                        </div>
                        <Badge
                          count={type.count}
                          overflowCount={9999}
                          style={{
                            backgroundColor: type.count > 0 ? tokens.color.primary : s.badgeInactive,
                            fontSize: 11,
                            minWidth: 20,
                            height: 20,
                            lineHeight: '20px',
                            padding: '0 6px',
                          }}
                        />
                      </div>
                  ),
                  style: {
                    border: `1px solid ${tokens.color.border.default}`,
                    borderRadius: 8,
                    marginBottom: 6,
                    overflow: 'hidden',
                    background: tokens.color.bg.elevated,
                  },
                  children: (
                    <div style={{ padding: '4px 0', background: tokens.color.bg.elevated }}>
                      <DefectSidebarVirtualList
                        items={sidebarItems}
                        selectedId={selectedVulnerability?.id ?? null}
                        selectedLineOverride={selectedSidebarLineOverride}
                        expandedItemId={selectedVulnerability?.id ?? null}
                        expandedPaths={
                          selectedVulnerability
                            ? sidebarPathsByDefectId.get(selectedVulnerability.id)
                            : undefined
                        }
                        selectedPathKey={selectedCallGraphKey}
                        tokens={tokens}
                        canUpdateStatus={canUpdateStatus}
                        onSelect={(id) => {
                          const selectedDefect = defectsById.get(id);
                          if (selectedDefect) {
                            handleDefectItemClick(selectedDefect);
                          }
                        }}
                        onPathSelect={handleSidebarPathSelect}
                        onStatusChange={(id, status) => {
                          void updateVulnerabilityStatus(id, status);
                        }}
                        onAiAudit={
                          props.onStartAiAudit
                            ? (id) => {
                                const selectedDefect = defectsById.get(id);
                                if (selectedDefect) {
                                  handleDefectItemClick(selectedDefect);
                                  props.onStartAiAudit?.(selectedDefect);
                                }
                              }
                            : undefined
                        }
                        onPathAiAudit={
                          props.onStartPathAiAudit
                            ? (id, pathKey, displayIndex) => {
                                const selectedDefect = defectsById.get(id);
                                if (selectedDefect) {
                                  handleDefectItemClick(selectedDefect);
                                  props.onStartPathAiAudit?.(selectedDefect, pathKey, displayIndex);
                                }
                              }
                            : undefined
                        }
                        statusDotColor={statusDotColor}
                      />
                    </div>
                  ),
                };
              })}
            />
            </div>
          </div>

          {/* 缺陷细节分析 */}
          <section
            className="defect-audit-call-chain"
            style={{
              border: `1px solid ${tokens.color.border.default}`,
              borderRadius: 8,
              background: tokens.color.bg.elevated,
              overflow: 'hidden',
            }}
          >
            <div
              className="defect-audit-section-heading"
              style={{ borderBottom: `1px solid ${tokens.color.border.divider}`, padding: '12px 16px' }}
            >
              <SectionTitle tokens={tokens} accentColor={tokens.color.accent.warning}>漏洞细节分析</SectionTitle>
              {selectedChainDispositions && selectedChainDispositions.length > 0 && (() => {
                const summary = summarizeChainDispositions(selectedChainDispositions);
                return (
                  <span style={{ marginLeft: 12, display: 'inline-flex', gap: 4 }}>
                    <Tag color={CHAIN_VERDICT_META.CONFIRMED.color} style={{ margin: 0 }}>链确认 {summary.CONFIRMED}</Tag>
                    <Tag color={CHAIN_VERDICT_META.REFUTED.color} style={{ margin: 0 }}>链否决 {summary.REFUTED}</Tag>
                    <Tag color={CHAIN_VERDICT_META.INCONCLUSIVE.color} style={{ margin: 0 }}>链存疑 {summary.INCONCLUSIVE}</Tag>
                    {summary.undisposed > 0 && <Tag style={{ margin: 0 }}>未处置 {summary.undisposed}</Tag>}
                    {/* TODO-095：黑板链视角入口（零门槛——不进查询控制台；独立页承载） */}
                    <a
                      style={{ marginLeft: 4, fontSize: 12, whiteSpace: 'nowrap' }}
                      onClick={() => {
                        const pid = searchParams.get('projectId');
                        const query = pid ? `?defectId=${selectedVulnerability?.id}&projectId=${pid}` : `?defectId=${selectedVulnerability?.id}`;
                        navigateToBlackboard(`/blackboard-chain${query}`, {
                          state: {
                            defect: selectedVulnerability
                              ? {
                                  label: `${selectedVulnerability.methodName ?? selectedVulnerability.name ?? ''} ${
                                    selectedVulnerability.vulnNo ?? `#${selectedVulnerability.id}`
                                  }`,
                                  severity: selectedVulnerability.severity,
                                  file: selectedVulnerability.filePath ?? selectedVulnerability.file,
                                  line: selectedVulnerability.line,
                                }
                              : undefined,
                          },
                        });
                      }}
                    >
                      <PartitionOutlined /> 黑板链图
                    </a>
                  </span>
                );
              })()}
            </div>
            <div className="defect-audit-call-chain-body" style={{ padding: 16 }}>
            {selectedVulnerability ? (
              <div>
                {selectedCallGraph ? (
                  renderCallChain(selectedCallGraph)
                ) : (
                  <Text type="secondary" style={{ fontSize: 12 }}>暂无调用链数据</Text>
                )}
              </div>
            ) : (
              <Text type="secondary" style={{ fontSize: 12 }}>请选择一个漏洞查看漏洞细节分析</Text>
            )}
            </div>
          </section>
        </Card>
      </Col>

      {/* 右侧：检测结果和审计情况 */}
      <Col xs={24} xl={16}>
        <Tabs
          activeKey={rightTabKey}
          onChange={setRightTabKey}
          style={{ marginBottom: 0 }}
          items={[
            {
              key: 'summary',
              label: '检测结果摘要',
              children: (
            <Card
              style={cardStyle}
              styles={{ header: s.cardHeader, body: { padding: '20px' } }}
              title={<SectionTitle tokens={tokens}>检测结果摘要</SectionTitle>}
            >
              {/* 缺陷统计数量卡片 */}
              <Row gutter={[12, 12]} style={{ marginBottom: 24 }}>
                <Col span={6}>
                  <div
                    style={s.statTotal}
                  >
                    <div style={{ fontSize: 26, fontWeight: 700, color: tokens.color.primary, lineHeight: 1.2 }}>
                      {activeFilterCount > 0 ? defects.length : totalDefects}
                    </div>
                    <div style={{ fontSize: 12, color: tokens.color.text.tertiary, marginTop: 5 }}>
                      {activeFilterCount > 0
                        ? `筛选结果（共 ${totalDefects}）`
                        : '代码漏洞（SAST）'}
                    </div>
                  </div>
                </Col>
                <Col span={6}>
                  <div style={s.statHigh}>
                    <div style={{ fontSize: 26, fontWeight: 700, color: tokens.color.risk.high.fg, lineHeight: 1.2 }}>
                      {highCount}
                    </div>
                    <div style={s.statLabel}>高危</div>
                  </div>
                </Col>
                <Col span={6}>
                  <div style={s.statMedium}>
                    <div style={{ fontSize: 26, fontWeight: 700, color: tokens.color.risk.medium.fg, lineHeight: 1.2 }}>
                      {mediumCount}
                    </div>
                    <div style={s.statLabel}>中危</div>
                  </div>
                </Col>
                <Col span={6}>
                  <div style={s.statLow}>
                    <div style={{ fontSize: 26, fontWeight: 700, color: tokens.color.risk.low.fg, lineHeight: 1.2 }}>
                      {lowCount}
                    </div>
                    <div style={s.statLabel}>低危</div>
                  </div>
                </Col>
              </Row>

              <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 24 }}>
                本次扫描合计检出 {totalDefects + (props.componentSummary?.totalComponentVulns ?? 0)} 条
                （SAST {totalDefects} + SCA {props.componentSummary?.totalComponentVulns ?? 0}），
                与漏洞运营「本次扫描检出」一致；漏洞运营「台账」含历史已关闭记录。
              </Text>

              {auditMetrics.auditStatus && (
                <Row gutter={[12, 12]} style={{ marginBottom: 24 }}>
                  <Col span={6}>
                    <div style={s.statTotal}>
                      <div style={{ fontSize: 22, fontWeight: 700, color: tokens.color.primary, lineHeight: 1.2 }}>
                        {auditMetrics.auditStatus.pending ?? 0}
                      </div>
                      <div style={{ fontSize: 12, color: tokens.color.text.tertiary, marginTop: 5 }}>待处理</div>
                    </div>
                  </Col>
                  <Col span={6}>
                    <div style={s.statHigh}>
                      <div style={{ fontSize: 22, fontWeight: 700, color: tokens.color.risk.high.fg, lineHeight: 1.2 }}>
                        {auditMetrics.auditStatus.confirmed ?? 0}
                      </div>
                      <div style={s.statLabel}>已确认</div>
                    </div>
                  </Col>
                  <Col span={6}>
                    <div style={s.statMedium}>
                      <div style={{ fontSize: 22, fontWeight: 700, color: tokens.color.text.secondary, lineHeight: 1.2 }}>
                        {auditMetrics.auditStatus.falsePositive ?? 0}
                      </div>
                      <div style={s.statLabel}>误报</div>
                    </div>
                  </Col>
                  <Col span={6}>
                    <div style={s.statLow}>
                      <div style={{ fontSize: 22, fontWeight: 700, color: tokens.color.risk.low.fg, lineHeight: 1.2 }}>
                        {auditMetrics.auditStatus.audited ?? 0}
                      </div>
                      <div style={s.statLabel}>已分诊</div>
                    </div>
                  </Col>
                </Row>
              )}

              {/* 检测详情 */}
              <div style={{ marginBottom: 8 }}>
                <Text
                  style={{
                    fontSize: 12,
                    color: tokens.color.text.tertiary,
                    fontWeight: 500,
                    letterSpacing: 0.3,
                    display: 'block',
                    marginBottom: 10,
                  }}
                >
                  检测详情
                </Text>
                <div
                  style={{
                    borderRadius: 10,
                    border: `1px solid ${tokens.color.border.default}`,
                    overflow: 'hidden',
                    background: tokens.color.bg.elevated,
                  }}
                >
                  <div
                    style={{
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      borderBottom: `1px solid ${tokens.color.border.divider}`,
                      background: tokens.color.bg.muted,
                    }}
                  >
                    <Space>
                      <ClockCircleOutlined style={{ color: tokens.color.text.tertiary, fontSize: 13 }} />
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>检测用时</Text>
                    </Space>
                    <Text style={{ fontSize: 13, fontWeight: 600, color: tokens.color.text.primary }}>
                      {auditMetrics.detectionDetails?.duration || '-'}
                    </Text>
                  </div>
                  <div
                    style={{
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      borderBottom: `1px solid ${tokens.color.border.divider}`,
                    }}
                  >
                    <Space>
                      <ClockCircleOutlined style={{ color: tokens.color.text.tertiary, fontSize: 13 }} />
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>检测时间</Text>
                    </Space>
                    <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>
                      {(auditMetrics.detectionDetails?.startTime || '-')}
                      {' ~ '}
                      {(auditMetrics.detectionDetails?.endTime || '-')}
                    </Text>
                  </div>
                  <div
                    style={{
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      borderBottom: `1px solid ${tokens.color.border.divider}`,
                      background: tokens.color.bg.muted,
                    }}
                  >
                    <Space>
                      <CodeOutlined style={{ color: tokens.color.text.tertiary, fontSize: 13 }} />
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>代码总行数</Text>
                    </Space>
                    <Text style={{ fontSize: 13, color: tokens.color.text.primary }}>
                      {(auditMetrics.detectionDetails?.totalLines ?? 0).toLocaleString()}
                    </Text>
                  </div>
                  <div
                    style={{
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      borderBottom: `1px solid ${tokens.color.border.divider}`,
                    }}
                  >
                    <Space>
                      <CodeOutlined style={{ color: tokens.color.text.tertiary, fontSize: 13 }} />
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>可执行代码行</Text>
                    </Space>
                    <Text style={{ fontSize: 13, color: tokens.color.text.primary }}>
                      {(auditMetrics.detectionDetails?.executableLines ?? 0).toLocaleString()}
                    </Text>
                  </div>
                  <div
                    style={{
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      background: tokens.color.bg.muted,
                    }}
                  >
                    <Space>
                      <SafetyOutlined style={{ color: tokens.color.text.tertiary, fontSize: 13 }} />
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>开源组件漏洞</Text>
                    </Space>
                    <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>
                      组件 {props.componentSummary?.totalComponents ?? 0} / 漏洞 {props.componentSummary?.totalComponentVulns ?? 0}
                    </Text>
                  </div>
                </div>
              </div>
            </Card>
              ),
            },
            {
              key: 'vulnerability-detail',
              label: '漏洞详情',
              children: (
            <Card
              style={{ ...cardStyle, scrollMarginTop: 80 }}
              styles={{
                header: {
                  ...s.cardHeader,
                  // 卡片头吸附在固定页头（.audit-header，68px）下方：页面滚动浏览
                  // 代码时「上一跳/下一跳」随卡片头保持可见可点，不再被页头遮挡
                  position: 'sticky',
                  top: 68,
                  zIndex: 20,
                  background: tokens.color.bg.surface,
                },
                body: { padding: 20 },
              }}
              title={<SectionTitle tokens={tokens} accentColor={tokens.color.accent.warning}>漏洞详情</SectionTitle>}
              extra={
                selectedVulnerability ? (
                  <Space size={8}>
                    <Tooltip title={canNavigatePrevHop ? '查看调用栈上一跳代码' : '无上一跳'}>
                      <Button
                        type="default"
                        size="small"
                        icon={<LeftOutlined />}
                        disabled={!canNavigatePrevHop}
                        onClick={handlePrevHop}
                        style={{ borderRadius: 6, fontSize: 13 }}
                      >
                        上一跳
                      </Button>
                    </Tooltip>
                    <Tooltip title={canNavigateNextHop ? '查看调用栈下一跳代码' : '无下一跳'}>
                      <Button
                        type="default"
                        size="small"
                        icon={<RightOutlined />}
                        disabled={!canNavigateNextHop}
                        onClick={handleNextHop}
                        style={{ borderRadius: 6, fontSize: 13 }}
                      >
                        下一跳
                      </Button>
                    </Tooltip>
                  </Space>
                ) : null
              }
            >
              {defects.length > 0 ? (
                <div>
                  {selectedVulnerability ? (
                    <>
                      {/* 代码内容 */}
                      <Collapse
                        activeKey={codeCollapseKeys}
                        onChange={(keys) => setCodeCollapseKeys(keys as string[])}
                        style={{ marginBottom: 16 }}
                        items={[
                          {
                            key: 'code-content',
                            label: (
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <CodeOutlined style={{ color: tokens.color.text.tertiary }} />
                              <span style={{ fontSize: 13, color: tokens.color.text.primary }}>代码内容</span>
                            </div>
                            ),
                            style: { border: `1px solid ${tokens.color.border.default}`, borderRadius: 8 },
                            children: (
                          <Dropdown
                            trigger={['contextMenu']}
                            menu={{
                              items: [
                                {
                                  key: 'goto-definition',
                                  label: '跳转到定义',
                                },
                              ],
                              onClick: ({ key }) => {
                                if (key === 'goto-definition') {
                                  void handleGoToDefinition();
                                }
                              },
                            }}
                          >
                            <div
                              ref={codeContainerRef}
                              onContextMenuCapture={handleCodeContextMenuCapture}
                              style={{ borderRadius: 6, overflow: 'auto', maxHeight: 500 }}
                            >
                            {currentSourceCode ? (
                              <>
                                {shouldUseVirtualizedCodeViewer && (
                                  <div
                                    style={{
                                      display: 'flex',
                                      justifyContent: 'space-between',
                                      alignItems: 'center',
                                      gap: 12,
                                      padding: '10px 12px',
                                      background: tokens.color.bg.muted,
                                      borderBottom: `1px solid ${tokens.color.border.default}`,
                                    }}
                                  >
                                    <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>
                                      {codeWindowInfo?.enabled || isUltraLargeCode
                                        ? `超大文件模式：仅展示目标行附近 ±${ULTRA_CODE_WINDOW_RADIUS} 行（第 ${
                                            codeWindowInfo?.startLine ?? 1
                                          }-${codeWindowInfo?.endLine ?? sourceCodeMetrics.lineCount} 行），语法着色仅覆盖可视区所在块`
                                        : '大文件模式：已切换为按行虚拟渲染，语法着色仅覆盖可视区（100 行分块），避免整文件高亮卡顿'}
                                    </Text>
                                    <Text
                                      style={{
                                        fontSize: 12,
                                        color: tokens.color.text.tertiary,
                                        whiteSpace: 'nowrap',
                                      }}
                                    >
                                      {sourceCodeMetrics.lineCount.toLocaleString()} 行 /{' '}
                                      {sourceCodeMetrics.charCount.toLocaleString()} 字符
                                    </Text>
                                  </div>
                                )}
                                {shouldUseVirtualizedCodeViewer ? (
                                  <VirtualizedCodeViewer
                                    content={currentSourceCode}
                                    height={500}
                                    fontSize={12}
                                    highlightTargets={highlightTargets}
                                    scrollToLine={primaryHighlightLine}
                                    windowRadius={ULTRA_CODE_WINDOW_RADIUS}
                                    ultraLineThreshold={ULTRA_CODE_LINE_THRESHOLD}
                                    onWindowModeChange={handleCodeWindowModeChange}
                                    language={resolveViewerLanguage(props.currentSourceClass)}
                                  />
                                ) : (
                                  <CodeBlock
                                    language="java"
                                    showLineNumbers={true}
                                    wrapLines={true}
                                    lineProps={(lineNumber) => {
                                      const role = highlightTargetMap.get(lineNumber);
                                      if (role === 'primary') return s.lineHighlightProps('primary');
                                      if (role === 'secondary') return s.lineHighlightProps('secondary');
                                      return {
                                        style: {
                                          display: 'block',
                                          borderLeft: '3px solid transparent',
                                        },
                                      } as React.HTMLAttributes<HTMLElement>;
                                    }}
                                    customStyle={{ margin: 0, borderRadius: 6, fontSize: 12 }}
                                  >
                                    {currentSourceCode}
                                  </CodeBlock>
                                )}
                              </>
                            ) : props.sourceLoadError ? (
                              <div
                                style={{
                                  padding: '14px 16px',
                                  background: tokens.color.risk.high.bg,
                                  borderRadius: 6,
                                  border: `1px solid ${tokens.color.border.default}`,
                                }}
                              >
                                <Text strong style={{ fontSize: 12, color: tokens.color.text.primary }}>
                                  源码加载失败
                                </Text>
                                <div style={{ marginTop: 6 }}>
                                  <Text type="secondary" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>
                                    {props.sourceLoadError}
                                  </Text>
                                </div>
                                <div style={{ marginTop: 6 }}>
                                  <Text type="secondary" style={{ fontSize: 12 }}>
                                    可尝试切换其它漏洞/调用点重新加载；若持续失败，请检查项目归档是否包含该文件。
                                  </Text>
                                </div>
                              </div>
                            ) : (
                              <div
                                style={{
                                  padding: '16px',
                                  background: tokens.color.bg.muted,
                                  borderRadius: 6,
                                  border: `1px solid ${tokens.color.border.default}`,
                                }}
                              >
                                <Text type="secondary" style={{ fontSize: 12 }}>暂无代码内容</Text>
                              </div>
                            )}
                            </div>
                          </Dropdown>
                            ),
                          },
                        ]}
                      />

                      {/* 漏洞信息（一号多路径：POC 面板随侧栏选中路径联动） */}
                      <HttpRequestTemplatePanel
                        record={selectedVulnerability}
                        selectedPathKey={selectedCallGraphPathKey}
                      />
                      <div style={{ marginBottom: 16 }}>
                        <Text
                          style={{
                            fontSize: 12,
                            color: tokens.color.text.tertiary,
                            fontWeight: 500,
                            letterSpacing: 0.3,
                            display: 'block',
                            marginBottom: 8,
                          }}
                        >
                          漏洞信息
                        </Text>
                        <div
                          style={{
                            borderRadius: 10,
                            border: `1px solid ${tokens.color.border.default}`,
                            overflow: 'hidden',
                          }}
                        >
                          <InfoRow
                            tokens={tokens}
                            label="漏洞编号"
                            value={(() => {
                              const no = selectedVulnerability.vulnNo
                                || (selectedVulnerability.findingId != null
                                  ? `#${selectedVulnerability.findingId}`
                                  : `#${selectedVulnerability.id}`);
                              return (
                                <Text copyable={{ text: no, tooltips: false }} style={{ fontFamily: 'monospace' }}>
                                  {no}
                                </Text>
                              );
                            })()}
                          />
                          <InfoRow tokens={tokens} label="文件路径" value={selectedVulnerability.file || '未知'} />
                          <InfoRow
                            tokens={tokens}
                            label="漏洞方法"
                            value={displayVulnerabilityMethod(selectedVulnerability.methodName, selectedVulnerability.file) || '未知'}
                          />
                          <InfoRow
                            tokens={tokens}
                            label="漏洞类型"
                            value={formatVulnerabilityType(selectedVulnerability.type, { includeCategory: true })}
                          />
                          <InfoRow
                            tokens={tokens}
                            label="发现来源"
                            value={(() => {
                              // TODO-159：三态 SAST/LLM/HYBRID（HYBRID=双源同 sink 合并）
                              const sourceValue = String(selectedVulnerability.discoverySource ?? 'SAST').trim().toUpperCase() || 'SAST';
                              const meta = sourceValue === 'HYBRID'
                                ? { color: 'gold', label: 'HYBRID', tip: 'SAST 与 LLM 双源命中合并（证据并集）' }
                                : sourceValue === 'LLM'
                                  ? { color: 'purple', label: 'LLM', tip: 'LLM Agent 巡检发现' }
                                  : { color: 'blue', label: 'SAST', tip: 'SAST 规则引擎发现' };
                              return (
                                <Tag
                                  color={meta.color}
                                  style={{ margin: 0 }}
                                  title={meta.tip}
                                >
                                  {meta.label}
                                </Tag>
                              );
                            })()}
                          />
                          <InfoRow
                            tokens={tokens}
                            label="严重程度"
                            value={selectedVulnerability.severity || '未知'}
                            highlight={['CRITICAL', 'HIGH'].includes(
                              String(selectedVulnerability.severity || '').toUpperCase()
                            )}
                          />
                          <InfoRow tokens={tokens} label="修复建议" value={selectedVulnerability.recommendation || '暂无'} />
                          <InfoRow tokens={tokens} label="当前状态" value={vulnerabilityStatusLabel(selectedVulnerability.status)} />
                          <InfoRow tokens={tokens} label="发现时间" value={selectedVulnerability.createTime || '未知'} />
                          <InfoRow
                            tokens={tokens}
                            label="分析判定"
                            value={(() => {
                              const meta = VERDICT_META[resolveFindingVerdict(
                                selectedVulnerability.proofStatus,
                                selectedVulnerability.hit
                              )];
                              return (
                                <Tag color={meta.color} style={{ margin: 0 }} title={meta.description}>
                                  {meta.label}
                                </Tag>
                              );
                            })()}
                          />
                          <InfoRow
                            tokens={tokens}
                            label="可信度"
                            value={(() => {
                              const score = selectedVulnerability.confidenceScore;
                              const pct = confidencePercent(score);
                              if (!pct) return '暂无';
                              const grade = confidenceGrade(score);
                              return grade ? `${pct}（${grade}）` : pct;
                            })()}
                            isLast
                          />
                        </div>
                      </div>

                      {/* AI评审结果（默认折叠） */}
                      {selectedVulnerability.aiAuditResult && (
                        <Collapse
                          style={{ marginBottom: 16 }}
                          activeKey={aiResultCollapseKeys}
                          onChange={(keys) => setAiResultCollapseKeys(keys as string[])}
                          items={[
                            {
                              key: 'ai-result',
                              label: (
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                  <FileTextOutlined style={{ color: tokens.color.text.tertiary }} />
                                  <span style={{ fontSize: 13, color: tokens.color.text.primary }}>AI 评审结果</span>
                                </div>
                              ),
                              style: { border: `1px solid ${tokens.color.border.default}`, borderRadius: 8 },
                              children: (
                                <AiAuditSummaryCard aiAuditResult={selectedVulnerability.aiAuditResult} />
                              ),
                            },
                          ]}
                        />
                      )}

                      {/* AI评审结论 */}
                      {(() => {
                        const resolvedConclusion = extractAiAuditConclusion(
                          selectedVulnerability.aiAuditResult,
                          selectedVulnerability.aiAuditConclusion
                        );
                        if (!resolvedConclusion) return null;
                        return (
                        <div>
                          <Text
                            style={{
                              fontSize: 12,
                              color: tokens.color.text.tertiary,
                              fontWeight: 500,
                              letterSpacing: 0.3,
                              display: 'block',
                              marginBottom: 8,
                            }}
                          >
                            AI 评审结论
                          </Text>
                          <div style={s.aiConclusionBox}>
                            {resolvedConclusion}
                          </div>
                        </div>
                        );
                      })()}
                    </>
                  ) : (
                    <div
                      style={{
                        textAlign: 'center',
                        padding: '40px 0',
                        color: tokens.color.text.tertiary,
                        fontSize: 13,
                      }}
                    >
                      <FileTextOutlined style={{ fontSize: 32, marginBottom: 12, display: 'block', color: s.emptyIconColor }} />
                      请在左侧选择一个漏洞查看详情
                    </div>
                  )}
                </div>
              ) : (
                <div
                  style={{
                    textAlign: 'center',
                    padding: '40px 0',
                    color: tokens.color.text.tertiary,
                    fontSize: 13,
                  }}
                >
                  <SafetyOutlined style={{ fontSize: 32, marginBottom: 12, display: 'block', color: s.emptyIconColor }} />
                  暂无漏洞数据
                </div>
              )}
            </Card>
              ),
            },
          ]}
        />
      </Col>
    </Row>
    <Card
      className="defect-audit-table-card"
      style={cardStyle}
      styles={{ header: s.cardHeader, body: { padding: '0 0 4px 0' } }}
      title={<SectionTitle tokens={tokens} accentColor={tokens.color.accent.success}>漏洞列表</SectionTitle>}
      extra={
        <Text type="secondary" style={{ fontSize: 12 }}>
          共 {filteredDefects.length} 个
          {defectsLoadProgress ? ` · 已加载 ${defectsLoadProgress.loaded}/${defectsLoadProgress.total}` : ''}
        </Text>
      }
    >
      <Table
        columns={columns}
        dataSource={filteredDefects}
        rowKey="id"
        pagination={{ pageSize: 10, size: 'small' }}
        scroll={{ x: 1100, y: 400 }}
        loading={loading}
        size="small"
        style={{ fontSize: 12 }}
      />
    </Card>
    </>
  );
};

export default DefectAuditContent;
