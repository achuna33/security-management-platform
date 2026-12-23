import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { parseAiAuditResult } from '../utils/aiAuditContent';
import {
  callGraphNodeCompactDisplayName,
  callGraphPathKey,
  callGraphPathNodes,
  describeCallGraphPathCoverage,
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
  Spin,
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
  CopyOutlined,
  LoadingOutlined,
} from '@ant-design/icons';
import CodeBlock from '../components/CodeBlock';
import HttpRequestTemplatePanel from '../components/HttpRequestTemplatePanel';
import FindingDetailPanel from '../components/finding/detail/FindingDetailPanel';
import DispositionModal from '../components/finding/detail/DispositionModal';
import { useFindingDisposition, type DispositionRequest } from '../components/finding/detail/useFindingDisposition';
import {
  describeEvidenceLocate,
  evidenceFileToClassName,
  type AiEvidenceRef,
} from '../components/finding/detail/aiConclusionModel';
import { findSnippetLine } from '../components/finding/detail/snippetLocate';
import TaskDetectionLine from '../components/finding/overview/TaskDetectionLine';
import { describeSubmitError } from '../components/finding/detail/submitError';
import { UPDATE_STATUS_PERMISSION_NAME } from '../utils/permissionDisplay';
import {
  hasLinkedFinding,
  normalizeStatus,
  planStatusChange,
  riskAcceptanceDefaultDays,
  statusOrDefault,
  type DispositionKind,
} from '../components/finding/detail/dispositionModel';
import DefectSidebarVirtualList, {
  type DefectSidebarItem,
  type DefectSidebarPath,
  type DefectSidebarPathCoverage,
} from '../components/DefectSidebarVirtualList';
import { buildPathList, parseAiPathUnits } from '../components/finding/detail/pathListModel';
import VirtualizedCodeViewer from '../components/VirtualizedCodeViewer';
import { get } from '../utils/api';
import { hasPermission } from '../utils/authz';
import { pickRepairAdvice, type PickedRepairAdvice } from '../utils/repairAdvice';
import { useRuleNames } from '../hooks/useRuleNames';
import {
  VULNERABILITY_STATUS_OPTIONS,
  vulnerabilityStatusLabel,
  vulnerabilityStatusTagColor,
} from '../utils/vulnerabilityStatus';
import {
  getVulnerabilityTypeLabel,
  matchesVulnerabilityTypeGroup,
} from '../utils/vulnerabilityTypeDisplay';
import {
  AI_CONCLUSION_FILTER_OPTIONS,
  DISCOVERY_SOURCE_FILTER_OPTIONS,
  EMPTY_DEFECT_FILTERS,
  HIT_FILTER_OPTIONS,
  INPUT_SOURCE_MARK_OPTIONS,
  SEVERITY_FILTER_OPTIONS,
  classifyAiConclusion,
  classifyHit,
  normalizeInputSourceMark,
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
import {
  fetchPythonDefinition,
  formatPythonDefinitionCandidates,
  isPythonSourcePath,
  pythonDefinitionNotice,
} from '../utils/pythonSymbolNavigate';
import { resolveDefectDisplayLocation, isFileScopeMethod } from '../utils/defectLocation';
import {
  describeCallSiteNotice,
  describeDefectLine,
  extractMethodBlock,
  findMethodDefinitionLine,
  findMethodOccurrenceLine,
  findTypeDeclarationLine,
  jvmParamTypesOf,
  parseNodeKey,
  type DefectLineNote,
  type LocateNotice,
  type SourceLocateMeta,
} from '../utils/methodLocation';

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

/** 「跳转到定义」目标：Java 走 javaSymbolNavigate 启发式；Go / Python 记录字节偏移交由后端解析 */
type DefectGotoTarget =
  | NavigateTarget
  | { kind: 'go-symbol'; byteOffset: number }
  | { kind: 'python-symbol'; byteOffset: number };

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
    case 'fixed_candidate':
      // 疑似已修复：等待复核，用警示色——此前缺这一档，落成与待处理相同的蓝点
      return tokens.color.status.warning;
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
    openComponents?: number;
    vulnerabilities?: number;
  };
};

/**
 * 台账处置进度：GET /api/projects/{id}/ops-metrics 的 triage 组，按处置状态分桶，
 * 是跨扫描的台账口径——与「本次扫描检出」不是同一个分母。
 */
type LedgerTriageMetrics = {
  open?: number;
  confirmed?: number;
  falsePositive?: number;
  riskAccepted?: number;
  ignored?: number;
  fixed?: number;
  /** 疑似已修复（等待复核） */
  pendingAutoClose?: number;
};

/** 与 components/finding/overview/TaskDetectionLine 的 TaskDetectionSummary 同构。 */
type DetectionSummary = {
  ready: boolean;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
};

/**
 * 项目代码规模：GET /api/projects/{id}/code-stats。平台不在扫描时记录行数，
 * 这个接口从项目代码包现算（带缓存）；取不到时给原因，不返回 0 冒充统计结果。
 */
type ProjectCodeStats = {
  available?: boolean;
  reason?: string | null;
  sourceFiles?: number;
  totalLines?: number;
  nonBlankLines?: number;
  truncated?: boolean;
};

type CodeStatsState =
  | { status: 'loading' }
  | { status: 'ready'; stats: ProjectCodeStats }
  | { status: 'error'; message: string };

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
  /** 源码正在向后端获取（首次反编译可达十几秒）；代码面板据此显示加载态 */
  sourceLoading?: boolean;
  componentSummary?: { totalComponents?: number; totalComponentVulns?: number };
  taskId?: number;
  engine?: string;
  /** 打开选中漏洞的 AI 审计抽屉（图2） */
  onStartAiAudit?: (record: DefectAuditRecord) => void;
  /** 打开选中漏洞单条调用链路径的 AI 审计抽屉（仅审计该路径） */
  onStartPathAiAudit?: (record: DefectAuditRecord, pathKey: string, displayIndex: number) => void;
  /**
   * 处置成功后通知父组件（处理状态 / 指派 / 修复方式 / AI 建议变化时调用；只记流水的动作不调）。
   * 父组件据此刷新「漏洞」页的队列，并在证据面板里自动打开下一条。
   */
  onDispositionChanged?: (findingId: number, kind: DispositionKind) => void;
  /**
   * `evidence`（缺省）：证据面板——只看当前这一条（代码、调用链、AI 结论、处置），没有左栏、摘要页签和底部列表；
   * `workbench`：完整工作台，保留给需要同时看列表的场合。
   */
  variant?: 'evidence' | 'workbench';
  /** 发起复测后：切到发起扫描 */
  onRequestScan?: () => void;
  /** 深链定位：父组件给出目标快照行；nonce 变化即触发一次选中并展开详情 */
  locateRequest?: { defectId: number; nonce: number } | null;
  /** 路径选中请求：父组件给出目标调用图路径（AI 审计抽屉里点「对应路径 ③」）；nonce 变化即在缺陷细节分析里选中该路径 */
  pathSelectRequest?: { defectId: number; pathKey: string; nonce: number; hopIndex?: number } | null;
  /** 证据定位请求：父组件给出链级证据（AI 审计抽屉里点的）；nonce 变化即在代码面板定位一次 */
  evidenceLocateRequest?: { ref: AiEvidenceRef; nonce: number } | null;
  /** 切到「漏洞运营」页签：摘要里的台账处置进度由此进入台账本身 */
  onOpenOpsBoard?: () => void;
  /** 工作台摘要同源数字（与扫描概览「本次扫描检出」同一份台账范围；DefectAudit 调一次 hook 传下来）。 */
  detectionSummary?: DetectionSummary;
  /** 跳扫描概览（摘要一行数字的同源另一端）。 */
  onOpenOverview?: () => void;
  /** 跳工作队列。 */
  onOpenQueue?: () => void;
  /** 本项目能否通报到漏洞运营（详情里「已确认且未通报 → 待通报」的判定前提）；缺省按不能。 */
  notifyApplicable?: boolean;
  /** 详情「待通报」主按钮：通报到漏洞运营；结果提示由调用方负责。 */
  onNotify?: () => Promise<void>;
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

/**
 * 快捷芯片的筛选条件。芯片与「筛选配置」面板同源：配置面板有哪些项（DEFECT_QUICK_FILTER_OPTIONS），
 * 这里就有哪些条件。此前本地只列了 7 项，配置里能勾上的「外部可达」勾了也不出现。
 */
const QUICK_FILTER_FILTERS: Record<DefectQuickFilterKey, Partial<DefectFilterState>> = {
  'high-pending': {
    severities: ['CRITICAL', 'HIGH'],
    statuses: ['open', 'confirmed'],
  },
  unaudited: { aiConclusions: ['unaudited'] },
  'taint-hit': { hits: ['proven'] },
  'ai-pending': {
    aiConclusions: ['vulnerable'],
    statuses: ['open', 'confirmed'],
  },
  'suggestion-mismatch': { suggestionMismatch: true },
  'multi-path': { pathMulti: true },
  'partial-path': { pathPartial: true },
  'web-source': { inputSourceMark: ['WEB'] },
};

/** 个别芯片的口径说明（悬停提示）。 */
const QUICK_FILTER_TIPS: Partial<Record<DefectQuickFilterKey, string>> = {
  'high-pending': '严重与高危，待处理或已确认',
};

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
    && filters.inputSourceMark.join('|') === candidate.inputSourceMark.join('|')
    && filters.discoverySources.join('|') === candidate.discoverySources.join('|')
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

/** 主高亮之后找「同名调用点」：第一处同名出现（调用点、定义行都算），纯文本锚定 */
const findMethodLineInCode = (code: string, methodName: string, afterLine = 0): number =>
  findMethodOccurrenceLine(code, methodName, afterLine);

/** 无自有源码、只能看调用方的库类包前缀（末跳汇点） */
const LIBRARY_CLASS_PREFIXES = [
  'java.', 'javax.', 'jakarta.', 'org.springframework.', 'org.apache.', 'com.alibaba.',
  'com.baomidou.', 'com.google.', 'io.', 'lombok.', 'kotlin.', 'scala.', 'groovy.', 'cn.hutool.',
];
const looksLikeLibraryClass = (className: string | null | undefined): boolean =>
  !!className && LIBRARY_CLASS_PREFIXES.some((prefix) => className.startsWith(prefix));

/** 代码面板标题栏的类名短标签：点分类取末 3 段，路径类取末 2 段 */
const shortSourceClassLabel = (className: string): string => {
  if (className.includes('/')) {
    return className.split('/').filter(Boolean).slice(-2).join('/');
  }
  const segments = className.split('.').filter(Boolean);
  return segments.length > 3 ? segments.slice(-3).join('.') : className;
};

/** 复制到剪贴板（节点行 / 证据位置 / 代码面板类名的复制图标共用） */
const copyText = (text: string, doneTip: string) => {
  navigator.clipboard.writeText(text).then(() => {
    message.success(doneTip);
  }).catch(() => {
    message.error('复制失败，请手动复制');
  });
};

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
  // finding 级去重：同漏洞编号折叠后，代表行标注链路行数（每链一行；与展开后的调用图路径条数不是一个口径）
  const chainCount = Number(defect.chainCount);
  const hasChainCount = Number.isFinite(chainCount) && chainCount > 1;
  if (hasChainCount) {
    displayTitle = `${displayTitle} ·${chainCount} 条链路行`;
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
    chainCount: hasChainCount ? chainCount : null,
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
  const [ledgerTriage, setLedgerTriage] = useState<LedgerTriageMetrics | null>(null);
  /** 风险接受到期默认天数（ops-metrics 的 policy；取不到按 90） */
  const [riskAcceptanceDays, setRiskAcceptanceDays] = useState<number | null>(null);
  const [codeStats, setCodeStats] = useState<CodeStatsState>({ status: 'loading' });
  // 规则名集合：用来识别「修复建议其实是规则名」的存量记录（一个会话只取一次）
  const ruleNames = useRuleNames();
  const [codeWindowInfo, setCodeWindowInfo] = useState<{
    enabled: boolean;
    totalLines: number;
    startLine: number;
    endLine: number;
  } | null>(null);
  const codeContainerRef = useRef<HTMLDivElement>(null);
  const lastScrollClassRef = useRef<string | null>(null);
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

  /** 目标类最近一次取源码是否失败（fetchSourceCode 失败时正文置空、decompiled=false）。 */
  const sourceLoadFailedFor = useCallback(
    (className: string): boolean => {
      const meta = loadedSourceRef.current;
      return !!meta && meta.className === className && meta.content === '';
    },
    [loadedSourceRef]
  );

  // 反编译文本锚定行登记：类::方法(参数类型) → 该类反编译文本中调用下一跳的行。
  // 页头与侧栏角标用它与代码块行号对齐（记录携带的是字节码行号，反编译场景错位）。
  // 键里带参数类型：同名重载（a(String,String,String) 与 a(String,String)）各有各的调用行
  const [textAnchorByClassMethod, setTextAnchorByClassMethod] = useState<Map<string, number>>(
    new Map()
  );
  const textAnchorKey = (
    className?: string | null,
    methodName?: string | null,
    logicalId?: string | null
  ) => {
    if (!className || !methodName) return null;
    const params = paramTypesOfNodeLogicalId(logicalId);
    const signature = params ? `(${params.map((type) => type.toLowerCase()).join(',')})` : '';
    return `${String(className).trim().toLowerCase()}::${String(methodName).trim().toLowerCase()}${signature}`;
  };
  const recordTextAnchor = useCallback(
    (
      className: string | null | undefined,
      methodName: string | null | undefined,
      logicalId: string | null | undefined,
      line: number
    ) => {
      if (!(line > 0)) return;
      const key = textAnchorKey(className, methodName, logicalId);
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
    (
      className?: string | null,
      methodName?: string | null,
      logicalId?: string | null
    ): number | null =>
      textAnchorByClassMethod.get(textAnchorKey(className, methodName, logicalId) ?? '') ?? null,
    [textAnchorByClassMethod]
  );

  // 选中漏洞的行号口径（CL-08）：扫描记录的行号是原始源码行，反编译文本里没有逐行映射。
  // 该类反编译文本里已定位到调用点时，页头与左栏角标都改展示调用点行并标明来源；
  // 还没定位到时行号照旧，但标明它与当前文本不逐行对应。
  const selectedLineNote: DefectLineNote | null = useMemo(() => {
    const sv = props.selectedVulnerability;
    if (!sv) return null;
    const location = resolveDefectDisplayLocation(sv);
    return describeDefectLine(
      location.line,
      lookupTextAnchor(location.className, location.methodName, location.logicalId),
      isDecompiledSource(location.className)
    );
    // currentSourceCode / currentSourceClass 仅作重算触发：源码加载后 loadedSourceRef 才更新，而 ref 不触发渲染
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    props.selectedVulnerability,
    lookupTextAnchor,
    isDecompiledSource,
    currentSourceCode,
    props.currentSourceClass,
  ]);
  const selectedSidebarLineOverride =
    selectedLineNote?.source === 'decompiled' ? selectedLineNote.displayLine : null;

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

  // 摘要的数据分三路各自独立加载：检测用时与时间、台账处置进度、代码规模——
  // 任何一路失败都只影响它自己那一块，不让整张摘要变空
  useEffect(() => {
    const projectId = currentSearchParams.get('projectId');
    if (!projectId) {
      return;
    }
    let cancelled = false;
    const detailQuery = new URLSearchParams({ projectId });
    if (props.taskId) detailQuery.set('taskId', String(props.taskId));
    if (props.engine) detailQuery.set('engine', props.engine);
    get<Pick<DefectAuditMetrics, 'detectionDetails'>>(
      `/api/defects/audit?${detailQuery.toString()}`
    )
      .then((data) => {
        if (!cancelled) {
          setAuditMetrics({ detectionDetails: data?.detectionDetails });
        }
      })
      .catch((error) => {
        console.error('获取检测详情失败:', error);
      });

    // 台账处置进度（跨扫描口径）：按任务传 taskId / engine，与漏洞运营页同源
    const scopeQuery = new URLSearchParams();
    if (props.taskId) scopeQuery.set('taskId', String(props.taskId));
    if (props.engine) scopeQuery.set('engine', props.engine);
    const scopeSuffix = scopeQuery.toString() ? `?${scopeQuery.toString()}` : '';
    get<{ triage?: LedgerTriageMetrics; policy?: { riskAcceptanceDefaultDays?: number } }>(
      `/api/projects/${projectId}/ops-metrics${scopeSuffix}`
    )
      .then((data) => {
        if (!cancelled) {
          setLedgerTriage(data?.triage ?? null);
          setRiskAcceptanceDays(riskAcceptanceDefaultDays(data?.policy));
        }
      })
      .catch((error) => {
        if (!cancelled) {
          console.error('获取台账处置进度失败:', error);
          setLedgerTriage(null);
        }
      });

    // 代码规模：平台不在扫描时记录行数，这个接口从代码包现算，首次可能较慢，独立加载
    setCodeStats({ status: 'loading' });
    const statsSuffix = props.taskId ? `?taskId=${encodeURIComponent(String(props.taskId))}` : '';
    get<ProjectCodeStats>(`/api/projects/${projectId}/code-stats${statsSuffix}`)
      .then((data) => {
        if (!cancelled) {
          setCodeStats({ status: 'ready', stats: data ?? {} });
        }
      })
      .catch((error) => {
        if (cancelled) {
          return;
        }
        console.error('获取代码规模失败:', error);
        const status = (error as { status?: number } | null)?.status;
        setCodeStats({
          status: 'error',
          message: status === 404 ? '后端尚未包含代码规模统计接口' : '代码规模统计失败',
        });
      });

    return () => {
      cancelled = true;
    };
  }, [currentSearchParams, props.taskId, props.engine]);

  // 代码面板标题栏的定位提示：callSiteNotice 由反编译跳转在拿到调用点结果后写入，
  // primaryNotice 由 pending 解析 effect 在主高亮解析后写入；每次新的高亮意图先清空
  const [callSiteNotice, setCallSiteNotice] = useState<LocateNotice | null>(null);
  const [primaryNotice, setPrimaryNotice] = useState<LocateNotice | null>(null);
  const locateMetaRef = useRef<SourceLocateMeta | null>(null);
  // 取源码超过 300ms 才显示加载提示：命中缓存的跳转不闪
  const [sourceLoadingLong, setSourceLoadingLong] = useState(false);
  useEffect(() => {
    if (!props.sourceLoading) {
      setSourceLoadingLong(false);
      return;
    }
    const timer = window.setTimeout(() => setSourceLoadingLong(true), 300);
    return () => window.clearTimeout(timer);
  }, [props.sourceLoading]);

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
    setCallSiteNotice(null);
    setPrimaryNotice(null);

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
      if (isPythonSourcePath(props.currentSourceClass)) {
        // Python：同样交由后端（worker symbol-at + 本文件声明 / 图消歧）；Java 启发式按类名规则找定义，
        // 对 .py 是假成功
        gotoTargetRef.current = { kind: 'python-symbol', byteOffset: goByteOffset(currentSourceCode, offset) };
        return;
      }
      gotoTargetRef.current = resolveNavigateTarget(currentSourceCode, offset);
    },
    [currentSourceCode, props.currentSourceClass]
  );

  /** Python「跳转到定义」：Server 聚合（Worker symbol-at + 本文件声明 / Neo4j 消歧）；定不了就如实提示，不猜 */
  const handleGoToPythonDefinition = useCallback(
    async (byteOffset: number) => {
      const projectId = currentSearchParams.get('projectId');
      const fileUuid = currentSearchParams.get('fileUuid');
      const entryName = props.currentSourceClass;
      if (!projectId || !fileUuid || !entryName) {
        message.warning('缺少 projectId / fileUuid / 当前文件信息，无法解析 Python 符号');
        return;
      }
      try {
        const data = await fetchPythonDefinition({ filename: fileUuid, entryName, byteOffset, projectId });
        if (data.found && data.line) {
          if (!data.sameFile && data.entryName && data.entryName !== entryName) {
            await fetchSourceCodeForProject(projectId, data.entryName);
          }
          applyCodeHighlight(data.line);
          return;
        }
        if (data.reason === 'ambiguous' && data.candidates?.length) {
          message.warning(
            `符号 ${data.symbol ?? ''} 存在多个定义：${formatPythonDefinitionCandidates(data.candidates)}`
          );
          return;
        }
        message.info(pythonDefinitionNotice(data));
      } catch (err) {
        message.warning(`跳转失败：${err instanceof Error ? err.message : '未知错误'}`);
      }
    },
    [currentSearchParams, props.currentSourceClass, fetchSourceCodeForProject]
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

    if (target.kind === 'python-symbol') {
      await handleGoToPythonDefinition(target.byteOffset);
      return;
    }

    if (target.kind === 'same-file-method') {
      // 「跳转到定义」要的是定义行：只认定义形态，不落到同名调用上
      const line = findMethodDefinitionLine(currentSourceCode, { methodName: target.methodName });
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
    await fetchSourceCodeForProject(projectId, target.className, {
      methodName,
    });
    // 新文件已加载：同步解析并高亮——方法落到定义行，类型落到类型声明行。
    // 目标文件此前已加载时正文不会变化、pending 不会重跑，必须在这里直接解析
    const loaded = loadedSourceRef.current;
    const code =
      loaded && loaded.projectId === projectId && loaded.className === target.className
        ? loaded.content
        : '';
    if (methodName) {
      const definitionLine = code ? findMethodDefinitionLine(code, { methodName }) : 0;
      if (definitionLine > 0) {
        applyCodeHighlight(definitionLine, methodName);
      }
    } else {
      const typeLine = code ? findTypeDeclarationLine(code, target.className) : 0;
      if (typeLine > 0) {
        applyCodeHighlight(typeLine);
      } else if (code) {
        message.info(`未在 ${target.className} 中找到类型声明`);
      }
    }
  }, [
    currentSearchParams,
    currentSourceCode,
    fetchSourceCodeForProject,
    handleGoToGoDefinition,
    handleGoToPythonDefinition,
    loadedSourceRef,
  ]);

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
      // 边上没有调用行号时，只有库类汇点才走「打开调用方」：项目内方法的末跳仍优先打开它自己的文件
      const librarySink = looksLikeLibraryClass(filePath);
      if ((callSiteLine > 0 || librarySink) && prevHop.className) {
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
          callerLogicalId: prevHop.logicalId || undefined,
          primaryLine: prevHop.line > 0 ? prevHop.line : undefined,
          entryName: csharpNodeEntryName(prevHop),
          onMeta: (meta) => {
            locateMetaRef.current = meta;
          },
        }).then((fetchedCallSiteLine) => {
          if (isDecompiledSource(prevHop.className)) {
            // 反编译：主高亮 = 调用方方法定义行（pending 按名 + 参数类型解析），
            // 次高亮 = 调用汇点的行（后端 AST 定位；未定位到时如实提示，不落到别处）。
            // 不退到调用图记录的行号：它是扫描时的原始源码行，与反编译文本不逐行对应
            recordTextAnchor(
              prevHop.className,
              prevHop.methodName,
              prevHop.logicalId,
              fetchedCallSiteLine
            );
            const sinkArgCount = paramTypesOfNodeLogicalId(sinkLogicalId)?.length ?? null;
            applyCodeHighlight(
              0,
              prevHop.methodName || undefined,
              fetchedCallSiteLine > 0 ? { line: fetchedCallSiteLine } : undefined,
              { callChainHop: hopIndex, primaryParamTypes: prevParamTypes }
            );
            setCallSiteNotice(
              describeCallSiteNotice(fetchedCallSiteLine, locateMetaRef.current, sinkArgCount)
            );
          } else {
            const resolvedCallSiteLine = callSiteLine > 0 ? callSiteLine : fetchedCallSiteLine;
            applyCodeHighlight(
              resolvedCallSiteLine,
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
      // 调用方 logicalId：混淆类同名重载多时，后端据此把调用点限定到本跳对应的重载
      callerLogicalId: currentHop.logicalId || undefined,
      primaryLine: currentHop.line > 0 ? currentHop.line : undefined,
      entryName: csharpNodeEntryName(currentHop),
      onMeta: (meta) => {
        locateMetaRef.current = meta;
      },
    }).then((fetchedCallSiteLine) => {
      if (isDecompiledSource(filePath)) {
        // 反编译内容：字节码行号不可用。主高亮 = 本跳方法定义行（pending 按名 + 参数类型解析），
        // 次高亮 = 调用下一跳的行（后端 AST 定位；未定位到时如实提示，不落到别处）。
        // 不退到调用图记录的 CALLS 边行号：它是扫描时的原始源码行，与反编译文本不逐行对应
        // （16623 第 8 跳记录 491、反编译文本里实际调用在别处，按名字核对文本也拦不住混淆类里满屏的 a(）
        recordTextAnchor(
          filePath,
          currentHop.methodName,
          currentHop.logicalId,
          fetchedCallSiteLine
        );
        applyCodeHighlight(
          0,
          currentHop.methodName || undefined,
          fetchedCallSiteLine > 0 ? { line: fetchedCallSiteLine } : undefined,
          { callChainHop: hopIndex, primaryParamTypes: currentParamTypes }
        );
        const nextArgCount = paramTypesOfNodeLogicalId(nextLogicalId)?.length ?? null;
        setCallSiteNotice(
          describeCallSiteNotice(fetchedCallSiteLine, locateMetaRef.current, nextArgCount)
        );
        return;
      }
      if (!nextNode && hopIndex > 0 && sourceLoadFailedFor(filePath)) {
        // 末跳自己的文件打不开（库类 / 无源码）：退到上一跳，展示它调用汇点的位置
        message.info('该汇点没有可展示的源码，已定位到调用它的位置');
        navigateCallChainHop(projectId, callGraph, hopIndex - 1);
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
              链处置：{CHAIN_VERDICT_META[chainMatch.verdict as keyof typeof CHAIN_VERDICT_META].label}
            </Tag>
            {chainMatch.verdict === 'REFUTED' && (
              <>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {REFUTE_REASON_LABELS[chainMatch.refuteReason ?? ''] ?? '已否决'}
                </Text>
                {(chainMatch.evidenceRefs ?? []).map((ref, i) => {
                  const text = chainEvidenceText(ref);
                  if (!text) return null;
                  const evidenceRef: AiEvidenceRef = {
                    key: `${chainMatch.chainId}-ev-${i}`,
                    file: ref.file || '',
                    functionName: null,
                    snippet: null,
                    description: null,
                    line: typeof ref.lineStart === 'number' ? ref.lineStart : null,
                    lineEnd: typeof ref.lineEnd === 'number' ? ref.lineEnd : null,
                    chainId: chainMatch.chainId,
                  };
                  return (
                    <span
                      key={evidenceRef.key}
                      style={{ display: 'inline-flex', alignItems: 'center', gap: 2, maxWidth: '100%' }}
                    >
                      {/* 证据位置：单击在代码面板定位；复制走独立图标，不再占用单击 */}
                      <Text
                        code
                        style={{ fontSize: 11, cursor: 'pointer' }}
                        title="在代码面板打开所在类并定位到本链落在该类的方法"
                        onClick={() => locateAiEvidence(evidenceRef)}
                      >
                        {text}
                      </Text>
                      <Tooltip title="复制证据位置">
                        <Button
                          type="text"
                          size="small"
                          icon={<CopyOutlined />}
                          aria-label="复制证据位置"
                          style={{ padding: '0 4px', height: 18, color: tokens.color.text.tertiary }}
                          onClick={() => copyText(text, '已复制证据位置')}
                        />
                      </Tooltip>
                    </span>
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
          // 链序为 入口→sink；单节点链（深度 0 路径）只有命中项本身，不标来源 / 污点源
          const tagLabel =
            nodeOrder.length === 1
              ? '命中项'
              : index === nodeOrder.length - 1
                ? '污点源'
                : index === 0
                  ? '来源'
                  : '跟踪';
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

          // 节点行两行显示：方法名一行、类路径一行（长类名不再靠省略号截掉方法名）；复制走行尾图标
          const primaryText = methodIsFileScope || !methodName ? classLeaf : methodName;
          const handleNodeClick = () => {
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
                <div style={{ flex: 1, minWidth: 0 }} title={displayText}>
                  <div
                    style={{
                      fontSize: compact ? 11 : 12,
                      color: isEndpoint
                        ? (index === 0 ? tokens.color.risk.high.fg : tokens.color.risk.medium.fg)
                        : tokens.color.text.secondary,
                      fontFamily: 'monospace',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {primaryText}
                  </div>
                  {className && methodName && !methodIsFileScope && (
                    <div
                      style={{
                        fontSize: compact ? 10 : 11,
                        color: tokens.color.text.tertiary,
                        fontFamily: 'monospace',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {className}
                    </div>
                  )}
                </div>
                <Tooltip title="复制节点标识">
                  <Button
                    type="text"
                    size="small"
                    icon={<CopyOutlined />}
                    aria-label="复制节点标识"
                    style={{ padding: '0 4px', height: 18, flexShrink: 0, color: tokens.color.text.tertiary }}
                    onClick={(e) => {
                      e.stopPropagation();
                      copyText(displayText, '已复制');
                    }}
                  />
                </Tooltip>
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

  // ── 处置（详情面板动作栏与左栏右键改状态共用同一套逻辑）────────────────────
  /** 每次台账写入成功后递增：详情面板据此重取台账与流水 */
  const [ledgerRevision, setLedgerRevision] = useState(0);
  const [dispositionRequest, setDispositionRequest] = useState<DispositionRequest | null>(null);
  /** AI 证据定位待匹配的片段：证据所在文件加载完成后，按片段文本匹配到行 */
  const [pendingSnippet, setPendingSnippet] = useState<{
    className: string;
    snippet: string;
    methodName?: string;
  } | null>(null);
  const disposition = useFindingDisposition({
    projectId,
    setDefects,
    setSelectedVulnerability,
    onDispositionChanged: props.onDispositionChanged,
    onRequestScan: props.onRequestScan,
    onLedgerChanged: () => setLedgerRevision((value) => value + 1),
  });
  /** 详情面板动作栏：对当前选中的漏洞打开处置弹窗 */
  const openDisposition = (kind: DispositionKind) => {
    if (!selectedVulnerability) {
      return;
    }
    setDispositionRequest((prev) => ({
      kind,
      record: selectedVulnerability,
      nonce: (prev?.nonce ?? 0) + 1,
    }));
  };

  // 深链定位：父组件给出目标快照行；nonce 变化即触发一次「选中并展开详情」。
  // 该行被当前筛选筛掉时先重置筛选再选中（侧栏里也能看到它）；该行尚未加载时静默等待，
  // 等下一次 allDefects 更新再试。有定位请求时以定位请求为准（优先于「空状态默认选中」）。
  const handledLocateNonceRef = useRef<number | null>(null);
  const latestItemClickRef = useRef(handleDefectItemClick);
  useEffect(() => {
    latestItemClickRef.current = handleDefectItemClick;
  });
  const { defectId: locateDefectId, nonce: locateNonce } = props.locateRequest ?? {};
  const locateAllDefects = props.allDefects;
  const locateHasFilter = activeFilterCount > 0;
  useEffect(() => {
    if (props.locateRequest == null || locateDefectId == null || locateNonce == null) return;
    if (handledLocateNonceRef.current === locateNonce) return;
    const target = locateAllDefects.find((item) => item.id === locateDefectId);
    if (!target) return;
    handledLocateNonceRef.current = locateNonce;
    if (locateHasFilter) {
      setFilters(EMPTY_DEFECT_FILTERS);
    }
    // 左栏切到该行所属的漏洞类型分组并展开
    const group =
      props.defectTypes.find(
        (type) => type.value !== 'all' && matchesVulnerabilityTypeGroup(target.ruleType || target.type, type.value)
      )?.value ?? 'all';
    setActiveTab(group);
    setDefectTypeCollapseKeys([group]);
    latestItemClickRef.current(target);
    // 深链进入时页面停在顶部，而行可能在首屏之下：把左栏选中行滚进可视区（只滚必要的距离）。
    // 列表是虚拟滚动，行要等列表内部先滚到才会渲染出来；行出现后上方内容还会陆续渲染把它往下推，
    // 所以在 2 秒内逐帧跟着：只要掉出可视区就再滚回来。
    // 晚两帧再开始：handleDefectItemClick 会在第二帧把页面滚回原位，要先让它滚完
    let tries = 0;
    const revealStartedAt = performance.now();
    const revealSelectedRow = () => {
      const row = document.querySelector('.defect-sidebar-row.is-selected');
      if (row) {
        const rect = row.getBoundingClientRect();
        if (rect.top < 0 || rect.bottom > window.innerHeight) {
          row.scrollIntoView({ block: 'nearest' });
        }
      }
      tries += 1;
      if (tries < 120 && performance.now() - revealStartedAt < 2000) {
        window.requestAnimationFrame(revealSelectedRow);
      }
    };
    window.requestAnimationFrame(() => window.requestAnimationFrame(revealSelectedRow));
  }, [
    props.locateRequest,
    locateDefectId,
    locateNonce,
    locateAllDefects,
    locateHasFilter,
    props.defectTypes,
    setFilters,
    setActiveTab,
    setDefectTypeCollapseKeys,
  ]);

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
    // 与「筛选配置」面板同源：配置里有哪些项，芯片与命中数就有哪些
    const enabled = DEFECT_QUICK_FILTER_OPTIONS.filter((option) => visibleQuickFilterKeys.includes(option.key));
    if (enabled.length === 0) return counts;
    for (const option of enabled) counts[option.key] = 0;
    for (const item of allDefects) {
      const severity = (item.severity || '').toUpperCase();
      const status = item.status || 'open';
      const conclusion = classifyAiConclusion(item);
      const hitClass = classifyHit(item.hit, item.proofStatus);
      const inputSourceMark = normalizeInputSourceMark(item.inputSourceMark);
      const pathTotal = item.pathTotal ?? null;
      const pathCompleted = item.pathCompleted ?? null;
      for (const option of enabled) {
        const presetFilters = QUICK_FILTER_FILTERS[option.key];
        let match = true;
        if (presetFilters.severities?.length) match = match && presetFilters.severities.includes(severity);
        if (match && presetFilters.statuses?.length) match = match && presetFilters.statuses.includes(status);
        if (match && presetFilters.aiConclusions?.length) match = match && presetFilters.aiConclusions.includes(conclusion);
        if (match && presetFilters.hits?.length) match = match && presetFilters.hits.includes(hitClass);
        if (match && presetFilters.inputSourceMark?.length) {
          match = match && presetFilters.inputSourceMark.includes(inputSourceMark);
        }
        if (match && presetFilters.suggestionMismatch) {
          match = match && Boolean(item.aiSuggestedStatus && item.aiSuggestedStatus !== status);
        }
        // 与 filterDefects 同口径：无路径统计（存量/无证据）不匹配多路径/部分路径
        if (match && presetFilters.pathMulti) match = match && (pathTotal ?? 0) > 1;
        if (match && presetFilters.pathPartial) {
          match = match && (pathCompleted ?? 0) > 0 && (pathCompleted ?? 0) < (pathTotal ?? 0);
        }
        if (match) counts[option.key] += 1;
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
    filters.inputSourceMark.forEach((value) => {
      tokens.push({
        key: `inputSourceMark:${value}`,
        label: INPUT_SOURCE_MARK_OPTIONS.find((item) => item.value === value)?.label ?? value,
        clear: () => setFilters((prev) => ({
          ...prev,
          inputSourceMark: prev.inputSourceMark.filter((item) => item !== value),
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

  /**
   * 左栏右键改状态、未关联台账行的「改状态」：复用同一套处置逻辑。
   * 矩阵内有对应动作的转换走处置弹窗（误报、标记已修复等必填理由并确认）；
   * 矩阵外的转换只给未关联台账的快照行保留「直接改状态」。
   */
  const requestStatusChange = (id: number, rawStatus: string) => {
    const record = defectsById.get(id);
    const target = normalizeStatus(rawStatus);
    if (!record || !target || statusOrDefault(record.status) === target) {
      return;
    }
    if (!hasPermission('vulnerability:update_status')) {
      message.warning('没有处置权限');
      return;
    }
    const linked = hasLinkedFinding(record.findingId);
    const plan = planStatusChange(record.status, target);
    if (!plan) {
      message.warning(
        `「${vulnerabilityStatusLabel(record.status)}」不能改为「${vulnerabilityStatusLabel(target)}」，请使用动作栏里的处置动作`
      );
      return;
    }
    if (plan.action === 'direct') {
      if (linked) {
        message.info('该转换不在处置动作内：已关联台账的漏洞请用动作栏处置，或用「撤销」回到上一状态');
        return;
      }
      void disposition.snapshotDirect(record, target).catch((error: unknown) => {
        // 403 一律是「没有处置权限」；其余显示后端 message
        message.error(describeSubmitError(error, `${UPDATE_STATUS_PERMISSION_NAME}失败`));
      });
      return;
    }
    const snapshot = linked
      ? undefined
      : {
          status: target,
          // 已修复：疑似已修复 → 确认修复（code_fixed）；其余是未经复测的人工关闭（manual_closed）
          resolutionType:
            target === 'fixed' ? (plan.action === 'confirm_fixed' ? 'code_fixed' : 'manual_closed') : undefined,
        };
    setDispositionRequest((prev) => ({
      kind: plan.action,
      record,
      snapshot,
      nonce: (prev?.nonce ?? 0) + 1,
    }));
  };

  /**
   * AI 证据定位：在源码区打开证据所在文件。
   * - 证据是 Java 源码路径：转成类全名再取源码（class 制品项目取到的是反编译文本）。链级证据只有文件和行号，
   *   行号是 AI 读到的片段内的行号，与面板显示的源码不逐行对应——反编译时不按行号高亮，
   *   改为定位到该链落在该类的节点方法；原始源码项目沿用行号。
   * - 其它证据：自带行号且目标文件已加载（非反编译）时直接用行号；否则先按 function_name 文本锚定，
   *   再由 pendingSnippet 按片段文本匹配到行。
   */
  const locateAiEvidence = (ref: AiEvidenceRef) => {
    const pid = searchParams.get('projectId');
    if (!pid) {
      message.warning('缺少项目 ID，无法定位证据');
      return;
    }
    const methodName = ref.functionName || undefined;
    const lineNumber = typeof ref.line === 'number' && ref.line > 0 ? ref.line : 0;
    openCodePanel();

    const evidenceClass = evidenceFileToClassName(ref.file);
    if (evidenceClass) {
      let evidenceMethod = methodName;
      let paramTypes: string[] | null = null;
      if (!evidenceMethod && ref.chainId) {
        const chain = selectedChainDispositions?.find((item) => item.chainId === ref.chainId);
        for (const key of chain?.nodeKeys ?? []) {
          const parsed = parseNodeKey(key);
          if (parsed?.className !== evidenceClass) continue;
          evidenceMethod = parsed.methodName || undefined;
          paramTypes = jvmParamTypesOf(key);
          break;
        }
      }
      const highlightOptions = { callChainHop: null, primaryParamTypes: paramTypes };
      applyCodeHighlight(0, evidenceMethod, undefined, highlightOptions);
      setPendingSnippet(null);
      void fetchSourceCode(pid, evidenceClass, { methodName: evidenceMethod }).then(() => {
        if (lineNumber > 0 && !isDecompiledSource(evidenceClass)) {
          applyCodeHighlight(lineNumber, evidenceMethod, undefined, { callChainHop: null });
          return;
        }
        // 类已加载时正文不再变化：重新登记 pending，让声明行解析再跑一次
        applyCodeHighlight(0, evidenceMethod, undefined, highlightOptions);
        setCallSiteNotice({
          kind: 'evidence',
          tone: 'info',
          text: describeEvidenceLocate(ref, evidenceMethod ?? null),
        });
      });
      return;
    }
    if (lineNumber > 0 && graphLineUsableFor(ref.file)) {
      applyCodeHighlight(lineNumber, methodName, undefined, { callChainHop: null });
      setPendingSnippet(null);
      return;
    }
    applyCodeHighlight(0, methodName, undefined, { callChainHop: null });
    setPendingSnippet(ref.snippet ? { className: ref.file, snippet: ref.snippet, methodName } : null);
    void fetchSourceCode(pid, ref.file, {
      methodName,
      primaryLine: lineNumber > 0 ? lineNumber : undefined,
    }).then((callSiteLine) => {
      if (lineNumber > 0 && !isDecompiledSource(ref.file)) {
        applyCodeHighlight(lineNumber, methodName, undefined, { callChainHop: null });
      } else if (!ref.snippet && callSiteLine > 0 && isDecompiledSource(ref.file)) {
        applyCodeHighlight(callSiteLine, methodName, undefined, { callChainHop: null });
      }
    });
  };

  // 证据定位请求（AI 审计抽屉里点链级证据位置）：nonce 变化即定位一次
  const handledEvidenceNonceRef = useRef<number | null>(null);
  const latestLocateEvidenceRef = useRef(locateAiEvidence);
  useEffect(() => {
    latestLocateEvidenceRef.current = locateAiEvidence;
  });
  useEffect(() => {
    const request = props.evidenceLocateRequest;
    if (request == null || handledEvidenceNonceRef.current === request.nonce) return;
    handledEvidenceNonceRef.current = request.nonce;
    latestLocateEvidenceRef.current(request.ref);
  }, [props.evidenceLocateRequest]);

  /** callGraph 侧栏解析缓存（P2-D3）：defectId → { 原始字符串引用, 解析产物 }，引用不变复用 */
  const callGraphParseCacheRef = useRef(
    new Map<number, { source: string; paths: DefectSidebarPath[] | null; coverage: DefectSidebarPathCoverage | null }>()
  );

  /** 路径清单（defectId → 调用图路径）与各自的截断事实：同一次解析得出，引用未变的行复用缓存。 */
  const sidebarPathIndex = useMemo(() => {
    const pathsByDefectId = new Map<number, DefectSidebarPath[]>();
    const coverageByDefectId = new Map<number, DefectSidebarPathCoverage>();
    defects.forEach((defect) => {
      if (!defect.callGraph) return;
      // 内存整改 P2-D3：按 defectId 缓存解析结果（callGraph 字符串引用未变即复用）——
      // defects 数组身份每次补页/回写都会变化，逐条 30KB+ JSON.parse 是 O(n) 重算热点
      const cached = callGraphParseCacheRef.current.get(defect.id);
      if (cached && cached.source === defect.callGraph) {
        if (cached.paths) {
          pathsByDefectId.set(defect.id, cached.paths);
          if (cached.coverage) coverageByDefectId.set(defect.id, cached.coverage);
        }
        return;
      }
      try {
        const rawCallGraph = JSON.parse(defect.callGraph) as CallGraphRecord;
        if (!rawCallGraph.mapperCallerGraph?.chains?.length) {
          callGraphParseCacheRef.current.set(defect.id, { source: defect.callGraph, paths: null, coverage: null });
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
        // 截断事实只认接口的 truncated / total：链路行去重后条数本来就可能少于行数，不能按条数推断
        const coverage = describeCallGraphPathCoverage(defect.callGraph, sidebarPaths.length);
        callGraphParseCacheRef.current.set(defect.id, { source: defect.callGraph, paths: sidebarPaths, coverage });
        pathsByDefectId.set(defect.id, sidebarPaths);
        if (coverage) coverageByDefectId.set(defect.id, coverage);
      } catch {
        // 单条漏洞的调用图异常不影响侧栏其它内容。
      }
    });
    return { pathsByDefectId, coverageByDefectId };
  }, [defects]);

  /** 左栏路径清单的截断事实（只认接口的 truncated 标志；后端未带上该标志时为空，不提示） */
  const selectedSidebarPathCoverage = selectedVulnerability
    ? sidebarPathIndex.coverageByDefectId.get(selectedVulnerability.id) ?? null
    : null;

  /** 选中漏洞的调用图路径（与详情页路径清单同一排序）；链处置汇总用它数出「对应得上」的链数。
   *  AI 通道数据源：链处置优先，缺判定时回退 AI 审计单元（pathResults）——链契约通道
   *  未启用的部署里逐路径结论只在审计单元里，不回退会与右栏 AI 结论卡互相矛盾。 */
  const selectedCallGraphPaths = useMemo(
    () =>
      selectedVulnerability
        ? buildPathList(
            selectedVulnerability.callGraph,
            selectedVulnerability.pathChains,
            selectedChainDispositions,
            parseAiPathUnits(selectedVulnerability.aiAuditResult)
          )
        : [],
    [selectedVulnerability, selectedChainDispositions]
  );
  const selectedChainSummary = useMemo(
    () =>
      selectedChainDispositions && selectedChainDispositions.length > 0
        ? summarizeChainDispositions(selectedChainDispositions, selectedCallGraphPaths)
        : null,
    [selectedChainDispositions, selectedCallGraphPaths]
  );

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

  /** 台账各处置状态的数量（ops-metrics.triage → 统一状态词表的 7 个键） */
  const ledgerStatusCount = (statusKey: string): number => {
    const triage = ledgerTriage ?? {};
    switch (statusKey) {
      case 'open':
        return triage.open ?? 0;
      case 'confirmed':
        return triage.confirmed ?? 0;
      case 'fixed_candidate':
        return triage.pendingAutoClose ?? 0;
      case 'false_positive':
        return triage.falsePositive ?? 0;
      case 'fixed':
        return triage.fixed ?? 0;
      case 'ignored':
        return triage.ignored ?? 0;
      case 'risk_accepted':
        return triage.riskAccepted ?? 0;
      default:
        return 0;
    }
  };

  /** 「检测详情」里代码规模两行的取值：统计中 / 可用 / 不可用（写明原因，不拿 0 充数） */
  const codeStatsRows = useMemo(() => {
    if (codeStats.status === 'loading') {
      return { files: '统计中…', lines: '统计中…', muted: true };
    }
    const unavailable = (reason: string) => ({ files: '—', lines: `—（${reason}）`, muted: true });
    if (codeStats.status === 'error') {
      return unavailable(codeStats.message);
    }
    const stats = codeStats.stats;
    if (!stats.available) {
      return unavailable(stats.reason || '未取到代码规模');
    }
    const incomplete = stats.truncated ? '（超出读取上限，结果不完整）' : '';
    return {
      files: `${(stats.sourceFiles ?? 0).toLocaleString()}${incomplete}`,
      lines: `总 ${(stats.totalLines ?? 0).toLocaleString()} · 非空 ${(stats.nonBlankLines ?? 0).toLocaleString()}${incomplete}`,
      muted: false,
    };
  }, [codeStats]);

  /**
   * 「修复建议」一行显示什么：规则建议有效就用它；否则回填 AI 审计结果里的修复建议（界面标 AI 来源）；
   * 都没有返回 null、整行不显示。规则名集合加载中先不显示（避免规则名闪现），加载失败按记录本身判定。
   */
  const repairAdvice = useMemo<PickedRepairAdvice | null>(() => {
    if (!props.selectedVulnerability) {
      return null;
    }
    if (ruleNames.status === 'loading') {
      return null;
    }
    return pickRepairAdvice(
      props.selectedVulnerability,
      parseAiAuditResult(props.selectedVulnerability.aiAuditResult),
      ruleNames.status === 'ready' ? ruleNames.names : undefined
    );
  }, [props.selectedVulnerability, ruleNames]);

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

  /** hopIndex：抽屉画布里点了某个节点时定位到该跳；缺省停在路径第一跳 */
  const handleSidebarPathSelect = (defectId: number, pathKey: string, hopIndex = 0) => {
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
          hopIndex
        );
      }
    } catch (error) {
      console.error('解析调用路径失败:', error);
    }
  };

  // 路径选中请求：父组件给出目标路径（AI 审计抽屉里点「对应路径 ③」）；nonce 变化即选中一次。
  // 该行的调用图还没取回时静默等待，等下一次 defects 更新再试。
  const handledPathSelectNonceRef = useRef<number | null>(null);
  const latestSidebarPathSelectRef = useRef(handleSidebarPathSelect);
  useEffect(() => {
    latestSidebarPathSelectRef.current = handleSidebarPathSelect;
  });
  useEffect(() => {
    const request = props.pathSelectRequest;
    if (request == null || handledPathSelectNonceRef.current === request.nonce) return;
    const target = defectsById.get(request.defectId);
    if (!target?.callGraph) return;
    handledPathSelectNonceRef.current = request.nonce;
    latestSidebarPathSelectRef.current(request.defectId, request.pathKey, request.hopIndex ?? 0);
  }, [props.pathSelectRequest, defectsById]);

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
  // 跳转按钮在链的两端只置灰、不禁用：点了会有「已是第一跳 / 最后一跳」提示
  const mutedHopButtonStyle = (muted: boolean) =>
    muted
      ? { color: tokens.color.text.tertiary, borderColor: tokens.color.border.default, background: 'transparent' }
      : {};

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

  // AI 证据片段定位：证据所在文件加载完成后，按 code_snippet 文本匹配到行并替换方法名锚定；
  // 匹配不到则保留方法名锚定（函数定义行），不乱定位
  useEffect(() => {
    if (!pendingSnippet || !currentSourceCode) return;
    if (loadedSourceRef.current?.className !== pendingSnippet.className) return;
    const line = findSnippetLine(currentSourceCode, pendingSnippet.snippet);
    if (line > 0) {
      setHighlightTargets((prev) => [
        ...prev.filter((target) => target.role !== 'primary'),
        { line, role: 'primary' },
      ]);
      setPendingHighlights((prev) => prev.filter((pending) => pending.role !== 'primary'));
    } else {
      message.info(
        `未在源码中匹配到该证据片段${pendingSnippet.methodName ? `，已定位到方法 ${pendingSnippet.methodName}` : ''}`
      );
    }
    setPendingSnippet(null);
  }, [currentSourceCode, pendingSnippet, loadedSourceRef]);

  useEffect(() => {
    if (!currentSourceCode || pendingHighlights.length === 0) return;

    const resolved: HighlightTarget[] = [];
    const stillPending: PendingHighlight[] = [];

    let resolvedPrimaryLine =
      highlightTargets.find((target) => target.role === 'primary')?.line ?? 0;
    // 主高亮解析后的提示：定义了但当前文本里没有对应声明 / 命中的是接口或抽象方法声明
    let nextPrimaryNotice: LocateNotice | null | undefined;

    pendingHighlights
      .filter((pending) => pending.role === 'primary')
      .forEach((pending) => {
        // 重载消歧：pending 携带 logicalId 参数类型时按参数个数/类型选定义行，
        // 否则取第一个定义形态的声明；调用点不算定义行
        const line = findMethodDefinitionLine(currentSourceCode, {
          methodName: pending.methodName,
          paramTypes: pending.paramTypes ?? null,
        });
        if (line > 0) {
          resolved.push({ line, role: 'primary' });
          resolvedPrimaryLine = line;
          const block = extractMethodBlock(currentSourceCode, line);
          nextPrimaryNotice = block && !block.text.includes('{')
            ? { kind: 'abstract-declaration', tone: 'info', text: `该节点是接口/抽象方法声明，无方法体（第 ${line} 行）` }
            : null;
        } else {
          stillPending.push(pending);
          nextPrimaryNotice = {
            kind: 'method-not-found',
            tone: 'warning',
            text: `未在当前文件找到方法声明：${pending.methodName}`,
          };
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

    if (nextPrimaryNotice !== undefined) {
      setPrimaryNotice(nextPrimaryNotice);
    }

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
  // 滚动定位优先落在调用行（次高亮）：它是链上真正发生调用的位置，方法较长时离定义行可能很远；
  // 超大文件按行虚拟渲染只展示目标行附近的窗口，落在定义行会让调用行根本不在画面里
  const secondaryHighlightLine =
    highlightTargets.find((target) => target.role === 'secondary')?.line ?? 0;
  const scrollToHighlightLine = secondaryHighlightLine || primaryHighlightLine;

  // 跳转定位（普通渲染模式）：等待高亮行渲染出来后把容器滚动到居中。
  // 旧实现只在依赖变化时试一次（固定 150ms），多类场景下永久错过：
  // 1) 源码异步拉取 / react-syntax-highlighter 大文件高亮渲染超过该窗口，目标行尚不存在；
  // 2) 同文件同行跳转（帧跳→sink 跳）行号不变，且 fetchSourceCode 缓存短路不更新
  //    sourceCode，effect 依赖完全不变、不再重跑；
  // 3) 非 sink 跳节点自身无行号时主高亮走 pending（方法名文本定位），可见高亮
  //    是 secondary（调用点行）——只认 primary 会永不定位。
  // 整改：以「跳转意图」（activeCallChainHop / highlightTargets 引用）为触发信号，
  // 有界重试直至目标行出现再定位（secondary 调用行优先、primary 兜底）；文件切换先复位
  // scrollTop，杜绝上一文件的滚动残留。
  useEffect(() => {
    if (shouldUseVirtualizedCodeViewer) return;
    const container = codeContainerRef.current;
    if (container) {
      container.scrollTop = 0;
      // 文件切换时复位横向滚动，避免新文件沿用上一文件的偏移
      if (lastScrollClassRef.current !== props.currentSourceClass) {
        container.scrollLeft = 0;
        lastScrollClassRef.current = props.currentSourceClass;
      }
    }
    if (!highlightTargets.some((target) => target.line > 0)) return;
    let attempts = 0;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const locate = () => {
      if (cancelled) return;
      const c = codeContainerRef.current;
      const el = (c?.querySelector('[data-line-highlight="secondary"]')
        ?? c?.querySelector('[data-line-highlight="primary"]')) as HTMLElement | null;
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
  }, [
    shouldUseVirtualizedCodeViewer,
    currentSourceCode,
    props.currentSourceClass,
    activeCallChainHop,
    highlightTargets,
  ]);

  // card styles from theme
  const cardStyle = s.card;
  const isEvidence = (props.variant ?? 'evidence') === 'evidence';

  return (
    <>
    <Row className="defect-audit-workbench" gutter={[20, 20]}>
      {/* 左侧：缺陷审计视图（搜索、快捷范围、类型清单）——证据面板里由「漏洞」页的队列负责导航，不再重复一份 */}
      {!isEvidence && (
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
                  {DEFECT_QUICK_FILTER_OPTIONS.filter((option) =>
                    visibleQuickFilterKeys.includes(option.key)
                  ).map((option) => {
                    const presetFilters = QUICK_FILTER_FILTERS[option.key];
                    const active = filtersMatchPreset(filters, presetFilters);
                    const count = scopeCounts[option.key] ?? 0;
                    const chipClass = [
                      'defect-scope-chip',
                      active ? 'is-active' : '',
                      option.key === 'high-pending' ? 'is-risk' : '',
                      count === 0 && !active ? 'is-empty' : '',
                    ]
                      .filter(Boolean)
                      .join(' ');
                    const tip = QUICK_FILTER_TIPS[option.key];
                    const title = [
                      tip ? `${tip}；` : '',
                      active ? '点击取消该范围' : '点击按此范围筛选',
                    ].join('');
                    return (
                      <button
                        key={option.key}
                        type="button"
                        className={chipClass}
                        aria-pressed={active}
                        title={title}
                        onClick={() => (active ? resetFilters() : applyQuickFilter(presetFilters))}
                      >
                        <span className="defect-scope-chip__label">{option.label}</span>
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
              <div style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: 8 }}>
                {reviewReauditing && reviewReaudit.progress && reviewReaudit.progress.total > 0 ? (
                  <Text type="secondary" style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}>
                    已审 {reviewReaudit.progress.current} / {reviewReaudit.progress.total}
                  </Text>
                ) : null}
                <Tooltip title="对本项目全部「需人工复核」的漏洞按复核分桶定向重审（含「审计失败」「预算熔断」桶兜底；服务端只筛复核行，不影响其他结论）">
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
                          // 2026-12 暂停续跑：存量预算熔断行（懒修正归桶）一并定向重审捞回
                          'BUDGET_EXCEEDED',
                        ],
                      });
                    }}
                  >
                    批量重审需人工复核项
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
                      <span className="defect-filter-field__label">引擎判定</span>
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
                  {/* 「可达性」（输入源标记）在筛选配置里可以勾选，此前抽屉里却没有对应控件：勾了也无处可选 */}
                  {showAdvancedFilter('inputSourceMark') && (
                    <div className="defect-filter-field">
                      <span className="defect-filter-field__label">可达性</span>
                      <Select
                        mode="multiple"
                        allowClear
                        size="small"
                        maxTagCount="responsive"
                        placeholder="全部"
                        value={filters.inputSourceMark}
                        options={INPUT_SOURCE_MARK_OPTIONS}
                        onChange={(value) => setFilters((prev) => ({ ...prev, inputSourceMark: value }))}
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
                        selectedLineNote={selectedLineNote}
                        expandedItemId={selectedVulnerability?.id ?? null}
                        expandedPaths={
                          selectedVulnerability
                            ? sidebarPathIndex.pathsByDefectId.get(selectedVulnerability.id)
                            : undefined
                        }
                        expandedPathCoverage={selectedSidebarPathCoverage}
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
                        onStatusChange={requestStatusChange}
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
              {selectedChainSummary && (() => {
                const summary = selectedChainSummary;
                return (
                  <span style={{ marginLeft: 12, display: 'inline-flex', gap: 4, flexWrap: 'wrap' }}>
                    <span style={{ fontSize: 12, color: tokens.color.text.tertiary }}>链处置</span>
                    <Tag color={CHAIN_VERDICT_META.CONFIRMED.color} style={{ margin: 0 }}>确认 {summary.CONFIRMED}</Tag>
                    <Tag color={CHAIN_VERDICT_META.REFUTED.color} style={{ margin: 0 }}>已否决 {summary.REFUTED}</Tag>
                    <Tag color={CHAIN_VERDICT_META.INCONCLUSIVE.color} style={{ margin: 0 }}>存疑 {summary.INCONCLUSIVE}</Tag>
                    <Tag style={{ margin: 0 }}>AI 未判定 {summary.undisposed}</Tag>
                    {/* 链处置按后端保存的调用链逐条计数，左侧路径清单来自调用图：两边按节点序列对应，对不上的不强行匹配 */}
                    <Tooltip
                      title={
                        '链处置：按后端保存的调用链逐条计数，与 AI 审计抽屉、批次报告同一口径。' +
                        '「调用图路径」来自调用图（主链 + 同漏洞编号的其它链路行，按节点序列去重，最多列出 21 条），多条时在左侧清单里切换，条数不必等于链数。' +
                        `这里只统计节点序列与某条路径一致的链：${summary.matched} 条；其余 ${summary.total - summary.matched} 条链不在列出的路径里。`
                      }
                    >
                      <span style={{ fontSize: 12, color: tokens.color.text.tertiary, fontVariantNumeric: 'tabular-nums' }}>
                        共 {summary.total} 条链，其中 {summary.matched} 条对应调用图路径
                      </span>
                    </Tooltip>
                    {/* TODO-095：黑板链视角入口（零门槛——不进查询控制台；独立页承载） */}
                    <a
                      style={{ marginLeft: 4, fontSize: 12, whiteSpace: 'nowrap' }}
                      onClick={() => {
                        // 带上 systemId 与漏洞台账 id：视角页的返回地址原样带回，审计页按 findingId 恢复选中
                        const chainQuery = new URLSearchParams();
                        if (selectedVulnerability?.id != null) chainQuery.set('defectId', String(selectedVulnerability.id));
                        const pid = searchParams.get('projectId');
                        if (pid) chainQuery.set('projectId', pid);
                        const sid = searchParams.get('systemId');
                        if (sid) chainQuery.set('systemId', sid);
                        if (selectedVulnerability?.findingId != null) {
                          chainQuery.set('findingId', String(selectedVulnerability.findingId));
                        }
                        const query = chainQuery.toString() ? `?${chainQuery.toString()}` : '';
                        navigateToBlackboard(`/blackboard-chain${query}`, {
                          state: {
                            defect: selectedVulnerability
                              ? {
                                  findingId: selectedVulnerability.findingId,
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
                      <PartitionOutlined /> 调用链路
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
      )}

      {/* 右侧：检测结果和审计情况 */}
      <Col xs={24} xl={isEvidence ? 24 : 16}>
        {(() => {
          // 证据面板只有详情：「检测结果摘要」与扫描概览重复，不再作为内页签
          const tabs = [
            ...(isEvidence
              ? []
              : [
            {
              key: 'summary',
              label: '检测结果摘要',
              children: (
            <Card
              style={cardStyle}
              styles={{ header: s.cardHeader, body: { padding: '20px' } }}
              title={<SectionTitle tokens={tokens}>检测结果摘要</SectionTitle>}
            >
              {/* 一行同源数字（结果体验 v2 §6.1）：与扫描概览「本次扫描检出」读同一份台账范围，
                  不再按快照行口径摆两排磁贴；检测细节收进下方可展开的折叠区。 */}
              <TaskDetectionLine
                summary={props.detectionSummary ?? { ready: false, total: 0, critical: 0, high: 0, medium: 0, low: 0 }}
                onOpenOverview={props.onOpenOverview}
                onOpenQueue={props.onOpenQueue}
                scopeNote="本行数字与扫描概览「本次扫描检出」同源（台账口径，只统计本次任务报出的条目，含已有处理状态）；下方「台账 · 处置进度」是项目全部台账（含历史），两者不是同一个分母。"
              />
              {defectsLoadProgress ? (
                <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
                  严重程度分布统计中：已加载 {defectsLoadProgress.loaded}/{defectsLoadProgress.total} 条
                </Text>
              ) : null}

              <Collapse
                ghost
                size="small"
                items={[
                  {
                    key: 'detail',
                    label: <Text type="secondary" style={{ fontSize: 12 }}>检测详情（用时、代码规模、类型分布、台账处置进度）</Text>,
                    children: (
                      <>
              {/* 台账处置进度：跨扫描的台账口径，与上面的同源数字不是同一个分母。
                  此前取的是本次扫描的原始行，且含「已分诊」——它包含已确认与误报，四格相加会重复计数。 */}
              <div style={{ marginBottom: 24 }}>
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
                  台账 · 处置进度（项目全部漏洞，含历史）
                </Text>
                {ledgerTriage ? (
                  <Space wrap size={[8, 8]}>
                    {VULNERABILITY_STATUS_OPTIONS.map((item) => (
                      <Tag
                        key={item.key}
                        color={vulnerabilityStatusTagColor(item.key)}
                        style={{ margin: 0, fontVariantNumeric: 'tabular-nums' }}
                      >
                        {item.label} {ledgerStatusCount(item.key).toLocaleString()}
                      </Tag>
                    ))}
                    {props.onOpenOpsBoard ? (
                      <Button
                        type="link"
                        size="small"
                        style={{ padding: 0, height: 'auto' }}
                        onClick={props.onOpenOpsBoard}
                      >
                        查看台账
                      </Button>
                    ) : null}
                  </Space>
                ) : (
                  <Text type="secondary" style={{ fontSize: 12 }}>台账处置进度暂不可用</Text>
                )}
              </div>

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
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>源文件数</Text>
                    </Space>
                    <Text
                      style={{
                        fontSize: 13,
                        color: codeStatsRows.muted ? tokens.color.text.tertiary : tokens.color.text.primary,
                        textAlign: 'right',
                      }}
                    >
                      {codeStatsRows.files}
                    </Text>
                  </div>
                  <div
                    style={{
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 12,
                      borderBottom: `1px solid ${tokens.color.border.divider}`,
                    }}
                  >
                    <Space>
                      <CodeOutlined style={{ color: tokens.color.text.tertiary, fontSize: 13 }} />
                      <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>代码行数</Text>
                    </Space>
                    <Text
                      style={{
                        fontSize: 13,
                        color: codeStatsRows.muted ? tokens.color.text.tertiary : tokens.color.text.primary,
                        textAlign: 'right',
                      }}
                      title="总行数含空行与注释；非空行是至少含一个非空白字符的行。测试代码计入，依赖与构建目录不计入。"
                    >
                      {codeStatsRows.lines}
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
                      {props.componentSummary
                        ? `组件 ${props.componentSummary.totalComponents ?? 0} / 漏洞 ${props.componentSummary.totalComponentVulns ?? 0}`
                        : '—'}
                    </Text>
                  </div>
                </div>
                      </>
                    ),
                  },
                ]}
              />
            </Card>
              ),
            },
                ]),
            {
              key: 'vulnerability-detail',
              label: '漏洞详情',
              children: (
                <>
              {defects.length > 0 ? (
                selectedVulnerability ? (
                  <FindingDetailPanel
                    record={selectedVulnerability}
                    projectId={projectId}
                    taskId={props.taskId}
                    aiAuditEnabled={aiAuditEnabled}
                    canUpdate={canUpdateStatus}
                    chainDispositions={selectedChainDispositions}
                    selectedPathKey={selectedCallGraphPathKey}
                    repairAdvice={repairAdvice}
                    ledgerRevision={ledgerRevision}
                    onLedgerChanged={() => setLedgerRevision((value) => value + 1)}
                    notifyApplicable={props.notifyApplicable}
                    onNotify={props.onNotify}
                    onRequestScan={props.onRequestScan}
                    onStartAiAudit={
                      props.onStartAiAudit ? () => props.onStartAiAudit?.(selectedVulnerability) : undefined
                    }
                    onOpenDisposition={openDisposition}
                    onAcceptSuggestion={() => disposition.acceptSuggestion(selectedVulnerability)}
                    onUndo={(previousStatus) => disposition.undo({ record: selectedVulnerability, previousStatus })}
                    onSnapshotStatusChange={(target) => requestStatusChange(selectedVulnerability.id, target)}
                    onSelectPath={(pathKey) => handleSidebarPathSelect(selectedVulnerability.id, pathKey)}
                    onLocateEvidence={locateAiEvidence}
                    lineNote={selectedLineNote}
                    hopNavigation={
                  <Space size={8}>
                    {/* 两端不再 disabled：点了给出「已是第一跳 / 最后一跳」提示，只做置灰 */}
                    <Tooltip title={canNavigatePrevHop ? '查看调用栈上一跳代码' : '已是调用栈第一跳'}>
                      <Button
                        type="default"
                        size="small"
                        icon={<LeftOutlined />}
                        aria-disabled={!canNavigatePrevHop}
                        onClick={handlePrevHop}
                        style={{ borderRadius: 6, fontSize: 13, ...mutedHopButtonStyle(!canNavigatePrevHop) }}
                      >
                        上一跳
                      </Button>
                    </Tooltip>
                    <Tooltip title={canNavigateNextHop ? '查看调用栈下一跳代码' : '已是调用栈最后一跳'}>
                      <Button
                        type="default"
                        size="small"
                        icon={<RightOutlined />}
                        aria-disabled={!canNavigateNextHop}
                        onClick={handleNextHop}
                        style={{ borderRadius: 6, fontSize: 13, ...mutedHopButtonStyle(!canNavigateNextHop) }}
                      >
                        下一跳
                      </Button>
                    </Tooltip>
                  </Space>
                    }
                    codeViewer={
                      <Collapse
                        activeKey={codeCollapseKeys}
                        onChange={(keys) => setCodeCollapseKeys(keys as string[])}
                        style={{ marginBottom: 16 }}
                        items={[
                          {
                            key: 'code-content',
                            label: (
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flex: 1 }}>
                                <CodeOutlined style={{ color: tokens.color.text.tertiary, flexShrink: 0 }} />
                                <span style={{ fontSize: 13, color: tokens.color.text.primary, flexShrink: 0 }}>代码内容</span>
                                {props.currentSourceClass && (
                                  <span
                                    title={props.currentSourceClass}
                                    data-testid="code-panel-class"
                                    style={{
                                      fontSize: 12,
                                      fontFamily: 'monospace',
                                      color: tokens.color.text.secondary,
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                      whiteSpace: 'nowrap',
                                      minWidth: 0,
                                    }}
                                  >
                                    {shortSourceClassLabel(props.currentSourceClass)}
                                  </span>
                                )}
                                {props.currentSourceClass && (
                                  <Tooltip title="复制类名">
                                    <Button
                                      type="text"
                                      size="small"
                                      icon={<CopyOutlined />}
                                      aria-label="复制类名"
                                      style={{ padding: '0 4px', height: 18, flexShrink: 0, color: tokens.color.text.tertiary }}
                                      onClick={(e) => {
                                        // 不让点击冒泡到折叠面板头，避免顺带收起代码内容
                                        e.stopPropagation();
                                        copyText(props.currentSourceClass, '已复制类名');
                                      }}
                                    />
                                  </Tooltip>
                                )}
                                {isDecompiledSource() && (
                                  <Tag
                                    color="gold"
                                    style={{ margin: 0, fontSize: 11, lineHeight: '16px', flexShrink: 0 }}
                                    title="内容由 .class 反编译生成：行号是反编译文本行，与扫描记录的原始源码行号不逐行对应"
                                  >
                                    反编译源码
                                  </Tag>
                                )}
                                {/* 取源码超过 300ms 才显示加载提示：命中缓存的跳转不闪 */}
                                {sourceLoadingLong && (
                                  <span
                                    role="status"
                                    data-testid="code-panel-loading"
                                    style={{ fontSize: 12, color: tokens.color.text.tertiary, flexShrink: 0, whiteSpace: 'nowrap' }}
                                  >
                                    <LoadingOutlined spin style={{ marginRight: 4 }} />
                                    正在获取源码…
                                  </span>
                                )}
                                {[callSiteNotice, primaryNotice]
                                  .filter((notice): notice is LocateNotice => notice != null)
                                  .map((notice) => (
                                    <Tooltip key={notice.kind} title={notice.text}>
                                      <span
                                        style={{
                                          fontSize: 12,
                                          color: notice.tone === 'warning'
                                            ? tokens.color.status.warning
                                            : tokens.color.text.tertiary,
                                          overflow: 'hidden',
                                          textOverflow: 'ellipsis',
                                          whiteSpace: 'nowrap',
                                          minWidth: 0,
                                        }}
                                      >
                                        {notice.text}
                                      </span>
                                    </Tooltip>
                                  ))}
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
                            {sourceLoadingLong ? (
                              // 取源码期间显示加载态，而不是停在上一条链的内容上让人以为没反应
                              <div
                                role="status"
                                data-testid="code-panel-loading-block"
                                style={{
                                  display: 'flex',
                                  flexDirection: 'column',
                                  alignItems: 'center',
                                  gap: 6,
                                  padding: '28px 16px',
                                  color: tokens.color.text.tertiary,
                                  fontSize: 12,
                                  textAlign: 'center',
                                }}
                              >
                                <Spin indicator={<LoadingOutlined style={{ fontSize: 20 }} spin />} />
                                <span>正在获取源码…</span>
                                <span>首次打开某个类需要反编译，可能要十几秒；之后会复用缓存</span>
                              </div>
                            ) : currentSourceCode ? (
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
                                    scrollToLine={scrollToHighlightLine}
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
                    }
                    requestPanel={
                      <HttpRequestTemplatePanel
                        record={selectedVulnerability}
                        selectedPathKey={selectedCallGraphPathKey}
                      />
                    }
                  />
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
                    {isEvidence ? '没有打开的漏洞' : '请在左侧选择一个漏洞查看详情'}
                  </div>
                )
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
              <DispositionModal
                request={dispositionRequest}
                projectId={projectId}
                canUpdate={canUpdateStatus}
                riskAcceptanceDefaultDays={riskAcceptanceDays ?? 90}
                onSubmit={(request, values) => disposition.submit(request, values)}
                onClose={() => setDispositionRequest(null)}
              />
                </>
              ),
            },
          ];
          return isEvidence ? (
            <>{tabs[tabs.length - 1].children}</>
          ) : (
            <Tabs activeKey={rightTabKey} onChange={setRightTabKey} style={{ marginBottom: 0 }} items={tabs} />
          );
        })()}
      </Col>
    </Row>
    {/* 底部漏洞列表：与左栏、队列是同一份的三处列表，证据面板里不再有 */}
    {!isEvidence && (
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
    )}
    </>
  );
};

export default DefectAuditContent;
