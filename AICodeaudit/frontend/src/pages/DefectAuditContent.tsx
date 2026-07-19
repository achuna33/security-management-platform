import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { extractAiAuditConclusion } from '../utils/aiAuditContent';
import { useNavigate } from 'react-router-dom';
import {
  Card,
  Tabs,
  Table,
  Button,
  Typography,
  Space,
  Divider,
  Tag,
  Row,
  Col,
  Badge,
  Collapse,
  Tooltip,
  message,
  Input,
  Select,
} from 'antd';
import {
  AuditOutlined,
  SafetyOutlined,
  ExclamationCircleOutlined,
  AlertOutlined,
  InfoCircleOutlined,
  FileTextOutlined,
  ClockCircleOutlined,
  CodeOutlined,
  RobotOutlined,
  LeftOutlined,
  RightOutlined,
  FilterOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import CodeBlock from '../components/CodeBlock';
import DefectSidebarVirtualList, {
  type DefectSidebarItem,
} from '../components/DefectSidebarVirtualList';
import VirtualizedCodeViewer from '../components/VirtualizedCodeViewer';
import { get, put } from '../utils/api';
import { hasPermission } from '../utils/authz';
import {
  VULNERABILITY_STATUS_OPTIONS,
  vulnerabilityStatusLabel,
  vulnerabilityStatusTagColor,
} from '../utils/vulnerabilityStatus';
import {
  formatVulnerabilityType,
  getVulnerabilityTypeLabel,
  matchesVulnerabilityTypeGroup,
} from '../utils/vulnerabilityTypeDisplay';
import {
  AI_CONCLUSION_FILTER_OPTIONS,
  EMPTY_DEFECT_FILTERS,
  HIT_FILTER_OPTIONS,
  SEVERITY_FILTER_OPTIONS,
  type DefectFilterState,
} from '../utils/defectFilters';
import { useDefectAuditStyles, useThemeStyles } from '../hooks/useDefectAuditStyles';
import type { ThemeTokens } from '../themes/types';

const { Text, Paragraph } = Typography;
const { TabPane } = Tabs;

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

  defectTypes: Array<{ value: string; label: string; count: number }>;
  /** 经高级筛选后的缺陷（侧边栏 / 摘要统计） */
  defects: any[];
  /** 未筛选的全量缺陷（筛选项候选用） */
  allDefects: any[];
  filters: DefectFilterState;
  setFilters: React.Dispatch<React.SetStateAction<DefectFilterState>>;
  isFilterVisible: boolean;
  setIsFilterVisible: React.Dispatch<React.SetStateAction<boolean>>;
  activeFilterCount: number;

  setSelectedVulnerability: React.Dispatch<React.SetStateAction<any>>;
  setRightTabKey: React.Dispatch<React.SetStateAction<string>>;
  fetchSourceCode: (
    projectId: string,
    className: string,
    options?: import('./DefectAudit').FetchSourceCodeOptions | string
  ) => Promise<number>;

  selectedVulnerability: any;

  columns: any[];
  filteredDefects: any[];
  loading: boolean;

  rightTabKey: string;
  totalDefects: number;

  setDefects: React.Dispatch<React.SetStateAction<any[]>>;
  sourceCode: string;
  fetchDefects: () => Promise<void>;
  componentSummary?: { totalComponents?: number; totalComponentVulns?: number };
  /** 打开选中漏洞的 AI 审计抽屉（图2） */
  onStartAiAudit?: (record: any) => void;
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
};

type CallGraphNodeInfo = {
  className: string;
  methodName: string;
  line: number;
};

const findMethodLineInCode = (code: string, methodName: string, afterLine = 0): number => {
  if (!methodName || !code) return 0;
  const lines = code.split('\n');
  for (let i = afterLine; i < lines.length; i++) {
    if (lines[i].includes(`${methodName}(`)) {
      return i + 1;
    }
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
  return {
    className: typeof properties.className === 'string' ? properties.className : '',
    methodName:
      (typeof properties.name === 'string' ? properties.name : '') || node?.name || '',
    line: resolveNodeLineNumber(properties),
  };
};

const normalizeDisplayPath = (value?: string): string => {
  if (!value) return '';
  return value.replace(/\\/g, '/').trim();
};

const extractSimpleLocationName = (value?: string): string => {
  const normalized = normalizeDisplayPath(value);
  if (!normalized) return '';
  const leaf = normalized.split('/').pop() || normalized;
  if (leaf.endsWith('.java') || leaf.endsWith('.xml') || leaf.endsWith('.class')) {
    return leaf.replace(/\.(java|xml|class)$/i, '');
  }
  if (leaf.includes('.')) {
    return leaf.split('.').pop() || leaf;
  }
  return leaf;
};

const formatDisplayMethodName = (methodName?: string): string => {
  const trimmed = (methodName || '').trim();
  if (!trimmed) return '';
  if (/[()]/.test(trimmed)) {
    return trimmed;
  }
  return `${trimmed}()`;
};

const resolveSidebarLocation = (defect: {
  className?: string;
  file?: string;
  sourceLink?: string;
}) => {
  const normalizedSourceLink = normalizeDisplayPath(defect.sourceLink);
  const normalizedFile = normalizeDisplayPath(defect.file);
  const normalizedClass = normalizeDisplayPath(defect.className);

  const subtitle =
    normalizedSourceLink
    || (normalizedFile.includes('/') ? normalizedFile : '')
    || (normalizedClass.includes('/') ? normalizedClass : '')
    || normalizedFile
    || normalizedClass
    || '未知文件';

  const simpleClassName =
    extractSimpleLocationName(normalizedClass)
    || extractSimpleLocationName(normalizedFile)
    || extractSimpleLocationName(normalizedSourceLink)
    || '未知位置';

  return { simpleClassName, subtitle };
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
}): DefectSidebarItem => {
  const { simpleClassName, subtitle } = resolveSidebarLocation(defect);
  const formattedMethodName = formatDisplayMethodName(defect.methodName);
  const line = resolveDefectLineNumber(defect);
  return {
    id: defect.id,
    file: subtitle,
    methodName: defect.methodName || '',
    line,
    status: defect.status || 'open',
    shortClassName: simpleClassName,
    displayTitle: formattedMethodName ? `${simpleClassName}.${formattedMethodName}` : simpleClassName,
    displaySubtitle: subtitle,
  };
};

const DefectAuditContent: React.FC<DefectAuditContentProps> = (props) => {
  const navigate = useNavigate();
  const s = useDefectAuditStyles();
  const tokens = useThemeStyles();
  const [highlightTargets, setHighlightTargets] = useState<HighlightTarget[]>([]);
  const [pendingHighlights, setPendingHighlights] = useState<PendingHighlight[]>([]);
  const [activeCallChainHop, setActiveCallChainHop] = useState<number | null>(null);
  const [auditMetrics, setAuditMetrics] = useState<DefectAuditMetrics>({});
  const [codeWindowInfo, setCodeWindowInfo] = useState<{
    enabled: boolean;
    totalLines: number;
    startLine: number;
    endLine: number;
  } | null>(null);
  const codeContainerRef = useRef<HTMLDivElement>(null);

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
    const projectId = props.searchParams.get('projectId');
    if (!projectId) {
      return;
    }
    let cancelled = false;
    get<DefectAuditMetrics & { detectionDetails?: DefectAuditMetrics['detectionDetails']; auditStatus?: DefectAuditMetrics['auditStatus'] }>(
      `/api/defects/audit?projectId=${encodeURIComponent(projectId)}`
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
  }, [props.searchParams]);

  const applyCodeHighlight = (
    primaryLine: number,
    primaryMethod?: string,
    secondary?: { line?: number; methodName?: string; afterLine?: number },
    options?: { callChainHop?: number | null }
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
      pending.push({ methodName: primaryMethod, role: 'primary' });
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

    let secondaryMethod: string | undefined;
    if (nextHop.methodName && !nextLogicalId) {
      secondaryMethod = nextHop.methodName;
    }

    applyCodeHighlight(
      currentHop.line,
      currentHop.methodName || undefined,
      nextHop.methodName
        ? {
            line: 0,
            methodName: secondaryMethod,
            afterLine: currentHop.line > 0 ? currentHop.line : 0,
          }
        : undefined,
      { callChainHop: hopIndex }
    );

    openCodePanel();

    void fetchSourceCode(projectId, filePath, {
      methodName: currentHop.methodName || undefined,
      calleeLogicalId: nextLogicalId,
      primaryLine: currentHop.line > 0 ? currentHop.line : undefined,
    }).then((callSiteLine) => {
      if (callSiteLine > 0) {
        applyCodeHighlight(
          currentHop.line,
          currentHop.methodName || undefined,
          { line: callSiteLine },
          { callChainHop: hopIndex }
        );
      } else if (nextHop.methodName) {
        applyCodeHighlight(
          currentHop.line,
          currentHop.methodName || undefined,
          {
            methodName: nextHop.methodName,
            afterLine: currentHop.line > 0 ? currentHop.line : 0,
          },
          { callChainHop: hopIndex }
        );
      }
    });
  };

  const handleDefectItemClick = (defect: {
    id: string | number;
    className?: string;
    file?: string;
    methodName?: string;
    lineNumber?: number | string;
    location?: string;
    callGraph?: string;
  }) => {
    setSelectedVulnerability(defect);
    openCodePanel();

    const projectId = searchParams.get('projectId');
    const className = defect.className || defect.file;
    if (!projectId || !className) {
      return;
    }

    if (defect.callGraph) {
      try {
        const callGraph = JSON.parse(defect.callGraph) as {
          relationship?: string;
          [key: string]: unknown;
        };
        if (callGraph.relationship) {
          const hopIndex = findCallGraphHopForDefect(defect, callGraph);
          navigateCallChainHop(projectId, callGraph as { relationship: string; [key: string]: unknown }, hopIndex);
          return;
        }
      } catch (error) {
        console.error('解析 callGraph 失败:', error);
      }
    }

    const lineNumber = resolveDefectLineNumber(defect);
    applyCodeHighlight(lineNumber, defect.methodName || undefined);
    void fetchSourceCode(projectId, className, {
      methodName: defect.methodName || undefined,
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
    setSelectedVulnerability,
    setRightTabKey,
    fetchSourceCode,
    selectedVulnerability,
    columns,
    filteredDefects,
    loading,
    rightTabKey,
    totalDefects,
    setDefects,
    sourceCode,
    fetchDefects,
  } = props;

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

  const resetFilters = useCallback(() => {
    setFilters(EMPTY_DEFECT_FILTERS);
  }, [setFilters]);

  const applyQuickFilter = useCallback(
    (partial: Partial<DefectFilterState>) => {
      setIsFilterVisible(true);
      setFilters({
        ...EMPTY_DEFECT_FILTERS,
        ...partial,
      });
    },
    [setFilters, setIsFilterVisible]
  );

  const defectsById = useMemo(() => {
    const map = new Map<number, (typeof defects)[number]>();
    defects.forEach((defect) => {
      map.set(defect.id, defect);
    });
    return map;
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
      setDefectTypeCollapseKeys(nextKeys);
    },
    [setDefectTypeCollapseKeys]
  );

  const parseSelectedCallGraph = (): { relationship: string; [key: string]: unknown } | null => {
    if (!selectedVulnerability?.callGraph) {
      return null;
    }
    try {
      const callGraph = JSON.parse(selectedVulnerability.callGraph) as {
        relationship?: string;
        [key: string]: unknown;
      };
      if (callGraph.relationship) {
        return callGraph as { relationship: string; [key: string]: unknown };
      }
    } catch {
      // ignore parse errors
    }
    return null;
  };

  const selectedCallGraph = parseSelectedCallGraph();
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
    if (!sourceCode || pendingHighlights.length === 0) return;

    const resolved: HighlightTarget[] = [];
    const stillPending: PendingHighlight[] = [];

    let resolvedPrimaryLine =
      highlightTargets.find((target) => target.role === 'primary')?.line ?? 0;

    pendingHighlights
      .filter((pending) => pending.role === 'primary')
      .forEach((pending) => {
        const line = findMethodLineInCode(sourceCode, pending.methodName);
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
        const line = findMethodLineInCode(sourceCode, pending.methodName, afterLine);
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
  }, [sourceCode, pendingHighlights]);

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
    if (!sourceCode) {
      return { lineCount: 0, charCount: 0 };
    }
    let lineCount = 1;
    for (let i = 0; i < sourceCode.length; i += 1) {
      if (sourceCode.charCodeAt(i) === 10) {
        lineCount += 1;
      }
    }
    return { lineCount, charCount: sourceCode.length };
  }, [sourceCode]);

  const shouldUseVirtualizedCodeViewer =
    sourceCodeMetrics.lineCount > LARGE_CODE_LINE_THRESHOLD ||
    sourceCodeMetrics.charCount > LARGE_CODE_CHAR_THRESHOLD;

  const isUltraLargeCode =
    sourceCodeMetrics.lineCount > ULTRA_CODE_LINE_THRESHOLD;

  const primaryHighlightLine =
    highlightTargets.find((target) => target.role === 'primary')?.line ?? 0;

  useEffect(() => {
    if (shouldUseVirtualizedCodeViewer) return;
    if (primaryHighlightLine <= 0) return;
    const timer = setTimeout(() => {
      const el = codeContainerRef.current?.querySelector(
        '[data-line-highlight="primary"]'
      ) as HTMLElement | null;
      if (el) el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }, 150);
    return () => clearTimeout(timer);
  }, [primaryHighlightLine, shouldUseVirtualizedCodeViewer, sourceCode]);

  const highCount = severityCounts.high;
  const mediumCount = severityCounts.medium;
  const lowCount = severityCounts.low;

  // card styles from theme
  const cardStyle = s.card;
  const innerCardStyle = s.innerCard;

  return (
    <Row gutter={[20, 20]}>
      {/* 左侧：缺陷审计视图 */}
      <Col span={8}>
        <Card
          style={cardStyle}
          styles={{ header: s.cardHeader }}
          title={<SectionTitle tokens={tokens}>缺陷审计视图</SectionTitle>}
          bodyStyle={{ padding: '16px 20px' }}
        >
          {/* 筛选条件 */}
          <div style={{ marginBottom: 16 }}>
            <Space wrap style={{ width: '100%' }}>
              <Button
                size="small"
                icon={<FilterOutlined />}
                type={isFilterVisible || activeFilterCount > 0 ? 'primary' : 'default'}
                ghost={isFilterVisible || activeFilterCount > 0}
                onClick={() => setIsFilterVisible((prev) => !prev)}
              >
                {isFilterVisible ? '收起筛选' : '高级筛选'}
                {activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}
              </Button>
              <Input
                allowClear
                size="small"
                placeholder="搜索名称/类型/文件/方法"
                prefix={<SearchOutlined />}
                value={filters.keyword}
                onChange={(e) => setFilters((prev) => ({ ...prev, keyword: e.target.value }))}
                style={{ width: 220 }}
              />
              {activeFilterCount > 0 && (
                <Text type="secondary" style={{ fontSize: 12 }}>
                  筛选结果 {defects.length}/{totalDefects}
                </Text>
              )}
            </Space>

            <Space wrap style={{ marginTop: 10 }}>
              <Text type="secondary" style={{ fontSize: 12 }}>快捷：</Text>
              <Button
                size="small"
                onClick={() =>
                  applyQuickFilter({
                    severities: ['CRITICAL', 'HIGH'],
                    statuses: ['open', 'confirmed'],
                  })
                }
              >
                高危待处理
              </Button>
              <Button size="small" onClick={() => applyQuickFilter({ aiConclusions: ['unaudited'] })}>
                未 AI 审查
              </Button>
              <Button size="small" onClick={() => applyQuickFilter({ hits: ['success'] })}>
                污点命中
              </Button>
              <Button
                size="small"
                onClick={() =>
                  applyQuickFilter({
                    aiConclusions: ['vulnerable'],
                    statuses: ['open', 'confirmed'],
                  })
                }
              >
                AI 确认待处理
              </Button>
              <Button size="small" onClick={() => applyQuickFilter({ suggestionMismatch: true })}>
                建议状态待确认
              </Button>
            </Space>

            {isFilterVisible && (
              <Space wrap style={{ marginTop: 10 }}>
                <Select
                  mode="multiple"
                  allowClear
                  size="small"
                  maxTagCount="responsive"
                  placeholder="漏洞类型"
                  value={filters.ruleTypes}
                  options={ruleTypeOptions}
                  onChange={(value) => setFilters((prev) => ({ ...prev, ruleTypes: value }))}
                  style={{ minWidth: 140 }}
                />
                <Select
                  mode="multiple"
                  allowClear
                  size="small"
                  maxTagCount="responsive"
                  placeholder="严重程度"
                  value={filters.severities}
                  options={SEVERITY_FILTER_OPTIONS}
                  onChange={(value) => setFilters((prev) => ({ ...prev, severities: value }))}
                  style={{ minWidth: 130 }}
                />
                <Select
                  mode="multiple"
                  allowClear
                  size="small"
                  maxTagCount="responsive"
                  placeholder="处理状态"
                  value={filters.statuses}
                  options={VULNERABILITY_STATUS_OPTIONS.map((item) => ({
                    label: item.label,
                    value: item.key,
                  }))}
                  onChange={(value) => setFilters((prev) => ({ ...prev, statuses: value }))}
                  style={{ minWidth: 130 }}
                />
                <Select
                  mode="multiple"
                  allowClear
                  size="small"
                  maxTagCount="responsive"
                  placeholder="AI 结论"
                  value={filters.aiConclusions}
                  options={AI_CONCLUSION_FILTER_OPTIONS}
                  onChange={(value) => setFilters((prev) => ({ ...prev, aiConclusions: value }))}
                  style={{ minWidth: 140 }}
                />
                <Select
                  mode="multiple"
                  allowClear
                  size="small"
                  maxTagCount="responsive"
                  placeholder="污点追踪"
                  value={filters.hits}
                  options={HIT_FILTER_OPTIONS}
                  onChange={(value) => setFilters((prev) => ({ ...prev, hits: value }))}
                  style={{ minWidth: 120 }}
                />
                <Select
                  allowClear
                  size="small"
                  placeholder="建议状态"
                  value={filters.suggestionMismatch ? 'mismatch' : undefined}
                  options={[{ label: '与当前状态不一致', value: 'mismatch' }]}
                  onChange={(value) =>
                    setFilters((prev) => ({ ...prev, suggestionMismatch: value === 'mismatch' }))
                  }
                  style={{ minWidth: 150 }}
                />
                <Button size="small" onClick={resetFilters}>
                  重置筛选
                </Button>
              </Space>
            )}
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
              缺陷类型
            </Text>
            <Collapse
              activeKey={defectTypeCollapseKeys}
              onChange={handleCollapseChange}
              style={{ width: '100%', background: 'transparent', border: 'none' }}
              className="defect-type-collapse"
            >
              {defectTypes.map((type) => {
                const isAllType = type.value === 'all';
                const sidebarItems = getSidebarItemsForType(type.value);

                return (
                  <Collapse.Panel
                    key={type.value}
                    header={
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
                    }
                    style={{
                      border: `1px solid ${tokens.color.border.default}`,
                      borderRadius: 8,
                      marginBottom: 6,
                      overflow: 'hidden',
                      background: tokens.color.bg.elevated,
                    }}
                  >
                    <div style={{ padding: '4px 0', background: tokens.color.bg.elevated }}>
                      <DefectSidebarVirtualList
                        items={sidebarItems}
                        selectedId={selectedVulnerability?.id ?? null}
                        tokens={tokens}
                        canUpdateStatus={canUpdateStatus}
                        onSelect={(id) => {
                          const selectedDefect = defectsById.get(id);
                          if (selectedDefect) {
                            handleDefectItemClick(selectedDefect);
                          }
                        }}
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
                        statusDotColor={statusDotColor}
                      />
                    </div>
                  </Collapse.Panel>
                );
              })}
            </Collapse>
          </div>

          {/* 缺陷细节分析 */}
          <Card
            style={innerCardStyle}
            styles={{ header: s.cardHeaderSm }}
            bodyStyle={{ padding: 16 }}
            title={<SectionTitle tokens={tokens} accentColor={tokens.color.accent.warning}>缺陷细节分析</SectionTitle>}
          >
            {selectedVulnerability ? (
              <div>
                {(() => {
                  try {
                    if (selectedVulnerability.callGraph) {
                      const callGraph = JSON.parse(selectedVulnerability.callGraph);
                      if (callGraph.relationship) {
                        const nodeOrder = callGraph.relationship.split('->');
                        return (
                          <div>
                            {nodeOrder.map((nodeKey: string, index: number) => {
                              const isEndpoint = index === 0 || index === nodeOrder.length - 1;
                              const tagLabel =
                                index === 0 ? '来源' : index === nodeOrder.length - 1 ? '污点源' : '跟踪';
                              const node = callGraph[nodeKey];

                              if (node) {
                                const properties = node.properties || {};
                                const className = properties.className || 'Unknown';
                                const methodName = properties.name || node.name || '';
                                const displayText = methodName ? `${className}.${methodName}` : className;
                                const filePath = properties.className;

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

                                const isActivePrimaryHop = activeCallChainHop === index;
                                const isActiveSecondaryHop = activeCallChainHop !== null && index === activeCallChainHop + 1;

                                const nodeStyle = s.callChainNodeStyle({
                                  isActivePrimary: isActivePrimaryHop,
                                  isActiveSecondary: isActiveSecondaryHop,
                                  isEndpoint,
                                  endpointIndex: index,
                                });
                                const badgeStyle = s.callChainBadge({ isEndpoint, index });

                                return (
                                  <div key={nodeKey}>
                                    <div
                                      style={{
                                        display: 'flex',
                                        alignItems: 'center',
                                        padding: '10px 12px',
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
                                          width: 22,
                                          height: 22,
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
                                          fontSize: 12,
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
                                    {index < nodeOrder.length - 1 && (
                                      <div style={s.connectorLine} />
                                    )}
                                  </div>
                                );
                              }
                              return null;
                            })}
                          </div>
                        );
                      }

                      const className = selectedVulnerability.className || selectedVulnerability.file || 'Unknown';
                      const methodName = selectedVulnerability.methodName || '';
                      const displayText = methodName ? `${className}.${methodName}` : className;
                      return (
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            padding: '10px 12px',
                            borderRadius: 8,
                            border: `1px solid ${tokens.color.risk.high.border}`,
                            background: tokens.color.risk.high.bg,
                          }}
                        >
                          <Text style={{ color: tokens.color.risk.high.fg, fontSize: 12, fontFamily: 'monospace' }}>{displayText}</Text>
                          <Tag style={{ marginLeft: 8, ...s.riskTag('high'), fontSize: 11 }}>
                            来源
                          </Tag>
                        </div>
                      );
                    }

                    return (
                      <Text type="secondary" style={{ fontSize: 12 }}>暂无调用链数据</Text>
                    );
                  } catch (error) {
                    console.error('解析callGraph失败:', error);
                    return (
                      <Text type="secondary" style={{ fontSize: 12 }}>调用链数据解析失败</Text>
                    );
                  }
                })()}
              </div>
            ) : (
              <Text type="secondary" style={{ fontSize: 12 }}>请选择一个漏洞查看缺陷细节分析</Text>
            )}
          </Card>

          {/* 缺陷列表 */}
          <Card
            style={{ ...innerCardStyle, marginBottom: 0 }}
            styles={{ header: s.cardHeaderSm }}
            bodyStyle={{ padding: '0 0 4px 0' }}
            title={<SectionTitle tokens={tokens} accentColor={tokens.color.accent.success}>缺陷列表</SectionTitle>}
            extra={
              <Text type="secondary" style={{ fontSize: 12 }}>共 {filteredDefects.length} 个</Text>
            }
          >
            <Table
              columns={columns}
              dataSource={filteredDefects}
              rowKey="id"
              pagination={{ pageSize: 10, size: 'small' }}
              scroll={{ y: 400 }}
              loading={loading}
              size="small"
              style={{ fontSize: 12 }}
            />
          </Card>
        </Card>
      </Col>

      {/* 右侧：检测结果和审计情况 */}
      <Col span={16}>
        <Tabs
          activeKey={rightTabKey}
          onChange={setRightTabKey}
          style={{ marginBottom: 0 }}
        >
          <TabPane tab="检测结果摘要" key="summary">
            <Card
              style={cardStyle}
              styles={{ header: s.cardHeader }}
              bodyStyle={{ padding: '20px' }}
              title={
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <SectionTitle tokens={tokens}>检测结果摘要</SectionTitle>
                  <Button
                    type="primary"
                    icon={<RobotOutlined />}
                    style={{ background: tokens.color.primary, borderColor: tokens.color.primary, borderRadius: 6, fontSize: 13 }}
                    onClick={() => {
                      const projectId = searchParams.get('projectId');
                      if (!projectId) {
                        message.warning('请先选择项目');
                        return;
                      }
                      const systemId = searchParams.get('systemId');
                      const systemName = searchParams.get('systemName');
                      const projectName = searchParams.get('projectName');
                      const userRaw = localStorage.getItem('user');
                      const currentUser = userRaw ? JSON.parse(userRaw) : {};
                      const sastSummary = severityCounts;

                      navigate('/ai-audit', {
                        state: {
                          from: 'defect-audit',
                          systemInfo: {
                            systemId: systemId || '',
                            systemName: systemName || '',
                            projectId,
                            projectName: projectName || '',
                            userId: currentUser.userId || '',
                            username: currentUser.username || '',
                            totalDefects,
                            currentDefectCount: filteredDefects.length,
                            selectedDefectId: selectedVulnerability?.id || '',
                            selectedDefectType: selectedVulnerability?.type || '',
                            sastSummary,
                          },
                        },
                      });
                    }}
                  >
                    AI 审查
                  </Button>
                </div>
              }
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
                        : '代码缺陷（SAST）'}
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
                与运营看板「本次扫描检出」一致；运营看板「台账」含历史已关闭记录。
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
          </TabPane>

          <TabPane tab="漏洞详情" key="vulnerability-detail">
            <Card
              style={cardStyle}
              styles={{ header: s.cardHeader }}
              bodyStyle={{ padding: 20 }}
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
                      >
                        <Collapse.Panel
                          header={
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <CodeOutlined style={{ color: tokens.color.text.tertiary }} />
                              <span style={{ fontSize: 13, color: tokens.color.text.primary }}>代码内容</span>
                            </div>
                          }
                          key="code-content"
                          style={{ border: `1px solid ${tokens.color.border.default}`, borderRadius: 8 }}
                        >
                          <div ref={codeContainerRef} style={{ borderRadius: 6, overflow: 'auto', maxHeight: 500 }}>
                            {sourceCode ? (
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
                                          }-${codeWindowInfo?.endLine ?? sourceCodeMetrics.lineCount} 行），关闭整文件渲染与语法高亮`
                                        : '大文件模式：已切换为按行虚拟渲染，关闭整文件语法高亮以避免页面卡顿'}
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
                                    content={sourceCode}
                                    height={500}
                                    fontSize={12}
                                    highlightTargets={highlightTargets}
                                    scrollToLine={primaryHighlightLine}
                                    windowRadius={ULTRA_CODE_WINDOW_RADIUS}
                                    ultraLineThreshold={ULTRA_CODE_LINE_THRESHOLD}
                                    onWindowModeChange={handleCodeWindowModeChange}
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
                                    {sourceCode}
                                  </CodeBlock>
                                )}
                              </>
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
                        </Collapse.Panel>
                      </Collapse>

                      {/* 漏洞信息 */}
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
                          <InfoRow tokens={tokens} label="文件路径" value={selectedVulnerability.file || '未知'} />
                          <InfoRow tokens={tokens} label="漏洞方法" value={selectedVulnerability.methodName || '未知'} />
                          <InfoRow
                            tokens={tokens}
                            label="漏洞类型"
                            value={formatVulnerabilityType(selectedVulnerability.type, { includeCategory: true })}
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
                            label="追踪状态"
                            value={(() => {
                              const hit = selectedVulnerability.hit;
                              if (hit === true || hit === 1 || hit === '1' || hit === 'true') return '追踪成功';
                              if (hit === false || hit === 0 || hit === '0' || hit === 'false') return '追踪失败';
                              return '未执行';
                            })()}
                            highlight={
                              selectedVulnerability.hit === false
                              || selectedVulnerability.hit === 0
                              || selectedVulnerability.hit === '0'
                              || selectedVulnerability.hit === 'false'
                            }
                            isLast
                          />
                        </div>
                      </div>

                      {/* AI评审结果 */}
                      {selectedVulnerability.aiAuditResult && (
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
                            AI 评审结果
                          </Text>
                          <div style={s.aiResultBox}>
                            {selectedVulnerability.aiAuditResult}
                          </div>
                        </div>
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
          </TabPane>
        </Tabs>
      </Col>
    </Row>
  );
};

export default DefectAuditContent;
