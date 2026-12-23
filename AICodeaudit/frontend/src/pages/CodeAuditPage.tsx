import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  Alert,
  Breadcrumb,
  Segmented,
  Button,
  Card,
  Dropdown,
  Input,
  Modal,
  Popconfirm,
  Progress,
  Space,
  Tabs,
  Tree,
  Typography,
  message,
  notification,
} from 'antd';
import CodeBlock from '../components/CodeBlock';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import '../themes/scanWorkspace.css';
import {
  FileOutlined,
  FolderOutlined,
  FolderOpenOutlined,
  CheckCircleOutlined,
  FileTextOutlined,
  CodeOutlined,
  SettingOutlined,
  SearchOutlined,
  HomeOutlined,
  CloseOutlined,
  StopOutlined,
} from '@ant-design/icons';
import {
  type JarTreeNode,
  collectAncestorKeys,
  collectAllDirectoryKeys,
  filterJarNodesByKeyword,
  findNodeByPath,
  getStorageKey,
  isDirectoryNode,
  loadTreeState,
  mergeExpandedKeys,
  saveTreeState,
} from '../utils/jarTreeUx';
import { get, post } from '../utils/api';
import { describeScanSastCounts } from '../utils/scanSummaryCopy';
import Neo4jRelationGraphView from '../components/Neo4jRelationGraphView';
import WorkerLogDrawer from '../components/WorkerLogDrawer';
import { extractCallRelationshipLines } from '../utils/neo4jRelationGraphUtils';
import { SCAN_UPLOAD_ACCEPT, uploadScanArtifact } from '../utils/scanUpload';
import { detectCodeLanguage, isTextPreviewFile } from '../utils/codePreview';
import {
  cancelScanTask,
  createScanTask,
  fetchScanTaskDefaults,
  formatScanButtonLabel,
  formatScanErrorMessage,
  formatScanFlowCaption,
  formatScanStatusLabel,
  isTerminalScanStatus,
  mapStageToScanStep,
  pollScanTaskUntilDone,
  resolveScanEngineKind,
  type ScanEngineKind,
  type ScanMode,
} from '../utils/scanTaskProgress';
import {
  findMethodLineInCode,
  offsetFromPoint,
  resolveNavigateTarget,
  type NavigateTarget,
} from '../utils/javaSymbolNavigate';
import {
  fetchPythonDefinition,
  formatPythonDefinitionCandidates,
  pythonDefinitionNotice,
} from '../utils/pythonSymbolNavigate';
import { useThemeTokens } from '../hooks/useThemeTokens';
import type { ThemeTokens } from '../themes';

const { Title, Text } = Typography;
const PARSE_MAX_WAIT_MS = 60 * 60 * 1000;

const stripHtmlTags = (text: string) =>
  text.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();

const truncateNoticeText = (text: string, maxLen = 240) =>
  text.length > maxLen ? `${text.slice(0, maxLen)}…` : text;

/** JAR 树 entry 路径 -> JVM 类全名，与构建 Flow Graph 逻辑一致（支持 .class / .java） */
function entryNameToJvmClassName(entryName: string): string {
  let className = entryName;
  if (className.startsWith('BOOT-INF/classes/')) {
    className = className.substring('BOOT-INF/classes/'.length);
  }
  const lower = className.toLowerCase();
  if (lower.endsWith('.class')) {
    className = className.substring(0, className.length - '.class'.length);
  } else if (lower.endsWith('.java')) {
    className = className.substring(0, className.length - '.java'.length);
  }
  return className.replace(/\//g, '.');
}

function fileTabLabel(path: string): string {
  const parts = path.split('/').filter(Boolean);
  return parts[parts.length - 1] || path;
}

interface UploadResponse {
  filename: string;
  originalFilename: string;
  filePath: string;
  size: number;
  contentSha256?: string;
}

interface FileContentResponse {
  content: string;
  filename: string;
  size: number;
  source?: string;
  callSiteLine?: number;
}

interface SourceCodeResponse {
  sourceCode: string;
  lineNumber: number;
  fileName: string;
}

interface AuditTaskLite {
  id: number;
  status: string;
  updateTime?: string | null;
  startTime?: string | null;
}

interface ProjectConfigEngineResponse {
  engine?: string | null;
  /** 项目配置绑定的制品（Git 打包/上传产物）；URL 未带 fileUuid 时按此回源 */
  fileUuid?: string | null;
  /** AI 能力口径（TODO-091）：项目配置「AI 审计」开关；开启时扫描发起收敛到 AI 审计工作台 */
  aiAuditEnabled?: boolean | null;
}

/** Server 聚合的交互能力（Inspect SPI） */
interface InspectSupportedTabs {
  code?: boolean;
  ast?: boolean;
  antlr?: boolean;
  cpg?: boolean;
  callGraph?: boolean;
  goToDefinition?: boolean;
}

interface InspectCapabilitiesResponse {
  language?: string;
  engine?: string | null;
  workerReachable?: boolean;
  capabilities?: string[];
  supportedTabs?: InspectSupportedTabs;
}

/** by-file 调用图响应 meta：hasGoGraph 仅在空结果时计算，用于空态区分「未落图」与「该文件无边」 */
interface Neo4jCallGraphMeta {
  language?: string;
  file?: string;
  className?: string;
  queryMode?: string;
  fallback?: boolean;
  hasGoGraph?: boolean;
  /** engine：php-analysis-worker 按需单文件调用图（Neo4j 图未命中时的兜底） */
  source?: string;
  dotText?: string;
  truncated?: boolean;
}

interface ScanResultSummary {
  /** 引擎原始候选数：含被精度闸门判定为已净化/不可达/无法判定、只落证据不落漏洞行的项 */
  totalVulnerabilities?: number;
  /** 最终落库的漏洞行数（vulnerabilities 表），台账开关关闭时缺省 */
  persistedVulnerabilities?: number | null;
  completeness?: 'COMPLETE' | 'PARTIAL' | 'FAILED';
  warnings?: Array<{ code?: string; message?: string }>;
  componentScan?: {
    totalComponents?: number;
    totalComponentVulns?: number;
  };
}

interface AuditTaskDetailResponse {
  resultSummary?: ScanResultSummary | string | null;
}

function normalizeScanResultSummary(raw: AuditTaskDetailResponse['resultSummary']): ScanResultSummary {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw) as ScanResultSummary;
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }
  return raw;
}

function getTreeFileIconColor(tokens: ThemeTokens, key: string, isFolder: boolean, expanded?: boolean): string {
  if (isFolder) return tokens.color.status.warning;
  const k = key.toLowerCase();
  if (k.endsWith('.java') || k.endsWith('.go') || k.endsWith('.php')) return tokens.color.status.warning;
  if (k.endsWith('.class')) return tokens.color.secondary;
  if (k.endsWith('.xml')) return tokens.color.status.error;
  if (k.endsWith('.properties') || k.endsWith('.yml') || k.endsWith('.yaml')) return tokens.color.status.success;
  if (k.endsWith('.json')) return tokens.color.primary;
  if (k.endsWith('.jar')) return tokens.color.secondary;
  return tokens.color.text.tertiary;
}

/** IDE/编辑器配置目录与文件：审计文件树里始终隐藏（对齐 .gitignore 语境），没有开关 */
const IDE_CONFIG_NODE_NAMES = new Set([
  '.idea', '.vscode', '.git', '.settings',
  '.classpath', '.project', '.iml', 'Thumbs.db',
]);

/** 树节点的最小结构视图：仅声明遍历所需字段，避免 any 扩散 */
interface LooseTreeNode {
  name?: unknown;
  path?: unknown;
  key?: unknown;
  children?: LooseTreeNode[];
}

/** 按漏洞文件路径在树中定位节点：先精确/后缀匹配，再回退同名文件（空状态默认定位，UX 整改 T3） */
function findNodeByFileSuffix(nodes: LooseTreeNode[], filePath: string): LooseTreeNode | null {
  const normalized = String(filePath || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalized) return null;
  const baseName = normalized.slice(normalized.lastIndexOf('/') + 1);
  let bySuffix: LooseTreeNode | null = null;
  let byName: LooseTreeNode | null = null;
  const visit = (node: LooseTreeNode) => {
    const path = String(node?.path || node?.key || '');
    if (path) {
      if (path === normalized || path.endsWith('/' + normalized)) {
        bySuffix = node;
      } else if (!byName && String(node?.name || '') === baseName) {
        byName = node;
      }
    }
    (node?.children || []).forEach(visit);
  };
  nodes.forEach(visit);
  return bySuffix || byName;
}

/** Go 源文件：参与 AST（go/ast dump）与按文件路径的调用图查询；`.tmpl` 等仅做代码查看 */
function isGoSourceFile(path: string): boolean {
  return path.toLowerCase().endsWith('.go');
}

/** PHP 源文件：M2 起调用图按文件落 Neo4j，支持 by-file 图读与代码查看 */
function isPhpSourceFile(path: string): boolean {
  return path.toLowerCase().endsWith('.php');
}

function isJavaSourceFile(path: string): boolean {
  return path.toLowerCase().endsWith('.java');
}

function isClassEntry(path: string): boolean {
  return path.toLowerCase().endsWith('.class');
}

function isJsSourceFile(path: string): boolean {
  const p = path.toLowerCase();
  return (
    p.endsWith('.js') ||
    p.endsWith('.mjs') ||
    p.endsWith('.cjs') ||
    p.endsWith('.ts') ||
    p.endsWith('.mts') ||
    p.endsWith('.cts')
  );
}

function isCsharpSourceFile(path: string): boolean {
  const p = path.toLowerCase();
  return p.endsWith('.cs') || p.endsWith('.cshtml') || p.endsWith('.aspx');
}

function isPythonSourceFile(path: string): boolean {
  return path.toLowerCase().endsWith('.py');
}

/** 属性图端点实际能出图的条目：.class / .php（归档 .java 不行） */
function fileAllowsCpg(path: string, inspect?: InspectCapabilitiesResponse | null): boolean {
  if (isClassEntry(path) || isPhpSourceFile(path)) {
    return true;
  }
  // E-05：归档内 .java 仅在 Java inspect worker 可达时拉 CPG，避免门面 200 失败体当成功图
  return isJavaSourceFile(path) && !!inspect?.workerReachable;
}

/** Go 调用图排除面（与 go-analysis-worker 默认排除规则对齐）：测试 / vendor / testdata */
function isExcludedGoEntry(path: string): boolean {
  const normalized = path.toLowerCase().replace(/\\/g, '/');
  return (
    normalized.endsWith('_test.go') ||
    normalized.startsWith('vendor/') ||
    normalized.includes('/vendor/') ||
    normalized.startsWith('testdata/') ||
    normalized.includes('/testdata/')
  );
}

/** UTF-16 code-unit 偏移 → UTF-8 字节偏移（Worker go/parser 按字节定位 token） */
function goByteOffset(content: string, utf16Offset: number): number {
  return new TextEncoder().encode(content.slice(0, utf16Offset)).length;
}

/** 「跳转到定义」目标：Java 走 javaSymbolNavigate 启发式；Go / Python 记录字节偏移交由后端解析 */
type GotoTarget =
  | NavigateTarget
  | { kind: 'go-symbol'; byteOffset: number }
  | { kind: 'python-symbol'; byteOffset: number };

/** /api/files/go-definition 响应（Server 聚合 Worker symbol-at + Neo4j 消歧） */
interface GoDefinitionResponse {
  found?: boolean;
  sameFile?: boolean;
  entryName?: string;
  line?: number;
  symbol?: string;
  kind?: string;
  reason?: string;
  message?: string;
  candidates?: { name?: string; receiverType?: string | null; file?: string; packageName?: string | null }[];
}

/** 按扩展名推导 Tab 能力（无 Server capabilities 时的兜底；不得宽于 Inspect SPI 矩阵） */
function fallbackSupportedTabs(path: string): Required<InspectSupportedTabs> {
  if (isClassEntry(path)) {
    return { code: true, ast: true, antlr: true, cpg: true, callGraph: true, goToDefinition: true };
  }
  if (isJavaSourceFile(path)) {
    return { code: true, ast: true, antlr: false, cpg: false, callGraph: true, goToDefinition: true };
  }
  if (isGoSourceFile(path)) {
    return { code: true, ast: false, antlr: false, cpg: false, callGraph: true, goToDefinition: false };
  }
  if (isPhpSourceFile(path) || isJsSourceFile(path) || isCsharpSourceFile(path)
    || isPythonSourceFile(path)) {
    return { code: true, ast: false, antlr: false, cpg: false, callGraph: true, goToDefinition: false };
  }
  return { code: true, ast: false, antlr: false, cpg: false, callGraph: false, goToDefinition: false };
}

function resolveSupportedTabs(
  path: string,
  inspect: InspectCapabilitiesResponse | null
): Required<InspectSupportedTabs> {
  if (inspect?.supportedTabs) {
    const tabs = inspect.supportedTabs;
    return {
      code: tabs.code !== false,
      ast: !!tabs.ast,
      antlr: !!tabs.antlr,
      cpg: !!tabs.cpg && fileAllowsCpg(path, inspect),
      callGraph: !!tabs.callGraph,
      goToDefinition: !!tabs.goToDefinition,
    };
  }
  const fallback = fallbackSupportedTabs(path);
  return {
    ...fallback,
    cpg: fallback.cpg && fileAllowsCpg(path, inspect),
  };
}

type CodeAuditPageProps = {
  /** 扫描任务到达终态（成功/失败/超时/取消）后回调，父级可借此刷新扫描范围等派生状态 */
  onScanTaskSettled?: () => void;
  /** 嵌入漏洞审计页时切换到漏洞审计 Tab；独立路由下回退为页面跳转（UX 整改 #10：主 CTA 服务于结果处理） */
  onViewAuditResult?: () => void;
  /**
   * 只保留扫描发起区（上传 / 全量增量 / 发起 / 进度 / 终止），不渲染页头与源码工作区。
   * 漏洞审计页页头的「重新扫描」抽屉用；扫描成功后直接去看结果。
   * 完整的源码工作区（源码、AST、调用图检视）仍由 ?tab=code 这个开发入口承载。
   */
  scanOnly?: boolean;
};

const CodeAuditPage: React.FC<CodeAuditPageProps> = ({ onScanTaskSettled, onViewAuditResult, scanOnly = false }) => {
  const tokens = useThemeTokens();
  // 获取URL参数
  const [searchParams, setSearchParams] = useSearchParams();
  // 导航钩子
  const navigate = useNavigate();
  
  // 状态管理
  const [file, setFile] = useState<File | null>(null);
  const [uploadedFile, setUploadedFile] = useState<UploadResponse | null>(null);
  const [jarStructure, setJarStructure] = useState<any[]>([]);
  const [treeData, setTreeData] = useState<any[]>([]);
  // 展开的节点
  const [expandedKeys, setExpandedKeys] = useState<string[]>([]);
  // 受控选中节点（只允许文件节点被选中，目录节点点击只展开/折叠）
  const [treeSelectedKeys, setTreeSelectedKeys] = useState<string[]>([]);
  const [treeSearchKeyword, setTreeSearchKeyword] = useState('');
  const [autoLocateFile, setAutoLocateFile] = useState<string | null>(null);
  const autoLocateDoneRef = useRef(false);
  const [breadcrumbPath, setBreadcrumbPath] = useState<string | null>(null);
  const fileLoadSeqRef = useRef(0);
  const fileSelectDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const treeStatePersistRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const jarStructureRef = useRef<any[]>([]);
  const codeViewerRef = useRef<HTMLDivElement | null>(null);
  const gotoTargetRef = useRef<GotoTarget | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [fileContent, setFileContent] = useState<string>('');
  const [highlightLine, setHighlightLine] = useState<number>(0);
  const [sourceCode, setSourceCode] = useState<string>('');
  const [sourceFile, setSourceFile] = useState<string>('');
  const [sourceLine, setSourceLine] = useState<number>(0);
  const [astContent, setAstContent] = useState<string>('');
  const [selectedAstFile, setSelectedAstFile] = useState<string | null>(null);
  const [antlrAstContent, setAntlrAstContent] = useState<string>('');
  const [selectedAntlrAstFile, setSelectedAntlrAstFile] = useState<string | null>(null);
  const [methodCallGraph, setMethodCallGraph] = useState<string>('');
  const [selectedMethodCallGraphFile, setSelectedMethodCallGraphFile] = useState<string | null>(null);
  const [cpgGraph, setCpgGraph] = useState<any>(null);
  const [selectedCpgFile, setSelectedCpgFile] = useState<string | null>(null);
  const [neo4jCallGraphResults, setNeo4jCallGraphResults] = useState<any[]>([]);
  const [neo4jCallGraphMeta, setNeo4jCallGraphMeta] = useState<Neo4jCallGraphMeta | null>(null);
  const [neo4jCallGraphLoading, setNeo4jCallGraphLoading] = useState<boolean>(false);
  const [neo4jCallGraphError, setNeo4jCallGraphError] = useState<string | null>(null);
  const [neo4jCallRelationshipLines, setNeo4jCallRelationshipLines] = useState<string[]>([]);
  const [cpgNeo4jDisplayMode, setCpgNeo4jDisplayMode] = useState<'graph' | 'table'>('graph');
  const [activeTab, setActiveTab] = useState<number>(0);
  /** 已打开过的文件标签页（按打开顺序） */
  const [openFileTabs, setOpenFileTabs] = useState<string[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  /** 最近一次发起/恢复的扫描任务 id：失败态「查看 worker 日志」入口指向它 */
  const [lastTrackedTaskId, setLastTrackedTaskId] = useState<number | null>(null);
  /** 终止扫描请求在途（按钮防重复点击） */
  const [cancellingScan, setCancellingScan] = useState<boolean>(false);
  const [workerLogOpen, setWorkerLogOpen] = useState<boolean>(false);
  const [projectId, setProjectId] = useState<number | null>(null);
  /** Inspect SPI：Server 聚合的 Tab 能力（Go 等语言优先；失败时回退扩展名兜底） */
  const [inspectCapabilities, setInspectCapabilities] = useState<InspectCapabilitiesResponse | null>(null);
  const inspectCapabilitiesRef = useRef<InspectCapabilitiesResponse | null>(null);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanStep, setScanStep] = useState<1 | 2 | 3>(1);
  const [scanProgress, setScanProgress] = useState<number>(0);
  const [scanStatus, setScanStatus] = useState<string>('');
  const [scanEngineKind, setScanEngineKind] = useState<ScanEngineKind>('sast');
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [scanMode, setScanMode] = useState<ScanMode>('full');
  const [isFirstScan, setIsFirstScan] = useState<boolean>(true);
  /** AI 能力（项目配置「AI 审计」开关）开启时，本页隐藏传统「发起扫描」入口，发起收敛到 AI 审计工作台 */
  const [aiAuditEnabled, setAiAuditEnabled] = useState<boolean>(false);
  const scanPollSeqRef = useRef(0);

  const [fileUuid, setFileUuid] = useState<string | null>(null);

  const treeStorageKey = useMemo(
    () => getStorageKey(projectId, fileUuid),
    [projectId, fileUuid]
  );

  // IDE/编辑器配置目录（.idea 等）始终隐藏：审计工具里不需要看它们，也不再让用户开关
  const visibleJarStructure = useMemo<LooseTreeNode[]>(() => {
    const filter = (nodes: LooseTreeNode[]): LooseTreeNode[] =>
      nodes
        .filter((node) => !IDE_CONFIG_NODE_NAMES.has(String(node?.name || '')))
        .map((node) => (node.children ? { ...node, children: filter(node.children) } : node));
    return filter(jarStructure);
  }, [jarStructure]);

  // 空状态引导：拉取当前项目最高严重度漏洞，树加载后默认定位其所在文件（UX 整改 T3；仅选中不跳转，一次为限）
  useEffect(() => {
    autoLocateDoneRef.current = false;
    setAutoLocateFile(null);
    if (projectId == null) return;
    let cancelled = false;
    void get<{ defects?: Array<{ file?: string | null; severity?: string | null }> }>(
      `/api/defects?projectId=${projectId}`
    )
      .then((data) => {
        if (cancelled) return;
        const rank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
        const top = (data?.defects ?? [])
          .filter((d) => typeof d.file === 'string' && d.file.trim() !== '')
          .sort(
            (a, b) =>
              (rank[String(b.severity || '').toUpperCase()] ?? 0) -
              (rank[String(a.severity || '').toUpperCase()] ?? 0)
          )[0];
        if (top?.file) setAutoLocateFile(top.file);
      })
      .catch(() => {
        // 拉取失败则保持手动选择，不阻塞主流程
      });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  useEffect(() => {
    if (autoLocateDoneRef.current || !autoLocateFile || !jarStructure.length) return;
    if (treeSelectedKeys.length > 0 || breadcrumbPath) return;
    const target = findNodeByFileSuffix(jarStructureRef.current, autoLocateFile);
    autoLocateDoneRef.current = true;
    if (!target) return;
    const targetPath = String(target.path || target.key || '');
    if (!targetPath) return;
    const ancestors = collectAncestorKeys(targetPath);
    setExpandedKeys((prev) => Array.from(new Set([...prev, ...ancestors])));
    setTreeSelectedKeys([targetPath]);
    setBreadcrumbPath(targetPath);
    scheduleFileSelect(targetPath);
    // 选中态与 breadcrumb 仅作一次性的用户已选守卫读取；doneRef 保证整体只生效一次
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoLocateFile, jarStructure]);

  const filteredJarStructure = useMemo(() => {
    if (!treeSearchKeyword.trim()) return visibleJarStructure;
    return filterJarNodesByKeyword(visibleJarStructure as JarTreeNode[], treeSearchKeyword);
  }, [visibleJarStructure, treeSearchKeyword]);
  
  // 监听URL参数变化，更新projectId
  useEffect(() => {
    const projectIdParam = searchParams.get('projectId');
    
    // 保存projectId到状态
    if (projectIdParam) {
      const parsedProjectId = parseInt(projectIdParam);
      if (!isNaN(parsedProjectId)) {
        setProjectId(parsedProjectId);
      }
    }
  }, [searchParams]);

  // Inspect SPI：按项目拉取 supportedTabs（语言 Agent 能力 ∪ Server 图读）
  useEffect(() => {
    if (projectId == null) {
      setInspectCapabilities(null);
      inspectCapabilitiesRef.current = null;
      return;
    }
    let cancelled = false;
    void get<InspectCapabilitiesResponse>(
      `/api/code-audit/inspect/capabilities?projectId=${projectId}`
    )
      .then((data) => {
        if (cancelled) return;
        setInspectCapabilities(data);
        inspectCapabilitiesRef.current = data;
      })
      .catch(() => {
        if (cancelled) return;
        setInspectCapabilities(null);
        inspectCapabilitiesRef.current = null;
      });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  useEffect(() => {
    if (projectId == null) {
      return;
    }
    void fetchScanTaskDefaults(projectId)
      .then((defaults) => {
        const first = defaults.firstScan === true;
        setIsFirstScan(first);
        if (first) {
          setScanMode('full');
          return;
        }
        const mode = defaults.effectiveScanMode ?? defaults.defaultScanMode;
        if (mode === 'incremental' || mode === 'full') {
          setScanMode(mode);
        }
      })
      .catch(() => {
        setIsFirstScan(true);
        setScanMode('full');
      });
  }, [projectId]);

  // AI 能力开关只影响入口呈现，不参与扫描执行：拉取失败按未开启处理，保留传统发起入口
  useEffect(() => {
    if (projectId == null) {
      setAiAuditEnabled(false);
      return;
    }
    let cancelled = false;
    void get<ProjectConfigEngineResponse>(`/api/project-configs/project/${projectId}`)
      .then((cfg) => {
        if (!cancelled) setAiAuditEnabled(cfg?.aiAuditEnabled === true);
      })
      .catch(() => {
        if (!cancelled) setAiAuditEnabled(false);
      });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  const handleScanModeChange = (value: ScanMode) => {
    if (isFirstScan) {
      return;
    }
    // 不落本地存储：每次进页面都按接口给的默认模式（首次全量、否则项目配置）初始化，
    // 之前写进 localStorage 的值没有任何读取方
    setScanMode(value);
  };

  const loadScanEngineKind = useCallback(async (targetProjectId: number): Promise<ScanEngineKind> => {
    try {
      const projectConfig = await get<ProjectConfigEngineResponse>(`/api/project-configs/project/${targetProjectId}`);
      return resolveScanEngineKind(projectConfig?.engine);
    } catch {
      return 'sast';
    }
  }, []);

  const notifyScanFailure = useCallback(
    (failMsg: string, opts?: { taskId?: number | null; engineKind?: ScanEngineKind }) => {
      const kind = opts?.engineKind ?? scanEngineKind;
      const taskId = opts?.taskId ?? lastTrackedTaskId;
      const description = truncateNoticeText(stripHtmlTags(failMsg));
      notification.error({
        key: 'scan-failure',
        message: kind === 'ai-mem' ? 'AI 巡检引擎调用失败' : '扫描失败',
        description,
        placement: 'topRight',
        duration: 6,
        btn: (
          <Space size={4} wrap>
            {kind === 'ai-mem' && (
              <Button
                type="link"
                size="small"
                style={{ padding: 0, height: 'auto' }}
                onClick={() => {
                  notification.destroy('scan-failure');
                  navigate(
                    `/settings?tab=ai-logs&eventType=PI_AGENT_TURN&status=failed${
                      projectId != null ? `&projectId=${projectId}` : ''
                    }`
                  );
                }}
              >
                查看 AI 调用日志
              </Button>
            )}
            {taskId != null && (
              <Button
                type="link"
                size="small"
                style={{ padding: 0, height: 'auto' }}
                onClick={() => {
                  notification.destroy('scan-failure');
                  setWorkerLogOpen(true);
                }}
              >
                查看 worker 日志
              </Button>
            )}
          </Space>
        ),
      });
    },
    [lastTrackedTaskId, navigate, projectId, scanEngineKind]
  );

  const notifyScanSuccess = useCallback(
    (text: string, target?: { projectId?: string | number | null; taskId?: number | null }) => {
      // 「扫描部分完成」不能顶着绿色的「扫描完成」标题出现
      const partial = text.startsWith('扫描部分完成');
      const open = partial ? notification.warning : notification.success;
      open({
        key: 'scan-success',
        message: partial ? '扫描部分完成' : '扫描完成',
        description: text.replace(/^扫描(部分)?完成：/, ''),
        placement: 'topRight',
        // 常驻到用户处理或手动关闭：此前 5 秒即消失且没有任何入口，
        // 「未分析范围不能当作已扫干净」的提示也跟着一起消失。
        // 抽屉里发起的扫描例外：完成即自动落到概览，检出数与扫描完整性都在屏上；
        // 常驻通知会一直压在右上角，挡住页头的「重新扫描 / 报告」和抽屉右上角的控件，停留一会儿自行收起
        duration: scanOnly ? 8 : 0,
        closable: true,
        btn: (
          <Button
            type="primary"
            size="small"
            onClick={() => {
              notification.destroy('scan-success');
              if (onViewAuditResult) {
                // 嵌入漏洞审计页时只切页签，数据范围由页面自己圈定
                onViewAuditResult();
                return;
              }
              const pid = target?.projectId ?? projectId;
              if (pid == null) {
                return;
              }
              const taskQuery = target?.taskId != null
                ? `&taskId=${encodeURIComponent(String(target.taskId))}`
                : '';
              navigate(`/defect-audit?projectId=${encodeURIComponent(String(pid))}${taskQuery}`);
            }}
          >
            查看扫描结果
          </Button>
        ),
      });
      // 抽屉里发起的扫描：完成就直接去看结果，不用守着抽屉再点一次
      if (scanOnly) {
        onViewAuditResult?.();
      }
    },
    [navigate, onViewAuditResult, projectId, scanOnly]
  );

  const showScanSuccessSummary = useCallback(async (taskId: number, targetProjectId: number) => {
    const taskDetail = await get<AuditTaskDetailResponse>(`/api/audit-tasks/${taskId}`);
    const summary = normalizeScanResultSummary(taskDetail?.resultSummary);
    const candidateCount = summary.totalVulnerabilities ?? 0;
    const persistedCount = summary.persistedVulnerabilities ?? null;
    // 双口径：persistedVulnerabilities 是入库的漏洞数；totalVulnerabilities 是引擎原始候选数。
    // 口径规则与措辞收在 describeScanSastCounts：此前「两数不等就解释差额」的写法在台账口径下
    // 会算出负数（实机：「检出候选 0 条，其中 -4 条经判定已净化/不可达」）。
    const sastPart = describeScanSastCounts({ candidateCount, persistedCount });
    const cs = summary.componentScan || {};
    const componentPart =
      cs.totalComponents != null
        ? `，组件 ${cs.totalComponents} 个${cs.totalComponentVulns != null ? ` / 组件漏洞 ${cs.totalComponentVulns} 条` : ''}`
        : '';
    const warnings = summary.warnings || [];
    const taintTruncated = warnings.some(
      (warning) => warning.code === 'TAINT_QUERY_TRUNCATED' || warning.code === 'TAINT_QUERY_TIMEOUT'
    );
    const parseErrors = warnings.some((warning) => warning.code === 'PHP_PARSE_ERRORS');
    const incompleteReason = taintTruncated
      ? '（调用链查询被截断，未分析范围不能当作已扫干净）'
      : parseErrors
        ? '（部分文件解析失败，未分析范围不能当作已扫干净）'
        : summary.completeness === 'PARTIAL'
          ? '（扫描不完整，未分析范围不能当作已扫干净）'
          : '';
    notifyScanSuccess(
      incompleteReason
        ? `扫描部分完成：${sastPart}${componentPart}${incompleteReason}`
        : `扫描完成：${sastPart}${componentPart}`,
      { projectId: targetProjectId, taskId }
    );

    const defaults = await fetchScanTaskDefaults(targetProjectId);
    setIsFirstScan(defaults.firstScan === true);
    const mode = defaults.effectiveScanMode ?? defaults.defaultScanMode;
    if (mode === 'incremental' || mode === 'full') {
      setScanMode(mode);
    }
  }, [notifyScanSuccess]);

  /** 终止扫描中任务：后端置取消标记并中断流水线线程，任务通常数秒内转 cancelled */
  const handleCancelScan = useCallback(async () => {
    if (lastTrackedTaskId == null) {
      return;
    }
    const taskId = lastTrackedTaskId;
    setCancellingScan(true);
    try {
      await cancelScanTask(taskId);
      message.info(`已请求终止任务 #${taskId}，正在停止…`);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '终止请求失败');
    } finally {
      setCancellingScan(false);
    }
  }, [lastTrackedTaskId]);

  const trackScanTaskUntilDone = useCallback(
    async (taskId: number, targetProjectId: number, engineKind: ScanEngineKind, restored = false) => {
      const seq = ++scanPollSeqRef.current;
      setLastTrackedTaskId(taskId);
      setScanEngineKind(engineKind);
      setIsScanning(true);
      setScanStep(1);
      setScanProgress((prev) => (restored ? prev : 0));
      setScanStatus(
        restored
          ? `已恢复扫描任务 #${taskId}，正在同步进度…`
          : engineKind === 'ai-mem'
            ? '[1/2] 创建 AI 巡检任务…'
            : '[1/3] 创建扫描任务…'
      );
      setError(null);
      setSuccessMessage(null);

      try {
        const finalProgress = await pollScanTaskUntilDone(
          taskId,
          (progress) => {
            if (seq !== scanPollSeqRef.current) return;
            const kind = progress.engine
              ? resolveScanEngineKind(progress.engine)
              : engineKind;
            const step = mapStageToScanStep(progress.stage, kind);
            const percent = Number(progress.progressPercent) || 0;
            setScanEngineKind(kind);
            setScanStep(step);
            setScanProgress(percent);
            setScanStatus(formatScanStatusLabel(progress.stage, kind, percent, progress.message));
          },
          { intervalMs: engineKind === 'ai-mem' ? 500 : 1000, maxWaitMs: PARSE_MAX_WAIT_MS }
        );

        if (seq !== scanPollSeqRef.current) return;

        if (finalProgress.status === 'success') {
          await showScanSuccessSummary(taskId, targetProjectId);
        } else if (finalProgress.status === 'cancelled') {
          notification.info({
            message: '扫描已终止',
            description: `任务 #${taskId} 已停止，本次扫描作废；可重新发起扫描。`,
          });
        } else {
          const failMsg = formatScanErrorMessage(
            finalProgress.errorMessage || finalProgress.message || `扫描失败（${finalProgress.status}）`,
            engineKind
          );
          notifyScanFailure(failMsg, { taskId, engineKind });
        }
        // 无论成败，任务终态后旧任务快照可能已被清理，通知父级重新解析扫描范围
        onScanTaskSettled?.();
      } catch (err) {
        if (seq !== scanPollSeqRef.current) return;
        const msg = formatScanErrorMessage(
          err instanceof Error ? err.message : '发起扫描失败',
          engineKind
        );
        notifyScanFailure(msg, { taskId, engineKind });
      } finally {
        if (seq === scanPollSeqRef.current) {
          setIsScanning(false);
          setScanProgress(0);
          setScanStatus('');
        }
      }
    },
    [notifyScanFailure, showScanSuccessSummary, onScanTaskSettled]
  );

  useEffect(() => {
    if (projectId == null) {
      return;
    }
    let active = true;
    void loadScanEngineKind(projectId).then((kind) => {
      if (active) {
        setScanEngineKind(kind);
      }
    });
    return () => {
      active = false;
    };
  }, [loadScanEngineKind, projectId]);

  useEffect(() => {
    if (projectId == null || isScanning) {
      return;
    }

    let active = true;
    (async () => {
      try {
        const tasks = await get<AuditTaskLite[]>(`/api/audit-tasks?projectId=${projectId}`);
        if (!active) return;
        const activeTask = [...(tasks || [])]
          .filter((task) => ['pending', 'running'].includes(String(task.status || '').toLowerCase()))
          .sort((a, b) => {
            const left = new Date(a.updateTime || a.startTime || 0).getTime();
            const right = new Date(b.updateTime || b.startTime || 0).getTime();
            return right - left;
          })[0];
        if (!activeTask) {
          return;
        }
        const engineKind = await loadScanEngineKind(projectId);
        if (!active) return;
        void trackScanTaskUntilDone(activeTask.id, projectId, engineKind, true);
      } catch (err) {
        console.error('恢复扫描任务状态失败:', err);
      }
    })();

    return () => {
      active = false;
    };
  }, [isScanning, loadScanEngineKind, projectId, trackScanTaskUntilDone]);

  // 页面加载时检查是否有 fileUuid 参数
  useEffect(() => {
    const fileUuidParam = searchParams.get('fileUuid');
    const projectIdParam = searchParams.get('projectId');

    // 保存fileUuid到状态
    setFileUuid(fileUuidParam);

    let cancelled = false;
    const bootWith = (filename: string) => {
      if (cancelled) return;
      // 自动分析文件
      setLoading(true);
      setError(null);

      // 构建上传文件的响应数据
      const mockUploadedFile: UploadResponse = {
        filename,
        originalFilename: `项目文件_${projectIdParam || '未知'}.jar`,
        filePath: `/uploads/${filename}`,
        size: 0 // 未知大小
      };

      setUploadedFile(mockUploadedFile);

      // 获取jar结构
      fetchJarStructure(filename)
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    };

    if (fileUuidParam) {
      bootWith(fileUuidParam);
    } else if (projectIdParam) {
      // 入口未带 fileUuid（AI 审计页跳转/书签直达）：按项目配置回源已绑定的制品，
      // 避免已扫描项目在此页显示为全空（制品与目录结构均从配置的 fileUuid 加载）
      get<ProjectConfigEngineResponse>(`/api/project-configs/project/${projectIdParam}`)
        .then((cfg) => {
          if (!cancelled && cfg?.fileUuid) {
            setFileUuid(cfg.fileUuid);
            bootWith(cfg.fileUuid);
          }
        })
        .catch(() => { /* 无配置或无制品：保持上传引导空态 */ });
    }

    return () => {
      cancelled = true;
    };
  }, [searchParams]);

  // 文件选择处理
  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      setFile(e.target.files[0]);
      setError(null);
    }
  };



  // 文件上传处理
  const handleUpload = async () => {
    if (!file) {
      setError('请选择要上传的文件');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const data = await uploadScanArtifact(file);
      setUploadedFile(data);
      setFileContent('');
      setSelectedFile(null);

      // 上传成功后获取jar结构
      await fetchJarStructure(data.filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : '上传失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取jar文件结构
  const fetchJarStructure = async (filename: string) => {
    setLoading(true);
    setError(null);

    try {
      // 构建请求URL，加入projectId参数
      let url = `/api/code-inspect/structure?filename=${encodeURIComponent(filename)}`
      
      const data = await get(url) as any[];
      // 添加路径信息
      const nodesWithPath = addPathToNodes(data);
      const sortedNodes = sortNodes(nodesWithPath);
      const prunedNodes = pruneEmptyDirectories(sortedNodes);
      jarStructureRef.current = prunedNodes;
      setJarStructure(prunedNodes);
      setOpenFileTabs([]);
      const autoKeys = autoExpandSingleChildDirChains(prunedNodes);
      const persisted = loadTreeState(getStorageKey(projectId, filename));
      const initialExpanded = mergeExpandedKeys(
        autoKeys,
        persisted?.expandedKeys ?? []
      );
      setExpandedKeys(initialExpanded);
      if (persisted?.selectedFile && findNodeByPath(prunedNodes, persisted.selectedFile)) {
        const filePath = persisted.selectedFile;
        setTreeSelectedKeys([filePath]);
        setBreadcrumbPath(filePath);
        scheduleFileSelect(filePath);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取结构失败');
    } finally {
      setLoading(false);
    }
  };

  // 为树节点添加路径信息
  const sanitizeNodeName = (name: any): string => {
    if (name === null || name === undefined) return '';
    return String(name).replace(/[\u0000-\u001F\u007F]+/g, '').trim();
  };

  const shouldHideNode = (name: string): boolean => {
    return name === '__MACOSX' || name === '.DS_Store';
  };

  const addPathToNodes = (nodes: any[], parentPath: string = '') => {
    return nodes
      .map((node) => {
      const safeName = sanitizeNodeName(node.name);
      if (!safeName || shouldHideNode(safeName)) {
        return null;
      }
      // 生成唯一的路径，使用索引来确保唯一性
      const currentPath = parentPath ? `${parentPath}/${safeName}` : safeName;
      const newNode = {
        ...node,
        name: safeName,
        path: currentPath,
        // 添加唯一的 key 属性
        key: currentPath,
      };

      if (node.children && node.children.length > 0) {
        newNode.children = addPathToNodes(node.children, currentPath);
      }

      return newNode;
    })
      .filter(Boolean) as any[];
  };

  const sortNodes = (nodes: any[]): any[] => {
    const sorted = [...nodes].sort((a, b) => {
      const aDir = !!a?.isDirectory;
      const bDir = !!b?.isDirectory;
      if (aDir !== bDir) return aDir ? -1 : 1;
      return String(a?.name || '').localeCompare(String(b?.name || ''), 'zh-Hans-CN');
    });

    return sorted.map((node) => ({
      ...node,
      children: node.children ? sortNodes(node.children) : node.children,
    }));
  };

  // 自动展开“单链路目录”：如果一个目录只有一个子目录，就自动把子目录也展开，
  // 避免用户一层层点“+”才能看到更深的内容。
  const autoExpandSingleChildDirChains = (nodes: any[]): string[] => {
    const keys: string[] = [];

    const visit = (node: any) => {
      if (!node?.isDirectory) return;
      const key = node.key || node.path || node.name;
      if (key) keys.push(key);

      if (node.children && node.children.length === 1 && node.children[0]?.isDirectory) {
        visit(node.children[0]);
      }
    };

    nodes.forEach(visit);
    return keys;
  };

  // 将后端返回的树状结构转换为Ant Design Tree组件需要的格式
  const buildTreeData = (nodes: any[]) => {
    return nodes.map(node => {
      const safeName = sanitizeNodeName(node.name);
      const hasChildren = !!(node.children && node.children.length > 0);
      const isDirectory = !!node.isDirectory || hasChildren;
      const treeNode: any = {
        title: (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingRight: 6 }}>
            <span style={{ fontSize: 13, color: tokens.color.text.primary, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {safeName}
            </span>
            {!isDirectory && typeof node.size === 'number' && node.size >= 0 && (
              <span style={{ fontSize: 11, color: tokens.color.text.tertiary, marginLeft: 8, whiteSpace: 'nowrap', flexShrink: 0 }}>
                {(node.size / 1024).toFixed(1)}K
              </span>
            )}
          </div>
        ),
        key: node.key || node.path || node.name,
      };

      if (isDirectory) {
        treeNode.selectable = false;
        treeNode.className = 'jar-tree-dir-node';
      } else {
        treeNode.isLeaf = true;
      }

      if (node.children && node.children.length > 0) {
        treeNode.children = buildTreeData(node.children);
      }

      return treeNode;
    });
  };

  // 移除没有任何可用内容的空目录，避免用户层层展开却什么都没有
  const pruneEmptyDirectories = (nodes: any[]): any[] => {
    return nodes
      .map(node => {
        if (Array.isArray(node.children)) {
          const prunedChildren = pruneEmptyDirectories(node.children);
          if (prunedChildren !== node.children) {
            return { ...node, children: prunedChildren };
          }
          return { ...node, children: prunedChildren };
        }
        return node;
      })
      .filter(node => {
        const childCount = Array.isArray(node.children) ? node.children.length : 0;
        const isDirectory = Boolean(node.isDirectory || node.type === 'directory' || Array.isArray(node.children));
        if (isDirectory && childCount === 0) {
          return false;
        }
        return true;
      });
  };

  // 一键展开所有节点
  const expandAll = () => {
    const allKeys: string[] = [];
    
    const collectKeys = (nodes: any[]) => {
      nodes.forEach(node => {
        if (node.key) {
          allKeys.push(node.key);
        }
        if (node.children && node.children.length > 0) {
          collectKeys(node.children);
        }
      });
    };

    collectKeys(treeData);
    setExpandedKeys(allKeys);
  };

  // 一键折叠所有节点
  const collapseAll = () => {
    setExpandedKeys([]);
  };

  const persistTreeState = useCallback(
    (keys: string[], selectedFile: string | null) => {
      if (!fileUuid) return;
      if (treeStatePersistRef.current) clearTimeout(treeStatePersistRef.current);
      treeStatePersistRef.current = setTimeout(() => {
        saveTreeState(treeStorageKey, {
          expandedKeys: keys,
          selectedFile,
        });
      }, 400);
    },
    [fileUuid, treeStorageKey]
  );

  const toggleDirectoryExpand = useCallback((dirKey: string) => {
    setExpandedKeys((prev) => {
      const next = prev.includes(dirKey)
        ? prev.filter((k) => k !== dirKey)
        : [...prev, dirKey];
      persistTreeState(next, breadcrumbPath);
      return next;
    });
  }, [breadcrumbPath, persistTreeState]);

  const executeFileSelect = useCallback(
    async (selectedPath: string) => {
      const seq = ++fileLoadSeqRef.current;
      setTreeSelectedKeys([selectedPath]);
      setBreadcrumbPath(selectedPath);
      persistTreeState(expandedKeys, selectedPath);
      setHighlightLine(0);

      if (!isTextPreviewFile(selectedPath)) {
        if (selectedPath.endsWith('.jar')) {
          setFileContent('');
          setSelectedFile(null);
          setAstContent('');
          setSelectedAstFile(null);
          setAntlrAstContent('');
          setSelectedAntlrAstFile(null);
          setMethodCallGraph('');
          setSelectedMethodCallGraphFile(null);
          setCpgGraph(null);
          setSelectedCpgFile(null);
          clearNeo4jCallPanel();
        }
        return;
      }

      setOpenFileTabs((prev) =>
        prev.includes(selectedPath) ? prev : [...prev, selectedPath]
      );

      setLoading(true);
      setError(null);
      const quiet = { quiet: true } as const;
      try {
        await fetchFileContent(selectedPath, quiet);
        if (seq !== fileLoadSeqRef.current) return;

        // Inspect SPI：按 Server 聚合能力位决定拉哪些 Tab（无缓存时扩展名兜底）
        const tabs = resolveSupportedTabs(selectedPath, inspectCapabilitiesRef.current);
        const fetches: Promise<unknown>[] = [];
        if (tabs.ast) {
          fetches.push(fetchAstContent(selectedPath, quiet));
        }
        if (tabs.antlr) {
          fetches.push(fetchAntlrAstContent(selectedPath, quiet));
        }
        if (isClassFile(selectedPath)) {
          // 字节码调用图 DOT 仍仅 .class
          fetches.push(fetchMethodCallGraph(selectedPath, quiet));
        }
        if (tabs.cpg) {
          fetches.push(fetchCpgGraph(selectedPath, quiet));
        }
        if (tabs.callGraph) {
          fetches.push(fetchMethodCallGraphNeo4j(selectedPath, quiet));
        }
        if (fetches.length > 0) {
          await Promise.all(fetches);
        }
        if (seq !== fileLoadSeqRef.current) return;

        if (!tabs.ast) {
          setAstContent('');
          setSelectedAstFile(null);
        }
        if (!tabs.antlr) {
          setAntlrAstContent('');
          setSelectedAntlrAstFile(null);
        }
        if (!isClassFile(selectedPath)) {
          setMethodCallGraph('');
          setSelectedMethodCallGraphFile(null);
        }
        if (!tabs.cpg) {
          setCpgGraph(null);
          setSelectedCpgFile(null);
        }
        if (!tabs.callGraph) {
          clearNeo4jCallPanel();
        }
      } finally {
        if (seq === fileLoadSeqRef.current) {
          setLoading(false);
        }
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps -- fetch* 稳定依赖 uploadedFile/projectId
    [expandedKeys, persistTreeState, uploadedFile, projectId]
  );

  const scheduleFileSelect = useCallback(
    (selectedPath: string) => {
      if (fileSelectDebounceRef.current) {
        clearTimeout(fileSelectDebounceRef.current);
      }
      fileSelectDebounceRef.current = setTimeout(() => {
        void executeFileSelect(selectedPath);
      }, 220);
    },
    [executeFileSelect]
  );

  const clearViewerContent = useCallback(() => {
    fileLoadSeqRef.current += 1;
    setTreeSelectedKeys([]);
    setBreadcrumbPath(null);
    setSelectedFile(null);
    setFileContent('');
    setHighlightLine(0);
    gotoTargetRef.current = null;
    setAstContent('');
    setSelectedAstFile(null);
    setAntlrAstContent('');
    setSelectedAntlrAstFile(null);
    setMethodCallGraph('');
    setSelectedMethodCallGraphFile(null);
    setCpgGraph(null);
    setSelectedCpgFile(null);
    clearNeo4jCallPanel();
    setLoading(false);
  }, []);

  const activateFileTab = useCallback(
    (path: string) => {
      if (path === selectedFile || path === breadcrumbPath) {
        setTreeSelectedKeys([path]);
        return;
      }
      scheduleFileSelect(path);
    },
    [breadcrumbPath, scheduleFileSelect, selectedFile]
  );

  const closeFileTab = useCallback(
    (path: string) => {
      setOpenFileTabs((prev) => {
        const idx = prev.indexOf(path);
        if (idx < 0) return prev;
        const next = prev.filter((p) => p !== path);
        const isActive = path === selectedFile || path === breadcrumbPath;
        if (isActive) {
          if (next.length === 0) {
            clearViewerContent();
            persistTreeState(expandedKeys, null);
          } else {
            const fallback = next[Math.min(idx, next.length - 1)];
            scheduleFileSelect(fallback);
          }
        }
        return next;
      });
    },
    [
      breadcrumbPath,
      clearViewerContent,
      expandedKeys,
      persistTreeState,
      scheduleFileSelect,
      selectedFile,
    ]
  );

  const clearAllFileTabs = useCallback(() => {
    setOpenFileTabs([]);
    clearViewerContent();
    persistTreeState(expandedKeys, null);
  }, [clearViewerContent, expandedKeys, persistTreeState]);

  const clearLeftFileTabs = useCallback(
    (path: string) => {
      setOpenFileTabs((prev) => {
        const idx = prev.indexOf(path);
        if (idx <= 0) return prev;
        return prev.slice(idx);
      });
    },
    []
  );

  const clearRightFileTabs = useCallback(
    (path: string) => {
      setOpenFileTabs((prev) => {
        const idx = prev.indexOf(path);
        if (idx < 0 || idx >= prev.length - 1) return prev;
        return prev.slice(0, idx + 1);
      });
    },
    []
  );

  const getFileTabContextMenu = useCallback(
    (path: string) => {
      const idx = openFileTabs.indexOf(path);
      return {
        items: [
          {
            key: 'clear-all',
            label: '清空全部',
            disabled: openFileTabs.length === 0,
          },
          {
            key: 'clear-left',
            label: '清空当前左侧',
            disabled: idx <= 0,
          },
          {
            key: 'clear-right',
            label: '清空当前右侧',
            disabled: idx < 0 || idx >= openFileTabs.length - 1,
          },
          { type: 'divider' as const },
          {
            key: 'close-current',
            label: '移除当前标签页',
          },
        ],
        onClick: ({ key }: { key: string }) => {
          if (key === 'clear-all') clearAllFileTabs();
          else if (key === 'clear-left') clearLeftFileTabs(path);
          else if (key === 'clear-right') clearRightFileTabs(path);
          else if (key === 'close-current') closeFileTab(path);
        },
      };
    },
    [
      clearAllFileTabs,
      clearLeftFileTabs,
      clearRightFileTabs,
      closeFileTab,
      openFileTabs,
    ]
  );

  const navigateToTreePath = useCallback(
    (path: string) => {
      const ancestors = collectAncestorKeys(path);
      setExpandedKeys((prev) => {
        const next = mergeExpandedKeys(prev, ancestors);
        persistTreeState(next, path);
        return next;
      });
      const node = findNodeByPath(jarStructureRef.current as JarTreeNode[], path);
      if (node && !isDirectoryNode(node)) {
        scheduleFileSelect(path);
      } else {
        setBreadcrumbPath(path);
      }
    },
    [persistTreeState, scheduleFileSelect]
  );

  const applyHighlightLine = useCallback((line: number) => {
    setHighlightLine(line > 0 ? line : 0);
  }, []);

  const openClassByName = useCallback(
    async (className: string, methodName?: string) => {
      if (!uploadedFile) {
        message.warning('请先加载项目文件');
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams();
        params.set('filename', uploadedFile.filename);
        params.set('className', className);
        if (projectId != null) {
          params.set('projectId', String(projectId));
        }
        if (methodName) {
          params.set('methodName', methodName);
        }
        const data = (await get(
          `/api/code-inspect/file-content?${params.toString()}`
        )) as FileContentResponse;

        const entryName = data.filename;
        if (!entryName) {
          message.warning(`未找到定义：${className}`);
          return;
        }

        const seq = ++fileLoadSeqRef.current;
        const treeNode = findNodeByPath(
          jarStructureRef.current as JarTreeNode[],
          entryName
        );
        const inTree = !!(treeNode && !isDirectoryNode(treeNode));

        if (inTree) {
          const ancestors = collectAncestorKeys(entryName);
          setExpandedKeys((prev) => {
            const next = mergeExpandedKeys(prev, ancestors);
            persistTreeState(next, entryName);
            return next;
          });
          setTreeSelectedKeys([entryName]);
          setBreadcrumbPath(entryName);
        } else {
          setTreeSelectedKeys([]);
          setBreadcrumbPath(entryName);
        }

        setOpenFileTabs((prev) =>
          prev.includes(entryName) ? prev : [...prev, entryName]
        );
        setFileContent(data.content);
        setSelectedFile(entryName);
        setActiveTab(0);

        if (methodName) {
          applyHighlightLine(findMethodLineInCode(data.content, methodName));
        } else {
          applyHighlightLine(0);
        }

        if (seq !== fileLoadSeqRef.current) return;

        const quiet = { quiet: true } as const;
        if (inTree || !String(data.source || '').startsWith('nested:')) {
          try {
            const tabs = resolveSupportedTabs(entryName, inspectCapabilitiesRef.current);
            const fetches: Promise<unknown>[] = [];
            if (tabs.ast) fetches.push(fetchAstContent(entryName, quiet));
            if (tabs.antlr) fetches.push(fetchAntlrAstContent(entryName, quiet));
            if (isClassFile(entryName)) {
              fetches.push(fetchMethodCallGraph(entryName, quiet));
            }
            if (tabs.cpg) {
              fetches.push(fetchCpgGraph(entryName, quiet));
            }
            if (tabs.callGraph) fetches.push(fetchMethodCallGraphNeo4j(entryName, quiet));
            if (fetches.length > 0) {
              await Promise.all(fetches);
            }
          } catch {
            // 附属面板失败不影响主代码跳转
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : '未找到定义';
        message.warning(`未找到定义：${className}${methodName ? `.${methodName}` : ''}（${msg}）`);
      } finally {
        setLoading(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps -- fetch* 依赖 uploadedFile/projectId
    [uploadedFile, projectId, persistTreeState, applyHighlightLine]
  );

  /** 打开指定 Go 归档条目并高亮行（跳转定义目标；展开祖先目录树） */
  const openGoEntryAtLine = useCallback(
    async (entryName: string, line: number) => {
      const seq = ++fileLoadSeqRef.current;
      const treeNode = findNodeByPath(
        jarStructureRef.current as JarTreeNode[],
        entryName
      );
      const inTree = !!(treeNode && !isDirectoryNode(treeNode));
      if (inTree) {
        const ancestors = collectAncestorKeys(entryName);
        setExpandedKeys((prev) => {
          const next = mergeExpandedKeys(prev, ancestors);
          persistTreeState(next, entryName);
          return next;
        });
        setTreeSelectedKeys([entryName]);
        setBreadcrumbPath(entryName);
      }
      setOpenFileTabs((prev) =>
        prev.includes(entryName) ? prev : [...prev, entryName]
      );
      const quiet = { quiet: true } as const;
      await fetchFileContent(entryName, quiet);
      if (seq !== fileLoadSeqRef.current) return;
      setActiveTab(0);
      applyHighlightLine(line);
      try {
        const tabs = resolveSupportedTabs(entryName, inspectCapabilitiesRef.current);
        const fetches: Promise<unknown>[] = [];
        if (tabs.ast) fetches.push(fetchAstContent(entryName, quiet));
        if (tabs.callGraph) fetches.push(fetchMethodCallGraphNeo4j(entryName, quiet));
        if (fetches.length > 0) {
          await Promise.all(fetches);
        }
      } catch {
        // 附属面板失败不影响跳转定位
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps -- fetch* 依赖 uploadedFile/projectId
    [persistTreeState, applyHighlightLine]
  );

  /** Go「跳转到定义」：Server 聚合（Worker symbol-at + Neo4j 消歧） */
  const handleGoToGoDefinition = useCallback(
    async (byteOffset: number) => {
      if (!uploadedFile) {
        message.warning('请先加载项目文件');
        return;
      }
      if (!projectId || !selectedFile) {
        message.warning('缺少 projectId 或选中文件，无法解析 Go 符号');
        return;
      }
      setLoading(true);
      try {
        const params = new URLSearchParams({
          filename: uploadedFile.filename,
          entryName: selectedFile,
          offset: String(byteOffset),
          projectId: String(projectId),
        });
        const data = (await get(
          `/api/files/go-definition?${params.toString()}`
        )) as GoDefinitionResponse;
        if (data.found && data.sameFile && data.line) {
          applyHighlightLine(data.line);
          return;
        }
        if (data.found && data.entryName && data.line) {
          if (data.entryName === selectedFile) {
            applyHighlightLine(data.line);
            return;
          }
          await openGoEntryAtLine(data.entryName, data.line);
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
      } finally {
        setLoading(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps -- openGoEntryAtLine 依赖 uploadedFile/projectId
    [uploadedFile, projectId, selectedFile, applyHighlightLine, openGoEntryAtLine]
  );

  /** Python「跳转到定义」：Server 聚合（Worker symbol-at + 本文件声明 / Neo4j 消歧）；定不了就如实提示，不猜 */
  const handleGoToPythonDefinition = useCallback(
    async (byteOffset: number) => {
      if (!uploadedFile) {
        message.warning('请先加载项目文件');
        return;
      }
      if (!projectId || !selectedFile) {
        message.warning('缺少 projectId 或选中文件，无法解析 Python 符号');
        return;
      }
      setLoading(true);
      try {
        const data = await fetchPythonDefinition({
          filename: uploadedFile.filename,
          entryName: selectedFile,
          byteOffset,
          projectId,
        });
        if (data.found && data.line) {
          if (data.sameFile || data.entryName === selectedFile) {
            applyHighlightLine(data.line);
            return;
          }
          if (data.entryName) {
            await openGoEntryAtLine(data.entryName, data.line);
          }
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
      } finally {
        setLoading(false);
      }
    },
    [uploadedFile, projectId, selectedFile, applyHighlightLine, openGoEntryAtLine]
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
      const line = findMethodLineInCode(fileContent, target.methodName);
      if (line > 0) {
        applyHighlightLine(line);
      } else {
        message.warning(`未找到方法：${target.methodName}`);
      }
      return;
    }
    if (target.kind === 'class') {
      await openClassByName(target.className);
      return;
    }
    if (target.kind === 'class-method') {
      await openClassByName(target.className, target.methodName);
    }
  }, [fileContent, applyHighlightLine, openClassByName, handleGoToGoDefinition, handleGoToPythonDefinition]);

  const handleCodeContextMenuCapture = useCallback(
    (e: React.MouseEvent) => {
      const container = codeViewerRef.current;
      if (!container || !fileContent) {
        gotoTargetRef.current = null;
        return;
      }
      const offset = offsetFromPoint(container, e.clientX, e.clientY, fileContent);
      if (offset == null) {
        gotoTargetRef.current = null;
        return;
      }
      if (selectedFile && isGoSourceFile(selectedFile)) {
        // Go：记录 UTF-8 字节偏移（Worker 侧 go/parser 按字节定位，中文注释不漂移）
        const byteOffset = goByteOffset(fileContent, offset);
        gotoTargetRef.current = { kind: 'go-symbol', byteOffset };
        return;
      }
      if (selectedFile && isPythonSourceFile(selectedFile)) {
        // Python：同样记录字节偏移交由后端（worker symbol-at + 本文件声明 / 图消歧）；
        // Java 启发式按类名规则找定义，对 .py 是假成功
        const byteOffset = goByteOffset(fileContent, offset);
        gotoTargetRef.current = { kind: 'python-symbol', byteOffset };
        return;
      }
      const currentFqcn = selectedFile ? entryNameToJvmClassName(selectedFile) : null;
      gotoTargetRef.current = resolveNavigateTarget(fileContent, offset, currentFqcn);
    },
    [fileContent, selectedFile]
  );

  useEffect(() => {
    if (highlightLine <= 0) return;
    const timer = setTimeout(() => {
      const el = codeViewerRef.current?.querySelector(
        '[data-line-highlight="primary"]'
      ) as HTMLElement | null;
      if (el) el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }, 150);
    return () => clearTimeout(timer);
  }, [highlightLine, fileContent]);

  // treeData 保留当前开关口径下的完整结构；搜索只过滤展示，避免无匹配时清空导致搜索框消失
  useEffect(() => {
    if (!visibleJarStructure.length) {
      setTreeData([]);
      return;
    }
    setTreeData(buildTreeData(visibleJarStructure));
  }, [visibleJarStructure]);

  useEffect(() => {
    if (!treeSearchKeyword.trim() || !filteredJarStructure.length) return;
    setExpandedKeys(collectAllDirectoryKeys(filteredJarStructure as JarTreeNode[]));
  }, [filteredJarStructure, treeSearchKeyword]);

  const displayTreeData = useMemo(() => {
    if (!treeSearchKeyword.trim()) return treeData;
    return buildTreeData(filteredJarStructure);
  }, [treeData, treeSearchKeyword, filteredJarStructure]);

  useEffect(() => {
    return () => {
      scanPollSeqRef.current += 1;
      if (fileSelectDebounceRef.current) clearTimeout(fileSelectDebounceRef.current);
      if (treeStatePersistRef.current) clearTimeout(treeStatePersistRef.current);
    };
  }, []);

  const isClassFile = (path: string) => path.toLowerCase().endsWith('.class');
  const isJavaSourceFile = (path: string) => path.toLowerCase().endsWith('.java');

  type FetchQuietOptions = { quiet?: boolean };

  // 获取文件内容
  const fetchFileContent = async (entryName: string, options?: FetchQuietOptions) => {
    if (!uploadedFile) {
      return;
    }

    if (!options?.quiet) {
      setLoading(true);
      setError(null);
    }

    try {
      const data = await get(
        `/api/code-inspect/file-content?filename=${encodeURIComponent(
          uploadedFile.filename
        )}&entryName=${encodeURIComponent(entryName)}`
      ) as FileContentResponse;
      setFileContent(data.content);
      setSelectedFile(entryName);
    } catch (err) {
      if (!options?.quiet) {
        setError(err instanceof Error ? err.message : '获取内容失败');
      }
    } finally {
      if (!options?.quiet) {
        setLoading(false);
      }
    }
  };

  // 获取 AST 语法树
  const fetchAstContent = async (entryName: string, options?: FetchQuietOptions) => {
    if (!uploadedFile) {
      return;
    }

    if (!options?.quiet) {
      setLoading(true);
      setError(null);
    }

    try {
      const data = await get(
        `/api/code-inspect/ast?filename=${encodeURIComponent(
          uploadedFile.filename
        )}&entryName=${encodeURIComponent(entryName)}`
      ) as FileContentResponse;
      setAstContent(data.content);
      setSelectedAstFile(entryName);
    } catch (err) {
      if (!options?.quiet) {
        setError(err instanceof Error ? err.message : '获取 AST 语法树失败');
      }
    } finally {
      if (!options?.quiet) {
        setLoading(false);
      }
    }
  };

  // 获取ANTLR-AST语法树
  const fetchAntlrAstContent = async (entryName: string, options?: FetchQuietOptions) => {
    if (!uploadedFile) {
      return;
    }

    if (!options?.quiet) {
      setLoading(true);
      setError(null);
    }

    try {
      const data = await get(
        `/api/code-inspect/syntax-tree?filename=${encodeURIComponent(
          uploadedFile.filename
        )}&entryName=${encodeURIComponent(entryName)}`
      ) as FileContentResponse;
      setAntlrAstContent(data.content);
      setSelectedAntlrAstFile(entryName);
    } catch (err) {
      setAntlrAstContent('');
      setSelectedAntlrAstFile(null);
      if (!options?.quiet) {
        setError(err instanceof Error ? err.message : '获取 ANTLR-AST 语法树失败');
      }
    } finally {
      if (!options?.quiet) {
        setLoading(false);
      }
    }
  };

  // 获取字节码方法调用关系图 DOT（仅 .class 条目；实现仍在 Server JVM 门面，遗留端点）
  const fetchMethodCallGraph = async (entryName: string, options?: FetchQuietOptions) => {
    if (!uploadedFile) {
      return;
    }

    if (!options?.quiet) {
      setLoading(true);
      setError(null);
    }

    try {
      const data = (await get(
        `/api/files/jar-file-method-call-graph?filename=${encodeURIComponent(
          uploadedFile.filename
        )}&entryName=${encodeURIComponent(entryName)}${projectId ? `&projectId=${projectId}` : ''}`
      )) as FileContentResponse;
      setMethodCallGraph(data.content);
      setSelectedMethodCallGraphFile(entryName);
    } catch (err) {
      setMethodCallGraph('');
      setSelectedMethodCallGraphFile(null);
      if (!options?.quiet) {
        setError(err instanceof Error ? err.message : '获取方法调用关系图失败');
      }
    } finally {
      if (!options?.quiet) {
        setLoading(false);
      }
    }
  };

  // 获取CPG关系图
  const fetchCpgGraph = async (entryName: string, options?: FetchQuietOptions) => {
    if (!uploadedFile || !projectId) {
      return;
    }

    if (!options?.quiet) {
      setLoading(true);
      setError(null);
    }

    try {
      // Server 转发引擎（php→inspect.cpg）或 JVM 门面（java）；响应体与旧 /api/cpg/parse 同构
      const data = (await get(
        `/api/code-inspect/cpg?filename=${encodeURIComponent(
          uploadedFile.filename
        )}&entryName=${encodeURIComponent(entryName)}${projectId ? `&projectId=${projectId}` : ''}`
      )) as { success?: boolean; message?: string; cpgGraph?: unknown; nodeCount?: number; edgeCount?: number };
      setCpgGraph(data);
      setSelectedCpgFile(entryName);
    } catch (err) {
      if (!options?.quiet) {
        setError(err instanceof Error ? err.message : '获取CPG关系图失败');
      }
    } finally {
      if (!options?.quiet) {
        setLoading(false);
      }
    }
  };

  const clearNeo4jCallPanel = () => {
    setNeo4jCallGraphResults([]);
    setNeo4jCallGraphMeta(null);
    setNeo4jCallRelationshipLines([]);
    setNeo4jCallGraphError(null);
    setNeo4jCallGraphLoading(false);
  };

  /** 调用链路 Tab：跨文件读引擎扫描落库的 Neo4j Method/CALLS；PHP 未落图时 Server 降级为引擎按需单文件图 */
  const fetchMethodCallGraphNeo4j = async (entryName: string, options?: FetchQuietOptions) => {
    if (!projectId || !uploadedFile) {
      clearNeo4jCallPanel();
      return;
    }
    if (!options?.quiet) {
      setNeo4jCallGraphLoading(true);
      setNeo4jCallGraphError(null);
    }
    try {
      const language = isGoSourceFile(entryName) ? 'go'
        : isPhpSourceFile(entryName) ? 'php'
        : isPythonSourceFile(entryName) ? 'python' : 'java';
      const data = (await get(
        `/api/code-inspect/call-graph?projectId=${projectId}&filename=${encodeURIComponent(
          uploadedFile.filename
        )}&entryName=${encodeURIComponent(entryName)}&language=${language}`
      )) as {
        status?: string;
        results?: any[];
        message?: string;
        meta?: Neo4jCallGraphMeta;
      };
      if (data.status === 'ok' && data.results) {
        setNeo4jCallGraphResults(data.results);
        setNeo4jCallGraphMeta(data.meta || null);
        const lines = extractCallRelationshipLines(data.results);
        setNeo4jCallRelationshipLines(lines);
        lines.forEach((line) => console.log('[Neo4j调用]', line));
      } else {
        setNeo4jCallGraphResults([]);
        setNeo4jCallGraphMeta(null);
        setNeo4jCallRelationshipLines([]);
        setNeo4jCallGraphError(data.message || 'Neo4j 查询失败');
      }
    } catch (err) {
      setNeo4jCallGraphResults([]);
      setNeo4jCallGraphMeta(null);
      setNeo4jCallRelationshipLines([]);
      setNeo4jCallGraphError(err instanceof Error ? err.message : 'Neo4j 请求失败');
    } finally {
      if (!options?.quiet) {
        setNeo4jCallGraphLoading(false);
      }
    }
  };

  // 构建Flow Graph
  const handleBuildFlowGraph = async (entryName: string | null) => {
    if (!projectId) {
      setError('请确保有有效的项目ID');
      return;
    }
    
    if (!entryName) {
      setError('请先选择一个文件');
      return;
    }
    
    if (!uploadedFile) {
      setError('请先上传文件');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const className = entryNameToJvmClassName(entryName);

      const data = await post(`/api/cpg/flow/build-by-class?filename=${uploadedFile.filename}&entryName=${encodeURIComponent(className)}&projectId=${projectId}`, {}) as any;
      setSuccessMessage(String(data || 'Flow Graph 构建已完成'));
      // 延迟清空成功消息
      setTimeout(() => {
        setSuccessMessage(null);
      }, 5000);
    } catch (err) {
      setError(err instanceof Error ? err.message : '构建Flow Graph失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取源代码
  const fetchSourceCode = async (sourceLink: string) => {
    setLoading(true);
    setError(null);

    try {
      const data = await get(`/api/files/source-code?sourceLink=${encodeURIComponent(sourceLink)}`) as any;
      setSourceCode(data.sourceCode);
      setSourceFile(data.fileName);
      setSourceLine(data.lineNumber);
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取源代码失败');
    } finally {
      setLoading(false);
    }
  };

  // 清除上传状态（含制品绑定：fileUuid 置空以重新展示上传区；同步清掉 URL 参数防 effect 回源复活）
  const handleClear = () => {
    setFile(null);
    setFileUuid(null);
    if (searchParams.has('fileUuid')) {
      searchParams.delete('fileUuid');
      setSearchParams(searchParams, { replace: true });
    }
    setUploadedFile(null);
    setJarStructure([]);
    jarStructureRef.current = [];
    setTreeData([]);
    setExpandedKeys([]);
    setTreeSelectedKeys([]);
    setTreeSearchKeyword('');
    setBreadcrumbPath(null);
    setOpenFileTabs([]);
    setSelectedFile(null);
    setFileContent('');
    setSourceCode('');
    setSourceFile('');
    setSourceLine(0);
    setAstContent('');
    setSelectedAstFile(null);
    setMethodCallGraph('');
    setSelectedMethodCallGraphFile(null);
    setCpgGraph(null);
    setSelectedCpgFile(null);
    clearNeo4jCallPanel();
    setError(null);
  };

  // 递归获取所有class文件路径
  const getAllClassFiles = (nodes: any[]): string[] => {
    let classFiles: string[] = [];
    
    for (const node of nodes) {
      if (node.isDirectory && node.children) {
        // 如果是目录，递归处理子节点
        classFiles = [...classFiles, ...getAllClassFiles(node.children)];
      } else if (node.name.endsWith('.class')) {
        // 如果是class文件，添加到列表
        classFiles.push(node.path);
      }
    }
    
    return classFiles;
  };

  // 一键扫描：创建统一 task 并轮询进度（Phase C）
  const handleStartAutoAudit = async () => {
    if (!uploadedFile || !projectId) {
      setError('请先上传文件并确保有有效的项目ID');
      return;
    }

    try {
      const checkData = (await get(
        `/api/sast-rules/check-vulnerabilities?projectId=${projectId}`
      )) as any;

      const engineKind = await loadScanEngineKind(projectId);
      setScanEngineKind(engineKind);

      let overwrite = false;
      // 只有「全量扫描」才确认覆盖：它会强制重建调用图；增量扫描沿用上次的结果，不该被
      // 「是否重新全量扫描、将删除旧结果」拦下——那与所选的模式矛盾
      if (checkData.success && checkData.exists && scanMode === 'full') {
        // 覆盖扫描确认：antd 异步确认框（勿用 window.confirm——原生对话框会阻塞页面
        // 主线程，自动化/E2E/无头环境无人应答时整页冻结，所有浏览器控制命令超时）
        const confirmOverride = await new Promise<boolean>((resolve) => {
          Modal.confirm({
            title: engineKind === 'ai-mem' ? '该项目已存在审计结果，是否重新全量审计？' : '该项目已存在扫描结果（代码漏洞或组件快照），是否重新全量扫描？',
            content:
              engineKind === 'ai-mem'
                ? '系统将删除同一项目的旧漏洞快照后，重新执行 AI 巡检（不构建调用图、不执行 SAST 规则）。'
                : '系统将删除同一项目的旧漏洞快照、组件依赖与组件漏洞快照，以及 Neo4j 中的调用图、CPG 与污点图数据，然后重新解析与扫描。',
            okText: '重新全量扫描',
            okButtonProps: { danger: true },
            cancelText: '取消',
            onOk: () => resolve(true),
            onCancel: () => resolve(false),
          });
        });
        if (!confirmOverride) {
          return;
        }
        overwrite = true;
      }

      setIsScanning(true);
      setScanStep(1);
      setScanProgress(0);
      setError(null);
      setSuccessMessage(null);
      setScanStatus(engineKind === 'ai-mem' ? '[1/2] 创建 AI 巡检任务…' : '[1/3] 创建扫描任务…');

      const task = await createScanTask({
        projectId,
        revision: 'latest',
        overwrite,
        force: true,
        triggerSource: 'web-ui',
        scanMode: engineKind === 'ai-mem' || isFirstScan ? 'full' : scanMode,
      });

      if (task.replayed && isTerminalScanStatus(task.status)) {
        if (overwrite) {
          throw new Error('覆盖扫描未能启动新任务，仍命中历史扫描缓存。请稍后再试。');
        }
        notifyScanSuccess('已复用最近一次扫描结果（未重新执行）。如需完整重扫，请确认覆盖扫描。');
        return;
      }

      await trackScanTaskUntilDone(task.id, projectId, engineKind);
    } catch (err) {
      const msg = formatScanErrorMessage(
        err instanceof Error ? err.message : '发起扫描失败',
        scanEngineKind
      );
      notifyScanFailure(msg, { engineKind: scanEngineKind });
    } finally {
      setIsScanning(false);
      setScanProgress(0);
      setScanStatus('');
    }
  };

  // AI 审计启用后的统一发起入口：带项目定位参数跳 AI 审计工作台（SystemProjects「开始审计」同款落点）
  const goAiAuditWorkbench = () => {
    const params = new URLSearchParams();
    if (projectId != null) params.set('projectId', String(projectId));
    ['systemId', 'systemName', 'projectName'].forEach((key) => {
      const value = searchParams.get(key);
      if (value) params.set(key, value);
    });
    navigate(`/ai-audit?${params.toString()}`);
  };

  // 获取审计结果
  const fetchAuditResults = () => {
    if (!projectId) {
      setError('请确保有有效的项目ID');
      return;
    }

    // 跳转到缺陷审计页面，并传递项目ID参数
    navigate(`/defect-audit?projectId=${projectId}`);
  };

  const scanActions = (
    <div className="scan-header-actions">
      {/* 已有制品（URL 或项目配置回源）时上传区隐藏——补"重新上传"入口，避免无法换包 */}
      {fileUuid && (
        <Button disabled={isScanning || loading} onClick={handleClear}>
          重新上传制品
        </Button>
      )}
      {aiAuditEnabled ? (
        <>
          {/* AI 能力（TODO-091 口径）开启：扫描发起收敛到 AI 审计工作台，本页不再保留
              传统「全量/增量 + 发起扫描」入口，避免同一件事双入口（2026-10-14 用户反馈整改）。
              漏洞审计页的「重新扫描」会直接去工作台，走到这里的只剩 ?tab=code 开发入口 */}
          <Text type="secondary" style={{ fontSize: 12 }}>
            已启用 AI 审计：扫描与审计在工作台统一发起
          </Text>
          <Button type={scanOnly ? 'primary' : 'default'} disabled={projectId == null} onClick={goAiAuditWorkbench}>
            前往 AI 审计工作台
          </Button>
        </>
      ) : (
        <>
          <Segmented<ScanMode>
            value={scanEngineKind === 'ai-mem' ? 'full' : scanMode}
            onChange={handleScanModeChange}
            disabled={isScanning || scanEngineKind === 'ai-mem'}
            options={[
              { label: '全量扫描', value: 'full' },
              {
                label: '增量扫描',
                value: 'incremental',
                disabled: isFirstScan || scanEngineKind === 'ai-mem',
              },
            ]}
          />
          {scanEngineKind === 'ai-mem' ? (
            <Text type="secondary" style={{ fontSize: 12 }}>
              AI 巡检每次重新执行，不复用上次结果
            </Text>
          ) : isFirstScan ? (
            <Text type="secondary" style={{ fontSize: 12 }}>
              首次扫描将使用全量模式
            </Text>
          ) : null}
          {/* 整页里扫描发起是次要动作，主按钮让位给结果处理（UX 整改 #10）；
              抽屉里它就是唯一的主操作 */}
          <Button
            type={scanOnly ? 'primary' : 'default'}
            onClick={handleStartAutoAudit}
            disabled={!uploadedFile || isScanning || loading || !projectId}
          >
            {formatScanButtonLabel(isScanning, scanStep, scanEngineKind)}
          </Button>
        </>
      )}
      {!scanOnly && (
        <Button
          type="primary"
          onClick={() => (onViewAuditResult ? onViewAuditResult() : fetchAuditResults())}
          disabled={isFirstScan || !projectId}
          style={{
            backgroundColor: tokens.color.status.success,
            borderColor: tokens.color.status.success,
          }}
        >
          查看扫描结果
        </Button>
      )}
    </div>
  );

  return (
    <div className="workbench-page scan-workspace-page">
      {scanOnly ? (
        scanActions
      ) : (
        <WorkbenchPageHeader
          eyebrow="CODE SCANNING"
          title="代码上传扫描"
          description="上传项目代码，按项目配置选择扫描引擎，并在执行后查看扫描结果。"
          actions={scanActions}
        />
      )}

      {isScanning && (
        <div className="scan-active-progress">
          <Text strong style={{ display: 'block', marginBottom: 4, fontSize: 13 }}>
            {formatScanFlowCaption(scanStep, scanEngineKind)}
          </Text>
          <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
            {scanStatus}
          </Text>
          <Progress
            percent={Math.min(100, Math.max(0, scanProgress))}
            showInfo
            strokeLinecap="round"
            size="small"
            status={
              scanStatus.includes('失败') || scanStatus.includes('结束')
                ? 'exception'
                : undefined
            }
          />
          <div style={{ marginTop: 8 }}>
            <Popconfirm
              title="终止本次扫描？"
              description="终止后本次扫描作废，可重新发起。"
              okText="终止"
              cancelText="继续扫描"
              okButtonProps={{ danger: true }}
              onConfirm={() => void handleCancelScan()}
              disabled={cancellingScan || lastTrackedTaskId == null}
            >
              <Button
                size="small"
                danger
                icon={<StopOutlined />}
                loading={cancellingScan}
                disabled={lastTrackedTaskId == null}
              >
                终止扫描
              </Button>
            </Popconfirm>
          </div>
        </div>
      )}

      {!fileUuid && (
        <Card className="scan-upload-card" style={{ marginBottom: 24 }}>
          <div className="scan-section-heading"><span className="scan-step-number">01</span><div><h2>上传项目代码</h2><p>支持 zip、rar、7z、tar 压缩包，以及 jar、war 等制品，上传成功后才能开始扫描。</p></div></div>
          <div className="scan-file-picker">
            <label htmlFor="scan-source-file">选择要审计的代码文件</label>
          <input
            id="scan-source-file"
            type="file"
            accept={SCAN_UPLOAD_ACCEPT}
            onChange={(e) => setFile(e.target.files && e.target.files.length > 0 ? e.target.files[0] : null)}
          />
          </div>
          <div className="scan-upload-actions">
            <Button
              type="primary"
              onClick={handleUpload}
              disabled={!file || loading}
              block
            >
              {loading ? '上传中...' : '上传'}
            </Button>
            <Button onClick={handleClear} disabled={loading}>
              清除
            </Button>
          </div>
          {error && (
            <Alert type="error" message={error} showIcon style={{ marginTop: 16 }} />
          )}
          {successMessage && (
            <Alert type="success" message={successMessage} showIcon style={{ marginTop: 16 }} />
          )}
          {uploadedFile && (
            <Alert
              type="success"
              message={`文件上传成功：${uploadedFile.originalFilename} (${(uploadedFile.size / 1024).toFixed(2)} KB)`}
              showIcon
              style={{ marginTop: 16 }}
            />
          )}
          {uploadedFile && aiAuditEnabled && (
            <Alert
              type="info"
              showIcon
              style={{ marginTop: 8 }}
              message="已启用 AI 审计：请前往 AI 审计工作台发起审计"
              description="首次发起会自动完成 SAST 扫描；若本文件是新版本代码，发起时在弹窗勾选「先重新扫描最新制品」。"
            />
          )}
        </Card>
      )}

      {!scanOnly && (
        <>
        <div className="scan-source-heading"><h2>源码工作区</h2><Text type="secondary">浏览文件、分析结果与方法调用关系</Text></div>
        <div className="scan-source-workspace">
          {/* 左侧：目录结构 */}
          <div className="scan-source-tree" style={{
            height: '100%',
            display: 'flex',
            flexDirection: 'column',
            background: tokens.color.bg.surface,
            borderRadius: tokens.radius.lg,
            border: `1px solid ${tokens.color.border.subtle}`,
            boxShadow: tokens.effect.shadowSm,
            overflow: 'hidden',
          }}>
            <div style={{
              padding: '12px 16px',
              borderBottom: `1px solid ${tokens.color.border.subtle}`,
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexShrink: 0,
              background: tokens.color.bg.muted,
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ width: 3, height: 16, background: tokens.color.primary, borderRadius: 2, display: 'inline-block' }} />
                <span style={{ fontSize: 14, fontWeight: 600, color: tokens.color.text.primary }}>目录结构</span>
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <Button
                  size="small"
                  icon={<FolderOpenOutlined />}
                  onClick={expandAll}
                  style={{ fontSize: 12, height: 28, padding: '0 8px', borderRadius: 6 }}
                >
                  展开
                </Button>
                <Button
                  size="small"
                  icon={<FolderOutlined />}
                  onClick={collapseAll}
                  style={{ fontSize: 12, height: 28, padding: '0 8px', borderRadius: 6 }}
                >
                  折叠
                </Button>
              </div>
            </div>

            {/* 结构已加载后始终显示搜索框（与过滤结果无关） */}
            {uploadedFile && jarStructure.length > 0 && (
              <div style={{ padding: '8px 12px 0', flexShrink: 0 }}>
                <Input
                  allowClear
                  size="small"
                  prefix={<SearchOutlined style={{ color: tokens.color.text.tertiary }} />}
                  placeholder="搜索路径或文件名…"
                  value={treeSearchKeyword}
                  onChange={(e) => setTreeSearchKeyword(e.target.value)}
                  style={{ borderRadius: 6 }}
                />
              </div>
            )}

            {/* 面包屑 */}
            {breadcrumbPath && (
              <div style={{ padding: '6px 12px 0', flexShrink: 0 }}>
                <Breadcrumb
                  style={{ fontSize: 12 }}
                  items={[
                    {
                      title: (
                        <a
                          onClick={(e) => {
                            e.preventDefault();
                            setExpandedKeys(autoExpandSingleChildDirChains(jarStructureRef.current));
                            setBreadcrumbPath(null);
                            setTreeSelectedKeys([]);
                          }}
                        >
                          <HomeOutlined /> 根
                        </a>
                      ),
                    },
                    ...breadcrumbPath.split('/').map((segment, index, arr) => {
                      const path = arr.slice(0, index + 1).join('/');
                      const isLast = index === arr.length - 1;
                      return {
                        title: isLast ? (
                          <span style={{ color: tokens.color.text.secondary }}>{segment}</span>
                        ) : (
                          <a
                            onClick={(e) => {
                              e.preventDefault();
                              navigateToTreePath(path);
                            }}
                          >
                            {segment}
                          </a>
                        ),
                      };
                    }),
                  ]}
                />
              </div>
            )}

            {/* 树内容区 */}
            <div style={{ flex: 1, overflow: 'auto', padding: '8px 2px' }}>
              {treeData.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '52px 16px', color: tokens.color.text.tertiary }}>
                  <FolderOutlined style={{ fontSize: 38, display: 'block', margin: '0 auto 12px' }} />
                  <span style={{ fontSize: 13 }}>{uploadedFile ? '正在加载结构...' : '请先上传文件'}</span>
                </div>
              ) : displayTreeData.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '52px 16px', color: tokens.color.text.tertiary }}>
                  <FolderOutlined style={{ fontSize: 38, display: 'block', margin: '0 auto 12px' }} />
                  <span style={{ fontSize: 13 }}>未找到匹配的文件</span>
                </div>
              ) : (
                <Tree
                  treeData={displayTreeData}
                  expandedKeys={expandedKeys}
                  selectedKeys={treeSelectedKeys}
                  onExpand={(keys: React.Key[]) => {
                    const next = keys as string[];
                    setExpandedKeys(next);
                    persistTreeState(next, breadcrumbPath);
                  }}
                  onClick={(_e, node) => {
                    const key = String(node.key);
                    if (node.children && (node.children as unknown[]).length > 0) {
                      toggleDirectoryExpand(key);
                    }
                  }}
                  blockNode
                  icon={(nodeProps: any) => {
                    const key = String(nodeProps.eventKey || '');
                    const iconColor = getTreeFileIconColor(tokens, key, !nodeProps.isLeaf, nodeProps.expanded);
                    if (nodeProps.isLeaf) {
                      const k = key.toLowerCase();
                      if (k.endsWith('.java') || k.endsWith('.go') || k.endsWith('.php')) return <FileTextOutlined style={{ color: iconColor }} />;
                      if (k.endsWith('.class')) return <CodeOutlined style={{ color: iconColor }} />;
                      if (k.endsWith('.xml')) return <FileOutlined style={{ color: iconColor }} />;
                      if (k.endsWith('.properties') || k.endsWith('.yml') || k.endsWith('.yaml')) return <SettingOutlined style={{ color: iconColor }} />;
                      if (k.endsWith('.json')) return <FileOutlined style={{ color: iconColor }} />;
                      if (k.endsWith('.jar')) return <FileOutlined style={{ color: iconColor }} />;
                      return <FileOutlined style={{ color: iconColor }} />;
                    }
                    return nodeProps.expanded
                      ? <FolderOpenOutlined style={{ color: iconColor }} />
                      : <FolderOutlined style={{ color: iconColor }} />;
                  }}
                  onSelect={(keys: React.Key[]) => {
                    if (keys.length === 0) return;
                    scheduleFileSelect(String(keys[0]));
                  }}
                  showIcon
                  style={{ background: 'transparent' }}
                />
              )}
            </div>
          </div>

          <div className="scan-source-editor">
            <Card
              style={{ flex: 1, display: 'flex', flexDirection: 'column', height: '100%' }}
              styles={{
                body: {
                  flex: 1,
                  display: 'flex',
                  flexDirection: 'column',
                  padding: 0,
                  overflow: 'hidden',
                },
              }}
            >
              <Tabs
                activeKey={String(activeTab)}
                onChange={(key) => setActiveTab(Number(key))}
                style={{ padding: '0 16px' }}
                items={[
                  { key: '0', label: '源码' },
                  { key: '1', label: <span title="引擎 AST">结构树</span> },
                  { key: '2', label: <span title="ANTLR AST 语法树">语法树</span> },
                  { key: '3', label: <span title="代码属性图（CPG）">属性图</span> },
                  { key: '4', label: <span title="方法调用关系图">调用链路</span> },
                ]}
              />

              {openFileTabs.length > 0 && (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'stretch',
                    gap: 0,
                    padding: '0 8px',
                    borderBottom: `1px solid ${tokens.color.border.default}`,
                    background: tokens.color.bg.elevated,
                    overflowX: 'auto',
                    flexShrink: 0,
                    minHeight: 34,
                  }}
                >
                  {openFileTabs.map((path) => {
                    const isActive = path === selectedFile || path === breadcrumbPath;
                    const label = fileTabLabel(path);
                    return (
                      <Dropdown
                        key={path}
                        trigger={['contextMenu']}
                        menu={getFileTabContextMenu(path)}
                      >
                        <div
                          title={path}
                          onClick={() => activateFileTab(path)}
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 6,
                            maxWidth: 200,
                            padding: '6px 10px',
                            marginTop: 4,
                            borderTopLeftRadius: 4,
                            borderTopRightRadius: 4,
                            border: `1px solid ${
                              isActive ? tokens.color.border.default : 'transparent'
                            }`,
                            borderBottom: isActive
                              ? `1px solid ${tokens.color.bg.surface}`
                              : '1px solid transparent',
                            marginBottom: -1,
                            background: isActive
                              ? tokens.color.bg.surface
                              : 'transparent',
                            color: isActive
                              ? tokens.color.text.primary
                              : tokens.color.text.secondary,
                            cursor: 'pointer',
                            fontSize: 12,
                            lineHeight: 1.2,
                            whiteSpace: 'nowrap',
                            userSelect: 'none',
                          }}
                          onMouseEnter={(e) => {
                            if (!isActive) {
                              e.currentTarget.style.background =
                                tokens.color.interactive.hoverBg;
                            }
                          }}
                          onMouseLeave={(e) => {
                            e.currentTarget.style.background = isActive
                              ? tokens.color.bg.surface
                              : 'transparent';
                          }}
                        >
                          <span
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              flex: 1,
                              minWidth: 0,
                            }}
                          >
                            {label}
                          </span>
                          <CloseOutlined
                            style={{
                              fontSize: 10,
                              color: tokens.color.text.tertiary,
                              padding: 2,
                              borderRadius: 2,
                              flexShrink: 0,
                            }}
                            onClick={(e) => {
                              e.stopPropagation();
                              closeFileTab(path);
                            }}
                          />
                        </div>
                      </Dropdown>
                    );
                  })}
                </div>
              )}

              <div
                style={{
                  flex: 1,
                  padding: 16,
                  overflow: 'hidden',
                  display: 'flex',
                  flexDirection: 'column',
                }}
              >
                {activeTab === 0 && (
                  <>
                    {selectedFile ? (
                      fileContent ? (
                        <Dropdown
                          trigger={['contextMenu']}
                          // 跳转定义：Java 走符号启发式；Go 需 Inspect 能力位 goToDefinition（Worker symbol.at 可达）
                          disabled={
                            !selectedFile ||
                            resolveSupportedTabs(selectedFile, inspectCapabilities).goToDefinition === false
                          }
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
                            ref={codeViewerRef}
                            onContextMenuCapture={handleCodeContextMenuCapture}
                            style={{
                              flex: 1,
                              width: '100%',
                              overflow: 'auto',
                              border: `1px solid ${tokens.color.border.default}`,
                              borderRadius: 4,
                            }}
                          >
                            <CodeBlock
                              language={detectCodeLanguage(selectedFile)}
                              showLineNumbers
                              wrapLines
                              lineProps={(lineNumber) => {
                                if (highlightLine > 0 && lineNumber === highlightLine) {
                                  return {
                                    'data-line-highlight': 'primary',
                                    style: {
                                      display: 'block',
                                      background: 'rgba(255, 213, 79, 0.28)',
                                      borderLeft: `3px solid ${tokens.color.status.warning}`,
                                    },
                                  } as React.HTMLAttributes<HTMLElement>;
                                }
                                return {
                                  style: {
                                    display: 'block',
                                    borderLeft: '3px solid transparent',
                                  },
                                } as React.HTMLAttributes<HTMLElement>;
                              }}
                            >
                              {fileContent}
                            </CodeBlock>
                          </div>
                        </Dropdown>
                      ) : (
                        <Text type="secondary">正在加载文件内容...</Text>
                      )
                    ) : (
                      <Text type="secondary">请从左侧选择一个文件</Text>
                    )}
                  </>
                )}
                
                {activeTab === 1 && (
                  <>
                    {selectedAstFile ? (
                      astContent ? (
                        <div
                          style={{
                            flex: 1,
                            width: '100%',
                            overflow: 'auto',
                            border: `1px solid ${tokens.color.border.default}`,
                            borderRadius: 4,
                          }}
                        >
                          <CodeBlock
                            language="plaintext"
                            showLineNumbers
                            wrapLines
                          >
                            {astContent}
                          </CodeBlock>
                        </div>
                      ) : (
                        <Text type="secondary">正在加载 AST 语法树...</Text>
                      )
                    ) : selectedFile &&
                      !resolveSupportedTabs(selectedFile, inspectCapabilities).ast ? (
                      <Text type="secondary">
                        {isGoSourceFile(selectedFile)
                          ? inspectCapabilities?.workerReachable === false
                            ? 'Go AST 需要 go-analysis-worker（ast.dump）可用；当前 Worker 不可达。'
                            : '当前项目未声明 AST 能力（Inspect SPI）。请确认语言为 Go 且已配置 GO_DEEP Worker。'
                          : isPhpSourceFile(selectedFile)
                            ? inspectCapabilities?.workerReachable === false
                              ? 'PHP 结构树需要 php-analysis-worker（inspect.ast）可用；当前 Worker 不可达。'
                              : '当前项目未声明 PHP AST 能力（Inspect SPI）。请确认 php-analysis-worker 已启用。'
                          : isPythonSourceFile(selectedFile)
                            ? inspectCapabilities?.workerReachable === false
                              ? 'Python 结构树需要 python-analysis-worker（ast.dump）可用；当前 Worker 不可达。'
                              : '当前项目未声明 Python AST 能力（Inspect SPI）。请确认 python-analysis-worker 已启用。'
                            : isJsSourceFile(selectedFile) || isCsharpSourceFile(selectedFile)
                              ? '当前语言未提供结构树检视（无 worker inspect 端点）。'
                              : '当前文件未声明 AST 能力。'}
                      </Text>
                    ) : (
                      <Text type="secondary">请从左侧选择一个 .php / .py / .go / .java / .class 文件</Text>
                    )}
                  </>
                )}
                
                {activeTab === 2 && (
                  <>
                    {selectedAntlrAstFile ? (
                      antlrAstContent ? (
                        <div
                          style={{
                            flex: 1,
                            width: '100%',
                            overflow: 'auto',
                            border: `1px solid ${tokens.color.border.default}`,
                            borderRadius: 4,
                          }}
                        >
                          <CodeBlock
                            language="plaintext"
                            showLineNumbers
                            wrapLines
                          >
                            {antlrAstContent}
                          </CodeBlock>
                        </div>
                      ) : (
                        <Text type="secondary">正在加载ANTLR-AST语法树...</Text>
                      )
                    ) : selectedFile && isGoSourceFile(selectedFile) ? (
                      <Text type="secondary">Go 文件请使用「AST」页签（go/ast dump）</Text>
                    ) : selectedFile &&
                      (isJsSourceFile(selectedFile) || isCsharpSourceFile(selectedFile)) ? (
                      <Text type="secondary">当前语言未提供语法树检视。</Text>
                    ) : (
                      <Text type="secondary">请从左侧选择一个文件</Text>
                    )}
                  </>
                )}

                {activeTab === 3 && (
                  <div
                    style={{
                      flex: 1,
                      minHeight: 0,
                      width: '100%',
                      overflow: 'auto',
                      border: `1px solid ${tokens.color.border.default}`,
                      borderRadius: 4,
                      padding: 16,
                    }}
                  >
                    {!selectedCpgFile ? (
                      selectedFile && isGoSourceFile(selectedFile) ? (                        <div
                          style={{
                            display: 'flex',
                            flexDirection: 'column',
                            height: '100%',
                            minHeight: 320,
                          }}
                        >
                          <Title level={5} style={{ margin: 0 }}>
                            调用子图（非 CPG）
                          </Title>
                          <Text
                            type="secondary"
                            style={{ display: 'block', marginBottom: 8, fontSize: 12 }}
                          >
                            Go 暂不支持完整 CPG，此处降级展示该文件的 Neo4j 一跳调用子图；完整污点链见漏洞审计。
                          </Text>
                          <div style={{ flex: 1, minHeight: 260, overflow: 'hidden' }}>
                            <Neo4jRelationGraphView
                              results={neo4jCallGraphResults}
                              loading={neo4jCallGraphLoading}
                              error={neo4jCallGraphError}
                              onErrorClose={() => setNeo4jCallGraphError(null)}
                              displayMode={cpgNeo4jDisplayMode}
                              onDisplayModeChange={setCpgNeo4jDisplayMode}
                              compact
                              showClearButton={false}
                              title="调用子图"
                              minHeight={240}
                              emptyDescription={
                                isExcludedGoEntry(selectedFile)
                                  ? '测试、第三方（vendor/testdata）与生成代码默认不参与调用图构建。'
                                  : '暂无调用数据；需已完成 GO_DEEP 扫描（Worker 正常执行）。'
                              }
                            />
                          </div>
                        </div>
                      ) : selectedFile && isJavaSourceFile(selectedFile) ? (
                        <Text type="secondary">
                          归档内 .java 不支持属性图；请选择 .class，或上传单文件 .java。
                        </Text>
                      ) : selectedFile &&
                        (isJsSourceFile(selectedFile) || isCsharpSourceFile(selectedFile)) ? (
                        <Text type="secondary">当前语言未提供属性图检视。</Text>
                      ) : (
                        <Text type="secondary">请从左侧选择一个 .php / .class 文件</Text>
                      )
                    ) : cpgGraph ? (
                      <>
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            marginBottom: 16,
                          }}
                        >
                          <Title level={5} style={{ margin: 0 }}>
                            CPG 关系图
                          </Title>
                          <Button
                            type="primary"
                            onClick={() => handleBuildFlowGraph(selectedCpgFile)}
                            disabled={loading || !projectId}
                          >
                            构建Flow Graph
                          </Button>
                        </div>
                        <Text type="secondary" style={{ display: 'block', marginBottom: 16 }}>
                          节点数量: {cpgGraph.nodeCount || 0} | 边数量: {cpgGraph.edgeCount || 0}
                        </Text>
                        {cpgGraph.cpgGraph && cpgGraph.cpgGraph.nodes && (
                          <div style={{ marginTop: 16 }}>
                            <Title level={5}>节点列表:</Title>
                            <div style={{ maxHeight: 360, overflow: 'auto' }}>
                              {cpgGraph.cpgGraph.nodes.slice(0, 50).map((node: any, index: number) => (
                                <div
                                  key={index}
                                  style={{
                                    padding: 8,
                                    marginBottom: 8,
                                    border: `1px solid ${tokens.color.border.default}`,
                                    borderRadius: 4,
                                    fontSize: 12,
                                  }}
                                >
                                  <Text>
                                    <strong>ID:</strong> {node.id} | <strong>类型:</strong> {node.type} | <strong>名称:</strong>{' '}
                                    {node.name}
                                  </Text>
                                  {node.className && (
                                    <div>
                                      <Text type="secondary">
                                        <strong>类名:</strong> {node.className}
                                      </Text>
                                    </div>
                                  )}
                                </div>
                              ))}
                              {cpgGraph.cpgGraph.nodes.length > 50 && (
                                <Text type="secondary">
                                  ... 还有 {cpgGraph.cpgGraph.nodes.length - 50} 个节点
                                </Text>
                              )}
                            </div>
                          </div>
                        )}
                        {cpgGraph.cpgGraph && cpgGraph.cpgGraph.edges && (
                          <div style={{ marginTop: 16 }}>
                            <Title level={5}>边列表:</Title>
                            <div style={{ maxHeight: 360, overflow: 'auto' }}>
                              {cpgGraph.cpgGraph.edges.slice(0, 50).map((edge: any, index: number) => (
                                <div
                                  key={index}
                                  style={{
                                    padding: 8,
                                    marginBottom: 8,
                                    border: `1px solid ${tokens.color.border.default}`,
                                    borderRadius: 4,
                                    fontSize: 12,
                                  }}
                                >
                                  <Text>
                                    <strong>类型:</strong> {edge.type} | <strong>源:</strong> {edge.sourceId} | <strong>目标:</strong>{' '}
                                    {edge.targetId}
                                  </Text>
                                  {edge.label && (
                                    <div>
                                      <Text type="secondary">
                                        <strong>标签:</strong> {edge.label}
                                      </Text>
                                    </div>
                                  )}
                                </div>
                              ))}
                              {cpgGraph.cpgGraph.edges.length > 50 && (
                                <Text type="secondary">
                                  ... 还有 {cpgGraph.cpgGraph.edges.length - 50} 条边
                                </Text>
                              )}
                            </div>
                          </div>
                        )}
                      </>
                    ) : (
                      <Text type="secondary">正在加载CPG关系图...</Text>
                    )}
                  </div>
                )}

                {activeTab === 4 && (
                  <div
                    style={{
                      flex: 1,
                      minHeight: 0,
                      width: '100%',
                      display: 'flex',
                      flexDirection: 'column',
                      overflow: 'hidden',
                      border: `1px solid ${tokens.color.border.default}`,
                      borderRadius: 4,
                      padding: 16,
                    }}
                  >
                    <Title level={5} style={{ marginTop: 0 }}>
                      方法调用链路（:Method / :CALLS）
                    </Title>
                    <Text type="secondary" style={{ display: 'block', marginBottom: 8, fontSize: 12 }}>
                      {selectedFile && isGoSourceFile(selectedFile)
                        ? '选中 .go 后按文件路径查询；需已完成 GO_DEEP 扫描（Worker 正常执行，非降级）。'
                        : '在左侧选中文件后查询：go / php / python 按文件路径，java（.class / .java）按类名；需 URL 带 projectId。'}
                    </Text>
                    {!projectId && (
                      <Alert
                        type="info"
                        message="需要 URL 中的 projectId 才能查询该类在 Neo4j 中的调用关系。"
                        showIcon
                        style={{ marginBottom: 8 }}
                      />
                    )}
                    <div style={{ flex: 1, minHeight: 280, overflow: 'hidden' }}>
                      <Neo4jRelationGraphView
                        results={neo4jCallGraphResults}
                        loading={neo4jCallGraphLoading}
                        error={neo4jCallGraphError}
                        onErrorClose={() => setNeo4jCallGraphError(null)}
                        displayMode={cpgNeo4jDisplayMode}
                        onDisplayModeChange={setCpgNeo4jDisplayMode}
                        compact
                        showClearButton={false}
                        title="关系图"
                        minHeight={240}
                        emptyDescription={
                          projectId
                            ? selectedFile && isGoSourceFile(selectedFile)
                              ? isExcludedGoEntry(selectedFile)
                                ? '测试、第三方（vendor/testdata）与生成代码默认不参与调用图构建。'
                                : neo4jCallGraphMeta?.hasGoGraph === false
                                  ? '本项目尚未写入 Go 调用图：可能未执行 GO_DEEP 扫描，或本次分析经降级通道完成（不落图）。请恢复 go-analysis-worker 后重新扫描。'
                                  : '该文件内暂无入图方法（项目调用图已存在）。可确认文件是否仅含未解析调用或被排除代码。'
                              : '暂无 Neo4j 方法调用数据。请先完成项目分析写入 Method 图，或确认当前类在图数据库中已有节点。'
                            : '缺少 projectId，无法查询。'
                        }
                      />
                    </div>
                    <Text strong style={{ marginTop: 12, display: 'block' }}>
                      调用关系列表（caller -&gt; callee）
                    </Text>
                    <pre
                      style={{
                        margin: 0,
                        marginTop: 4,
                        padding: 8,
                        background: tokens.color.bg.muted,
                        borderRadius: 4,
                        maxHeight: 220,
                        overflow: 'auto',
                        fontSize: 11,
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-all',
                      }}
                    >
                      {neo4jCallRelationshipLines.length > 0
                        ? neo4jCallRelationshipLines.join('\n')
                        : '—'}
                    </pre>
                  </div>
                )}
              </div>
            </Card>
          </div>
        </div>
        </>
      )}
        <WorkerLogDrawer
          taskId={lastTrackedTaskId}
          open={workerLogOpen && lastTrackedTaskId != null}
          onClose={() => setWorkerLogOpen(false)}
        />
    </div>
  );
};

export default CodeAuditPage;
