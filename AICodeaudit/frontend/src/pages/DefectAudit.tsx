import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Card,
  Tabs,
  Table,
  Button,
  Select,
  Typography,
  Space,
  Divider,
  Tag,
  Statistic,
  Row,
  Col,
  Badge,
  Collapse,
  Modal,
  message,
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
  DashboardOutlined,
  UploadOutlined,
  ArrowLeftOutlined,
  FileProtectOutlined,
  RobotOutlined,
  EyeOutlined,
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
import {
  countDefectsForTypeGroup,
  formatVulnerabilityType,
  getVulnerabilityTypeLabel,
  matchesVulnerabilityTypeGroup,
} from '../utils/vulnerabilityTypeDisplay';
import {
  countActiveDefectFilters,
  EMPTY_DEFECT_FILTERS,
  filterDefects,
  type DefectFilterState,
} from '../utils/defectFilters';
import { get, put } from '../utils/api';
import { extractAiAuditConclusion, hasAiAuditContent } from '../utils/aiAuditContent';
import { buildDefectAuditUserQuestion } from '../utils/defectPanelHistory';
import {
  buildSourceCacheKey,
  getCachedContentForClass,
  getCachedSource,
  setCachedSource,
} from '../utils/sourceCodeCache';
import VulnerabilityAiAuditDrawer from '../components/VulnerabilityAiAuditDrawer';
import CodeAuditPage from './CodeAuditPage';
import DefectAuditContent from './DefectAuditContent';
import ProjectVulnerabilityList from './ProjectVulnerabilityList';
import ProjectComponentVulnList from './ProjectComponentVulnList';
import ProjectFindingsBoard from './ProjectFindingsBoard';
const { Title, Text, Paragraph } = Typography;
const { TabPane } = Tabs;
const { Option } = Select;

export type FetchSourceCodeOptions = {
  methodName?: string;
  calleeLogicalId?: string;
  primaryLine?: number;
  /** 强制重新请求（跳过 LRU / 同 class 复用） */
  forceRefresh?: boolean;
};

const DefectAudit: React.FC = () => {
  const tokens = useThemeTokens();
  // 获取URL参数
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [mainTab, setMainTab] = useState('code');
  const [activeTab, setActiveTab] = useState('all');
  const [defects, setDefects] = useState<any[]>([]);
  const [filteredDefects, setFilteredDefects] = useState<any[]>([]);
  const [filters, setFilters] = useState<DefectFilterState>(EMPTY_DEFECT_FILTERS);
  const [isFilterVisible, setIsFilterVisible] = useState(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [defectTypes, setDefectTypes] = useState<any[]>([{ value: 'all', label: '所有', count: 0 }]);
  const [totalDefects, setTotalDefects] = useState<number>(0);
  const [componentSummary, setComponentSummary] = useState<{
    totalComponents?: number;
    totalComponentVulns?: number;
  }>({ totalComponents: 0, totalComponentVulns: 0 });
  const [selectedVulnerability, setSelectedVulnerability] = useState<any>(null);
  const [defectTypeCollapseKeys, setDefectTypeCollapseKeys] = useState<string[]>([]);
  const [codeCollapseKeys, setCodeCollapseKeys] = useState<string[]>(['code-content']);
  const [rightTabKey, setRightTabKey] = useState<string>('summary');
  const [sourceCode, setSourceCode] = useState<string>('');
  const [vulnerabilityTypes, setVulnerabilityTypes] = useState<any[]>([]);
  const [sastTypeMap, setSastTypeMap] = useState<Record<string, string>>({});
  const [byTypeStats, setByTypeStats] = useState<Record<string, number>>({});
  const [auditDrawerOpen, setAuditDrawerOpen] = useState(false);
  const [auditingDefectId, setAuditingDefectId] = useState<number | null>(null);
  const [syncingDefectId, setSyncingDefectId] = useState<number | null>(null);
  const [refreshingDefectId, setRefreshingDefectId] = useState<number | null>(null);
  const [lastAuditIssue, setLastAuditIssue] = useState('');
  const auditingDefectIdRef = useRef<number | null>(null);
  const loadedSourceRef = useRef<{ projectId: string; className: string; content: string } | null>(null);

  const applySourceContent = useCallback(
    (projectId: string, className: string, content: string) => {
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
      loadedSourceRef.current = { projectId, className, content: next };
      setSourceCode(next);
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
    });

    try {
      if (!resolvedOptions.forceRefresh) {
        const exact = getCachedSource(cacheKey);
        if (exact) {
          applySourceContent(projectId, className, exact.content);
          return exact.callSiteLine;
        }

        // 同 class 已加载：调用链跳转优先复用正文，只更新高亮
        const loaded = loadedSourceRef.current;
        if (loaded && loaded.projectId === projectId && loaded.className === className) {
          // 无 calleeLogicalId 时可用前端按方法名定位次高亮，无需再拉整文件
          if (!resolvedOptions.calleeLogicalId) {
            return 0;
          }
          // 需要后端 callSiteLine：继续请求，但下方 apply 会跳过相同 content
        }

        const classCached = getCachedContentForClass(projectId, className);
        if (classCached && !resolvedOptions.calleeLogicalId) {
          applySourceContent(projectId, className, classCached.content);
          setCachedSource(cacheKey, {
            content: classCached.content,
            callSiteLine: 0,
          });
          return 0;
        }
        if (classCached && resolvedOptions.calleeLogicalId) {
          // 先展示缓存正文，后台补 callSiteLine
          applySourceContent(projectId, className, classCached.content);
        }
      }

      let url = `/api/files/jar-file-content?projectId=${projectId}&className=${encodeURIComponent(className)}`;
      if (resolvedOptions.methodName) {
        url += `&methodName=${encodeURIComponent(resolvedOptions.methodName)}`;
      }
      if (resolvedOptions.calleeLogicalId) {
        url += `&calleeLogicalId=${encodeURIComponent(resolvedOptions.calleeLogicalId)}`;
      }
      if (resolvedOptions.primaryLine && resolvedOptions.primaryLine > 0) {
        url += `&primaryLine=${resolvedOptions.primaryLine}`;
      }
      const token = localStorage.getItem('token');
      const response = await fetch(url, token ? { headers: { Authorization: `Bearer ${token}` } } : undefined);
      if (!response.ok) {
        throw new Error(`获取源代码失败，状态码: ${response.status}`);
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
      setCachedSource(cacheKey, { content, callSiteLine: normalizedCallSite });
      // 同步一份无 method 维度的 class 级缓存，便于后续跳转复用正文
      setCachedSource(
        buildSourceCacheKey({ projectId, className }),
        { content, callSiteLine: 0 }
      );
      applySourceContent(projectId, className, content);
      return normalizedCallSite;
    } catch (error) {
      console.error('获取源代码失败:', error);
      applySourceContent(projectId, className, '获取源代码失败');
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
      const data = await response.json();
      if (data.success) {
        const types = data.data;
        setVulnerabilityTypes(types);

        // 创建SAST类型映射
        const typeMap: Record<string, string> = {};
        types.forEach((type: any) => {
          typeMap[type.typeName] = getVulnerabilityTypeLabel(type.typeName);
        });
        setSastTypeMap(typeMap);
      }
    } catch (error) {
      console.error('获取漏洞类型失败:', error);
    }
  };

  const fetchDefects = async () => {
    const projectId = searchParams.get('projectId');
    if (!projectId) {
      return;
    }

    setLoading(true);
    try {
      // 调用获取缺陷数据的接口
      const token = localStorage.getItem('token');
      const response = await fetch(
        `/api/defects?projectId=${projectId}`,
        token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
      );

      if (!response.ok) {
        throw new Error('获取缺陷数据失败');
      }

      const data = await response.json();
      const formattedDefects = data.defects.map((item: any) => ({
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
        location: `${item.className}${item.methodName}:${item.lineNumber}`,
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
        aiAuditConclusion: item.aiAuditConclusion,
        aiAuditResult: item.aiAuditResult,
        aiAuditModelAudit: item.aiAuditModelAudit,
        aiAuditModelAuditProvider: item.aiAuditModelAuditProvider,
        aiAuditModelRag: item.aiAuditModelRag,
        aiAuditModelRagProvider: item.aiAuditModelRagProvider,
        findingId: item.findingId,
        aiSuggestedStatus: item.aiSuggestedStatus,
        diffStatus: item.diffStatus,
      }));

      // 更新总缺陷数量
      setTotalDefects(data.total);

      if (data.componentSummary) {
        setComponentSummary({
          totalComponents: data.componentSummary.totalComponents ?? 0,
          totalComponentVulns: data.componentSummary.totalComponentVulns ?? 0,
        });
      }

      setByTypeStats(data.byType || {});

      console.log('Total defects:', data.total);
      console.log('Defects by type:', data.byType);

      setDefects(formattedDefects);
      setSelectedVulnerability((prev: any) => {
        if (!prev) return prev;
        return formattedDefects.find((item: any) => item.id === prev.id) ?? prev;
      });
    } catch (error) {
      console.error('获取缺陷数据失败:', error);
    } finally {
      setLoading(false);
    }
  };

  const openAiAuditDrawer = useCallback((record: any) => {
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
  }, []);

  const applyAiAuditToDefect = useCallback((payload: HitDefectsSavedPayload) => {
    const defectId = payload.defectId;
    const savedDefect = payload.defect as Record<string, any> | undefined;
    const conclusion =
      payload.aiAuditConclusion?.trim() ||
      extractAiAuditConclusion(payload.aiAuditResult, null) ||
      undefined;
    const patch = (d: any) =>
      d.id === defectId
        ? {
            ...d,
            ...savedDefect,
            aiAuditResult: payload.aiAuditResult ?? savedDefect?.aiAuditResult ?? d.aiAuditResult,
            aiAuditConclusion: conclusion ?? d.aiAuditConclusion,
            type: savedDefect?.type || savedDefect?.ruleType || d.type,
            ruleType: savedDefect?.ruleType || savedDefect?.type || d.ruleType,
          }
        : d;
    setDefects((prev) => prev.map(patch));
    setSelectedVulnerability((prev: any) => (prev ? patch(prev) : prev));
  }, []);

  const refreshDefectById = useCallback(async (defectId: number, options?: { retries?: number; silent?: boolean }) => {
    const retries = options?.retries ?? 0;
    const silent = options?.silent ?? true;
    try {
      const latest = await get<any>(`/api/vulnerabilities/${defectId}`);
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
      setSelectedVulnerability((prev: any) => (prev?.id === defectId ? { ...prev, ...normalized } : prev));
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
  }, []);

  const {
    start: startHitDefectsAudit,
    running: singleAuditRunning,
    progress: singleAuditProgress,
  } = useHitDefectsAudit({
    useLayoutPanel: true,
    onSaved: (payload) => {
      applyAiAuditToDefect(payload);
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
          setSyncingDefectId((current) => (current === targetId ? null : current));
        });
      } else {
        void fetchDefects().finally(() => setSyncingDefectId(null));
      }
    },
    onError: (msg) => {
      auditingDefectIdRef.current = null;
      setAuditingDefectId(null);
      setSyncingDefectId(null);
      message.error(msg || '单漏洞 AI 审计失败');
    },
  });

  const handleRefreshAudit = useCallback(async (record: any) => {
    setRefreshingDefectId(record.id);
    try {
      await refreshDefectById(record.id, { retries: 2, silent: false });
    } finally {
      setRefreshingDefectId((current) => (current === record.id ? null : current));
    }
  }, [refreshDefectById]);

  const launchSingleAiAudit = useCallback((record: any, modelSnapshot?: HitDefectsModelSnapshot) => {
    const projectId = searchParams.get('projectId');
    if (!projectId) {
      message.warning('请先选择项目');
      return;
    }
    if (singleAuditRunning) {
      message.warning('已有 AI 审计进行中，请稍候');
      return;
    }
    const systemId = searchParams.get('systemId');
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
    setLastAuditIssue('');
    auditingDefectIdRef.current = Number(record.id);
    setAuditingDefectId(Number(record.id));
    void startHitDefectsAudit({
      projectId: String(projectId),
      systemId,
      defectIds: [record.id],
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
  }, [searchParams, singleAuditRunning, startHitDefectsAudit]);

  const startSingleAiAudit = useCallback((record: any) => {
    if (singleAuditRunning) {
      message.warning('已有 AI 审计进行中，请稍候');
      return;
    }
    setSelectedVulnerability(record);
    setAuditDrawerOpen(true);
    setLastAuditIssue('');
  }, [singleAuditRunning]);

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

  // 侧边栏子分类：字典类型 + 引擎细粒度类型汇总计数（随高级筛选变化）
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

    const updatedDefectTypes = [
      { value: 'all', label: '所有', count: scopedTotal },
      ...vulnerabilityTypes.map((type) => ({
        value: type.typeName,
        label: getVulnerabilityTypeLabel(type.typeName),
        count: hasAdvancedFilters
          ? countDefectsForTypeGroup(filteredByType, type.typeName)
          : countDefectsForTypeGroup(byTypeStats, type.typeName),
      })),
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

  // 组件加载时获取漏洞类型
  useEffect(() => {
    fetchVulnerabilityTypes();
  }, []);

  // 表格列配置
  const columns = [
    {
      title: '缺陷ID',
      dataIndex: 'id',
      key: 'id',
      width: 70,
      render: (id: string) => (
        <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>#{id}</Text>
      )
    },
    {
      title: '缺陷类型',
      dataIndex: 'type',
      key: 'type',
      width: 120,
        render: (type: string) => {
        const displayType = formatVulnerabilityType(type, { includeCategory: true });
        const highRiskTypes = ['注入攻击', '注入漏洞 / SQL注入', '跨站脚本', '认证缺陷', 'XML外部实体', '不安全的反序列化'];
        const mediumRiskTypes = ['敏感数据暴露', '访问控制缺陷', '安全配置错误', '使用含有已知漏洞的组件'];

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
      title: '缺陷标题',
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
      render: (_conclusion: string, record: { aiAuditResult?: string; aiAuditConclusion?: string }) => {
        const resolved = getAiConclusionTagPropsFromRecord(record.aiAuditResult, record.aiAuditConclusion);
        return (
          <Tag
            color={resolved.color}
            style={{ fontSize: 11, padding: '0 6px', borderRadius: 4, maxWidth: 100, cursor: 'pointer' }}
            title={resolved.label}
            onClick={() => openAiAuditDrawer(record)}
          >
            {resolved.label}
          </Tag>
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
      render: (_: unknown, record: any) => (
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
  const canOpenVulnOps = hasMenu('vuln_ops') || hasMenu('vuln_ops_vulnerabilities');

  const handleOpenVulnOps = () => {
    navigate(buildVulnOpsUrl({
      projectId,
      projectName,
      targetPath: '/vulnerabilities',
    }));
  };

  const handleBack = () => {
    if (window.history.length > 1) {
      navigate(-1);
    } else {
      navigate('/system-management');
    }
  };

  return (
    <div style={{ padding: '24px' }}>
      {/* 页头 */}
      <div style={{ marginBottom: 20 }}>
        <Button
          type="text"
          icon={<ArrowLeftOutlined />}
          onClick={handleBack}
          style={{ color: tokens.color.text.tertiary, paddingLeft: 0, marginBottom: 10 }}
        >
          返回
        </Button>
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
                缺陷审计
              </Title>
              <Text type="secondary" style={{ fontSize: 12 }}>代码安全扫描与漏洞分析</Text>
            </div>
          </div>
          {canOpenVulnOps && (
            <Button type="primary" icon={<FileProtectOutlined />} onClick={handleOpenVulnOps}>
              进入漏洞运营
            </Button>
          )}
        </div>
      </div>

      <Tabs
        activeKey={mainTab}
        onChange={(key) => {
          setMainTab(key);
          if (key === 'defect' || key === 'component-vulns') {
            fetchDefects();
          }
        }}
        style={{ marginBottom: '24px' }}
      >
        <TabPane tab={<span><UploadOutlined style={{ marginRight: 6 }} />代码审计</span>} key="code">
          <CodeAuditPage />
        </TabPane>

        <TabPane tab={<span><AuditOutlined style={{ marginRight: 6 }} />缺陷审计</span>} key="defect">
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
            setSelectedVulnerability={setSelectedVulnerability}
            setRightTabKey={setRightTabKey}
            fetchSourceCode={fetchSourceCode}
            selectedVulnerability={selectedVulnerability}
            columns={columns}
            filteredDefects={filteredDefects}
            loading={loading}
            rightTabKey={rightTabKey}
            totalDefects={totalDefects}
            setDefects={setDefects}
            sourceCode={sourceCode}
            fetchDefects={fetchDefects}
            componentSummary={componentSummary}
            onStartAiAudit={startSingleAiAudit}
          />
        </TabPane>

        <TabPane tab={<span><SafetyOutlined style={{ marginRight: 6 }} />组件漏洞</span>} key="component-vulns">
          <ProjectComponentVulnList />
        </TabPane>

        <TabPane tab={<span><UploadOutlined style={{ marginRight: 6 }} />项目漏洞列表</span>} key="project-vulns">
          <ProjectVulnerabilityList />
        </TabPane>

        <TabPane tab={<span><DashboardOutlined style={{ marginRight: 6 }} />运营看板</span>} key="ops-board">
          <ProjectFindingsBoard />
        </TabPane>
      </Tabs>

      <VulnerabilityAiAuditDrawer
        open={auditDrawerOpen}
        onClose={() => setAuditDrawerOpen(false)}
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
        onStartAudit={(record, modelSnapshot) => launchSingleAiAudit(record, modelSnapshot)}
        onRefreshAudit={(record) => void handleRefreshAudit(record)}
        refreshingAudit={selectedVulnerability != null && refreshingDefectId === selectedVulnerability.id}
        auditIssue={selectedVulnerability != null && lastAuditIssue ? lastAuditIssue : undefined}
      />
    </div>
  );
};

export default DefectAudit;
