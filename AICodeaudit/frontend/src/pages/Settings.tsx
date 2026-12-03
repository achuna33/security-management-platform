import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { canClearSystemData } from '../utils/authz';
import { useSearchParams } from 'react-router-dom';
import {
  Button,
  Card,
  Alert,
  Col,
  DatePicker,
  Descriptions,
  Divider,
  Form,
  Input,
  Menu,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Spin,
  Table,
  Typography,
  message,
} from 'antd';
import dayjs from 'dayjs';
import type { Dayjs } from 'dayjs';
import { createAuthHeaders, del, get, post, put } from '../utils/api';
import WebhookSettings from './settings/WebhookSettings';
import LicenseSettings from './settings/LicenseSettings';
import ScaSettingsPanel from './settings/ScaSettings';
import ComponentIgnoreRulesPanel from './settings/ComponentIgnoreRulesPanel';
import CodeStoreSettingsPanel from './settings/CodeStoreSettings';
import SastSettingsPanel from './settings/SastSettings';
import AuthSettingsPanel from './settings/AuthSettings';
import VulnOpsSettingsPanel from './settings/VulnOpsSettings';
import AiConfigOverviewPanel from './settings/AiConfigOverviewPanel';
import AiProviderRegistryPanel from './settings/AiProviderRegistryPanel';
import AiModelSettingsPanel from './settings/AiModelSettings';
import AuditSkillSettingsPanel from './settings/AuditSkillSettings';
import SkillEngineSettingsPanel from './settings/SkillEngineSettings';
import AiMemDocumentSettingsPanel from './settings/AiMemDocumentSettings';
import AiAuditLogsPanel from './settings/AiAuditLogsPanel';
import PatrolSettingsPanel from './settings/PatrolSettings';
import SystemAppearanceSettings from '../components/SystemAppearanceSettings';
import SystemInfoSettings from '../components/SystemInfoSettings';
import {
  ApiOutlined,
  AppstoreOutlined,
  BellOutlined,
  BgColorsOutlined,
  CodeOutlined,
  DatabaseOutlined,
  FileTextOutlined,
  HistoryOutlined,
  InfoCircleOutlined,
  KeyOutlined,
  LockOutlined,
  RadarChartOutlined,
  SafetyCertificateOutlined,
  ScanOutlined,
  StopOutlined,
  ThunderboltOutlined,
  UnorderedListOutlined,
} from '@ant-design/icons';
import { reportSettingsPanelView } from '../utils/settingsUsage';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';

const { useMessage } = message;
const { Text, Paragraph } = Typography;

type CredentialKind = 'PASSWORD' | 'KEY';

type LogType = 'error' | 'audit' | 'info' | 'codeql' | 'scan' | 'vulnintel' | 'ai';

interface SystemLogView {
  content: string;
  resolvedFiles: string[];
  message?: string | null;
  source?: string | null;
}

interface Credential {
  id: number;
  purpose: string;
  kind: CredentialKind;
  username?: string | null;
  password?: string | null;
  accessKey?: string | null;
  defaultRepositoryUrl?: string | null;
  createTime?: string;
  updateTime?: string;
}

interface CodeQlStatus {
  runnerMode?: string;
  configuredCliPath?: string;
  expectedToolsPath?: string;
  repoRoot?: string;
  localModeHint?: string;
  cliExists?: boolean;
  cliVersion?: string | null;
  cliVersionError?: string | null;
  dockerAvailable?: boolean;
  dockerProbeError?: string | null;
  dockerVersionSnippet?: string | null;
}

/** 后端是否已提供 CodeQL CLI 的状态 / 安装接口（/api/system/codeql/status、/install）；接口落地后改为 true。 */
const CODEQL_CLI_MANAGED = false;

type DangerOperationKey = 'neo4j-project' | 'neo4j-all' | 'audit-tasks' | 'all-project-data';

interface DangerOperation {
  key: DangerOperationKey;
  title: string;
  description: string;
  confirmText: string;
  action: () => Promise<void>;
}

// 系统设置：设置项按用户任务分组挂在左侧导航，?tab=<key> 深链保持兼容。
// 「ai-model」已从导航移除（收敛为迁移说明页）；「security-agent-model」整页退役，
// 复核策略卡已从前端移除（策略仍可经 /api/system/security-agent-model/* 调整），深链经别名跳转。
const SETTINGS_TAB_KEYS = [
  'system-info',
  'appearance',
  'license',
  'auth-security',
  'codeql',
  'sast',
  'sca',
  'component-ignore',
  'ai-providers',
  'ai-config-overview',
  'ai-model',
  'ai-patrol',
  'audit-skills',
  'skill-engine',
  'ai-mem-docs',
  'code-store',
  'vuln-ops',
  'webhooks',
  'credentials',
  'logs',
  'ai-logs',
  'neo4j',
] as const;

type SettingsTabKey = (typeof SETTINGS_TAB_KEYS)[number];

const DEFAULT_SETTINGS_TAB: SettingsTabKey = 'system-info';

/** 退役面板的深链别名：老书签/文档链接自动跳到收敛后的位置 */
const LEGACY_TAB_ALIASES: Partial<Record<string, SettingsTabKey>> = {
  'security-agent-model': 'ai-providers',
};

const resolveTabKey = (value: string | null): SettingsTabKey | null => {
  if (!value) return null;
  const aliased = LEGACY_TAB_ALIASES[value] ?? value;
  return SETTINGS_TAB_KEYS.includes(aliased as SettingsTabKey) ? (aliased as SettingsTabKey) : null;
};

const SETTINGS_NAV_GROUPS: {
  label: string;
  children: { key: SettingsTabKey; label: string; icon: React.ReactNode }[];
}[] = [
  {
    label: '通用',
    children: [
      { key: 'system-info', label: '系统信息', icon: <InfoCircleOutlined /> },
      { key: 'appearance', label: '界面外观', icon: <BgColorsOutlined /> },
      { key: 'license', label: '授权许可', icon: <SafetyCertificateOutlined /> },
      { key: 'auth-security', label: '认证与安全', icon: <LockOutlined /> },
    ],
  },
  {
    label: '扫描引擎',
    children: [
      { key: 'codeql', label: 'CodeQL 引擎（暂不可用）', icon: <CodeOutlined /> },
      { key: 'sast', label: 'SAST 设置', icon: <ScanOutlined /> },
      { key: 'sca', label: 'SCA 设置', icon: <AppstoreOutlined /> },
      { key: 'component-ignore', label: '组件忽略名单', icon: <StopOutlined /> },
    ],
  },
  {
    label: 'AI 审计',
    children: [
      { key: 'ai-config-overview', label: 'AI 配置总览', icon: <UnorderedListOutlined /> },
      { key: 'ai-providers', label: '模型与密钥', icon: <KeyOutlined /> },
      { key: 'ai-patrol', label: 'AI 巡检', icon: <RadarChartOutlined /> },
    ],
  },
  {
    label: '审计能力',
    children: [
      { key: 'audit-skills', label: '审计技能', icon: <ThunderboltOutlined /> },
      { key: 'skill-engine', label: '技能检测引擎', icon: <ThunderboltOutlined /> },
      { key: 'ai-mem-docs', label: 'AI 巡检文档', icon: <FileTextOutlined /> },
    ],
  },
  {
    label: '运维与存储',
    children: [
      { key: 'code-store', label: '补码内容库存储', icon: <DatabaseOutlined /> },
    ],
  },
  {
    label: '集成与通知',
    children: [
      { key: 'vuln-ops', label: '漏洞运营集成', icon: <ApiOutlined /> },
      { key: 'webhooks', label: 'Webhook 通知', icon: <BellOutlined /> },
      { key: 'credentials', label: '凭证设置', icon: <KeyOutlined /> },
    ],
  },
  {
    label: '日志与维护',
    children: [
      { key: 'logs', label: '系统日志', icon: <FileTextOutlined /> },
      { key: 'ai-logs', label: 'AI 日志', icon: <HistoryOutlined /> },
      { key: 'neo4j', label: '数据清理', icon: <DatabaseOutlined /> },
    ],
  },
];

const Settings: React.FC = () => {
  const tokens = useThemeTokens();
  const [searchParams, setSearchParams] = useSearchParams();
  const tabFromUrl = searchParams.get('tab');
  const initialTab = resolveTabKey(tabFromUrl) ?? DEFAULT_SETTINGS_TAB;
  const [loading, setLoading] = useState(false);
  const [credentialLoading, setCredentialLoading] = useState(false);
  const [messageApi, messageHolder] = useMessage();
  const [credentials, setCredentials] = useState<Credential[]>([]);
  const [editingCredential, setEditingCredential] = useState<Credential | null>(null);
  const [credentialFormVisible, setCredentialFormVisible] = useState(false);
  const [kind, setKind] = useState<CredentialKind>('PASSWORD');
  const [purposeKeyword, setPurposeKeyword] = useState('');
  const [form] = Form.useForm();

  const [activeTab, setActiveTab] = useState<SettingsTabKey>(initialTab);
  // TODO-241（运维验收 OPS-30）：「数据清理」的四个清除接口仅超级管理员可用（后端 /api/clear/**），
  // 没有权限就不展示入口，避免按钮可见、点击后才被服务端拒绝。
  const canClearData = canClearSystemData();
  const navGroups = useMemo(() => (canClearData ? SETTINGS_NAV_GROUPS
    : SETTINGS_NAV_GROUPS
      .map((group) => ({ ...group, children: group.children.filter((item) => item.key !== 'neo4j') }))
      .filter((group) => group.children.length > 0)), [canClearData]);
  const navMenuItems = navGroups.map((group) => ({
    type: 'group' as const,
    label: group.label,
    children: group.children.map((item) => ({ key: item.key, label: item.label, icon: item.icon })),
  }));
  // 面板首次访问时才挂载，切换后保留（避免重新进入时丢失已填写的表单状态）
  const [mountedTabs, setMountedTabs] = useState<ReadonlySet<SettingsTabKey>>(() => new Set([initialTab]));
  const [logType, setLogType] = useState<LogType>('error');
  const [logDate, setLogDate] = useState<Dayjs>(() => dayjs());
  const [lineCount, setLineCount] = useState<100 | 500 | 1000 | 5000>(500);
  const [logContent, setLogContent] = useState('');
  const [resolvedLogFiles, setResolvedLogFiles] = useState<string[]>([]);
  const [logSource, setLogSource] = useState<string | null>(null);
  const [logLoading, setLogLoading] = useState(false);

  const [codeqlStatus, setCodeqlStatus] = useState<CodeQlStatus | null>(null);
  const [codeqlLoading, setCodeqlLoading] = useState(false);
  const [codeqlZipPath, setCodeqlZipPath] = useState('');
  const [installLogModalOpen, setInstallLogModalOpen] = useState(false);
  const [installLogText, setInstallLogText] = useState('');
  const [neo4jProjectId, setNeo4jProjectId] = useState('');
  const [dangerOperation, setDangerOperation] = useState<DangerOperation | null>(null);
  const [dangerConfirmText, setDangerConfirmText] = useState('');

  const loadCodeQlStatus = useCallback(async () => {
    setCodeqlLoading(true);
    try {
      const res = await fetch('/api/system/codeql/status', {
        headers: createAuthHeaders(),
      });
      const data = (await res.json()) as CodeQlStatus;
      if (!res.ok) {
        messageApi.error('加载 CodeQL 状态失败');
        setCodeqlStatus(null);
        return;
      }
      setCodeqlStatus(data);
    } catch {
      messageApi.error('加载 CodeQL 状态失败');
      setCodeqlStatus(null);
    } finally {
      setCodeqlLoading(false);
    }
  }, [messageApi]);

  const handleCodeQlInstall = async () => {
    setCodeqlLoading(true);
    try {
      const body: { zipPath?: string } = {};
      if (codeqlZipPath.trim()) {
        body.zipPath = codeqlZipPath.trim();
      }
      const res = await fetch('/api/system/codeql/install', {
        method: 'POST',
        headers: createAuthHeaders(),
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as { success?: boolean; message?: string; log?: string };
      setInstallLogText((data.log ?? '') || (data.message ?? ''));
      setInstallLogModalOpen(true);
      if (data.success) {
        messageApi.success(data.message || '安装完成');
        void loadCodeQlStatus();
      } else {
        messageApi.error(data.message || '安装失败');
      }
    } catch {
      messageApi.error('安装请求失败');
    } finally {
      setCodeqlLoading(false);
    }
  };

  const loadLogs = useCallback(async () => {
    setLogLoading(true);
    try {
      const params = new URLSearchParams({
        type: logType,
        date: logDate.format('YYYY-MM-DD'),
        lines: String(lineCount),
      });
      const res = await fetch(`/api/system/logs?${params.toString()}`, {
        headers: createAuthHeaders(),
      });
      const data = (await res.json()) as SystemLogView;
      if (!res.ok) {
        messageApi.error(data.message || `请求失败 (${res.status})`);
        setLogContent('');
        setResolvedLogFiles([]);
        setLogSource(data.source ?? null);
        return;
      }
      if (data.message) {
        messageApi.error(data.message);
        setLogContent('');
        setResolvedLogFiles([]);
        setLogSource(data.source ?? null);
        return;
      }
      setLogContent(data.content ?? '');
      setResolvedLogFiles(data.resolvedFiles ?? []);
      setLogSource(data.source ?? null);
    } catch {
      messageApi.error('加载日志失败');
      setLogContent('');
      setResolvedLogFiles([]);
      setLogSource(null);
    } finally {
      setLogLoading(false);
    }
  }, [logType, logDate, lineCount, messageApi]);

  useEffect(() => {
    const resolved = resolveTabKey(tabFromUrl);
    if (resolved) {
      setActiveTab(resolved);
    }
  }, [tabFromUrl]);

  useEffect(() => {
    setMountedTabs((prev) => {
      if (prev.has(activeTab)) return prev;
      const next = new Set(prev);
      next.add(activeTab);
      return next;
    });
    // 面板访问埋点（T0）：进入设置页与每次切换 tab 各报一次
    reportSettingsPanelView(activeTab);
  }, [activeTab]);

  useEffect(() => {
    if (activeTab === 'logs') {
      void loadLogs();
    }
    // 仅在切换到「系统日志」时拉取；筛选条件变更由「刷新」触发
    // eslint-disable-next-line react-hooks/exhaustive-deps -- loadLogs 依赖会误触发重复请求
  }, [activeTab]);

  useEffect(() => {
    // 后端尚无 /api/system/codeql/status，进入页签不再自动请求（避免必现的失败提示）
    if (activeTab === 'codeql' && CODEQL_CLI_MANAGED) {
      void loadCodeQlStatus();
    }
  }, [activeTab, loadCodeQlStatus]);

  const maskValue = (value?: string | null) => {
    if (!value) return '-';
    if (value.length <= 6) return '******';
    return `${value.slice(0, 2)}******${value.slice(-2)}`;
  };

  const loadCredentials = async () => {
    setCredentialLoading(true);
    try {
      const data = await get<Credential[]>('/api/credentials');
      setCredentials(data || []);
    } catch (error) {
      messageApi.error('加载凭证失败');
    } finally {
      setCredentialLoading(false);
    }
  };

  useEffect(() => {
    loadCredentials();
  }, []);

  const resetCredentialForm = () => {
    setEditingCredential(null);
    setKind('PASSWORD');
    form.resetFields();
    form.setFieldsValue({ kind: 'PASSWORD' });
    setCredentialFormVisible(false);
  };

  const showCreateCredentialForm = () => {
    setEditingCredential(null);
    setKind('PASSWORD');
    form.resetFields();
    form.setFieldsValue({ kind: 'PASSWORD' });
    setCredentialFormVisible(true);
  };

  const handleEditCredential = (record: Credential) => {
    setEditingCredential(record);
    setKind(record.kind);
    setCredentialFormVisible(true);
    form.setFieldsValue({
      purpose: record.purpose,
      kind: record.kind,
      username: record.username || '',
      password: '',
      accessKey: '',
      defaultRepositoryUrl: record.defaultRepositoryUrl || '',
    });
  };

  const handleDeleteCredential = async (id: number) => {
    try {
      await del(`/api/credentials/${id}`);
      messageApi.success('凭证删除成功');
      await loadCredentials();
      if (editingCredential?.id === id) {
        resetCredentialForm();
      }
    } catch (error) {
      messageApi.error('删除凭证失败');
    }
  };

  const handleSubmitCredential = async (values: any) => {
    const payload: any = {
      purpose: values.purpose,
      kind: values.kind,
      username: values.kind === 'PASSWORD' ? values.username : null,
      password: values.kind === 'PASSWORD' ? values.password : null,
      accessKey: values.kind === 'KEY' ? values.accessKey : null,
      defaultRepositoryUrl: values.defaultRepositoryUrl || null,
    };

    try {
      if (editingCredential) {
        // 编辑时密码凭证不回显明文，若未输入新密码则保持旧值
        if (payload.kind === 'PASSWORD' && !payload.password) {
          payload.password = editingCredential.password || '';
        }
        if (payload.kind === 'KEY' && !payload.accessKey) {
          payload.accessKey = editingCredential.accessKey || '';
        }
        await put(`/api/credentials/${editingCredential.id}`, payload);
        messageApi.success('凭证更新成功');
      } else {
        await post('/api/credentials', payload);
        messageApi.success('凭证新增成功');
      }
      resetCredentialForm();
      await loadCredentials();
    } catch (error) {
      messageApi.error('保存凭证失败，请检查输入');
    }
  };

  const handleTestCredential = async (record: Credential) => {
    let repositoryUrl = record.defaultRepositoryUrl || '';
    if (!repositoryUrl) {
      repositoryUrl = window.prompt('请输入要测试的 Git 仓库地址（例如 https://github.com/org/repo.git 或 git@github.com:org/repo.git）', '') || '';
      if (!repositoryUrl) return;
    }
    try {
      const result = await post<{ success: boolean; message: string }>(
        `/api/credentials/${record.id}/test-git-connection`,
        { repositoryUrl }
      );
      if (result.success) {
        messageApi.success(result.message || 'Git 连接测试成功');
      } else {
        messageApi.error(result.message || 'Git 连接测试失败');
      }
    } catch (error) {
      messageApi.error('测试连接失败，请检查仓库地址和凭证');
    }
  };

  const filteredCredentials = useMemo(() => {
    const key = purposeKeyword.trim().toLowerCase();
    if (!key) return credentials;
    return credentials.filter((item) => (item.purpose || '').toLowerCase().includes(key));
  }, [credentials, purposeKeyword]);

  const credentialColumns = useMemo(
    () => [
      {
        title: '凭证用途',
        dataIndex: 'purpose',
        key: 'purpose',
      },
      {
        title: '凭证种类',
        dataIndex: 'kind',
        key: 'kind',
        render: (value: CredentialKind) => (value === 'PASSWORD' ? '密码凭证' : 'Key凭证'),
      },
      {
        title: '用户名',
        key: 'username',
        render: (_: unknown, record: Credential) => (record.kind === 'PASSWORD' ? record.username || '-' : '-'),
      },
      {
        title: '密钥摘要',
        key: 'secret',
        render: (_: unknown, record: Credential) =>
          record.kind === 'PASSWORD' ? maskValue(record.password) : maskValue(record.accessKey),
      },
      {
        title: '操作',
        key: 'actions',
        render: (_: unknown, record: Credential) => (
          <Space>
            <Button size="small" onClick={() => handleEditCredential(record)}>
              编辑
            </Button>
            <Button size="small" onClick={() => handleTestCredential(record)}>
              测试连接
            </Button>
            <Popconfirm
              title="确认删除该凭证？"
              onConfirm={() => handleDeleteCredential(record.id)}
              okText="确认"
              cancelText="取消"
            >
              <Button size="small" danger>
                删除
              </Button>
            </Popconfirm>
          </Space>
        ),
      },
    ],
    [editingCredential, handleTestCredential]
  );

  const requestClearData = async (url: string) => {
    const response = await fetch(url, {
      method: 'POST',
      headers: createAuthHeaders(),
    });
    if (!response.ok) {
      throw new Error(`API请求失败: ${response.status}`);
    }
  };

  /** 清除审计任务的影响面预览（TODO-241 / OPS-02）：打开确认时现取任务总数与运行中数量。 */
  const [dangerImpact, setDangerImpact] = useState<{ taskCount?: number; runningCount?: number } | null>(null);
  const openDangerConfirm = (operation: DangerOperation) => {
    setDangerOperation(operation);
    setDangerConfirmText('');
    setDangerImpact(null);
    if (operation.key === 'audit-tasks') {
      get<{ totalCount?: number; runningCount?: number }>('/api/audit-tasks/metrics')
        .then((metrics) => setDangerImpact({ taskCount: metrics?.totalCount, runningCount: metrics?.runningCount }))
        .catch(() => setDangerImpact({}));
    }
  };

  const handleDangerConfirm = async () => {
    if (!dangerOperation || dangerConfirmText.trim() !== dangerOperation.confirmText) {
      return;
    }
    try {
      setLoading(true);
      await dangerOperation.action();
      messageApi.success(`${dangerOperation.title}已完成`);
      setDangerOperation(null);
      setDangerConfirmText('');
    } catch (error) {
      messageApi.error(error instanceof Error ? error.message : '操作失败，请稍后重试');
    } finally {
      setLoading(false);
    }
  };

  const handleClearNeo4jProject = () => {
    const projectId = Number(neo4jProjectId);
    if (!Number.isInteger(projectId) || projectId <= 0) {
      messageApi.warning('请输入有效的项目 ID');
      return;
    }
    openDangerConfirm({
      key: 'neo4j-project',
      title: '清除项目 Neo4j 图数据',
      description: `将只清除项目 #${projectId} 的方法调用图、CPG、污点图等 Neo4j 图数据。项目、审计任务和漏洞记录不会删除。`,
      confirmText: `清除项目${projectId}`,
      action: () => requestClearData(`/api/clear/neo4j/project?projectId=${projectId}`),
    });
  };

  const handleClearAllNeo4j = () => {
    openDangerConfirm({
      key: 'neo4j-all',
      title: '清除所有 Neo4j 图数据',
      description: '将清除所有现存项目对应的 Neo4j 方法调用图、CPG、污点图等图数据。项目、审计任务和漏洞记录不会删除。',
      confirmText: '清除所有Neo4j',
      action: () => requestClearData('/api/clear/neo4j/all'),
    });
  };

  const handleClearAuditTasks = () => {
    openDangerConfirm({
      key: 'audit-tasks',
      title: '清除审计任务数据',
      description: '将清除所有审计任务及其关联漏洞数据。系统台账、项目和凭证不会删除。',
      confirmText: '清除审计任务',
      action: () => requestClearData('/api/clear/audit-tasks'),
    });
  };

  const handleClearAllData = () => {
    openDangerConfirm({
      key: 'all-project-data',
      title: '清除所有项目审计数据',
      description: '将清除所有审计任务、全部项目及其关联资源，包括上传文件、RAG、AI 对话、Neo4j 图和审计报告等；不会删除系统台账、仓库、凭证、用户。',
      confirmText: '清除所有项目审计数据',
      action: () => requestClearData('/api/clear/all'),
    });
  };

  return (
    <div className="workbench-page settings-workbench">
      {messageHolder}
      {/* TODO-241（运维验收 OPS-23）：页头与侧栏 / 面包屑统一叫「平台设置」，描述覆盖页内全部分组 */}
      <WorkbenchPageHeader eyebrow="WORKSPACE SETTINGS" title="平台设置"
        description="管理扫描与检测引擎、模型连接、补码内容库存储、集成与通知、日志与数据清理，以及认证和工作台偏好。" />

      <div className="workbench-settings-mobile-nav">
        <Select
          aria-label="选择设置分类"
          value={activeTab}
          style={{ width: '100%' }}
          options={navGroups.map((group) => ({ label: group.label, options: group.children.map((item) => ({ value: item.key, label: item.label })) }))}
          onChange={(nextTab: SettingsTabKey) => {
            setActiveTab(nextTab);
            setSearchParams(nextTab === DEFAULT_SETTINGS_TAB ? {} : { tab: nextTab }, { replace: true });
          }}
        />
      </div>
      <div className="workbench-settings-layout">
        <Card className="workbench-settings-nav" styles={{ body: { padding: '8px 0' } }}>
          <Menu
            mode="inline"
            selectedKeys={[activeTab]}
            onClick={({ key }) => {
              const nextTab = key as SettingsTabKey;
              if (!SETTINGS_TAB_KEYS.includes(nextTab)) return;
              setActiveTab(nextTab);
              setSearchParams(nextTab === DEFAULT_SETTINGS_TAB ? {} : { tab: nextTab }, { replace: true });
            }}
            style={{ borderInlineEnd: 'none', background: 'transparent' }}
            items={navMenuItems}
          />
        </Card>
        <div className="workbench-settings-content">
          {([
            {
              key: 'neo4j',
              // 深链 ?tab=neo4j 且无权限时不渲染任何清除按钮
              content: !canClearData ? (
                <Alert type="warning" showIcon title="数据清理仅超级管理员可用" style={{ marginTop: 8 }} />
              ) : (
              <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>数据清理</Text>}>
                <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
                  以下操作将清除数据库中的数据，请谨慎使用。
                </Paragraph>

                <Divider titlePlacement="left">Neo4j 数据库管理</Divider>

                <div style={{ marginBottom: '24px' }}>
                  <Space wrap>
                    <Text>清除特定项目的方法调用关系数据：</Text>
                    <Input
                      value={neo4jProjectId}
                      onChange={(event) => setNeo4jProjectId(event.target.value)}
                      placeholder="项目 ID"
                      style={{ width: 140 }}
                    />
                    <Button danger disabled={loading} icon={loading ? <Spin size="small" /> : null} onClick={handleClearNeo4jProject}>
                      清除项目图数据
                    </Button>
                  </Space>
                </div>

                <div style={{ marginBottom: '24px' }}>
                  <Text style={{ marginRight: '16px' }}>清除所有项目的方法调用关系数据：</Text>
                  <Button danger disabled={loading} icon={loading ? <Spin size="small" /> : null} onClick={handleClearAllNeo4j}>
                    清除所有 Neo4j 图数据
                  </Button>
                </div>

                <Divider titlePlacement="left">其他数据管理</Divider>

                <div style={{ marginBottom: '24px' }}>
                  <Text style={{ marginRight: '16px' }}>清除所有审计任务和关联的漏洞数据：</Text>
                  <Button danger disabled={loading} icon={loading ? <Spin size="small" /> : null} onClick={handleClearAuditTasks}>
                    清除审计任务数据
                  </Button>
                </div>

                <div style={{ marginBottom: '16px' }}>
                  <Text style={{ marginRight: '16px' }}>清除所有项目审计数据（谨慎使用）：</Text>
                  <Button type="primary" danger disabled={loading} icon={loading ? <Spin size="small" /> : null} onClick={handleClearAllData}>
                    清除所有项目审计数据
                  </Button>
                </div>
              </Card>
            ),
          },
          {
            key: 'codeql',
            content: !CODEQL_CLI_MANAGED ? (
              // TODO-241（运维验收 OPS-16）：状态与安装接口在后端都不存在，页面无法工作；
              // 与其显示一堆「-」和必然失败的按钮，不如如实说明，并把能用的入口指出来。
              <Alert
                type="warning"
                showIcon
                title="CodeQL CLI 状态与安装功能在当前版本暂不可用"
                // 部署复测核对：规则页的正式名称是「SAST 规则中心」；CodeQL 规则是否在扫描中生效未经本页验证，不作断言。
                description="后端尚未提供状态查询与安装接口，本页不再发起请求。隐藏本页不影响已配置的 CodeQL 规则数据，规则维护请前往「SAST 规则中心」；CLI 请按部署文档在服务器上手工安装。"
                style={{ marginTop: 8 }}
              />
            ) : (
              <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>CodeQL CLI（本机安装）</Text>}>
                <Spin spinning={codeqlLoading}>
                  <Paragraph type="secondary" style={{ marginBottom: 16 }}>
                    将官方 CLI 压缩包（如 codeql-osx64.zip）放到服务器{' '}
                    <Text code>third-party/codeql-cli.zip</Text>（或下方填写绝对路径），点击安装解压到{' '}
                    <Text code>tools/codeql/</Text>。使用本机扫描时请在{' '}
                    <Text code>application.properties</Text> 中设置 <Text code>codeql.runner.mode=local</Text>。
                  </Paragraph>
                  <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                    <Descriptions bordered size="small" column={1}>
                      <Descriptions.Item label="当前运行模式">{codeqlStatus?.runnerMode ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="配置的 CLI 路径">{codeqlStatus?.configuredCliPath ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="期望工具路径">{codeqlStatus?.expectedToolsPath ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="仓库根目录（解析）">{codeqlStatus?.repoRoot ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="CLI 已就绪">
                        {codeqlStatus?.cliExists === true ? '是' : codeqlStatus?.cliExists === false ? '否' : '-'}
                      </Descriptions.Item>
                      <Descriptions.Item label="CLI 版本">
                        <Input.TextArea
                          readOnly
                          autoSize={{ minRows: 2, maxRows: 8 }}
                          value={codeqlStatus?.cliVersion || codeqlStatus?.cliVersionError || '-'}
                          style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12 }}
                        />
                      </Descriptions.Item>
                      <Descriptions.Item label="Docker 可用">
                        {codeqlStatus?.dockerAvailable === true ? '是' : codeqlStatus?.dockerAvailable === false ? '否' : '-'}
                      </Descriptions.Item>
                      <Descriptions.Item label="提示">{codeqlStatus?.localModeHint ?? '-'}</Descriptions.Item>
                    </Descriptions>
                    <div>
                      <Text style={{ display: 'block', marginBottom: 8 }}>ZIP 路径（可选，留空使用默认）</Text>
                      <Input
                        placeholder="例如：/opt/codeql-osx64.zip 或 third-party/codeql-cli.zip"
                        value={codeqlZipPath}
                        onChange={(e) => setCodeqlZipPath(e.target.value)}
                        style={{ maxWidth: 720 }}
                      />
                    </div>
                    <Space wrap>
                      <Button type="primary" onClick={() => void loadCodeQlStatus()}>
                        检查状态
                      </Button>
                      <Button type="default" onClick={() => void handleCodeQlInstall()}>
                        安装 / 更新 CLI
                      </Button>
                    </Space>
                  </Space>
                </Spin>
              </Card>
            ),
          },
          {
            key: 'credentials',
            content: (
              <Space direction="vertical" size={16} style={{ width: '100%' }}>
                <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>凭证设置</Text>}>
                  {credentialFormVisible ? (
                    <Form
                      form={form}
                      layout="vertical"
                      onFinish={handleSubmitCredential}
                      initialValues={{ kind: 'PASSWORD' }}
                    >
                      <Row gutter={16}>
                        <Col span={8}>
                          <Form.Item
                            label="凭证用途"
                            name="purpose"
                            rules={[{ required: true, message: '请输入凭证用途' }]}
                          >
                            <Input placeholder="例如：Git仓库拉取、第三方API调用" />
                          </Form.Item>
                        </Col>
                        <Col span={8}>
                          <Form.Item
                            label="凭证种类"
                            name="kind"
                            rules={[{ required: true, message: '请选择凭证种类' }]}
                          >
                            <Select
                              onChange={(value: CredentialKind) => {
                                setKind(value);
                                if (value === 'PASSWORD') {
                                  form.setFieldValue('accessKey', '');
                                } else {
                                  form.setFieldValue('username', '');
                                  form.setFieldValue('password', '');
                                }
                              }}
                              options={[
                                { label: '密码凭证', value: 'PASSWORD' },
                                { label: 'Key凭证（Token/SSH私钥）', value: 'KEY' },
                              ]}
                            />
                          </Form.Item>
                        </Col>
                      </Row>
                      <Row gutter={16}>
                        <Col span={16}>
                          <Form.Item
                            label="默认仓库地址（可选）"
                            name="defaultRepositoryUrl"
                          >
                            <Input placeholder="例如：https://github.com/org/repo.git 或 git@github.com:org/repo.git" />
                          </Form.Item>
                        </Col>
                      </Row>

                      {kind === 'PASSWORD' ? (
                        <Row gutter={16}>
                          <Col span={8}>
                            <Form.Item
                              label="用户名"
                              name="username"
                              rules={[{ required: true, message: '请输入用户名' }]}
                            >
                              <Input placeholder="请输入用户名" />
                            </Form.Item>
                          </Col>
                          <Col span={8}>
                            <Form.Item
                              label={editingCredential ? '密码（留空则保持原值）' : '密码'}
                              name="password"
                              rules={editingCredential ? [] : [{ required: true, message: '请输入密码' }]}
                            >
                              <Input.Password placeholder={editingCredential ? '留空则保持原值' : '请输入密码'} />
                            </Form.Item>
                          </Col>
                        </Row>
                      ) : (
                        <Row gutter={16}>
                          <Col span={8}>
                            <Form.Item
                              label={editingCredential ? 'Key / SSH私钥（留空则保持原值）' : 'Key / SSH私钥'}
                              name="accessKey"
                              rules={editingCredential ? [] : [{ required: true, message: '请输入Key' }]}
                            >
                              <Input.TextArea
                                autoSize={{ minRows: 4, maxRows: 10 }}
                                placeholder={editingCredential ? '留空则保持原值' : '请输入HTTP Token或SSH私钥'}
                              />
                            </Form.Item>
                          </Col>
                        </Row>
                      )}

                      <Space>
                        <Button type="primary" htmlType="submit">
                          {editingCredential ? '更新凭证' : '新增凭证'}
                        </Button>
                        <Button onClick={resetCredentialForm}>取消</Button>
                      </Space>
                    </Form>
                  ) : (
                    <Button type="primary" onClick={showCreateCredentialForm}>
                      添加凭证
                    </Button>
                  )}
                </Card>

                <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>凭证列表</Text>}>
                  <Space style={{ marginBottom: 12 }}>
                    <Input
                      allowClear
                      placeholder="按凭证用途搜索"
                      value={purposeKeyword}
                      onChange={(e) => setPurposeKeyword(e.target.value)}
                      style={{ width: 260 }}
                    />
                  </Space>
                  <Table
                    rowKey="id"
                    loading={credentialLoading}
                    dataSource={filteredCredentials}
                    columns={credentialColumns}
                    pagination={{ pageSize: 8 }}
                  />
                </Card>
              </Space>
            ),
          },
          {
            key: 'system-info',
            content: <SystemInfoSettings />,
          },
          {
            key: 'appearance',
            content: <SystemAppearanceSettings />,
          },
          {
            key: 'license',
            content: <LicenseSettings />,
          },
          {
            key: 'auth-security',
            content: <AuthSettingsPanel />,
          },
          {
            key: 'sca',
            content: <ScaSettingsPanel />,
          },
          {
            key: 'component-ignore',
            content: <ComponentIgnoreRulesPanel />,
          },
          {
            key: 'sast',
            content: <SastSettingsPanel />,
          },
          {
            key: 'vuln-ops',
            content: <VulnOpsSettingsPanel />,
          },
          {
            key: 'ai-providers',
            content: <AiProviderRegistryPanel />,
          },
          {
            key: 'ai-config-overview',
            content: <AiConfigOverviewPanel />,
          },
          {
            key: 'ai-model',
            content: <AiModelSettingsPanel />,
          },
          {
            key: 'ai-patrol',
            content: <PatrolSettingsPanel />,
          },
          {
            key: 'audit-skills',
            content: <AuditSkillSettingsPanel />,
          },
          {
            key: 'skill-engine',
            content: <SkillEngineSettingsPanel />,
          },
          {
            key: 'ai-mem-docs',
            content: <AiMemDocumentSettingsPanel />,
          },
          {
            key: 'code-store',
            content: <CodeStoreSettingsPanel />,
          },
          {
            key: 'webhooks',
            content: <WebhookSettings />,
          },
          {
            key: 'ai-logs',
            content: <AiAuditLogsPanel />,
          },
          {
            key: 'logs',
            content: (
              <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>系统日志</Text>}>
                <Paragraph type="secondary" style={{ marginBottom: 16 }}>
                  按类型与日期查看日志尾部。「info.log」对应实际文件 <Text code>system.log</Text>。
                  error / info / audit / ai 来自平台核心；scan / codeql / vulnintel 在配置了扫描编排地址时从编排服务读取，否则仍读本机。
                  Docker 部署下平台核心默认启用 JSON 结构化日志（每行一条 JSON，含{' '}
                  <Text code>@timestamp</Text>、<Text code>level</Text>、<Text code>requestId</Text> 等字段）。
                </Paragraph>
                <Space wrap align="center" style={{ marginBottom: 16 }}>
                  <span>
                    <Text>类型</Text>
                    <Select<LogType>
                      style={{ width: 220, marginLeft: 8 }}
                      value={logType}
                      onChange={setLogType}
                      options={[
                        { label: 'error.log', value: 'error' },
                        { label: 'info.log（system.log）', value: 'info' },
                        { label: 'audit.log', value: 'audit' },
                        { label: 'ai.log', value: 'ai' },
                        { label: 'codeql.log', value: 'codeql' },
                        { label: 'scan.log', value: 'scan' },
                        { label: 'vulnintel.log', value: 'vulnintel' },
                      ]}
                    />
                  </span>
                  <span>
                    <Text>日期</Text>
                    <DatePicker
                      style={{ marginLeft: 8 }}
                      value={logDate}
                      onChange={(d) => setLogDate(d || dayjs())}
                      format="YYYY-MM-DD"
                      allowClear={false}
                    />
                  </span>
                  <span>
                    <Text>行数</Text>
                    <Select<100 | 500 | 1000 | 5000>
                      style={{ width: 100, marginLeft: 8 }}
                      value={lineCount}
                      onChange={setLineCount}
                      options={[
                        { label: '100', value: 100 },
                        { label: '500', value: 500 },
                        { label: '1000', value: 1000 },
                        { label: '5000', value: 5000 },
                      ]}
                    />
                  </span>
                  <Button type="primary" onClick={() => void loadLogs()} loading={logLoading}>
                    刷新
                  </Button>
                </Space>
                {(logSource || resolvedLogFiles.length > 0) && (
                  <Paragraph type="secondary" style={{ marginBottom: 8, fontSize: 12 }}>
                    {logSource ? `来源：${logSource === 'scan-orch' ? '扫描编排' : '平台核心'}` : null}
                    {logSource && resolvedLogFiles.length > 0 ? '　' : null}
                    {resolvedLogFiles.length > 0 ? `已读文件：${resolvedLogFiles.join(', ')}` : null}
                  </Paragraph>
                )}
                <Spin spinning={logLoading}>
                  <Input.TextArea
                    readOnly
                    value={logContent}
                    placeholder={logLoading ? '加载中…' : '暂无内容'}
                    style={{
                      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                      fontSize: 12,
                      lineHeight: 1.5,
                      minHeight: 'min(70vh, 600px)',
                      background: tokens.code.bg,
                      color: tokens.color.text.primary,
                      resize: 'vertical',
                    }}
                  />
                </Spin>
              </Card>
            ),
          },
          ] as { key: SettingsTabKey; content: React.ReactNode }[])
            .filter((panel) => mountedTabs.has(panel.key))
            .map((panel) => (
              <div key={panel.key} style={{ display: panel.key === activeTab ? 'block' : 'none' }}>
                {panel.content}
              </div>
            ))}
        </div>
      </div>

      <Modal
        title={dangerOperation?.title || '确认危险操作'}
        open={Boolean(dangerOperation)}
        onCancel={() => {
          setDangerOperation(null);
          setDangerConfirmText('');
        }}
        onOk={handleDangerConfirm}
        okText="确认执行"
        okType="danger"
        confirmLoading={loading}
        okButtonProps={{
          disabled: !dangerOperation || dangerConfirmText.trim() !== dangerOperation.confirmText,
        }}
        // 与任务监控页的清空弹窗保持一致：焦点先落在「取消」上，点遮罩不关闭
        cancelButtonProps={{ autoFocus: true }}
        maskClosable={false}
        destroyOnHidden
      >
        {dangerOperation && (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <Alert
              type="error"
              showIcon
              title="该操作不可恢复"
              description={dangerOperation.description}
            />
            {dangerOperation.key === 'audit-tasks' && dangerImpact?.taskCount != null && (
              <Paragraph style={{ marginBottom: 0 }}>
                当前共有 <Text strong>{dangerImpact.taskCount}</Text> 条扫描任务，将连同阶段事件与关联漏洞数据一起清除。
              </Paragraph>
            )}
            {dangerOperation.key === 'audit-tasks' && (dangerImpact?.runningCount ?? 0) > 0 && (
              <Alert
                type="warning"
                showIcon
                title={`其中 ${dangerImpact?.runningCount} 个任务正在运行`}
                description="清除会直接中断这些任务；如非紧急，建议等待运行结束后再清除。"
              />
            )}
            <div>
              <Paragraph style={{ marginBottom: 8 }}>
                请输入 <Text code>{dangerOperation.confirmText}</Text> 以确认执行。
              </Paragraph>
              <Input
                value={dangerConfirmText}
                onChange={(event) => setDangerConfirmText(event.target.value)}
                placeholder={dangerOperation.confirmText}
              />
            </div>
          </Space>
        )}
      </Modal>

      <Modal
        title="安装日志"
        open={installLogModalOpen}
        onCancel={() => setInstallLogModalOpen(false)}
        footer={[
          <Button key="close" type="primary" onClick={() => setInstallLogModalOpen(false)}>
            关闭
          </Button>,
        ]}
        width={840}
      >
        <Input.TextArea
          readOnly
          value={installLogText}
          placeholder="无输出"
          style={{
            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
            fontSize: 12,
            minHeight: 280,
          }}
        />
      </Modal>
    </div>
  );
};

export default Settings;
