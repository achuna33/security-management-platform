import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { canClearSystemData } from '../utils/authz';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Button,
  Card,
  Alert,
  Col,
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
import {
  ApiOutlined,
  AppstoreOutlined,
  BellOutlined,
  BgColorsOutlined,
  CloudServerOutlined,
  CloudUploadOutlined,
  CodeOutlined,
  DatabaseOutlined,
  DeleteOutlined,
  GithubOutlined,
  InfoCircleOutlined,
  LockOutlined,
  RobotOutlined,
  SlidersOutlined,
  StopOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { createAuthHeaders, del, get, post, put } from '../utils/api';
import AboutLicenseSettings from './settings/AboutLicenseSettings';
import BrandingAppearanceSettings from './settings/BrandingAppearanceSettings';
import AuthSettingsPanel from './settings/AuthSettings';
import UploadLimitSettingsPanel from './settings/UploadLimitSettings';
import SastSettingsPanel from './settings/SastSettings';
import ScaSettingsPanel from './settings/ScaSettings';
import VulnIntelLibrarySettingsPanel from './settings/VulnIntelLibrarySettings';
import ComponentIgnoreRulesPanel from './settings/ComponentIgnoreRulesPanel';
import AiModelSettingsPanel from './settings/AiModelSettings';
import AuditSkillHubPanel from './settings/AuditSkillHubPanel';
import RuntimeParamsSettingsPanel from './settings/RuntimeParamsSettings';
import WebhookSettings from './settings/WebhookSettings';
import VulnOpsSettingsPanel from './settings/VulnOpsSettings';
import CodeStoreSettingsPanel from './settings/CodeStoreSettings';
import {
  AUDIT_SKILL_SECTION_TAB,
  DEFAULT_SETTINGS_TAB,
  MOVED_TO_OPS_MONITOR,
  SETTINGS_TAB_KEYS,
  resolveSkillSection,
  resolveTabKey,
  visibleNavGroups,
  type SettingsNavIconKey,
  type SettingsTabKey,
} from './settings/settingsNavigation';
import { reportSettingsPanelView } from '../utils/settingsUsage';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';

const { useMessage } = message;
const { Text, Paragraph } = Typography;

const SETTINGS_NAV_ICON_MAP: Record<SettingsNavIconKey, React.ReactNode> = {
  InfoCircleOutlined: <InfoCircleOutlined />,
  BgColorsOutlined: <BgColorsOutlined />,
  LockOutlined: <LockOutlined />,
  CloudUploadOutlined: <CloudUploadOutlined />,
  CodeOutlined: <CodeOutlined />,
  AppstoreOutlined: <AppstoreOutlined />,
  DatabaseOutlined: <DatabaseOutlined />,
  StopOutlined: <StopOutlined />,
  RobotOutlined: <RobotOutlined />,
  ThunderboltOutlined: <ThunderboltOutlined />,
  SlidersOutlined: <SlidersOutlined />,
  GithubOutlined: <GithubOutlined />,
  BellOutlined: <BellOutlined />,
  ApiOutlined: <ApiOutlined />,
  CloudServerOutlined: <CloudServerOutlined />,
  DeleteOutlined: <DeleteOutlined />,
};

type CredentialKind = 'PASSWORD' | 'KEY';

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

/** 凭证表单的取值（kind 由 Select 切换，其余字段按种类可选） */
interface CredentialFormValues {
  purpose: string;
  kind: CredentialKind;
  username?: string;
  password?: string;
  accessKey?: string;
  defaultRepositoryUrl?: string;
}

/** 提交给后端的凭证载荷：与所选种类无关的字段置空 */
interface CredentialPayload {
  purpose: string;
  kind: CredentialKind;
  username: string | null;
  password: string | null;
  accessKey: string | null;
  defaultRepositoryUrl: string | null;
}

type DangerOperationKey = 'neo4j-project' | 'neo4j-all' | 'audit-tasks' | 'all-project-data';

interface DangerOperation {
  key: DangerOperationKey;
  title: string;
  description: string;
  confirmText: string;
  action: () => Promise<void>;
}

async function requestClearData(url: string) {
  const response = await fetch(url, {
    method: 'POST',
    headers: createAuthHeaders(),
  });
  if (!response.ok) {
    throw new Error(`API请求失败: ${response.status}`);
  }
}

/** 「清除审计任务数据」的确认只在这里实现（TODO-241 / OPS-02）；任务监控的「清空数据」带 op=audit-tasks 跳过来。 */
const CLEAR_AUDIT_TASKS_OPERATION: DangerOperation = {
  key: 'audit-tasks',
  title: '清除审计任务数据',
  description: '将清除所有审计任务及其关联漏洞数据。系统台账、项目和凭证不会删除。',
  confirmText: '清除审计任务',
  action: () => requestClearData('/api/clear/audit-tasks'),
};

const Settings: React.FC = () => {
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const tabFromUrl = searchParams.get('tab');
  const [loading, setLoading] = useState(false);
  const [credentialLoading, setCredentialLoading] = useState(false);
  const [messageApi, messageHolder] = useMessage();
  const [credentials, setCredentials] = useState<Credential[]>([]);
  const [editingCredential, setEditingCredential] = useState<Credential | null>(null);
  const [credentialFormVisible, setCredentialFormVisible] = useState(false);
  const [kind, setKind] = useState<CredentialKind>('PASSWORD');
  const [purposeKeyword, setPurposeKeyword] = useState('');
  // 「测试连接」缺少仓库地址时改用弹窗收集，不再调用浏览器原生 window.prompt
  const [testTarget, setTestTarget] = useState<Credential | null>(null);
  const [testRepoUrl, setTestRepoUrl] = useState('');
  const [testingCredential, setTestingCredential] = useState(false);
  const [form] = Form.useForm();

  const [activeTab, setActiveTab] = useState<SettingsTabKey>(() => resolveTabKey(tabFromUrl) ?? DEFAULT_SETTINGS_TAB);
  // 「数据清理」的四个清除接口仅超级管理员可用（后端 /api/clear/**），
  // 没有权限就不展示入口，避免按钮可见、点击后才被服务端拒绝。
  const canClearData = canClearSystemData();
  const navGroups = useMemo(() => visibleNavGroups(canClearData), [canClearData]);
  const navMenuItems = navGroups.map((group) => ({
    type: 'group' as const,
    label: group.label,
    children: group.children.map((item) => ({
      key: item.key,
      label: item.label,
      icon: SETTINGS_NAV_ICON_MAP[item.icon],
      style: item.danger ? { color: tokens.color.status.error } : undefined,
    })),
  }));
  // 面板首次访问时才挂载，切换后保留（避免重新进入时丢失已填写的表单状态）
  const [mountedTabs, setMountedTabs] = useState<ReadonlySet<SettingsTabKey>>(() => new Set([activeTab]));
  const [neo4jProjectId, setNeo4jProjectId] = useState('');
  const [dangerOperation, setDangerOperation] = useState<DangerOperation | null>(null);
  const [dangerConfirmText, setDangerConfirmText] = useState('');
  /** 清除审计任务的影响面预览（TODO-241 / OPS-02）：打开确认时现取任务总数与运行中数量。 */
  const [dangerImpact, setDangerImpact] = useState<{ taskCount?: number; runningCount?: number } | null>(null);

  /** 切换标签页并同步地址栏；tabKeyValue 允许内嵌子页沿用旧 key（如巡检文档的 ai-mem-docs） */
  const selectTab = useCallback((nextTab: SettingsTabKey, tabKeyValue: string = nextTab) => {
    setActiveTab(nextTab);
    setSearchParams(nextTab === DEFAULT_SETTINGS_TAB ? {} : { tab: tabKeyValue }, { replace: true });
  }, [setSearchParams]);

  useEffect(() => {
    // 迁到运维监控的日志页：老链接跨页跳转
    const movedTab = tabFromUrl ? MOVED_TO_OPS_MONITOR[tabFromUrl] : undefined;
    if (movedTab) {
      navigate(`/system-monitor?tab=${movedTab}`, { replace: true });
      return;
    }
    const resolved = resolveTabKey(tabFromUrl);
    if (resolved) {
      setActiveTab(resolved);
    }
  }, [tabFromUrl, navigate]);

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
    } catch {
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
    } catch {
      messageApi.error('删除凭证失败');
    }
  };

  const handleSubmitCredential = async (values: CredentialFormValues) => {
    const payload: CredentialPayload = {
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
    } catch {
      messageApi.error('保存凭证失败，请检查输入');
    }
  };

  /** 用给定仓库地址发起一次 Git 连接测试；返回是否成功 */
  const runCredentialTest = async (record: Credential, repositoryUrl: string): Promise<boolean> => {
    try {
      const result = await post<{ success: boolean; message: string }>(
        `/api/credentials/${record.id}/test-git-connection`,
        { repositoryUrl }
      );
      if (result.success) {
        messageApi.success(result.message || 'Git 连接测试成功');
        return true;
      }
      messageApi.error(result.message || 'Git 连接测试失败');
    } catch {
      messageApi.error('测试连接失败，请检查仓库地址和凭证');
    }
    return false;
  };

  const handleTestCredential = (record: Credential) => {
    const repositoryUrl = record.defaultRepositoryUrl || '';
    if (repositoryUrl) {
      void runCredentialTest(record, repositoryUrl);
      return;
    }
    setTestRepoUrl('');
    setTestTarget(record);
  };

  const confirmCredentialTest = async () => {
    if (!testTarget) return;
    const repositoryUrl = testRepoUrl.trim();
    if (!repositoryUrl) {
      messageApi.warning('请输入要测试的 Git 仓库地址');
      return;
    }
    setTestingCredential(true);
    try {
      // 测试通过才关闭弹窗；失败时保留输入，便于改地址重试
      if (await runCredentialTest(testTarget, repositoryUrl)) {
        setTestTarget(null);
      }
    } finally {
      setTestingCredential(false);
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

  /** 打开破坏性确认；身份稳定（只用 setState），供按钮与任务监控跳转过来的深链共用 */
  const openDangerConfirm = useCallback((operation: DangerOperation) => {
    setDangerOperation(operation);
    setDangerConfirmText('');
    setDangerImpact(null);
    if (operation.key === 'audit-tasks') {
      get<{ totalCount?: number; runningCount?: number }>('/api/audit-tasks/metrics')
        .then((metrics) => setDangerImpact({ taskCount: metrics?.totalCount, runningCount: metrics?.runningCount }))
        .catch(() => setDangerImpact({}));
    }
  }, []);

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

  const handleClearAuditTasks = () => openDangerConfirm(CLEAR_AUDIT_TASKS_OPERATION);

  const handleClearAllData = () => {
    openDangerConfirm({
      key: 'all-project-data',
      title: '清除所有项目审计数据',
      description: '将清除所有审计任务、全部项目及其关联资源，包括上传文件、RAG、AI 对话、Neo4j 图和审计报告等；不会删除系统台账、仓库、凭证、用户。',
      confirmText: '清除所有项目审计数据',
      action: () => requestClearData('/api/clear/all'),
    });
  };

  // 任务监控「清空数据」跳转过来（op=audit-tasks）：直接打开「清除审计任务数据」的确认弹窗，
  // 随后把 op 从地址栏去掉，刷新或分享链接都不会再弹；没有权限时只清参数、不弹窗
  const handoffOperation = searchParams.get('op');
  useEffect(() => {
    if (tabFromUrl !== 'neo4j' || handoffOperation !== 'audit-tasks') return;
    setSearchParams({ tab: 'neo4j' }, { replace: true });
    if (canClearData) {
      openDangerConfirm(CLEAR_AUDIT_TASKS_OPERATION);
    }
  }, [tabFromUrl, handoffOperation, canClearData, setSearchParams, openDangerConfirm]);

  const skillSection = resolveSkillSection(tabFromUrl);

  return (
    <div className="workbench-page settings-workbench">
      {messageHolder}
      <WorkbenchPageHeader eyebrow="WORKSPACE SETTINGS" title="平台设置"
        description="管理平台的外观与登录会话、扫描引擎与漏洞情报库、AI 模型与审计技能、外部集成，以及数据清理。日志与运行状态请前往「运维监控」。" />

      <div className="workbench-settings-mobile-nav">
        <Select
          aria-label="选择设置分类"
          value={activeTab}
          style={{ width: '100%' }}
          options={navGroups.map((group) => ({ label: group.label, options: group.children.map((item) => ({ value: item.key, label: item.label })) }))}
          onChange={(nextTab: SettingsTabKey) => selectTab(nextTab)}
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
              selectTab(nextTab);
            }}
            style={{ borderInlineEnd: 'none', background: 'transparent' }}
            items={navMenuItems}
          />
        </Card>
        <div className="workbench-settings-content">
          {([
            {
              key: 'license',
              content: <AboutLicenseSettings />,
            },
            {
              key: 'system-info',
              content: <BrandingAppearanceSettings />,
            },
            {
              key: 'auth-security',
              content: <AuthSettingsPanel />,
            },
            {
              key: 'upload-limit',
              content: <UploadLimitSettingsPanel />,
            },
            {
              key: 'sast',
              content: <SastSettingsPanel />,
            },
            {
              key: 'sca',
              content: <ScaSettingsPanel onOpenIntelLibrary={() => selectTab('vuln-intel')} />,
            },
            {
              key: 'vuln-intel',
              content: <VulnIntelLibrarySettingsPanel />,
            },
            {
              key: 'component-ignore',
              content: <ComponentIgnoreRulesPanel />,
            },
            {
              key: 'ai-providers',
              content: <AiModelSettingsPanel />,
            },
            {
              key: 'audit-skills',
              content: (
                <AuditSkillHubPanel
                  activeKey={skillSection}
                  onChange={(next) => selectTab('audit-skills', AUDIT_SKILL_SECTION_TAB[next])}
                />
              ),
            },
            {
              key: 'ai-patrol',
              content: <RuntimeParamsSettingsPanel />,
            },
            {
              key: 'vuln-ops',
              content: <VulnOpsSettingsPanel />,
            },
            {
              key: 'webhooks',
              content: <WebhookSettings />,
            },
            {
              key: 'code-store',
              content: <CodeStoreSettingsPanel />,
            },
            {
              key: 'credentials',
              content: (
                <Space direction="vertical" size={16} style={{ width: '100%' }}>
                  <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>仓库凭证</Text>}>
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
              key: 'neo4j',
              // 深链 ?tab=neo4j 且无权限时不渲染任何清除按钮
              content: !canClearData ? (
                <Alert type="warning" showIcon title="数据清理仅超级管理员可用" style={{ marginTop: 8 }} />
              ) : (
                <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>数据清理</Text>}>
                  <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
                    以下操作将清除数据库中的数据，且不可恢复，请谨慎使用。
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
                    {/* 最不可逆的操作不做主按钮：危险操作不应是页面里最醒目的那一个 */}
                    <Button danger disabled={loading} icon={loading ? <Spin size="small" /> : null} onClick={handleClearAllData}>
                      清除所有项目审计数据
                    </Button>
                  </div>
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
        cancelText="取消"
        okType="danger"
        confirmLoading={loading}
        okButtonProps={{
          disabled: !dangerOperation || dangerConfirmText.trim() !== dangerOperation.confirmText,
        }}
        // 破坏性确认：焦点先落在「取消」上，点遮罩不关闭；任务监控的「清空数据」也跳到这里，全平台只此一处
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
        title="测试 Git 连接"
        open={Boolean(testTarget)}
        onCancel={() => setTestTarget(null)}
        onOk={() => void confirmCredentialTest()}
        okText="测试"
        confirmLoading={testingCredential}
        okButtonProps={{ disabled: !testRepoUrl.trim() }}
        destroyOnHidden
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Paragraph type="secondary" style={{ marginBottom: 0 }}>
            凭证「{testTarget?.purpose}」没有设置默认仓库地址，请输入要测试的 Git 仓库地址。
          </Paragraph>
          <Input
            autoFocus
            aria-label="Git 仓库地址"
            placeholder="例如 https://github.com/org/repo.git 或 git@github.com:org/repo.git"
            value={testRepoUrl}
            onChange={(event) => setTestRepoUrl(event.target.value)}
            onPressEnter={() => void confirmCredentialTest()}
          />
        </Space>
      </Modal>
    </div>
  );
};

export default Settings;
