import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Collapse,
  Descriptions,
  Form,
  Input,
  Modal,
  Row,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
  Upload,
  message,
} from 'antd';
import type { UploadFile } from 'antd/es/upload/interface';
import {
  ApiOutlined,
  AppstoreAddOutlined,
  CloudSyncOutlined,
  EyeOutlined,
  GithubOutlined,
  ReloadOutlined,
  SaveOutlined,
  ThunderboltOutlined,
  UploadOutlined,
} from '@ant-design/icons';
import { get, post, postForm, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text, Paragraph } = Typography;

interface AiModelSettings {
  difyBaseUrl: string;
  difyApiUrl: string;
  consoleEmail: string;
  consolePasswordConfigured: boolean;
  provider: string;
  modelEndpoint: string;
  modelApiKeyConfigured: boolean;
  customModelName: string;
  modelType: string;
  mode: string;
  llmModelRag: string;
  llmModelAudit: string;
  embeddingModel: string;
  embeddingProvider: string;
  configured: boolean;
}

interface AiModelSettingsForm {
  consoleEmail: string;
  consolePassword?: string;
  provider: string;
  modelEndpoint: string;
  modelApiKey?: string;
  customModelName: string;
  modelType: string;
  mode: string;
  llmModelRag?: string;
  llmModelAudit?: string;
  embeddingModel?: string;
  embeddingProvider?: string;
}

type ModelOption = { value: string; label: string; provider?: string };
type ProviderOption = { provider: string; label?: string; status?: string };
type DifyPluginItem = Record<string, any>;
type DifyPluginTask = Record<string, any>;

interface DifyPluginListResponse {
  success?: boolean;
  message?: string;
  plugins?: DifyPluginItem[];
  tasks?: DifyPluginTask[];
  total?: number;
}

interface DifyPluginInstallResponse {
  success?: boolean;
  message?: string;
  pluginUniqueIdentifier?: string;
  install?: {
    success?: boolean;
    message?: string;
    response?: Record<string, any>;
  };
  response?: Record<string, any>;
}

interface DifyPluginInstallForm {
  marketplaceIdentifiers?: string;
  githubPluginUniqueIdentifier?: string;
  githubRepo?: string;
  githubVersion?: string;
  githubPackage?: string;
}

const DEFAULT_PROVIDER = 'openai_api_compatible';

const BUILTIN_PROVIDERS = [
  { value: 'openai_api_compatible', label: 'OpenAI-API-compatible（推荐，自定义 Endpoint）' },
  { value: 'openai', label: 'OpenAI' },
  { value: 'deepseek', label: 'DeepSeek' },
  { value: 'tongyi', label: '通义千问' },
  { value: 'zhipuai', label: '智谱 AI' },
  { value: 'moonshot', label: 'Moonshot' },
  { value: 'anthropic', label: 'Anthropic' },
];

function providerDisplayLabel(provider: string, fallback?: string): string {
  const p = provider.toLowerCase();
  if (p.includes('openai_api_compatible') || p.includes('openai-api-compatible')) {
    return `OpenAI-API-compatible（${provider}）`;
  }
  const builtin = BUILTIN_PROVIDERS.find((item) => p === item.value || p.endsWith(`/${item.value}`));
  if (builtin) {
    return `${builtin.label.split('（')[0]}（${provider}）`;
  }
  return fallback || provider;
}

function i18nText(value: any): string {
  if (!value) return '';
  if (typeof value === 'string') return value;
  return value.zh_Hans || value['zh-Hans'] || value.zh_CN || value.en_US || value.en || '';
}

function pluginLabel(item: DifyPluginItem): string {
  const declaration = item.declaration || item.manifest || {};
  return (
    i18nText(declaration.label || declaration.labels || item.label || item.labels) ||
    item.name ||
    item.plugin_id ||
    item.pluginUniqueIdentifier ||
    item.plugin_unique_identifier ||
    item.unique_identifier ||
    '-'
  );
}

function pluginIdentifier(item: DifyPluginItem): string {
  return item.plugin_unique_identifier || item.unique_identifier || item.identifier || item.plugin_id || '-';
}

function pluginVersion(item: DifyPluginItem): string {
  const declaration = item.declaration || item.manifest || {};
  return item.version || declaration.version || '-';
}

function taskId(task: DifyPluginTask): string {
  return task.id || task.task_id || task.taskId || `${task.status || 'task'}-${task.created_at || ''}`;
}

const AiModelSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<AiModelSettingsForm>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [revealingPassword, setRevealingPassword] = useState(false);
  const [modelsLoading, setModelsLoading] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [difyBaseUrl, setDifyBaseUrl] = useState('');
  const [apiKeyConfigured, setApiKeyConfigured] = useState(false);
  const [passwordConfigured, setPasswordConfigured] = useState(false);
  const [llmOptions, setLlmOptions] = useState<ModelOption[]>([]);
  const [embedOptions, setEmbedOptions] = useState<ModelOption[]>([]);
  const [providerOptions, setProviderOptions] = useState<ProviderOption[]>([]);
  const [lastSyncMessage, setLastSyncMessage] = useState<string | null>(null);
  const [pluginForm] = Form.useForm<DifyPluginInstallForm>();
  const [pluginsLoading, setPluginsLoading] = useState(false);
  const [installingPlugin, setInstallingPlugin] = useState(false);
  const [installedPlugins, setInstalledPlugins] = useState<DifyPluginItem[]>([]);
  const [pluginTasks, setPluginTasks] = useState<DifyPluginTask[]>([]);
  const [pluginTotal, setPluginTotal] = useState(0);
  const [lastPluginMessage, setLastPluginMessage] = useState<string | null>(null);
  const [localPluginFile, setLocalPluginFile] = useState<File | null>(null);
  const [localPluginFileList, setLocalPluginFileList] = useState<UploadFile[]>([]);

  const provider = Form.useWatch('provider', form) || DEFAULT_PROVIDER;
  const needsCompatibleFields = useMemo(() => {
    const p = (provider || '').toLowerCase();
    return (
      p.includes('openai_api_compatible') ||
      p.includes('openai-api-compatible') ||
      p.includes('localai') ||
      p.includes('ollama')
    );
  }, [provider]);

  const mergedProviderSelectOptions = useMemo(() => {
    const map = new Map<string, string>();
    // 优先展示 Dify 实际已安装的完整 Provider ID
    providerOptions.forEach((item) => {
      if (item.provider) {
        map.set(item.provider, providerDisplayLabel(item.provider, item.label));
      }
    });
    // 若尚未拉到已安装列表，保留短名兜底（保存时后端会自动解析）
    if (map.size === 0) {
      BUILTIN_PROVIDERS.forEach((item) => map.set(item.value, item.label));
    } else {
      BUILTIN_PROVIDERS.forEach((item) => {
        const hasInstalled = Array.from(map.keys()).some((key) => {
          const k = key.toLowerCase();
          return k === item.value || k.endsWith(`/${item.value}`) || k.includes(`/${item.value}/`);
        });
        if (!hasInstalled) {
          map.set(item.value, `${item.label}（未检测到已安装，保存时将尝试匹配）`);
        }
      });
    }
    return Array.from(map.entries()).map(([value, label]) => ({ value, label }));
  }, [providerOptions]);

  const loadPluginOverview = useCallback(async (quiet = false) => {
    setPluginsLoading(true);
    try {
      const [pluginResp, taskResp] = await Promise.all([
        get<DifyPluginListResponse>('/api/system/ai-model/plugins'),
        get<DifyPluginListResponse>('/api/system/ai-model/plugins/tasks').catch(() => ({ tasks: [] })),
      ]);
      if (pluginResp.success === false) {
        setInstalledPlugins([]);
        setPluginTasks([]);
        setPluginTotal(0);
        if (!quiet) {
          message.warning(pluginResp.message || '无法读取 Dify 插件列表');
        }
        return;
      }
      setInstalledPlugins(Array.isArray(pluginResp.plugins) ? pluginResp.plugins : []);
      setPluginTotal(Number(pluginResp.total || pluginResp.plugins?.length || 0));
      setPluginTasks(Array.isArray(taskResp.tasks) ? taskResp.tasks : []);
    } catch (err) {
      setInstalledPlugins([]);
      setPluginTasks([]);
      setPluginTotal(0);
      if (!quiet) {
        message.error(err instanceof Error ? err.message : '加载 Dify 插件失败');
      }
    } finally {
      setPluginsLoading(false);
    }
  }, []);

  const loadModels = useCallback(async () => {
    setModelsLoading(true);
    try {
      const [llm, emb, providers] = await Promise.all([
        get<ModelOption[]>('/api/system/ai-model/models?type=llm').catch(() => []),
        get<ModelOption[]>('/api/system/ai-model/models?type=embedding').catch(() => []),
        get<ProviderOption[]>('/api/system/ai-model/providers').catch(() => []),
      ]);
      setLlmOptions(Array.isArray(llm) ? llm : []);
      setEmbedOptions(Array.isArray(emb) ? emb : []);
      setProviderOptions(Array.isArray(providers) ? providers : []);
    } catch {
      setLlmOptions([]);
      setEmbedOptions([]);
    } finally {
      setModelsLoading(false);
    }
  }, []);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<AiModelSettings>('/api/system/ai-model/settings');
      setConfigured(data.configured);
      setDifyBaseUrl(data.difyBaseUrl || '');
      setApiKeyConfigured(data.modelApiKeyConfigured);
      setPasswordConfigured(data.consolePasswordConfigured);
      form.setFieldsValue({
        consoleEmail: data.consoleEmail || '',
        consolePassword: undefined,
        provider: data.provider || DEFAULT_PROVIDER,
        modelEndpoint: data.modelEndpoint || '',
        modelApiKey: undefined,
        customModelName: data.customModelName || '',
        modelType: data.modelType || 'llm',
        mode: data.mode || 'chat',
        llmModelRag: data.llmModelRag || undefined,
        llmModelAudit: data.llmModelAudit || undefined,
        embeddingModel: data.embeddingModel || undefined,
        embeddingProvider: data.embeddingProvider || undefined,
      });
      await loadModels();
      if (data.configured) {
        await loadPluginOverview(true);
      } else {
        setInstalledPlugins([]);
        setPluginTasks([]);
        setPluginTotal(0);
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 AI 模型设置失败');
    } finally {
      setLoading(false);
    }
  }, [form, loadModels, loadPluginOverview]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const payload = {
        consoleEmail: values.consoleEmail?.trim(),
        consolePassword: values.consolePassword?.trim() || undefined,
        provider: values.provider,
        modelEndpoint: values.modelEndpoint?.trim(),
        modelApiKey: values.modelApiKey?.trim() || undefined,
        customModelName: values.customModelName?.trim(),
        modelType: values.modelType,
        mode: values.mode,
        llmModelRag: values.llmModelRag || '',
        llmModelAudit: values.llmModelAudit || '',
        embeddingModel: values.embeddingModel || '',
        embeddingProvider: values.embeddingProvider || '',
        syncToDify: true,
      };
      const result = await put<{
        success?: boolean;
        settings?: AiModelSettings;
        providerSync?: { success?: boolean; message?: string };
        defaultModelSync?: { success?: boolean; message?: string };
        error?: string;
      }>('/api/system/ai-model/settings', payload);

      if (result.settings) {
        setConfigured(result.settings.configured);
        setApiKeyConfigured(result.settings.modelApiKeyConfigured);
        setPasswordConfigured(result.settings.consolePasswordConfigured);
      }
      form.setFieldsValue({ consolePassword: undefined, modelApiKey: undefined });

      const syncMsg = result.providerSync?.message;
      setLastSyncMessage(syncMsg || null);
      if (result.providerSync && result.providerSync.success === false) {
        message.warning(syncMsg || '本地已保存，但同步到 Dify 未成功');
      } else {
        message.success(syncMsg || 'AI 模型设置已保存并同步到 Dify');
      }
      await loadModels();
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleTestConnection = async () => {
    setTesting(true);
    try {
      const result = await post<{ success: boolean; message: string }>(
        '/api/system/ai-model/settings/test',
        {}
      );
      if (result.success) {
        message.success(result.message || '连接成功');
        await loadModels();
      } else {
        message.error(result.message || '连接失败');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '测试连接失败');
    } finally {
      setTesting(false);
    }
  };

  const handleRevealPassword = async () => {
    setRevealingPassword(true);
    try {
      const result = await get<{ configured?: boolean; password?: string }>(
        '/api/system/ai-model/settings/console-password'
      );
      if (!result.configured || !result.password) {
        message.info('尚未保存 Dify Console 密码');
        return;
      }
      Modal.info({
        title: 'Dify Console 密码',
        content: (
          <Input.Password
            value={result.password}
            readOnly
            visibilityToggle
            style={{ marginTop: 12 }}
          />
        ),
        okText: '关闭',
      });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '读取密码失败');
    } finally {
      setRevealingPassword(false);
    }
  };

  const handleSyncProvider = async () => {
    setSyncing(true);
    try {
      const result = await post<{ success?: boolean; message?: string; attempted?: boolean }>(
        '/api/system/ai-model/settings/sync-provider',
        {}
      );
      setLastSyncMessage(result.message || null);
      if (result.success) {
        message.success(result.message || '已同步到 Dify');
        await loadModels();
      } else {
        message.error(result.message || '同步失败');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '同步失败');
    } finally {
      setSyncing(false);
    }
  };

  const completePluginInstall = async (result: DifyPluginInstallResponse) => {
    const text = result.message || result.install?.message || '插件安装请求已提交';
    setLastPluginMessage(text);
    if (result.success) {
      message.success(text);
      await loadPluginOverview(true);
      await loadModels();
    } else {
      message.error(text);
    }
  };

  const handleInstallMarketplacePlugin = async () => {
    try {
      const values = await pluginForm.validateFields(['marketplaceIdentifiers']);
      const identifiers = (values.marketplaceIdentifiers || '')
        .split(/[\s,，]+/)
        .map((item) => item.trim())
        .filter(Boolean);
      if (identifiers.length === 0) {
        message.warning('请填写 Marketplace 插件唯一标识');
        return;
      }
      setInstallingPlugin(true);
      const result = await post<DifyPluginInstallResponse>('/api/system/ai-model/plugins/marketplace', {
        pluginUniqueIdentifiers: identifiers,
      });
      await completePluginInstall(result);
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : 'Marketplace 插件安装失败');
    } finally {
      setInstallingPlugin(false);
    }
  };

  const handleInstallGithubPlugin = async () => {
    try {
      const values = await pluginForm.validateFields([
        'githubPluginUniqueIdentifier',
        'githubRepo',
        'githubVersion',
        'githubPackage',
      ]);
      setInstallingPlugin(true);
      const result = await post<DifyPluginInstallResponse>('/api/system/ai-model/plugins/github', {
        pluginUniqueIdentifier: values.githubPluginUniqueIdentifier?.trim(),
        repo: values.githubRepo?.trim(),
        version: values.githubVersion?.trim(),
        package: values.githubPackage?.trim(),
      });
      await completePluginInstall(result);
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : 'GitHub 插件安装失败');
    } finally {
      setInstallingPlugin(false);
    }
  };

  const handleInstallLocalPlugin = async () => {
    if (!localPluginFile) {
      message.warning('请选择本地插件包');
      return;
    }
    setInstallingPlugin(true);
    try {
      const formData = new FormData();
      formData.append('pkg', localPluginFile);
      const result = await postForm<DifyPluginInstallResponse>('/api/system/ai-model/plugins/local', formData);
      await completePluginInstall(result);
      if (result.success) {
        setLocalPluginFile(null);
        setLocalPluginFileList([]);
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '本地插件安装失败');
    } finally {
      setInstallingPlugin(false);
    }
  };

  const pluginColumns = [
    {
      title: '插件',
      key: 'name',
      render: (_: unknown, record: DifyPluginItem) => (
        <Space direction="vertical" size={0}>
          <Text strong>{pluginLabel(record)}</Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {pluginIdentifier(record)}
          </Text>
        </Space>
      ),
    },
    {
      title: '版本',
      key: 'version',
      width: 120,
      render: (_: unknown, record: DifyPluginItem) => pluginVersion(record),
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 120,
      render: (source: string) => <Tag>{source || 'unknown'}</Tag>,
    },
  ];

  const taskColumns = [
    {
      title: '任务',
      key: 'task',
      render: (_: unknown, record: DifyPluginTask) => (
        <Space direction="vertical" size={0}>
          <Text>{taskId(record) || '-'}</Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {record.completed_plugins ?? 0}/{record.total_plugins ?? 0}
          </Text>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 120,
      render: (status: string) => {
        const color = status === 'success' ? 'success' : status === 'failed' ? 'error' : 'processing';
        return <Tag color={color}>{status || '-'}</Tag>;
      },
    },
  ];

  return (
    <Card
      loading={loading}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
      }}
      title={
        <Text strong>
          <ThunderboltOutlined style={{ marginRight: 8 }} />
          AI 模型配置
        </Text>
      }
    >
      <Paragraph type="secondary">
        配置模型服务的 API Key 与 Endpoint，保存后写入 Dify Provider，并拉取当前可用模型供审计/RAG 选用。
      </Paragraph>

      {!configured && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="Dify 连接尚未就绪"
          description="请填写 Console 账号密码后保存，再配置模型 Provider。服务地址由安装配置提供。"
        />
      )}

      {configured && (
        <Alert
          type="success"
          showIcon
          style={{ marginBottom: 16 }}
          message="Dify Console 已配置"
          description={
            apiKeyConfigured
              ? '模型 API Key 已保存。可测试连接、同步到 Dify，并刷新可用模型列表。'
              : '请填写模型 API Key 与 Endpoint，保存后将同步到 Dify。'
          }
        />
      )}

      {lastSyncMessage && (
        <Alert type="info" showIcon style={{ marginBottom: 16 }} message={lastSyncMessage} />
      )}

      <Form
        form={form}
        layout="vertical"
        disabled={loading}
        initialValues={{
          provider: DEFAULT_PROVIDER,
          modelType: 'llm',
          mode: 'chat',
        }}
      >
        <Collapse
          defaultActiveKey={['connection', 'provider']}
          style={{ marginBottom: 16 }}
          items={[
            {
              key: 'connection',
              label: 'Dify 连接',
              children: (
                <>
                  <Descriptions
                    size="small"
                    bordered
                    column={1}
                    style={{ marginBottom: 16 }}
                    items={[{
                      key: 'dify-address',
                      label: 'Dify 服务地址',
                      children: difyBaseUrl || '未读取到安装配置',
                    }]}
                  />
                  <Paragraph type="secondary" style={{ marginTop: -8 }}>
                    服务地址由安装配置提供，当前页面不允许修改。
                  </Paragraph>

                  <Form.Item
                    name="consoleEmail"
                    label="Dify Console 邮箱"
                    rules={[{ required: true, message: '请填写 Console 登录邮箱' }]}
                  >
                    <Input placeholder="admin@example.com" />
                  </Form.Item>

                  <Form.Item
                    name="consolePassword"
                    label={
                      <Space size={8}>
                        <span>{passwordConfigured ? 'Dify Console 密码（留空保持原值）' : 'Dify Console 密码'}</span>
                        {passwordConfigured && (
                          <Button
                            type="link"
                            size="small"
                            icon={<EyeOutlined />}
                            loading={revealingPassword}
                            onClick={() => void handleRevealPassword()}
                          >
                            查看
                          </Button>
                        )}
                      </Space>
                    }
                    rules={passwordConfigured ? [] : [{ required: true, message: '请填写 Console 密码' }]}
                  >
                    <Input.Password placeholder={passwordConfigured ? '留空则保持原值' : '请输入密码'} />
                  </Form.Item>
                </>
              ),
            },
            {
              key: 'provider',
              label: '模型 Provider',
              children: (
                <>
                  <Row gutter={16}>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="provider"
                        label="Provider"
                        rules={[{ required: true, message: '请选择 Provider' }]}
                        extra="请优先选择 Dify 已安装的完整 ID（如 langgenius/openai_api_compatible/...）。短名会在保存时自动匹配。"
                      >
                        <Select
                          showSearch
                          optionFilterProp="label"
                          options={mergedProviderSelectOptions}
                          placeholder="选择或输入 Provider"
                        />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item name="modelType" label="模型类型">
                        <Select
                          options={[
                            { value: 'llm', label: 'LLM（对话/生成）' },
                            { value: 'text-embedding', label: 'Embedding（向量）' },
                          ]}
                        />
                      </Form.Item>
                    </Col>
                  </Row>

                  <Row gutter={16}>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="modelEndpoint"
                        label="模型 API Endpoint"
                        rules={
                          needsCompatibleFields
                            ? [{ required: true, message: '请填写模型 API Endpoint' }]
                            : []
                        }
                        extra="例如 https://api.openai.com/v1 或内网网关地址"
                      >
                        <Input placeholder="https://api.example.com/v1" prefix={<ApiOutlined />} />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="modelApiKey"
                        label={apiKeyConfigured ? '模型 API Key（留空保持原值）' : '模型 API Key'}
                        rules={apiKeyConfigured ? [] : [{ required: true, message: '请填写模型 API Key' }]}
                      >
                        <Input.Password placeholder={apiKeyConfigured ? '留空则保持原值' : 'sk-...'} />
                      </Form.Item>
                    </Col>
                  </Row>

                  {needsCompatibleFields && (
                    <Row gutter={16}>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="customModelName"
                          label="自定义模型名称"
                          rules={[{ required: true, message: '请填写模型名称' }]}
                          extra="将注册到 Dify 的模型 ID，需与上游实际模型名一致"
                        >
                          <Input placeholder="例如 gpt-4o / qwen-plus / deepseek-chat" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item name="mode" label="对话模式">
                          <Select
                            options={[
                              { value: 'chat', label: 'chat' },
                              { value: 'completion', label: 'completion' },
                            ]}
                          />
                        </Form.Item>
                      </Col>
                    </Row>
                  )}
                </>
              ),
            },
            {
              key: 'models',
              label: (
                <Space size={8}>
                  <span>默认选用模型</span>
                  <Tag>{llmOptions.length + embedOptions.length}</Tag>
                </Space>
              ),
              children: (
                <>
                  {(llmOptions.length === 0 && embedOptions.length === 0) && !modelsLoading && (
                    <Alert
                      type="info"
                      showIcon
                      style={{ marginBottom: 16 }}
                      message="暂无可用模型"
                      description="请先保存并同步 Provider 到 Dify，再点击「刷新模型列表」。"
                    />
                  )}

                  <Row gutter={16}>
                    <Col xs={24} md={12}>
                      <Form.Item name="llmModelAudit" label="代码审计模型">
                        <Select
                          allowClear
                          showSearch
                          loading={modelsLoading}
                          placeholder="从 Dify 可用模型中选择"
                          optionFilterProp="label"
                          options={llmOptions.map((m) => ({
                            value: m.value,
                            label: m.label || m.value,
                          }))}
                        />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item name="llmModelRag" label="RAG 生成模型">
                        <Select
                          allowClear
                          showSearch
                          loading={modelsLoading}
                          placeholder="从 Dify 可用模型中选择"
                          optionFilterProp="label"
                          options={llmOptions.map((m) => ({
                            value: m.value,
                            label: m.label || m.value,
                          }))}
                        />
                      </Form.Item>
                    </Col>
                  </Row>

                  <Row gutter={16}>
                    <Col xs={24} md={12}>
                      <Form.Item name="embeddingModel" label="嵌入模型">
                        <Select
                          allowClear
                          showSearch
                          loading={modelsLoading}
                          placeholder="从 Dify 可用嵌入模型中选择"
                          optionFilterProp="label"
                          options={embedOptions.map((m) => ({
                            value: m.value,
                            label: m.label || m.value,
                          }))}
                          onChange={(value) => {
                            const matched = embedOptions.find((m) => m.value === value);
                            form.setFieldsValue({ embeddingProvider: matched?.provider || '' });
                          }}
                        />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item name="embeddingProvider" label="嵌入模型 Provider" hidden>
                        <Input />
                      </Form.Item>
                    </Col>
                  </Row>
                </>
              ),
            },
          ]}
        />

        <Space wrap>
          <Button
            type="primary"
            icon={<SaveOutlined />}
            loading={saving}
            onClick={() => void handleSave()}
          >
            保存并同步到 Dify
          </Button>
          <Button loading={testing} onClick={() => void handleTestConnection()}>
            测试连接
          </Button>
          <Button
            icon={<CloudSyncOutlined />}
            loading={syncing}
            onClick={() => void handleSyncProvider()}
          >
            仅同步 Provider
          </Button>
          <Button
            icon={<ReloadOutlined />}
            loading={modelsLoading}
            onClick={() => void loadModels()}
          >
            刷新模型列表
          </Button>
          <Button onClick={() => void loadSettings()} disabled={loading || saving}>
            重新加载
          </Button>
        </Space>
      </Form>

      <Collapse
        style={{ marginTop: 16 }}
        items={[{
          key: 'plugins',
          label: (
            <Space size={8}>
              <span>Dify 插件安装</span>
              <Tag>{pluginTotal}</Tag>
            </Space>
          ),
          children: (
            <>
              {lastPluginMessage && (
                <Alert type="info" showIcon style={{ marginBottom: 16 }} message={lastPluginMessage} />
              )}

              <Form form={pluginForm} layout="vertical" disabled={loading || !configured}>
                <Tabs
                  items={[
                    {
                      key: 'marketplace',
                      label: (
                        <span>
                          <AppstoreAddOutlined style={{ marginRight: 6 }} />
                          Marketplace
                        </span>
                      ),
                      children: (
                        <Row gutter={16} align="bottom">
                          <Col xs={24} md={18}>
                            <Form.Item
                              name="marketplaceIdentifiers"
                              label="插件唯一标识"
                              rules={[{ required: true, message: '请填写插件唯一标识' }]}
                            >
                              <Input.TextArea
                                autoSize={{ minRows: 2, maxRows: 4 }}
                                placeholder="langgenius/openai_api_compatible:0.0.16@..."
                              />
                            </Form.Item>
                          </Col>
                          <Col xs={24} md={6}>
                            <Form.Item label=" ">
                              <Button
                                type="primary"
                                icon={<AppstoreAddOutlined />}
                                block
                                loading={installingPlugin}
                                disabled={!configured}
                                onClick={() => void handleInstallMarketplacePlugin()}
                              >
                                安装插件
                              </Button>
                            </Form.Item>
                          </Col>
                        </Row>
                      ),
                    },
                    {
                      key: 'github',
                      label: (
                        <span>
                          <GithubOutlined style={{ marginRight: 6 }} />
                          GitHub
                        </span>
                      ),
                      children: (
                        <>
                          <Row gutter={16}>
                            <Col xs={24} md={12}>
                              <Form.Item
                                name="githubRepo"
                                label="仓库"
                                rules={[{ required: true, message: '请填写 GitHub 仓库' }]}
                              >
                                <Input placeholder="owner/repo" />
                              </Form.Item>
                            </Col>
                            <Col xs={24} md={12}>
                              <Form.Item
                                name="githubVersion"
                                label="Release 版本"
                                rules={[{ required: true, message: '请填写 Release 版本' }]}
                              >
                                <Input placeholder="v0.0.1" />
                              </Form.Item>
                            </Col>
                          </Row>
                          <Row gutter={16} align="bottom">
                            <Col xs={24} md={9}>
                              <Form.Item
                                name="githubPackage"
                                label="包文件名"
                                rules={[{ required: true, message: '请填写包文件名' }]}
                              >
                                <Input placeholder="plugin.difypkg" />
                              </Form.Item>
                            </Col>
                            <Col xs={24} md={9}>
                              <Form.Item
                                name="githubPluginUniqueIdentifier"
                                label="插件唯一标识"
                                rules={[{ required: true, message: '请填写插件唯一标识' }]}
                              >
                                <Input placeholder="langgenius/plugin:0.0.1@..." />
                              </Form.Item>
                            </Col>
                            <Col xs={24} md={6}>
                              <Form.Item label=" ">
                                <Button
                                  type="primary"
                                  icon={<GithubOutlined />}
                                  block
                                  loading={installingPlugin}
                                  disabled={!configured}
                                  onClick={() => void handleInstallGithubPlugin()}
                                >
                                  安装插件
                                </Button>
                              </Form.Item>
                            </Col>
                          </Row>
                        </>
                      ),
                    },
                    {
                      key: 'local',
                      label: (
                        <span>
                          <UploadOutlined style={{ marginRight: 6 }} />
                          本地插件
                        </span>
                      ),
                      children: (
                        <Row gutter={16} align="bottom">
                          <Col xs={24} md={18}>
                            <Form.Item label="插件包">
                              <Upload
                                accept=".difypkg,.pkg,.zip"
                                maxCount={1}
                                fileList={localPluginFileList}
                                beforeUpload={(file) => {
                                  setLocalPluginFile(file as File);
                                  setLocalPluginFileList([{
                                    uid: (file as any).uid,
                                    name: file.name,
                                    size: file.size,
                                    status: 'done',
                                  }]);
                                  return false;
                                }}
                                onRemove={() => {
                                  setLocalPluginFile(null);
                                  setLocalPluginFileList([]);
                                  return true;
                                }}
                              >
                                <Button icon={<UploadOutlined />} disabled={!configured || installingPlugin}>
                                  选择插件包
                                </Button>
                              </Upload>
                            </Form.Item>
                          </Col>
                          <Col xs={24} md={6}>
                            <Form.Item label=" ">
                              <Button
                                type="primary"
                                icon={<UploadOutlined />}
                                block
                                loading={installingPlugin}
                                disabled={!configured || !localPluginFile}
                                onClick={() => void handleInstallLocalPlugin()}
                              >
                                上传并安装
                              </Button>
                            </Form.Item>
                          </Col>
                        </Row>
                      ),
                    },
                  ]}
                />
              </Form>

              <Row gutter={16} style={{ marginTop: 8 }}>
                <Col xs={24} lg={14}>
                  <Space style={{ marginBottom: 8 }} wrap>
                    <Text strong>已安装插件</Text>
                    <Tag>{pluginTotal}</Tag>
                    <Button
                      size="small"
                      icon={<ReloadOutlined />}
                      loading={pluginsLoading}
                      disabled={!configured}
                      onClick={() => void loadPluginOverview()}
                    >
                      刷新
                    </Button>
                  </Space>
                  <Table
                    size="small"
                    rowKey={(record, index) => `${pluginIdentifier(record)}-${index || 0}`}
                    loading={pluginsLoading}
                    dataSource={installedPlugins}
                    columns={pluginColumns}
                    pagination={installedPlugins.length > 5 ? { pageSize: 5 } : false}
                  />
                </Col>
                <Col xs={24} lg={10}>
                  <Space style={{ marginBottom: 8 }} wrap>
                    <Text strong>安装任务</Text>
                    <Tag>{pluginTasks.length}</Tag>
                  </Space>
                  <Table
                    size="small"
                    rowKey={(record, index) => `${taskId(record)}-${index || 0}`}
                    loading={pluginsLoading}
                    dataSource={pluginTasks}
                    columns={taskColumns}
                    pagination={pluginTasks.length > 5 ? { pageSize: 5 } : false}
                  />
                </Col>
              </Row>
            </>
          ),
        }]}
      />
    </Card>
  );
};

export default AiModelSettingsPanel;
