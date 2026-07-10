import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Divider,
  Form,
  Input,
  Row,
  Select,
  Space,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  CloudSyncOutlined,
  ReloadOutlined,
  SaveOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { get, post, put } from '../../utils/api';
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
  difyBaseUrl: string;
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

const AiModelSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<AiModelSettingsForm>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [modelsLoading, setModelsLoading] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [apiKeyConfigured, setApiKeyConfigured] = useState(false);
  const [passwordConfigured, setPasswordConfigured] = useState(false);
  const [llmOptions, setLlmOptions] = useState<ModelOption[]>([]);
  const [embedOptions, setEmbedOptions] = useState<ModelOption[]>([]);
  const [providerOptions, setProviderOptions] = useState<ProviderOption[]>([]);
  const [lastSyncMessage, setLastSyncMessage] = useState<string | null>(null);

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
      setApiKeyConfigured(data.modelApiKeyConfigured);
      setPasswordConfigured(data.consolePasswordConfigured);
      form.setFieldsValue({
        difyBaseUrl: data.difyBaseUrl || '',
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
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 AI 模型设置失败');
    } finally {
      setLoading(false);
    }
  }, [form, loadModels]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const payload = {
        difyBaseUrl: values.difyBaseUrl?.trim(),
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
          description="请填写 Dify 服务地址与 Console 账号密码后保存，再配置模型 Provider。"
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
        <Divider orientation="left" plain>
          Dify 连接
        </Divider>

        <Row gutter={16}>
          <Col xs={24} md={12}>
            <Form.Item
              name="difyBaseUrl"
              label="Dify 服务地址"
              rules={[{ required: true, message: '请填写 Dify 服务地址' }]}
              extra="根地址即可，如 http://localhost 或 http://dify-nginx；也可填完整 /v1/chat-messages URL"
            >
              <Input placeholder="http://localhost" prefix={<ApiOutlined />} />
            </Form.Item>
          </Col>
          <Col xs={24} md={12}>
            <Form.Item
              name="consoleEmail"
              label="Dify Console 邮箱"
              rules={[{ required: true, message: '请填写 Console 登录邮箱' }]}
            >
              <Input placeholder="admin@example.com" />
            </Form.Item>
          </Col>
        </Row>

        <Form.Item
          name="consolePassword"
          label={passwordConfigured ? 'Dify Console 密码（留空保持原值）' : 'Dify Console 密码'}
          rules={passwordConfigured ? [] : [{ required: true, message: '请填写 Console 密码' }]}
        >
          <Input.Password placeholder={passwordConfigured ? '留空则保持原值' : '请输入密码'} />
        </Form.Item>

        <Divider orientation="left" plain>
          模型 Provider
        </Divider>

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

        <Divider orientation="left" plain>
          默认选用模型
        </Divider>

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
    </Card>
  );
};

export default AiModelSettingsPanel;
