import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Collapse,
  Form,
  Input,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import { ApiOutlined, ReloadOutlined, SaveOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text, Paragraph } = Typography;

interface AiModelSettings {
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
  const [modelsLoading, setModelsLoading] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [apiKeyConfigured, setApiKeyConfigured] = useState(false);
  const [llmOptions, setLlmOptions] = useState<ModelOption[]>([]);
  const [embedOptions, setEmbedOptions] = useState<ModelOption[]>([]);
  const [providerOptions, setProviderOptions] = useState<ProviderOption[]>([]);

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
    providerOptions.forEach((item) => {
      if (item.provider) {
        map.set(item.provider, providerDisplayLabel(item.provider, item.label));
      }
    });
    if (map.size === 0) {
      BUILTIN_PROVIDERS.forEach((item) => map.set(item.value, item.label));
    } else {
      BUILTIN_PROVIDERS.forEach((item) => {
        const hasInstalled = Array.from(map.keys()).some((key) => {
          const k = key.toLowerCase();
          return k === item.value || k.endsWith(`/${item.value}`) || k.includes(`/${item.value}/`);
        });
        if (!hasInstalled) {
          map.set(item.value, `${item.label}（未检测到已保存，保存时将尝试匹配）`);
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
      form.setFieldsValue({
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
        provider: values.provider,
        modelEndpoint: values.modelEndpoint?.trim(),
        modelApiKey: values.modelApiKey?.trim() || undefined,
        customModelName: values.customModelName?.trim(),
        modelType: values.modelType,
        mode: values.mode,
        llmModelRag: values.llmModelRag || '',
        llmModelAudit: values.llmModelAudit || values.customModelName?.trim() || '',
        embeddingModel: values.embeddingModel || '',
        embeddingProvider: values.embeddingProvider || '',
        syncToDify: false, // 兼容字段（后端忽略），历史 Dify 同步开关
      };
      const result = await put<{
        success?: boolean;
        settings?: AiModelSettings;
        error?: string;
      }>('/api/system/ai-model/settings', payload);

      if (result.settings) {
        setConfigured(result.settings.configured);
        setApiKeyConfigured(result.settings.modelApiKeyConfigured);
      }
      form.setFieldsValue({ modelApiKey: undefined });
      message.success('模型凭据已保存，自建 Agent 将直连上游');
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
        配置模型供应商的 Endpoint 与 API Key。保存后写入本地共享凭据，自建 Agent 直连上游。
      </Paragraph>

      {!configured && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="自建 Agent 尚未就绪"
          description="请填写 Provider、模型 API Endpoint、API Key，以及代码审计模型名后保存。"
        />
      )}

      {configured && (
        <Alert
          type="success"
          showIcon
          style={{ marginBottom: 16 }}
          message="本地模型凭据已配置"
          description="可测试直连。审计抽屉会使用此处的默认审计模型（可被当次选择覆盖）。"
        />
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
          defaultActiveKey={['provider', 'models']}
          style={{ marginBottom: 16 }}
          items={[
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
                        extra="openai_api_compatible 适用于多数网关；通义/智谱/Anthropic 请选对应项以便解析协议。"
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
                          extra="上游实际模型名，将作为默认审计模型（可被审计抽屉覆盖）"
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
                  {llmOptions.length === 0 && embedOptions.length === 0 && !modelsLoading && (
                    <Alert
                      type="info"
                      showIcon
                      style={{ marginBottom: 16 }}
                      message="尚未填写模型名"
                      description="可在下方直接输入代码审计模型名，或先保存自定义模型名称。"
                    />
                  )}

                  <Row gutter={16}>
                    <Col xs={24} md={12}>
                      <Form.Item name="llmModelAudit" label="代码审计模型" extra="与上游模型 ID 一致，例如 gpt-4o-mini / glm-4.7">
                        <Input placeholder="例如 gpt-4o-mini" />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item name="llmModelRag" label="RAG 生成模型">
                        <Select
                          allowClear
                          showSearch
                          loading={modelsLoading}
                          placeholder="可选，本期 RAG 暂停"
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
                          placeholder="可选，本期 RAG 暂停"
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
            保存
          </Button>
          <Button loading={testing} onClick={() => void handleTestConnection()}>
            测试直连
          </Button>
          <Button
            icon={<ReloadOutlined />}
            loading={modelsLoading}
            onClick={() => void loadModels()}
          >
            刷新已保存模型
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
