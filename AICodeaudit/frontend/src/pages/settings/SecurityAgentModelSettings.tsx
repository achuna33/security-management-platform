import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Checkbox,
  Col,
  Descriptions,
  Divider,
  Form,
  Input,
  InputNumber,
  Row,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  CloudSyncOutlined,
  ReloadOutlined,
  SaveOutlined,
  SafetyCertificateOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text, Paragraph } = Typography;

interface ReviewerConfigStatus {
  state: 'READY' | 'DISABLED' | 'INVALID' | 'UNAVAILABLE' | string;
  provider?: string;
  endpoint?: string;
  apiKeyConfigured?: boolean;
  modelName?: string;
  modelEnabled?: boolean;
  temperature?: number;
  failOpen?: boolean;
  maxCandidates?: number;
  minConfidence?: number;
  includeEvidence?: boolean;
  message?: string;
  updatedAt?: string;
}

interface SecurityAgentModelSettings {
  provider: string;
  endpoint: string;
  apiKeyConfigured: boolean;
  apiKeyMasked: string;
  modelName: string;
  modelEnabled: boolean;
  temperature: number;
  failOpen: boolean;
  maxCandidates: number;
  minConfidence: number;
  includeEvidence: boolean;
  updatedAt?: string;
  sidecarStatus?: ReviewerConfigStatus;
}

interface SecurityAgentModelSettingsForm {
  provider: string;
  endpoint: string;
  apiKey?: string;
  clearApiKey?: boolean;
  modelName: string;
  modelEnabled: boolean;
  temperature: number;
  failOpen: boolean;
  maxCandidates: number;
  minConfidence: number;
  includeEvidence: boolean;
}

interface ModelOption {
  value: string;
  label: string;
}

const DEFAULTS: SecurityAgentModelSettingsForm = {
  provider: 'DASHSCOPE',
  endpoint: '',
  modelName: 'qwen-plus',
  modelEnabled: false,
  temperature: 0.1,
  failOpen: true,
  maxCandidates: 30,
  minConfidence: 0.75,
  includeEvidence: true,
};

const STATUS_COLORS: Record<string, string> = {
  READY: 'green',
  DISABLED: 'default',
  INVALID: 'orange',
  UNAVAILABLE: 'red',
};

const SecurityAgentModelSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<SecurityAgentModelSettingsForm>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [apiKeyConfigured, setApiKeyConfigured] = useState(false);
  const [status, setStatus] = useState<ReviewerConfigStatus | undefined>();
  const [models, setModels] = useState<ModelOption[]>([]);

  const modelEnabled = Form.useWatch('modelEnabled', form);
  const clearApiKey = Form.useWatch('clearApiKey', form);

  const applySettings = useCallback((data: SecurityAgentModelSettings) => {
    setApiKeyConfigured(Boolean(data.apiKeyConfigured));
    setStatus(data.sidecarStatus);
    form.setFieldsValue({
      provider: data.provider || DEFAULTS.provider,
      endpoint: data.endpoint || '',
      apiKey: '',
      clearApiKey: false,
      modelName: data.modelName || DEFAULTS.modelName,
      modelEnabled: Boolean(data.modelEnabled),
      temperature: data.temperature ?? DEFAULTS.temperature,
      failOpen: data.failOpen ?? DEFAULTS.failOpen,
      maxCandidates: data.maxCandidates ?? DEFAULTS.maxCandidates,
      minConfidence: data.minConfidence ?? DEFAULTS.minConfidence,
      includeEvidence: data.includeEvidence ?? DEFAULTS.includeEvidence,
    });
  }, [form]);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const [settings, modelOptions] = await Promise.all([
        get<SecurityAgentModelSettings>('/api/system/security-agent-model/settings'),
        get<ModelOption[]>('/api/system/security-agent-model/models').catch(() => []),
      ]);
      applySettings(settings);
      setModels(Array.isArray(modelOptions) ? modelOptions : []);
    } catch (error) {
      message.error(error instanceof Error ? error.message : '加载 Security Agent 模型设置失败');
    } finally {
      setLoading(false);
    }
  }, [applySettings]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const payloadFrom = (values: SecurityAgentModelSettingsForm) => ({
    provider: values.provider,
    endpoint: values.endpoint?.trim() || '',
    apiKey: values.clearApiKey ? undefined : values.apiKey?.trim() || undefined,
    clearApiKey: Boolean(values.clearApiKey),
    modelName: values.modelName?.trim(),
    modelEnabled: values.modelEnabled,
    temperature: values.temperature,
    failOpen: values.failOpen,
    maxCandidates: values.maxCandidates,
    minConfidence: values.minConfidence,
    includeEvidence: values.includeEvidence,
  });

  const validateAndGetPayload = async () => {
    const values = await form.validateFields();
    return payloadFrom(values);
  };

  const handleSave = async () => {
    try {
      const payload = await validateAndGetPayload();
      setSaving(true);
      const result = await put<SecurityAgentModelSettings>(
        '/api/system/security-agent-model/settings',
        payload,
      );
      applySettings(result);
      if (result.sidecarStatus?.state === 'UNAVAILABLE') {
        message.warning('配置已安全保存，但 Sidecar 当前不可用，后台会自动重试同步');
      } else {
        message.success('Security Agent 模型设置已保存并同步');
      }
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      message.error(error instanceof Error ? error.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    try {
      const payload = await validateAndGetPayload();
      setTesting(true);
      const result = await post<{ success: boolean; message?: string }>(
        '/api/system/security-agent-model/settings/test',
        payload,
      );
      if (result.success) {
        message.success(result.message || '模型连接成功');
      } else {
        message.error(result.message || '模型连接失败');
      }
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      message.error(error instanceof Error ? error.message : '模型连接测试失败');
    } finally {
      setTesting(false);
    }
  };

  const handleSync = async () => {
    setSyncing(true);
    try {
      const result = await post<ReviewerConfigStatus>(
        '/api/system/security-agent-model/settings/sync',
        {},
      );
      setStatus(result);
      if (result.state === 'UNAVAILABLE') {
        message.error(result.message || 'Sidecar 同步失败');
      } else {
        message.success(result.message || 'Sidecar 配置已同步');
      }
    } catch (error) {
      message.error(error instanceof Error ? error.message : 'Sidecar 同步失败');
    } finally {
      setSyncing(false);
    }
  };

  const statusState = status?.state || 'UNAVAILABLE';

  return (
    <Card
      loading={loading}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
      }}
      title={
        <Text strong>
          <SafetyCertificateOutlined style={{ marginRight: 8 }} />
          Security Agent 模型
        </Text>
      }
    >
      <Paragraph type="secondary">
        此配置由主平台加密保存，并直接同步到独立的 Spring AI Alibaba Sidecar，不经过 Dify。
      </Paragraph>

      <Alert
        type={statusState === 'READY' ? 'success' : statusState === 'UNAVAILABLE' ? 'error' : 'warning'}
        showIcon
        style={{ marginBottom: 16 }}
        message={
          <Space>
            <span>Sidecar 状态</span>
            <Tag color={STATUS_COLORS[statusState] || 'blue'}>{statusState}</Tag>
          </Space>
        }
        description={status?.message || '尚未获取到 Sidecar 运行时配置状态'}
      />

      <Descriptions
        bordered
        size="small"
        column={{ xs: 1, sm: 2, lg: 4 }}
        style={{ marginBottom: 20 }}
        items={[
          {
            key: 'provider',
            label: 'Provider',
            children: status?.provider || form.getFieldValue('provider') || '-',
          },
          {
            key: 'model',
            label: '运行模型',
            children: status?.modelName || form.getFieldValue('modelName') || '-',
          },
          {
            key: 'key',
            label: 'API Key',
            children: apiKeyConfigured ? <Tag color="green">已加密配置</Tag> : <Tag>未配置</Tag>,
          },
          {
            key: 'updated',
            label: 'Sidecar 更新时间',
            children: status?.updatedAt ? new Date(status.updatedAt).toLocaleString() : '-',
          },
        ]}
      />

      <Form form={form} layout="vertical" initialValues={DEFAULTS} disabled={loading}>
        <Divider orientation="left" plain>
          模型连接
        </Divider>

        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item
              name="provider"
              label="Provider"
              rules={[{ required: true, message: '请选择 Provider' }]}
            >
              <Select options={[{ value: 'DASHSCOPE', label: 'Alibaba Cloud DashScope' }]} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="modelName"
              label="模型名称"
              rules={[{ required: true, message: '请输入模型名称' }]}
              extra="可从建议列表选择，也可直接输入部署中可用的模型 ID。"
            >
              <AutoComplete
                options={models}
                placeholder="qwen-plus"
                filterOption={(input, option) =>
                  String(option?.value || '').toLowerCase().includes(input.toLowerCase())
                }
              />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="endpoint"
              label="模型 Endpoint（可选）"
              extra="留空使用 Spring AI Alibaba / DashScope 默认地址。"
            >
              <Input prefix={<ApiOutlined />} placeholder="自定义代理或私有网关地址" />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={16}>
          <Col xs={24} md={12}>
            <Form.Item
              name="apiKey"
              label={apiKeyConfigured ? 'DashScope API Key（留空保持原值）' : 'DashScope API Key'}
              rules={[
                {
                  validator: async (_, value: string | undefined) => {
                    if (modelEnabled && clearApiKey) {
                      throw new Error('启用模型复核时不能清除 API Key');
                    }
                    if (
                      modelEnabled &&
                      !clearApiKey &&
                      !apiKeyConfigured &&
                      !value?.trim()
                    ) {
                      throw new Error('启用模型前必须填写 DashScope API Key');
                    }
                  },
                },
              ]}
            >
              <Input.Password
                disabled={Boolean(clearApiKey)}
                placeholder={apiKeyConfigured ? '已配置，留空则不修改' : '请输入 API Key'}
              />
            </Form.Item>
          </Col>
          <Col xs={24} md={12}>
            <Form.Item
              name="clearApiKey"
              valuePropName="checked"
              label="密钥操作"
            >
              <Checkbox disabled={!apiKeyConfigured}>清除已保存的 API Key</Checkbox>
            </Form.Item>
          </Col>
        </Row>

        <Divider orientation="left" plain>
          复核策略
        </Divider>

        <Row gutter={16}>
          <Col xs={24} sm={12} lg={6}>
            <Form.Item name="modelEnabled" label="启用模型复核" valuePropName="checked">
              <Switch checkedChildren="启用" unCheckedChildren="关闭" />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Form.Item name="failOpen" label="失败时保留静态结果" valuePropName="checked">
              <Switch checkedChildren="保留" unCheckedChildren="阻断" />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Form.Item name="includeEvidence" label="向模型提供脱敏证据" valuePropName="checked">
              <Switch checkedChildren="提供" unCheckedChildren="关闭" />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={16}>
          <Col xs={24} sm={8}>
            <Form.Item
              name="temperature"
              label="Temperature"
              rules={[{ required: true, message: '请输入 Temperature' }]}
            >
              <InputNumber min={0} max={2} step={0.05} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
          <Col xs={24} sm={8}>
            <Form.Item
              name="maxCandidates"
              label="单次最大候选数"
              rules={[{ required: true, message: '请输入候选数' }]}
            >
              <InputNumber min={1} max={200} step={1} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
          <Col xs={24} sm={8}>
            <Form.Item
              name="minConfidence"
              label="模型复核最低置信度"
              rules={[{ required: true, message: '请输入置信度阈值' }]}
            >
              <InputNumber min={0} max={1} step={0.05} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
        </Row>

        <Space wrap>
          <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={handleSave}>
            保存并同步
          </Button>
          <Button icon={<ThunderboltOutlined />} loading={testing} onClick={handleTest}>
            测试连接
          </Button>
          <Button icon={<CloudSyncOutlined />} loading={syncing} onClick={handleSync}>
            同步 Sidecar
          </Button>
          <Button icon={<ReloadOutlined />} onClick={() => void loadSettings()}>
            刷新状态
          </Button>
        </Space>
      </Form>
    </Card>
  );
};

export default SecurityAgentModelSettingsPanel;
