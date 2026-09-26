import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Collapse,
  Descriptions,
  Divider,
  Form,
  InputNumber,
  Row,
  Space,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  CloudSyncOutlined,
  ReloadOutlined,
  SaveOutlined,
  SafetyCertificateOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import {
  toastSettingsError,
  toastSettingsSuccess,
  toastSettingsWarning,
} from '../../utils/settingsUsage';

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
  const [modelName, setModelName] = useState('');
  const [status, setStatus] = useState<ReviewerConfigStatus | undefined>();

  const navigate = useNavigate();

  const applySettings = useCallback((data: SecurityAgentModelSettings) => {
    setApiKeyConfigured(Boolean(data.apiKeyConfigured));
    setModelName(data.modelName || '');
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
      const settings = await get<SecurityAgentModelSettings>(
        '/api/system/security-agent-model/settings',
      );
      applySettings(settings);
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
        toastSettingsWarning(
          'security-agent-model',
          'save',
          '配置已安全保存，但 Sidecar 当前不可用，后台会自动重试同步',
        );
      } else {
        toastSettingsSuccess('security-agent-model', 'save', 'Security Agent 模型设置已保存并同步');
      }
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      toastSettingsError('security-agent-model', 'save', error instanceof Error ? error.message : '保存失败');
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
        toastSettingsSuccess('security-agent-model', 'test', result.message || '模型连接成功');
      } else {
        toastSettingsError('security-agent-model', 'test', result.message || '模型连接失败');
      }
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      toastSettingsError('security-agent-model', 'test', error instanceof Error ? error.message : '模型连接测试失败');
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
        toastSettingsError('security-agent-model', 'sync', result.message || 'Sidecar 同步失败');
      } else {
        toastSettingsSuccess('security-agent-model', 'sync', result.message || 'Sidecar 配置已同步');
      }
    } catch (error) {
      toastSettingsError('security-agent-model', 'sync', error instanceof Error ? error.message : 'Sidecar 同步失败');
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
        此配置由主平台加密保存，并直接同步到独立的 Spring AI Alibaba Sidecar。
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
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="模型连接配置已收敛到「模型与密钥」"
          description={
            <Space wrap>
              <span>
                当前生效：{apiKeyConfigured ? '密钥已配置' : '密钥未配置'}
                {modelName ? ` · ${modelName}` : ''}。变更供应商条目、Endpoint 或 API Key
                请到 设置→模型与密钥 → 用途分配（Security Agent 评审模型）。
              </span>
              <Button type="link" size="small" onClick={() => navigate('/settings?tab=ai-providers')}>
                前往模型与密钥
              </Button>
            </Space>
          }
        />

        <Divider orientation="left" plain>
          复核策略
        </Divider>

        <Row gutter={16}>
          <Col xs={24} sm={12} lg={6}>
            <Form.Item
              name="modelEnabled"
              label="启用模型复核"
              valuePropName="checked"
              tooltip="开启后，静态分析命中的缺陷会再交给模型复核一遍，用于压低误报"
            >
              <Switch checkedChildren="启用" unCheckedChildren="关闭" />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Form.Item
              name="failOpen"
              label="失败时保留静态结果"
              valuePropName="checked"
              tooltip="模型复核失败时的兜底：保留＝沿用静态分析结果继续出报告；阻断＝该缺陷标记复核失败"
            >
              <Switch checkedChildren="保留" unCheckedChildren="阻断" />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Form.Item
              name="includeEvidence"
              label="向模型提供脱敏证据"
              valuePropName="checked"
              tooltip="向模型提供脱敏后的代码片段等证据，帮助模型判断，通常能提升复核准确性"
            >
              <Switch checkedChildren="提供" unCheckedChildren="关闭" />
            </Form.Item>
          </Col>
        </Row>

        <Collapse
          ghost
          size="small"
          items={[
            {
              key: 'advanced',
              label: '高级参数（Temperature / 候选数 / 置信度阈值）',
              forceRender: true,
              children: (
                <Row gutter={16}>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      name="temperature"
                      label="Temperature"
                      tooltip="采样随机性：越低越确定。复核场景建议 0.1~0.3"
                      rules={[{ required: true, message: '请输入 Temperature' }]}
                    >
                      <InputNumber min={0} max={2} step={0.05} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      name="maxCandidates"
                      label="单次最大候选数"
                      tooltip="单次复核任务最多送入模型的候选缺陷数量，防止长任务超时"
                      rules={[{ required: true, message: '请输入候选数' }]}
                    >
                      <InputNumber min={1} max={200} step={1} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      name="minConfidence"
                      label="模型复核最低置信度"
                      tooltip="模型给出的置信度低于该阈值时，不采纳模型复核结论"
                      rules={[{ required: true, message: '请输入置信度阈值' }]}
                    >
                      <InputNumber min={0} max={1} step={0.05} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
              ),
            },
          ]}
        />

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
