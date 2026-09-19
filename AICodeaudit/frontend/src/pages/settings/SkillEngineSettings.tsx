import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Form,
  InputNumber,
  Radio,
  Row,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import { CloudUploadOutlined, ReloadOutlined, SafetyOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get, post, put } from '../../utils/api';

const { Text, Paragraph } = Typography;

interface EngineConfigView {
  skillMode: 'DIFY' | 'SKILL';
  skillModelSource?: 'SHARED' | 'DEDICATED';
  readyMessage?: string;
  readyErrorCode?: string | null;
  resolvedProtocol?: string | null;
  resolvedEndpoint?: string | null;
  resolvedModel?: string | null;
  resolvedProviderId?: string | null;
  credentialsConfigured?: boolean;
  sharedKeysPresent?: boolean;
  batchModelOverrideHint?: string | null;
  skillModeLabel?: string;
  skillProtocol: string;
  skillEndpoint: string;
  apiKeyConfigured: boolean;
  apiKeyMasked?: string;
  skillModel: string;
  skillTemperature?: number;
  skillMaxTokens?: number;
  skillGrayProjectIdsCsv?: string;
  ready?: boolean;
  testStatus?: string;
  testMessage?: string;
  testAt?: string;
}

interface ConfigResponse {
  success: boolean;
  config: EngineConfigView;
}

interface ResolvedView {
  ok: boolean;
  message?: string;
  source?: string;
  providerId?: string;
  errorCode?: string;
  providerCheck?: string;
  protocol?: string;
  providerAlias?: string;
  endpoint?: string;
  apiKeyConfigured?: boolean;
  model?: string;
  ready?: boolean;
}

interface ResolvedResponse {
  success: boolean;
  resolved: ResolvedView;
}

interface FormValues {
  skillMode: 'DIFY' | 'SKILL';
  skillModelSource: 'SHARED' | 'DEDICATED';
  skillProtocol: string;
  skillEndpoint: string;
  apiKey?: string;
  skillModel: string;
  skillTemperature?: number;
  skillMaxTokens?: number;
  skillGrayProjectIdsCsv?: string;
}

/**
 * 技能检测引擎设置。Dify 模式已拆除：skillMode 恒为 SKILL（自建技能引擎直连 Provider），
 * 配置字段保留但不再作为可切换项。
 */
const SkillEngineSettings: React.FC = () => {
  const navigate = useNavigate();
  const [form] = Form.useForm<FormValues>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [config, setConfig] = useState<EngineConfigView | null>(null);
  const [resolved, setResolved] = useState<ResolvedView | null>(null);

  const loadResolved = useCallback(async () => {
    try {
      const resp = await get<ResolvedResponse>('/api/ai-audit/skill-engine/resolved');
      setResolved(resp.resolved ?? null);
    } catch {
      setResolved(null);
    }
  }, []);

  const loadConfig = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await get<ConfigResponse>('/api/ai-audit/skill-engine/config');
      setConfig(resp.config);
      form.setFieldsValue({
        skillMode: resp.config.skillMode,
        skillModelSource: resp.config.skillModelSource ?? 'SHARED',
        skillProtocol: resp.config.skillProtocol,
        skillEndpoint: resp.config.skillEndpoint,
        skillModel: resp.config.skillModel,
        skillTemperature: resp.config.skillTemperature,
        skillMaxTokens: resp.config.skillMaxTokens,
        skillGrayProjectIdsCsv: resp.config.skillGrayProjectIdsCsv,
        apiKey: undefined,
      });
      loadResolved();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载技能引擎配置失败');
    } finally {
      setLoading(false);
    }
  }, [form, loadResolved]);

  useEffect(() => {
    loadConfig();
  }, [loadConfig]);

  const save = async () => {
    const values = await form.validateFields();
    setSaving(true);
    try {
      const body: Record<string, unknown> = {
        skillMode: values.skillMode,
        skillModelSource: values.skillModelSource ?? 'SHARED',
        skillProtocol: values.skillProtocol,
        skillEndpoint: values.skillEndpoint ?? '',
        skillModel: values.skillModel ?? '',
        skillTemperature: values.skillTemperature,
        skillMaxTokens: values.skillMaxTokens,
        skillGrayProjectIdsCsv: values.skillGrayProjectIdsCsv ?? '',
      };
      if (values.apiKey && values.apiKey.trim()) {
        body.apiKey = values.apiKey.trim();
      }
      const resp = await put<{ success: boolean; message?: string }>(
        '/api/ai-audit/skill-engine/config',
        body,
      );
      if (resp.success) {
        message.success('技能引擎配置已保存');
        form.setFieldValue('apiKey', undefined);
        loadConfig();
        loadResolved();
      } else {
        message.error(resp.message ?? '保存失败');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const testConnection = async () => {
    setTesting(true);
    try {
      const source = form.getFieldValue('skillModelSource') ?? 'SHARED';
      const body: Record<string, unknown> = {};
      if (source === 'DEDICATED') {
        const values = await form.validateFields(['skillProtocol', 'skillEndpoint', 'skillModel']);
        body.protocol = values.skillProtocol;
        body.endpoint = values.skillEndpoint;
        body.model = values.skillModel;
        const apiKey = form.getFieldValue('apiKey');
        if (apiKey && apiKey.trim()) {
          body.apiKey = apiKey.trim();
        }
      }
      const resp = await post<{ success: boolean; message?: string }>(
        '/api/ai-audit/skill-engine/test',
        body,
      );
      if (resp.success) {
        message.success(resp.message ?? '连通成功');
      } else {
        message.warning(resp.message ?? '连通失败');
      }
      loadConfig();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '测试失败');
    } finally {
      setTesting(false);
    }
  };


  const skillMode = Form.useWatch('skillMode', form) ?? 'DIFY';
  const modelSource = Form.useWatch('skillModelSource', form) ?? 'SHARED';

  return (
    <Card
      title="技能检测引擎（skillMode）"
      extra={
        <Space>
          <Button icon={<ReloadOutlined />} onClick={loadConfig} loading={loading}>
            刷新
          </Button>
          <Button icon={<CloudUploadOutlined />} type="primary" onClick={save} loading={saving}>
            保存
          </Button>
        </Space>
      }
    >
      <Paragraph type="secondary" style={{ marginBottom: 12 }}>
        当前仅 <b>SKILL</b> 直连模型提供商（自建 NativeAgent）。
        后端直连 LLM Provider（OpenAI 兼容 / DashScope / Anthropic），技能流（规则/脚本/多轮补码）在引擎内运行。
      </Paragraph>

      {config ? (
        <Descriptions size="small" bordered column={3} style={{ marginBottom: 16 }}>
          <Descriptions.Item label="当前模式">
            <Tag color={config.skillMode === 'SKILL' ? 'geekblue' : 'green'}>
              {config.skillMode} · {config.skillModeLabel}
            </Tag>
          </Descriptions.Item>
          <Descriptions.Item label="SKILL 就绪">
            {config.ready ? <Tag color="green">endpoint+model 已配置</Tag> : <Tag>未配置</Tag>}
          </Descriptions.Item>
          <Descriptions.Item label="最近测试">
            {config.testStatus === 'SUCCESS' ? (
              <Tag color="green">成功</Tag>
            ) : config.testStatus === 'FAILED' ? (
              <Tag color="red">失败</Tag>
            ) : (
              <Tag>未测试</Tag>
            )}
            {config.testMessage ? (
              <Text type="secondary" style={{ fontSize: 12, marginLeft: 4 }}>
                {config.testMessage}
              </Text>
            ) : null}
          </Descriptions.Item>
        </Descriptions>
      ) : null}

      <Form form={form} layout="vertical">
        <Row gutter={16}>
          <Col span={24}>
            <Form.Item
              name="skillMode"
              label="执行模式（skillMode）"
              rules={[{ required: true }]}
              extra="仅 SKILL 直连 Provider；补码与多轮循环由 NativeAgent 驱动"
            >
              <Radio.Group
                options={[
                  { value: 'SKILL', label: 'SKILL — 独立技能引擎（直连 Provider）' },
                ]}
              />
            </Form.Item>
          </Col>
          {skillMode === 'SKILL' ? (
            <Col span={24}>
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                message="模型来源已收敛到「模型与密钥」"
                description={
                  <span>
                    Provider 条目、Endpoint、API Key 与模型在 设置→模型与密钥 → 用途分配（技能检测引擎模型）中绑定；
                    本页保留采样参数（温度 / max_tokens）与灰度项目。原有 DEDICATED 独立配置已自动迁移为绑定条目。
                  </span>
                }
                action={
                  <Button
                    type="link"
                    size="small"
                    onClick={() => navigate('/settings?tab=ai-providers')}
                  >
                    前往
                  </Button>
                }
              />
            </Col>
          ) : null}

          <Col span={6}>
            <Form.Item
              name="skillTemperature"
              label="温度（SKILL 采样参数）"
              initialValue={0.1}
              extra="SHARED/DEDICATED 均生效；建议保持与 AI 模型配置一致（约 0.1~0.7）"
            >
              <InputNumber min={0} max={2} step={0.1} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
          <Col span={6}>
            <Form.Item name="skillMaxTokens" label="max_tokens（0=默认）" initialValue={0}>
              <InputNumber min={0} max={200000} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
        </Row>
        {modelSource === 'SHARED' ? (
          <Alert
            type={resolved?.ok ? 'success' : resolved ? 'warning' : 'info'}
            showIcon
            style={{ marginTop: 4, marginBottom: 12 }}
            message={
              resolved?.ok
                ? `共享配置解析就绪：${resolved.providerId ?? ''} · ${resolved.protocol} · ${resolved.endpoint} · 模型 ${resolved.model}${resolved.apiKeyConfigured ? ' · 凭据已配置' : ' · 未配置凭据'}`
                : `${resolved?.errorCode ? `[${resolved.errorCode}] ` : ''}${resolved?.message || '尚尚未解析到可用的模型配置'}`
            }
            description={
              resolved?.ok
                ? '批次选模型（审计页下拉）在同 Provider/端点下即时生效；采样参数（温度/max_tokens）取本页下方配置。'
                : '请到 设置→模型与密钥 为「技能检测引擎模型」用途绑定条目并填写模型名。'
            }
          />
        ) : null}
        {modelSource === 'DEDICATED' && config?.batchModelOverrideHint ? (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 4, marginBottom: 12 }}
            message={config.batchModelOverrideHint}
          />
        ) : null}
        <Space>
          <Button icon={<SafetyOutlined />} onClick={testConnection} loading={testing}>
            测试连接{modelSource === 'SHARED' ? '（按共享解析链）' : ''}
          </Button>
          {modelSource === 'SHARED' ? (
            <Button icon={<ReloadOutlined />} onClick={loadResolved}>
              刷新解析
            </Button>
          ) : null}
        </Space>
      </Form>
      <Alert
        type="info"
        showIcon
        style={{ marginTop: 16 }}
        message={
          'SKILL 覆盖命中漏洞审计、聊天与报告。RAG 知识检索本期暂停。模型来源：Provider 凭据在「模型与密钥」注册表中加密存储（AES-GCM），技能引擎按「技能检测引擎模型」用途绑定解析；审计页本次所选模型优先于绑定默认模型（同 Provider/端点）。'
        }
      />
    </Card>
  );
};

export default SkillEngineSettings;
