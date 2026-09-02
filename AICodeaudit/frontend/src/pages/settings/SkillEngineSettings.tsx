import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Radio,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import { ApiOutlined, CloudUploadOutlined, ReloadOutlined, SafetyOutlined } from '@ant-design/icons';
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
  difySyncStatus?: string | null;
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
 * 技能检测引擎设置：skillMode 双模式（DIFY=现状 Dify 工作流 / SKILL=独立技能引擎直连 Provider）。
 * 默认 DIFY，未配置时审计行为不变；SKILL 模式需 endpoint+model（apiKey 按需）。
 */
const SkillEngineSettings: React.FC = () => {
  const [form] = Form.useForm<FormValues>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [config, setConfig] = useState<EngineConfigView | null>(null);
  const [models, setModels] = useState<string[]>([]);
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

  const fetchModels = async () => {
    try {
      const resp = await get<{ success: boolean; models?: string[]; message?: string }>(
        '/api/ai-audit/skill-engine/models',
      );
      if (resp.success && resp.models?.length) {
        setModels(resp.models);
        message.success(`已拉取 ${resp.models.length} 个模型`);
      } else {
        message.warning(resp.message ?? '未获取到模型列表');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '拉取模型列表失败');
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
        双执行模式：<b>DIFY</b> 经 Dify 工作流调用 LLM（默认，行为不变）；
        <b>SKILL</b> 为独立技能检测引擎——后端直连 LLM Provider（OpenAI 兼容 / DashScope / Anthropic），
        技能流（规则/脚本/多轮补码）完全在引擎内运行，不依赖 Dify。全局 DIFY 下可用灰度名单按项目切换。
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
              extra="切换为 SKILL 后，命中项目的审计不再创建/同步 Dify 工作流，补码与多轮循环由引擎驱动"
            >
              <Radio.Group
                options={[
                  { value: 'DIFY', label: 'DIFY — Dify 工作流（现状）' },
                  { value: 'SKILL', label: 'SKILL — 独立技能引擎（直连 Provider）' },
                ]}
              />
            </Form.Item>
          </Col>
          {skillMode === 'SKILL' ? (
            <Col span={12}>
              <Form.Item
                name="skillModelSource"
                label="模型配置来源"
                rules={[{ required: true }]}
                extra="SHARED：复用「AI 模型配置」页保存的 Provider 凭据与模型（推荐，双模式同模型）；DEDICATED：仅使用下方独立配置"
              >
                <Radio.Group
                  options={[
                    { value: 'SHARED', label: 'SHARED — 复用 AI 模型配置（推荐）' },
                    { value: 'DEDICATED', label: 'DEDICATED — 本页独立配置' },
                  ]}
                />
              </Form.Item>
            </Col>
          ) : null}
          {skillMode === 'DIFY' ? (
            <Col span={12}>
              <Form.Item
                name="skillGrayProjectIdsCsv"
                label="SKILL 灰度项目 ID（逗号分隔）"
                extra="全局 DIFY 下，名单内项目走独立技能引擎；留空关闭灰度"
              >
                <Input placeholder="如 3,7" allowClear />
              </Form.Item>
            </Col>
          ) : null}
          {modelSource === 'DEDICATED' ? (
          <>
          <Col span={8}>
            <Form.Item name="skillProtocol" label="直连协议" rules={[{ required: true }]}>
              <Select
                options={[
                  { value: 'OPENAI_COMPATIBLE', label: 'OpenAI 兼容（GLM/Qwen/DeepSeek/vLLM…）' },
                  { value: 'DASHSCOPE', label: 'DashScope 原生' },
                  { value: 'ANTHROPIC', label: 'Anthropic' },
                ]}
              />
            </Form.Item>
          </Col>
          <Col span={16}>
            <Form.Item
              name="skillEndpoint"
              label="Provider 端点"
              extra="如 https://api.openai.com/v1、https://dashscope.aliyuncs.com、https://api.anthropic.com"
            >
              <Input placeholder="https://host/v1" allowClear />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="skillModel"
              label="模型名"
              rules={[{ required: true, message: 'SKILL 模式必填模型' }]}
            >
              {models.length ? (
                <Select showSearch allowClear options={models.map((m) => ({ value: m, label: m }))} />
              ) : (
                <Input placeholder="如 glm-4.7 / qwen-plus / claude-sonnet-4" allowClear />
              )}
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="apiKey"
              label="API Key"
              extra={
                config?.apiKeyConfigured
                  ? '已配置（保存时留空表示不修改；输入 __CLEAR__ 清除）'
                  : '部分私有化部署可不填'
              }
            >
              <Input.Password
                placeholder={config?.apiKeyConfigured ? '已配置，留空保持不变' : 'sk-...'}
                autoComplete="new-password"
              />
            </Form.Item>
          </Col>
          </>
          ) : null}
          <Col span={6}>
            <Form.Item
              name="skillTemperature"
              label="温度（SKILL 采样参数）"
              initialValue={0.1}
              extra="SHARED/DEDICATED 均生效；灰度 A/B 请与 Dify 审计节点（约 0.7）对齐"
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
                : `${resolved?.errorCode ? `[${resolved.errorCode}] ` : ''}${resolved?.message || '尚未从「AI 模型配置」解析到可用的 Provider 配置（该页保存后自动双写到本地共享键）'}`
            }
            description={
              resolved?.ok
                ? '批次选模型（审计页下拉）在同 Provider/端点下即时生效；采样参数（温度/max_tokens）取本页下方配置。'
                : '请先到 设置→AI 模型配置 填写模型服务端点/API Key 并保存；或切换为 DEDICATED 独立配置。'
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
          <Button icon={<ApiOutlined />} onClick={fetchModels}>
            拉取模型列表（OpenAI 兼容）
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
          'SKILL 模式阶段一覆盖命中缺陷审计主链路；交互聊天与 RAG 知识检索仍走 DIFY。SHARED 来源：Provider 凭据在「AI 模型配置」页保存时双写本地共享键（API Key AES-GCM 加密），审计页本次所选模型优先于共享默认模型（同 Provider/端点）。'
          + (config?.difySyncStatus === 'DIFY_SYNC_FAILED'
            ? ' 注意：Dify 远程同步最近一次失败（本地配置与 SKILL 直连不受影响，可到 AI 模型配置页重试同步）。'
            : '')
        }
      />
    </Card>
  );
};

export default SkillEngineSettings;
