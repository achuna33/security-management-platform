import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ApiOutlined,
  DeleteOutlined,
  EditOutlined,
  ExperimentOutlined,
  PlusOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import { del, get, post, put } from '../../utils/api';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';

const { Paragraph, Text } = Typography;

/** 后端 LlmProtocol；SECURITY_AGENT 用途仅允许 DASHSCOPE（ADR-4） */
const PROTOCOL_OPTIONS = [
  { value: 'OPENAI_COMPATIBLE', label: 'OpenAI 兼容（DeepSeek/GLM/vLLM 等）' },
  { value: 'DASHSCOPE', label: 'DashScope 原生（通义千问）' },
  { value: 'ANTHROPIC', label: 'Anthropic（Claude）' },
];

const protocolLabel = (protocol?: string | null) =>
  PROTOCOL_OPTIONS.find((o) => o.value === protocol)?.label.split('（')[0] || protocol || '-';

const PURPOSE_LABELS: Record<string, string> = {
  AUDIT_LLM: '代码审计模型',
  RAG_LLM: 'RAG 生成模型',
  RAG_EMBEDDING: 'RAG 嵌入模型',
  SECURITY_AGENT: 'Security Agent 评审模型',
  SKILL_ENGINE: '技能检测引擎模型',
};

/** 各用途允许的条目协议（与后端 AiPurpose 一致） */
const PURPOSE_PROTOCOLS: Record<string, string[]> = {
  AUDIT_LLM: ['OPENAI_COMPATIBLE', 'DASHSCOPE', 'ANTHROPIC'],
  RAG_LLM: ['OPENAI_COMPATIBLE', 'DASHSCOPE', 'ANTHROPIC'],
  RAG_EMBEDDING: ['OPENAI_COMPATIBLE', 'DASHSCOPE', 'ANTHROPIC'],
  SECURITY_AGENT: ['DASHSCOPE'],
  SKILL_ENGINE: ['OPENAI_COMPATIBLE', 'DASHSCOPE', 'ANTHROPIC'],
};

interface ProviderEntry {
  id: number;
  entryName: string;
  protocol: string;
  protocolLabel?: string;
  providerAlias?: string | null;
  endpoint: string;
  apiKeyConfigured: boolean;
  apiKeyMasked?: string | null;
  enabled: boolean;
  lastTestStatus?: string | null;
  lastTestMessage?: string | null;
  lastTestAt?: string | null;
  boundPurposes?: string[];
}

interface PurposeBinding {
  purpose: string;
  purposeLabel: string;
  entryId?: number | null;
  entryName?: string | null;
  entryProtocol?: string | null;
  entryEnabled?: boolean;
  modelName: string;
  enabled: boolean;
  protocolSupported?: boolean;
}

/** 本地时区时间（修复走查发现的 UTC+毫秒问题） */
const formatLocalTime = (value?: string | null) => {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString('zh-CN', { hour12: false });
};

interface EntryFormValues {
  entryName: string;
  protocol: string;
  providerAlias?: string;
  endpoint: string;
  apiKey?: string;
  clearApiKey?: boolean;
}

const AiProviderRegistryPanel: React.FC = () => {
  const navigate = useNavigate();
  const [entries, setEntries] = useState<ProviderEntry[]>([]);
  const [bindings, setBindings] = useState<PurposeBinding[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ProviderEntry | null>(null);
  const [testing, setTesting] = useState<number | null>(null);
  const [form] = Form.useForm<EntryFormValues>();

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [entryList, bindingList] = await Promise.all([
        get<ProviderEntry[]>('/api/system/ai-providers'),
        get<PurposeBinding[]>('/api/system/ai-providers/purpose-bindings'),
      ]);
      setEntries(entryList || []);
      setBindings(bindingList || []);
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : '加载模型注册表失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const openCreate = useCallback(() => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({ protocol: 'OPENAI_COMPATIBLE', endpoint: '' });
    setModalOpen(true);
  }, [form]);

  const openEdit = useCallback(
    (entry: ProviderEntry) => {
      setEditing(entry);
      form.resetFields();
      form.setFieldsValue({
        entryName: entry.entryName,
        protocol: entry.protocol,
        providerAlias: entry.providerAlias || '',
        endpoint: entry.endpoint,
        apiKey: '',
        clearApiKey: false,
      });
      setModalOpen(true);
    },
    [form],
  );

  const submitEntry = useCallback(async () => {
    try {
      const values = await form.validateFields();
      const payload: Record<string, unknown> = {
        entryName: values.entryName,
        protocol: values.protocol,
        providerAlias: values.providerAlias || '',
        endpoint: values.endpoint,
      };
      if (values.apiKey && values.apiKey.trim()) {
        payload.apiKey = values.apiKey.trim();
      }
      if (editing) {
        if (values.clearApiKey) payload.clearApiKey = true;
        payload.enabled = editing.enabled;
        await put<ProviderEntry>(`/api/system/ai-providers/${editing.id}`, payload);
        toastSettingsSuccess('ai-providers', 'save', '条目已更新');
      } else {
        await post<ProviderEntry>('/api/system/ai-providers', payload);
        toastSettingsSuccess('ai-providers', 'save', '条目已创建');
      }
      setModalOpen(false);
      await load();
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      toastSettingsError('ai-providers', 'save', error instanceof Error ? error.message : '保存失败');
    }
  }, [editing, form, load]);

  const removeEntry = useCallback(
    async (entry: ProviderEntry) => {
      try {
        await del(`/api/system/ai-providers/${entry.id}`);
        toastSettingsSuccess('ai-providers', 'delete', '条目已删除');
        await load();
      } catch (error) {
        toastSettingsError('ai-providers', 'delete', error instanceof Error ? error.message : '删除失败');
      }
    },
    [load],
  );

  const testEntry = useCallback(
    async (entry: ProviderEntry) => {
      setTesting(entry.id);
      try {
        const result = await post<{ success: boolean; message?: string; latencyMs?: number }>(
          `/api/system/ai-providers/${entry.id}/test`,
          {},
        );
        if (result?.success) {
          toastSettingsSuccess('ai-providers', 'test', `连接成功（${result.latencyMs ?? '-'}ms）`);
        } else {
          toastSettingsError('ai-providers', 'test', result?.message || '连接失败');
        }
        await load();
      } catch (error) {
        toastSettingsError('ai-providers', 'test', error instanceof Error ? error.message : '测试失败');
      } finally {
        setTesting(null);
      }
    },
    [load],
  );

  const toggleEnabled = useCallback(
    async (entry: ProviderEntry, enabled: boolean) => {
      try {
        await put<ProviderEntry>(`/api/system/ai-providers/${entry.id}`, { enabled });
        toastSettingsSuccess('ai-providers', 'toggle', enabled ? '条目已启用' : '条目已停用');
        await load();
      } catch (error) {
        toastSettingsError('ai-providers', 'toggle', error instanceof Error ? error.message : '操作失败');
      }
    },
    [load],
  );

  const saveBinding = useCallback(
    async (purpose: string, entryId: number, modelName: string) => {
      try {
        await put<PurposeBinding>(`/api/system/ai-providers/purpose-bindings/${purpose}`, {
          entryId,
          modelName,
          enabled: true,
        });
        toastSettingsSuccess('ai-providers', 'save', '用途绑定已保存');
        await load();
      } catch (error) {
        toastSettingsError('ai-providers', 'save', error instanceof Error ? error.message : '绑定失败');
      }
    },
    [load],
  );

  const clearBinding = useCallback(
    async (purpose: string) => {
      try {
        await del(`/api/system/ai-providers/purpose-bindings/${purpose}`);
        toastSettingsSuccess('ai-providers', 'clear-binding', '已解除绑定');
        await load();
      } catch (error) {
        toastSettingsError('ai-providers', 'clear-binding', error instanceof Error ? error.message : '解除失败');
      }
    },
    [load],
  );

  const columns: ColumnsType<ProviderEntry> = useMemo(
    () => [
      {
        title: '条目名称',
        dataIndex: 'entryName',
        width: 180,
        render: (v: string, record) => (
          <Space size={6}>
            <Text strong={!record.enabled} style={{ opacity: record.enabled ? 1 : 0.55 }}>
              {v}
            </Text>
            {!record.enabled && <Tag>已停用</Tag>}
          </Space>
        ),
      },
      {
        title: '协议',
        dataIndex: 'protocol',
        width: 150,
        render: (v: string) => <Tag color="blue">{protocolLabel(v)}</Tag>,
      },
      {
        title: 'Endpoint',
        dataIndex: 'endpoint',
        ellipsis: true,
        render: (v: string) => <Text copyable={{ text: v }}>{v || '-'}</Text>,
      },
      {
        title: 'Key 摘要',
        dataIndex: 'apiKeyMasked',
        width: 150,
        render: (v: string | null, record) =>
          record.apiKeyConfigured ? (
            <Text style={{ fontFamily: 'ui-monospace, Menlo, monospace' }}>{v || '已配置'}</Text>
          ) : (
            <Tag>未配置</Tag>
          ),
      },
      {
        title: '最近测试',
        dataIndex: 'lastTestStatus',
        width: 130,
        render: (v: string | null) =>
          v === 'SUCCESS' ? (
            <Tag color="success">成功</Tag>
          ) : v === 'FAILED' ? (
            <Tag color="error">失败</Tag>
          ) : (
            '-'
          ),
      },
      {
        title: '测试时间',
        dataIndex: 'lastTestAt',
        width: 160,
        render: (v: string | null) => formatLocalTime(v),
      },
      {
        title: '被用途引用',
        dataIndex: 'boundPurposes',
        width: 150,
        render: (v: string[] | undefined) =>
          v && v.length > 0 ? (
            <Space size={4} wrap>
              {v.map((p) => (
                <Tag key={p} color="geekblue">
                  {PURPOSE_LABELS[p] || p}
                </Tag>
              ))}
            </Space>
          ) : (
            <Text type="secondary">未引用</Text>
          ),
      },
      {
        title: '启用',
        dataIndex: 'enabled',
        width: 70,
        render: (v: boolean, record) => (
          <Switch size="small" checked={v} onChange={(checked) => void toggleEnabled(record, checked)} />
        ),
      },
      {
        title: '操作',
        key: 'action',
        width: 200,
        render: (_: unknown, record) => (
          <Space size={4}>
            <Button
              type="link"
              size="small"
              icon={<ExperimentOutlined />}
              loading={testing === record.id}
              onClick={() => void testEntry(record)}
            >
              测试
            </Button>
            <Button type="link" size="small" icon={<EditOutlined />} onClick={() => openEdit(record)}>
              编辑
            </Button>
            <Popconfirm
              title={
                record.boundPurposes && record.boundPurposes.length > 0
                  ? `该条目仍被 ${record.boundPurposes.length} 个用途引用，删除前请先解除绑定`
                  : '确认删除该条目？'
              }
              okText="删除"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => void removeEntry(record)}
            >
              <Button type="link" size="small" danger icon={<DeleteOutlined />}>
                删除
              </Button>
            </Popconfirm>
          </Space>
        ),
      },
    ],
    [openEdit, removeEntry, testEntry, testing, toggleEnabled],
  );

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card
        style={{ borderRadius: 8 }}
        title={<Text strong>模型与密钥 · 供应商条目</Text>}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              刷新
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
              新建条目
            </Button>
          </Space>
        }
      >
        <Paragraph type="secondary" style={{ marginBottom: 12 }}>
          每个条目是一份供应商凭据（协议 + Endpoint + API Key，密钥加密存储、仅显示脱敏摘要）。
          在下方「用途分配」中把各用途绑定到条目并选择模型——密钥只录一次，处处指派。
        </Paragraph>
        {loadError ? (
          <Alert type="error" showIcon style={{ marginBottom: 12 }} message={loadError} />
        ) : null}
        <Table<ProviderEntry>
          rowKey="id"
          size="middle"
          loading={loading}
          dataSource={entries}
          columns={columns}
          pagination={false}
          locale={{ emptyText: '尚无条目——点击「新建条目」录入第一个模型供应商' }}
        />
      </Card>

      <Card style={{ borderRadius: 8 }} title={<Text strong>用途分配</Text>}>
        <Paragraph type="secondary" style={{ marginBottom: 12 }}>
          每个消费场景绑定一个条目并指定该用途使用的模型名。Security Agent 当前仅支持 DashScope 协议条目。
        </Paragraph>
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {bindings.map((binding) => (
            <PurposeBindingRow
              key={`${binding.purpose}:${binding.entryId ?? 0}:${binding.modelName || ''}`}
              binding={binding}
              entries={entries}
              onSave={(entryId, modelName) => void saveBinding(binding.purpose, entryId, modelName)}
              onClear={() => void clearBinding(binding.purpose)}
            />
          ))}
        </Space>
        <Paragraph type="secondary" style={{ marginTop: 12, marginBottom: 0, fontSize: 12 }}>
          各用途的历史配置入口仍可用：
          <Button type="link" size="small" onClick={() => navigate('/settings?tab=ai-model')}>
            AI 模型配置
          </Button>
          <Button type="link" size="small" onClick={() => navigate('/settings?tab=security-agent-model')}>
            Security Agent
          </Button>
          <Button type="link" size="small" onClick={() => navigate('/settings?tab=skill-engine')}>
            技能检测引擎
          </Button>
        </Paragraph>
      </Card>

      <Modal
        title={editing ? `编辑条目：${editing.entryName}` : '新建模型供应商条目'}
        open={modalOpen}
        onOk={() => void submitEntry()}
        onCancel={() => setModalOpen(false)}
        okText="保存"
        cancelText="取消"
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="entryName"
            label="条目名称"
            rules={[{ required: true, message: '请输入条目名称' }]}
          >
            <Input placeholder="如 DeepSeek 生产 / 通义千问" allowClear />
          </Form.Item>
          <Form.Item
            name="protocol"
            label="协议"
            rules={[{ required: true, message: '请选择协议' }]}
            extra="决定服务端如何调用该供应商"
          >
            <Select options={PROTOCOL_OPTIONS} />
          </Form.Item>
          <Form.Item
            name="endpoint"
            label="服务端点（Endpoint）"
            rules={[{ required: true, message: '请输入 Endpoint' }]}
          >
            <Input placeholder="https://api.deepseek.com/v1" allowClear />
          </Form.Item>
          <Form.Item name="providerAlias" label="Provider 标识（可选）">
            <Input placeholder="如 openai_api_compatible / dashscope" allowClear />
          </Form.Item>
          <Form.Item
            name="apiKey"
            label="API Key"
            extra={editing ? '留空表示不修改；密钥仅服务端加密存储，保存后不可查看明文' : '密钥仅服务端加密存储，保存后不可查看明文'}
          >
            <Input.Password placeholder={editing ? '（不修改请留空）' : 'sk-...'} autoComplete="new-password" />
          </Form.Item>
          {editing ? (
            <Form.Item name="clearApiKey" valuePropName="checked">
              <Switch checkedChildren="清除 Key" unCheckedChildren="保留 Key" />
            </Form.Item>
          ) : null}
        </Form>
      </Modal>
    </Space>
  );
};

/** 单个用途的绑定行：条目选择（按协议过滤）+ 模型名 + 保存/解除 */
const PurposeBindingRow: React.FC<{
  binding: PurposeBinding;
  entries: ProviderEntry[];
  onSave: (entryId: number, modelName: string) => void;
  onClear: () => void;
}> = ({ binding, entries, onSave, onClear }) => {
  const allowed = PURPOSE_PROTOCOLS[binding.purpose] || [];
  const options = entries
    .filter((entry) => allowed.includes(entry.protocol))
    .map((entry) => ({
      value: entry.id,
      label: `${entry.entryName}（${protocolLabel(entry.protocol)}${entry.enabled ? '' : '，已停用'}）`,
    }));
  const [entryId, setEntryId] = useState<number | undefined>(
    binding.entryId ?? undefined,
  );
  const [modelName, setModelName] = useState(binding.modelName || '');

  const bound = bindingsActive(binding);
  return (
    <div
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        gap: 8,
        alignItems: 'center',
        padding: '8px 12px',
        border: '1px solid #f0f0f0',
        borderRadius: 8,
      }}
    >
      <Text strong style={{ minWidth: 150 }}>
        {binding.purposeLabel}
      </Text>
      {bound ? (
        <Tag color="green">
          {binding.entryName} · {protocolLabel(binding.entryProtocol)}
          {binding.entryEnabled === false ? '（条目停用）' : ''}
        </Tag>
      ) : (
        <Tag color="warning">未绑定</Tag>
      )}
      <Select
        style={{ minWidth: 240 }}
        placeholder="选择供应商条目"
        value={entryId}
        options={options}
        onChange={(value) => setEntryId(value)}
        notFoundContent={allowed.length === 1 ? '暂无 DashScope 协议条目，请先在上方新建' : '暂无可用条目'}
      />
      <Input
        style={{ minWidth: 200 }}
        placeholder="该用途使用的模型名，如 qwen-plus"
        value={modelName}
        onChange={(e) => setModelName(e.target.value)}
      />
      <Space size={4}>
        <Button
          type="primary"
          size="small"
          icon={<ApiOutlined />}
          disabled={!entryId || !modelName.trim()}
          onClick={() => entryId && onSave(entryId, modelName.trim())}
        >
          保存
        </Button>
        {bound ? (
          <Button size="small" onClick={onClear}>
            解除
          </Button>
        ) : null}
      </Space>
    </div>
  );
};

const bindingsActive = (binding: PurposeBinding) =>
  Boolean(binding.entryId && binding.modelName);

export default AiProviderRegistryPanel;
