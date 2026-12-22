import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Divider,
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
  CloudDownloadOutlined,
  DeleteOutlined,
  EditOutlined,
  ExperimentOutlined,
  EyeOutlined,
  PlusOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import { del, get, post, put } from '../../utils/api';
import { canRevealAiProviderKey } from '../../utils/authz';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';

const { Paragraph, Text } = Typography;

/** 后端 LlmProtocol */
const PROTOCOL_OPTIONS = [
  { value: 'OPENAI_COMPATIBLE', label: 'OpenAI 兼容（DeepSeek/GLM/vLLM 等）' },
  { value: 'DASHSCOPE', label: 'DashScope 原生（通义千问）' },
  { value: 'ANTHROPIC', label: 'Anthropic（Claude）' },
];

const protocolLabel = (protocol?: string | null) =>
  PROTOCOL_OPTIONS.find((o) => o.value === protocol)?.label.split('（')[0] || protocol || '-';

const PURPOSE_LABELS: Record<string, string> = {
  AUDIT_LLM: '代码审计模型',
  CHAT_LLM: '交互对话模型',
  RAG_LLM: 'RAG 生成模型',
  RAG_EMBEDDING: 'RAG 嵌入模型',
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
  /** 仅用于弹窗内「连接测试」，不随保存提交 */
  testModel?: string;
}

interface PurposeBindingLite {
  purpose: string;
  entryId?: number;
  modelName?: string;
  enabled?: boolean;
}

interface DraftTestResult {
  success: boolean;
  message: string;
  latencyMs?: number;
}

interface AiProviderRegistryPanelProps {
  /** 用途绑定有变动（配置 / 解绑）时自增，触发本表刷新「被用途引用」列 */
  reloadSignal?: number;
  /** 条目新建 / 编辑 / 删除 / 启停 / 测试成功后回调，供同页上方的用途就绪表刷新 */
  onEntriesChanged?: () => void;
}

const AiProviderRegistryPanel: React.FC<AiProviderRegistryPanelProps> = ({
  reloadSignal = 0,
  onEntriesChanged,
}) => {
  const [entries, setEntries] = useState<ProviderEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ProviderEntry | null>(null);
  const [testing, setTesting] = useState<number | null>(null);
  const [draftTesting, setDraftTesting] = useState(false);
  const [draftTestResult, setDraftTestResult] = useState<DraftTestResult | null>(null);
  const [draftModels, setDraftModels] = useState<{ value: string }[]>([]);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [revealTarget, setRevealTarget] = useState<ProviderEntry | null>(null);
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [revealing, setRevealing] = useState(false);
  const [form] = Form.useForm<EntryFormValues>();

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const entryList = await get<ProviderEntry[]>('/api/system/ai-providers');
      setEntries(entryList || []);
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : '加载模型注册表失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, reloadSignal]);

  const openCreate = useCallback(() => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({ protocol: 'OPENAI_COMPATIBLE', endpoint: '' });
    setDraftTestResult(null);
    setDraftModels([]);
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
        testModel: '',
      });
      setDraftTestResult(null);
      setDraftModels([]);
      setModalOpen(true);
      // 预填该条目已绑定的模型名，免得用户手输
      get<PurposeBindingLite[]>('/api/system/ai-providers/purpose-bindings')
        .then((bindings) => {
          const hit = (bindings || []).find(
            (b) => b.entryId === entry.id && b.enabled && b.modelName,
          );
          if (hit && !form.getFieldValue('testModel')) {
            form.setFieldsValue({ testModel: hit.modelName });
          }
        })
        .catch(() => {});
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
      onEntriesChanged?.();
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      toastSettingsError('ai-providers', 'save', error instanceof Error ? error.message : '保存失败');
    }
  }, [editing, form, load, onEntriesChanged]);

  const removeEntry = useCallback(
    async (entry: ProviderEntry) => {
      try {
        await del(`/api/system/ai-providers/${entry.id}`);
        toastSettingsSuccess('ai-providers', 'delete', '条目已删除');
        await load();
        onEntriesChanged?.();
      } catch (error) {
        toastSettingsError('ai-providers', 'delete', error instanceof Error ? error.message : '删除失败');
      }
    },
    [load, onEntriesChanged],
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
        onEntriesChanged?.();
      } catch (error) {
        toastSettingsError('ai-providers', 'test', error instanceof Error ? error.message : '测试失败');
      } finally {
        setTesting(null);
      }
    },
    [load, onEntriesChanged],
  );

  /** 弹窗内草稿试连：不保存条目，直接用表单当前值发起一次最小对话探测。 */
  const runDraftTest = useCallback(async () => {
    try {
      await form.validateFields(['protocol', 'endpoint']);
    } catch {
      return;
    }
    const testModel = (form.getFieldValue('testModel') as string | undefined)?.trim();
    if (!testModel) {
      form.setFields([{ name: 'testModel', errors: ['测试前请填写模型名'] }]);
      return;
    }
    const values = form.getFieldsValue();
    setDraftTesting(true);
    setDraftTestResult(null);
    try {
      const result = await post<{ success: boolean; message?: string; latencyMs?: number }>(
        '/api/system/ai-providers/test-draft',
        {
          // 勾选「清除 Key」时不回退已存密钥，测试口径与保存后一致
          entryId: values.clearApiKey ? undefined : editing?.id,
          protocol: values.protocol,
          endpoint: values.endpoint.trim(),
          apiKey: values.apiKey?.trim() || undefined,
          model: testModel,
        },
      );
      setDraftTestResult({
        success: Boolean(result?.success),
        message: result?.message || (result?.success ? '连接成功' : '连接失败'),
        latencyMs: result?.latencyMs,
      });
    } catch (error) {
      setDraftTestResult({
        success: false,
        message: error instanceof Error ? error.message : '测试失败',
      });
    } finally {
      setDraftTesting(false);
    }
  }, [editing, form]);

  /** 弹窗内拉取供应商模型列表：用表单当前值调 GET /models，填充「测试用模型名」下拉。 */
  const fetchDraftModels = useCallback(async () => {
    try {
      await form.validateFields(['protocol', 'endpoint']);
    } catch {
      return;
    }
    const values = form.getFieldsValue();
    setFetchingModels(true);
    try {
      const result = await post<{ success: boolean; message?: string; models?: string[] }>(
        '/api/system/ai-providers/draft-models',
        {
          entryId: values.clearApiKey ? undefined : editing?.id,
          protocol: values.protocol,
          endpoint: values.endpoint.trim(),
          apiKey: values.apiKey?.trim() || undefined,
        },
      );
      if (result?.success && result.models?.length) {
        setDraftModels(result.models.map((m) => ({ value: m })));
        toastSettingsSuccess('ai-providers', 'test', `已获取 ${result.models.length} 个模型，点击输入框选择`);
      } else {
        toastSettingsError('ai-providers', 'test', result?.message || '未获取到模型列表');
      }
    } catch (error) {
      toastSettingsError('ai-providers', 'test', error instanceof Error ? error.message : '获取模型列表失败');
    } finally {
      setFetchingModels(false);
    }
  }, [editing, form]);

  /** 查看已存密钥明文：SUPER_ADMIN 专属接口，服务端审计留痕。 */
  const revealKey = useCallback(async (entry: ProviderEntry) => {
    setRevealTarget(entry);
    setRevealedKey(null);
    setRevealing(true);
    try {
      const result = await get<{ apiKeyConfigured?: boolean; apiKey?: string }>(
        `/api/system/ai-providers/${entry.id}/key`,
      );
      setRevealedKey(result?.apiKeyConfigured ? result.apiKey || '' : '');
    } catch (error) {
      setRevealTarget(null);
      toastSettingsError('ai-providers', 'reveal', error instanceof Error ? error.message : '获取密钥失败');
    } finally {
      setRevealing(false);
    }
  }, []);

  const toggleEnabled = useCallback(
    async (entry: ProviderEntry, enabled: boolean) => {
      try {
        await put<ProviderEntry>(`/api/system/ai-providers/${entry.id}`, { enabled });
        toastSettingsSuccess('ai-providers', 'toggle', enabled ? '条目已启用' : '条目已停用');
        await load();
        onEntriesChanged?.();
      } catch (error) {
        toastSettingsError('ai-providers', 'toggle', error instanceof Error ? error.message : '操作失败');
      }
    },
    [load, onEntriesChanged],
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
        width: 170,
        render: (v: string | null, record) =>
          record.apiKeyConfigured ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 4, minWidth: 0 }}>
              <Text
                style={{ fontFamily: 'ui-monospace, Menlo, monospace', flex: '1 1 auto', minWidth: 0 }}
                ellipsis={{ title: v || '已配置' }}
              >
                {v || '已配置'}
              </Text>
              {canRevealAiProviderKey() && (
                <Button
                  type="text"
                  size="small"
                  icon={<EyeOutlined />}
                  title="查看完整密钥"
                  onClick={() => void revealKey(record)}
                />
              )}
            </div>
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
    [openEdit, revealKey, removeEntry, testEntry, testing, toggleEnabled],
  );

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card
        style={{ borderRadius: 8 }}
        title={<Text strong>供应商条目</Text>}
        extra={
          <Space>
            <Button aria-label="刷新供应商条目" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              刷新
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
              新建条目
            </Button>
          </Space>
        }
      >
        <Paragraph type="secondary" style={{ marginBottom: 12 }}>
          每个条目是一份供应商凭据（协议 + Endpoint + API Key，密钥加密存储、列表展示脱敏摘要
          {canRevealAiProviderKey() ? '，SUPER_ADMIN 可点击 Key 摘要旁的眼睛图标查看明文' : ''}）。
          「被用途引用」列显示当前哪些用途在使用该条目，绑定关系在上方「用途与就绪状态」中配置。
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
          scroll={{ x: 1360 }}
          locale={{ emptyText: '尚无条目——点击「新建条目」录入第一个模型供应商' }}
        />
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
        <Form
          form={form}
          layout="vertical"
          onValuesChange={(changed) => {
            if (['protocol', 'endpoint', 'apiKey', 'testModel'].some((k) => k in changed)) {
              setDraftTestResult(null);
            }
            if (['protocol', 'endpoint', 'apiKey'].some((k) => k in changed)) {
              setDraftModels([]);
            }
          }}
        >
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
            extra={
              canRevealAiProviderKey()
                ? editing
                  ? '留空表示不修改；密钥加密存储，可在列表 Key 摘要旁点击眼睛图标查看明文'
                  : '密钥加密存储，保存后可在列表 Key 摘要旁点击眼睛图标查看明文'
                : editing
                  ? '留空表示不修改；密钥仅服务端加密存储'
                  : '密钥仅服务端加密存储'
            }
          >
            <Input.Password placeholder={editing ? '（不修改请留空）' : 'sk-...'} autoComplete="new-password" />
          </Form.Item>
          {editing ? (
            <Form.Item name="clearApiKey" valuePropName="checked">
              <Switch checkedChildren="清除 Key" unCheckedChildren="保留 Key" />
            </Form.Item>
          ) : null}
          <Divider plain orientationMargin={0} style={{ margin: '4px 0 16px' }}>
            连接测试
          </Divider>
          <Form.Item
            label="测试用模型名"
            extra={
              editing
                ? '「获取列表」从供应商拉取可选模型；Key 留空时使用已保存密钥，勾选「清除 Key」则不带密钥'
                : '「获取列表」从供应商拉取可选模型；也可直接输入模型名'
            }
            style={{ marginBottom: draftTestResult ? 12 : 0 }}
          >
            <Space.Compact style={{ width: '100%' }}>
              <Form.Item name="testModel" noStyle>
                <AutoComplete
                  options={draftModels}
                  placeholder="如 deepseek-chat / qwen-plus"
                  style={{ flex: 1, minWidth: 120 }}
                  onChange={() => setDraftTestResult(null)}
                  onPressEnter={() => void runDraftTest()}
                />
              </Form.Item>
              <Button
                icon={<CloudDownloadOutlined />}
                loading={fetchingModels}
                onClick={() => void fetchDraftModels()}
              >
                获取列表
              </Button>
              <Button
                icon={<ExperimentOutlined />}
                loading={draftTesting}
                onClick={() => void runDraftTest()}
              >
                测试连接
              </Button>
            </Space.Compact>
          </Form.Item>
          {draftTestResult ? (
            <Alert
              type={draftTestResult.success ? 'success' : 'error'}
              showIcon
              message={
                draftTestResult.success
                  ? `连接成功（${draftTestResult.latencyMs ?? '-'}ms）`
                  : `连接失败：${draftTestResult.message}`
              }
            />
          ) : null}
        </Form>
      </Modal>

      <Modal
        title={revealTarget ? `完整密钥：${revealTarget.entryName}` : '完整密钥'}
        open={revealTarget !== null}
        footer={null}
        onCancel={() => {
          setRevealTarget(null);
          setRevealedKey(null);
        }}
        destroyOnClose
      >
        <Paragraph type="secondary" style={{ marginBottom: 8 }}>
          仅 SUPER_ADMIN 可见，每次查看均记录审计日志，请勿外传。
        </Paragraph>
        {revealing ? (
          <Text type="secondary">解密中…</Text>
        ) : revealedKey ? (
          <Paragraph
            copyable={{ text: revealedKey }}
            style={{
              fontFamily: 'ui-monospace, Menlo, monospace',
              wordBreak: 'break-all',
              marginBottom: 0,
            }}
          >
            {revealedKey}
          </Paragraph>
        ) : (
          <Alert type="warning" showIcon message="该条目未配置密钥" />
        )}
      </Modal>
    </Space>
  );
};

export default AiProviderRegistryPanel;
