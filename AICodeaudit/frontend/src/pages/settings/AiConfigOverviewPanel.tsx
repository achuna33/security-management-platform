import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Form,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { CloudDownloadOutlined, ReloadOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { del, get, post, put } from '../../utils/api';

const { Paragraph, Text } = Typography;

interface ProviderEntry {
  id: number;
  entryName: string;
  protocol: string;
  protocolLabel?: string | null;
  endpoint: string;
  apiKeyConfigured: boolean;
  apiKeyMasked?: string | null;
  enabled: boolean;
  lastTestStatus?: string | null;
  lastTestAt?: string | null;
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
}

/** 本地时区时间（修复走查发现的 UTC + 毫秒展示问题） */
const formatLocalTime = (value?: string | null) => {
  if (!value) return '-';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false });
};

/** 可选用途不在总览列示：CHAT_LLM 未绑定自动回退 RAG 生成→审计模型，RAG_EMBEDDING 未绑定回退哈希向量 */
const OVERVIEW_HIDDEN_PURPOSES = new Set(['CHAT_LLM', 'RAG_EMBEDDING']);

interface BindingFormValues {
  entryId: number;
  modelName: string;
}

/** 单个用途的就绪判定：绑定 → 条目启用 → 密钥 → 最近测试，逐层给出未就绪原因 */
const readinessOf = (record: PurposeBinding, entryById: Map<number, ProviderEntry>) => {
  if (!record.entryId) return { ready: false, reason: '未绑定供应商条目' };
  if (!record.enabled) return { ready: false, reason: '用途绑定已停用' };
  const entry = entryById.get(record.entryId);
  if (!entry) return { ready: false, reason: '绑定的条目不存在' };
  if (!entry.enabled) return { ready: false, reason: '条目已停用' };
  if (!entry.apiKeyConfigured) return { ready: false, reason: '密钥未配置' };
  if (entry.lastTestStatus === 'FAILED') return { ready: false, reason: '最近一次测试连接失败' };
  if (!entry.lastTestStatus) return { ready: false, reason: '尚未测试连接' };
  return { ready: true, reason: '' };
};

interface AiConfigOverviewPanelProps {
  /** 供应商条目有变动（新建 / 编辑 / 删除 / 启停 / 测试）时自增，触发本表重新读取就绪状态 */
  reloadSignal?: number;
  /** 用途绑定保存或解绑成功后回调，供同页的供应商条目表刷新「被用途引用」列 */
  onBindingsChanged?: () => void;
}

/**
 * AI 模型 · 用途与就绪状态：注册表绑定关系视图——
 * 一屏回答"哪个用途、用哪个条目、哪个模型、密钥是否就绪"。
 * 数据源与同页下方的「供应商条目」一致（/api/system/ai-providers*）。
 */
const AiConfigOverviewPanel: React.FC<AiConfigOverviewPanelProps> = ({
  reloadSignal = 0,
  onBindingsChanged,
}) => {
  const [loading, setLoading] = useState(false);
  const [entries, setEntries] = useState<ProviderEntry[]>([]);
  const [bindings, setBindings] = useState<PurposeBinding[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [bindingModal, setBindingModal] = useState<PurposeBinding | null>(null);
  const [bindingSaving, setBindingSaving] = useState(false);
  const [bindingModels, setBindingModels] = useState<{ value: string }[]>([]);
  const [bindingFetching, setBindingFetching] = useState(false);
  const [testingPurpose, setTestingPurpose] = useState<string | null>(null);
  const [bindingForm] = Form.useForm<BindingFormValues>();

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [entryList, bindingList] = await Promise.all([
        get<ProviderEntry[]>('/api/system/ai-providers'),
        get<PurposeBinding[]>('/api/system/ai-providers/purpose-bindings'),
      ]);
      setEntries(entryList || []);
      setBindings((bindingList || []).filter((b) => !OVERVIEW_HIDDEN_PURPOSES.has(b.purpose)));
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : '加载用途绑定失败');
      message.error('加载用途绑定失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, reloadSignal]);

  const entryById = useMemo(() => {
    const map = new Map<number, ProviderEntry>();
    entries.forEach((entry) => map.set(entry.id, entry));
    return map;
  }, [entries]);

  const openBindingModal = useCallback(
    (record: PurposeBinding) => {
      setBindingModal(record);
      setBindingModels([]);
      bindingForm.setFieldsValue({
        entryId: record.entryId ?? undefined,
        modelName: record.modelName || '',
      });
    },
    [bindingForm],
  );

  /** 从已选条目实时拉取可用模型，填充下拉（密钥由服务端用条目已存值解析）。 */
  const fetchBindingModels = useCallback(async () => {
    const entryId = bindingForm.getFieldValue('entryId') as number | undefined;
    if (!entryId) {
      message.warning('请先选择供应商条目');
      return;
    }
    setBindingFetching(true);
    try {
      const result = await get<{ success: boolean; message?: string; models?: string[] }>(
        `/api/system/ai-providers/${entryId}/models`,
      );
      if (result?.success && result.models?.length) {
        setBindingModels(result.models.map((m) => ({ value: m })));
        message.success(`已获取 ${result.models.length} 个模型，点击输入框选择`);
      } else {
        message.error(result?.message || '未获取到模型列表');
      }
    } catch (error) {
      message.error(error instanceof Error ? error.message : '获取模型列表失败');
    } finally {
      setBindingFetching(false);
    }
  }, [bindingForm]);

  const saveBinding = useCallback(async () => {
    if (!bindingModal) return;
    let values: BindingFormValues;
    try {
      values = await bindingForm.validateFields();
    } catch {
      return;
    }
    setBindingSaving(true);
    try {
      await put(`/api/system/ai-providers/purpose-bindings/${bindingModal.purpose}`, {
        entryId: values.entryId,
        modelName: values.modelName.trim(),
      });
      message.success(`「${bindingModal.purposeLabel}」绑定已保存`);
      setBindingModal(null);
      await loadOverview();
      onBindingsChanged?.();
    } catch (error) {
      message.error(error instanceof Error ? error.message : '保存绑定失败');
    } finally {
      setBindingSaving(false);
    }
  }, [bindingForm, bindingModal, loadOverview, onBindingsChanged]);

  /** 行内测试：用该用途绑定的条目 + 模型发起一次最小对话探测，成功即刷新就绪状态。 */
  const testBinding = useCallback(
    async (record: PurposeBinding) => {
      if (!record.entryId) return;
      setTestingPurpose(record.purpose);
      try {
        const result = await post<{ success: boolean; message?: string; latencyMs?: number }>(
          `/api/system/ai-providers/${record.entryId}/test?model=${encodeURIComponent(record.modelName)}`,
          {},
        );
        if (result?.success) {
          message.success(`「${record.purposeLabel}」连接成功（${result.latencyMs ?? '-'}ms）`);
        } else {
          message.error(result?.message || '连接失败');
        }
        await loadOverview();
      } catch (error) {
        message.error(error instanceof Error ? error.message : '测试失败');
      } finally {
        setTestingPurpose(null);
      }
    },
    [loadOverview],
  );

  const unbindRow = useCallback(
    async (record: PurposeBinding) => {
      try {
        await del(`/api/system/ai-providers/purpose-bindings/${record.purpose}`);
        message.success(`「${record.purposeLabel}」已解除绑定`);
        await loadOverview();
        onBindingsChanged?.();
      } catch (error) {
        message.error(error instanceof Error ? error.message : '解除绑定失败');
      }
    },
    [loadOverview, onBindingsChanged],
  );

  const columns: ColumnsType<PurposeBinding> = useMemo(
    () => [
      {
        title: '用途',
        dataIndex: 'purposeLabel',
        width: 190,
        render: (v: string) => <Text strong>{v}</Text>,
      },
      {
        title: '就绪状态',
        key: 'readiness',
        width: 100,
        render: (_: unknown, record) => {
          const { ready, reason } = readinessOf(record, entryById);
          const entry = record.entryId ? entryById.get(record.entryId) : undefined;
          const lastTest = entry?.lastTestStatus
            ? entry.lastTestStatus === 'SUCCESS'
              ? `成功（${formatLocalTime(entry.lastTestAt)}）`
              : `失败（${formatLocalTime(entry.lastTestAt)}）`
            : '未测试';
          const detail = (
            <div>
              {!ready && reason ? <div>原因：{reason}</div> : null}
              {entry ? (
                <>
                  <div>协议：{entry.protocolLabel || entry.protocol}</div>
                  <div>最近测试：{lastTest}</div>
                  <div>Key：{entry.apiKeyConfigured ? entry.apiKeyMasked || '已配置' : '未配置'}</div>
                </>
              ) : null}
            </div>
          );
          return (
            <Tooltip title={detail} placement="right">
              <Tag color={ready ? 'success' : 'warning'}>{ready ? '就绪' : '未就绪'}</Tag>
            </Tooltip>
          );
        },
      },
      {
        title: '供应商条目',
        dataIndex: 'entryName',
        width: 180,
        render: (v: string | null, record) => {
          if (!record.entryId) return <Tag color="warning">未绑定</Tag>;
          return (
            <Space size={6}>
              <span>{v || '-'}</span>
              {record.entryEnabled === false ? <Tag color="error">条目停用</Tag> : null}
            </Space>
          );
        },
      },
      {
        title: 'Endpoint',
        dataIndex: 'entryId',
        ellipsis: true,
        render: (entryId: number | null) => (entryId ? entryById.get(entryId)?.endpoint || '-' : '-'),
      },
      {
        title: '模型',
        dataIndex: 'modelName',
        width: 160,
        render: (v: string) =>
          v ? (
            <Text style={{ fontFamily: 'ui-monospace, Menlo, monospace' }}>{v}</Text>
          ) : (
            '-'
          ),
      },
      {
        title: '操作',
        key: 'action',
        width: 190,
        fixed: 'right',
        render: (_: unknown, record) => (
          <Space size={4}>
            {record.entryId ? (
              <Button
                type="link"
                size="small"
                loading={testingPurpose === record.purpose}
                onClick={() => void testBinding(record)}
              >
                测试
              </Button>
            ) : null}
            <Button type="link" size="small" onClick={() => openBindingModal(record)}>
              配置
            </Button>
            {record.entryId ? (
              <Popconfirm
                title={`解除「${record.purposeLabel}」的绑定？`}
                okText="解绑"
                okButtonProps={{ danger: true }}
                cancelText="取消"
                onConfirm={() => void unbindRow(record)}
              >
                <Button type="link" size="small" danger>
                  解绑
                </Button>
              </Popconfirm>
            ) : null}
          </Space>
        ),
      },
    ],
    [entryById, openBindingModal, testBinding, testingPurpose, unbindRow],
  );

  const disabledEntryCount = entries.filter((e) => !e.enabled).length;
  const notReady = bindings
    .map((b) => ({ binding: b, ...readinessOf(b, entryById) }))
    .filter((item) => !item.ready);

  return (
    <>
    <Card
      hoverable
      style={{ borderRadius: 8 }}
      title={<Text strong>用途与就绪状态</Text>}
      extra={
        <Button
          aria-label="刷新用途绑定"
          icon={<ReloadOutlined />}
          onClick={() => void loadOverview()}
          loading={loading}
        >
          刷新
        </Button>
      }
    >
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        AI 审计各用途使用哪个供应商条目与模型，以及是否就绪。供应商条目（协议、Endpoint、密钥）在下方
        「供应商条目」中新增和修改；密钥在这里只显示脱敏摘要。
      </Paragraph>
      {loadError ? (
        <Alert type="error" showIcon style={{ marginBottom: 16 }} message={loadError} />
      ) : null}
      {notReady.length === 0 && bindings.length > 0 ? (
        <Alert
          type="success"
          showIcon
          style={{ marginBottom: 16 }}
          message={`全部 ${bindings.length} 个用途已就绪，AI 审计链路可正常调用模型`}
        />
      ) : notReady.length > 0 ? (
        <HoverExpandAlert
          type="warning"
          style={{ marginBottom: 16 }}
          message={`有 ${notReady.length} 个用途未就绪，对应功能将无法调用模型`}
          description={
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {notReady.map((item) => (
                <li key={item.binding.purpose}>
                  {item.binding.purposeLabel}：{item.reason}
                </li>
              ))}
            </ul>
          }
        />
      ) : null}
      {disabledEntryCount > 0 ? (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message={`另有 ${disabledEntryCount} 个条目已停用，绑定它的用途不可用`}
        />
      ) : null}
      <Table<PurposeBinding>
        rowKey="purpose"
        loading={loading}
        dataSource={bindings}
        columns={columns}
        pagination={false}
          scroll={{ x: 860 }}
        onRow={(record) => ({
          className: !record.entryId ? 'ai-config-row-not-ready' : undefined,
        })}
      />
    </Card>

    <Modal
      title={bindingModal ? `配置用途：${bindingModal.purposeLabel}` : ''}
      open={!!bindingModal}
      onOk={() => void saveBinding()}
      onCancel={() => setBindingModal(null)}
      okText="保存绑定"
      cancelText="取消"
      confirmLoading={bindingSaving}
      destroyOnClose
    >
      <Form form={bindingForm} layout="vertical">
        <Form.Item
          name="entryId"
          label="供应商条目"
          rules={[{ required: true, message: '请选择供应商条目' }]}
          extra="仅列出启用中的条目；条目的协议、Endpoint 与密钥在「模型与密钥」维护"
        >
          <Select
            placeholder="选择一个已配置密钥的条目"
            options={entries
              .filter((e) => e.enabled)
              .map((e) => ({
                value: e.id,
                label: `${e.entryName}（${e.protocolLabel || e.protocol}）`,
              }))}
            onChange={() => setBindingModels([])}
          />
        </Form.Item>
        <Form.Item
          label="模型"
          extra="「获取列表」从所选条目的供应商实时拉取；列表不全时可直接输入模型名"
          style={{ marginBottom: 0 }}
        >
          <Space.Compact style={{ width: '100%' }}>
            <Form.Item
              name="modelName"
              noStyle
              rules={[{ required: true, message: '请填写模型名' }]}
            >
              <AutoComplete
                options={bindingModels}
                placeholder="点击「获取列表」或手动输入模型名"
                style={{ flex: 1, minWidth: 120 }}
              />
            </Form.Item>
            <Button
              icon={<CloudDownloadOutlined />}
              loading={bindingFetching}
              onClick={() => void fetchBindingModels()}
            >
              获取列表
            </Button>
          </Space.Compact>
        </Form.Item>
      </Form>
    </Modal>
    </>
  );
};

export default AiConfigOverviewPanel;
