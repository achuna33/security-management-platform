import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Alert, Button, Card, Space, Table, Tag, Tooltip, Typography, message } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined } from '@ant-design/icons';
import { get } from '../../utils/api';

const { Paragraph, Text } = Typography;

interface ProviderEntry {
  id: number;
  entryName: string;
  protocol: string;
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

interface SecurityAgentSettingsView {
  sidecarStatus?: {
    state?: string;
    message?: string;
    updatedAt?: string;
  } | null;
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

/**
 * AI 配置总览（T7 改造）：从「多源碎片盘点」改为「注册表绑定关系视图」——
 * 一屏回答"哪个用途、用哪个条目、哪个模型、密钥是否就绪"。
 * 数据源与「模型与密钥」页一致（/api/system/ai-providers*）。
 * 简化改造 T2：作为 AI 审计组落地页，逐用途给出就绪状态灯与修复直达。
 */
const AiConfigOverviewPanel: React.FC = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [entries, setEntries] = useState<ProviderEntry[]>([]);
  const [bindings, setBindings] = useState<PurposeBinding[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [sidecarState, setSidecarState] = useState<string | null>(null);

  // Security Agent Sidecar 同步状态（只读展示，配置在「Security Agent 模型」页）
  useEffect(() => {
    get<SecurityAgentSettingsView>('/api/system/security-agent-model/settings')
      .then((settings) => setSidecarState(settings?.sidecarStatus?.state ?? null))
      .catch(() => setSidecarState(null));
  }, []);

  const loadOverview = useCallback(async () => {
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
      setLoadError(error instanceof Error ? error.message : '加载 AI 配置总览失败');
      message.error('加载 AI 配置总览失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const entryById = useMemo(() => {
    const map = new Map<number, ProviderEntry>();
    entries.forEach((entry) => map.set(entry.id, entry));
    return map;
  }, [entries]);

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
          return ready ? (
            <Tag color="success">就绪</Tag>
          ) : (
            <Tooltip title={reason}>
              <Tag color="warning">未就绪</Tag>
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
        title: '协议',
        dataIndex: 'entryProtocol',
        width: 130,
        render: (v: string | null) => (v ? <Tag color="blue">{v}</Tag> : '-'),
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
        title: 'Key 摘要',
        key: 'keyMasked',
        width: 150,
        render: (_: unknown, record) => {
          if (!record.entryId) return '-';
          const entry = entryById.get(record.entryId);
          if (!entry) return '-';
          if (!entry.apiKeyConfigured) return <Tag>未配置</Tag>;
          return (
            <Text style={{ userSelect: 'none', fontFamily: 'ui-monospace, Menlo, monospace' }}>
              {entry.apiKeyMasked || '已配置'}
            </Text>
          );
        },
      },
      {
        title: '最近测试',
        key: 'lastTest',
        width: 90,
        render: (_: unknown, record) => {
          if (!record.entryId) return '-';
          const entry = entryById.get(record.entryId);
          if (!entry?.lastTestStatus) return '-';
          return entry.lastTestStatus === 'SUCCESS' ? (
            <Tag color="success">成功</Tag>
          ) : (
            <Tag color="error">失败</Tag>
          );
        },
      },
      {
        title: '测试时间',
        key: 'lastTestAt',
        width: 160,
        render: (_: unknown, record) =>
          record.entryId ? formatLocalTime(entryById.get(record.entryId)?.lastTestAt) : '-',
      },
      {
        title: '操作',
        key: 'action',
        width: 100,
        fixed: 'right',
        render: (_: unknown, record) => (
          <Button
            type="link"
            size="small"
            onClick={() => navigate('/settings?tab=ai-providers')}
          >
            {record.entryId ? '去配置' : '前往修复'}
          </Button>
        ),
      },
    ],
    [entryById, navigate],
  );

  const disabledEntryCount = entries.filter((e) => !e.enabled).length;
  const notReady = bindings
    .map((b) => ({ binding: b, ...readinessOf(b, entryById) }))
    .filter((item) => !item.ready);

  return (
    <Card
      hoverable
      style={{ borderRadius: 8 }}
      title={<Text strong>AI 配置总览</Text>}
      extra={
        <Space>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => void loadOverview()}
            loading={loading}
          >
            刷新
          </Button>
          <Button type="primary" onClick={() => navigate('/settings?tab=ai-providers')}>
            前往配置
          </Button>
        </Space>
      }
    >
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        AI 审计各用途与供应商条目的绑定关系与就绪状态。密钥仅显示后端脱敏摘要，不提供明文查看或复制；
        新增/修改请到「模型与密钥」。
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
        <Alert
          type="warning"
          showIcon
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
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message={`有 ${disabledEntryCount} 个条目已停用，绑定它的用途不可用`}
        />
      ) : null}
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        <Space size={8}>
          <span>Security Agent Sidecar 同步：</span>
          {sidecarState === 'READY' ? (
            <Tag color="success">READY（已同步）</Tag>
          ) : sidecarState ? (
            <Tooltip title="在「Security Agent 模型」页可查看详情并手动同步">
              <Tag color="warning">{sidecarState}</Tag>
            </Tooltip>
          ) : (
            <Tag>未知</Tag>
          )}
        </Space>
      </Paragraph>
      <Table<PurposeBinding>
        rowKey="purpose"
        loading={loading}
        dataSource={bindings}
        columns={columns}
        pagination={false}
        scroll={{ x: 1200 }}
        onRow={(record) => ({
          style: !record.entryId ? { background: 'rgba(250, 173, 20, 0.06)' } : undefined,
        })}
      />
    </Card>
  );
};

export default AiConfigOverviewPanel;
