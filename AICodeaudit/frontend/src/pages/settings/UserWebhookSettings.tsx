import React, { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Checkbox,
  Col,
  Form,
  Input,
  Modal,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  DeleteOutlined,
  EditOutlined,
  ExperimentOutlined,
  PlusOutlined,
  SendOutlined,
} from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { del, get, post, put } from '../../utils/api';
import {
  WEBHOOK_EVENT_OPTIONS,
  type ProjectOption,
  type WebhookDeliveryRow,
  type WebhookEndpointRow,
  type WebhookEventType,
} from '../../constants/webhookEvents';
import { webhookUrlValidator } from '../../utils/webhookUrl';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text } = Typography;

const API_BASE = '/api/users/me/webhooks';

const UserWebhookSettings: React.FC = () => {
  const tokens = useThemeTokens();
  const [endpoints, setEndpoints] = useState<WebhookEndpointRow[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryRow[]>([]);
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<WebhookEndpointRow | null>(null);
  const [form] = Form.useForm();

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [endpointList, deliveryList, projectList] = await Promise.all([
        get<WebhookEndpointRow[]>(API_BASE),
        get<WebhookDeliveryRow[]>(`${API_BASE}/deliveries?limit=20`),
        get<ProjectOption[]>('/api/projects'),
      ]);
      setEndpoints(endpointList);
      setDeliveries(deliveryList);
      setProjects(projectList);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 Webhook 配置失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({
      enabled: true,
      projectId: null,
      events: ['scan.task.completed', 'scan.task.failed', 'vulnerability.high_found'],
      contentType: 'application/json',
    });
    setModalOpen(true);
  };

  const openEdit = (record: WebhookEndpointRow) => {
    setEditing(record);
    form.setFieldsValue({
      name: record.name,
      url: record.url,
      enabled: record.enabled,
      projectId: record.projectId ?? null,
      events: record.events,
      contentType: 'application/json',
    });
    setModalOpen(true);
  };

  const handleSave = async () => {
    const values = await form.validateFields();
    const payload = {
      name: values.name,
      url: values.url,
      secret: values.secret,
      enabled: values.enabled,
      events: values.events,
      projectId: values.projectId ?? null,
      contentType: values.contentType,
    };
    try {
      if (editing) {
        await put(`${API_BASE}/${editing.id}`, payload);
        message.success('Webhook 端点已更新');
      } else {
        await post(API_BASE, payload);
        message.success('Webhook 端点已创建');
      }
      setModalOpen(false);
      loadData();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存失败');
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await del(`${API_BASE}/${id}`);
      message.success('已删除');
      loadData();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '删除失败');
    }
  };

  const handleTest = async (id: number) => {
    try {
      const result = await post<{ status: string; responseStatus?: number }>(
        `${API_BASE}/${id}/test`,
        {},
      );
      message.success(`测试投递 ${result.status}${result.responseStatus ? ` (${result.responseStatus})` : ''}`);
      loadData();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '测试投递失败');
    }
  };

  const projectName = (projectId?: number | null) => {
    if (projectId == null) return '全部项目';
    return projects.find((p) => p.id === projectId)?.name ?? `项目 #${projectId}`;
  };

  const columns = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      render: (name: string, row: WebhookEndpointRow) => (
        <Space>
          <ApiOutlined style={{ color: tokens.color.primary }} />
          <Text strong>{name}</Text>
          {!row.enabled && <Tag>已禁用</Tag>}
        </Space>
      ),
    },
    {
      title: '回调 URL',
      dataIndex: 'url',
      key: 'url',
      ellipsis: true,
      render: (url: string) => (
        <Text code style={{ fontSize: 12 }}>{url}</Text>
      ),
    },
    {
      title: '项目范围',
      dataIndex: 'projectId',
      key: 'projectId',
      width: 120,
      render: (projectId?: number | null) => (
        <Tag>{projectName(projectId)}</Tag>
      ),
    },
    {
      title: '订阅事件',
      dataIndex: 'events',
      key: 'events',
      render: (events: WebhookEventType[]) => (
        <Space size={[4, 4]} wrap>
          {events.map((ev) => {
            const opt = WEBHOOK_EVENT_OPTIONS.find((o) => o.value === ev);
            return (
              <Tag key={ev} color={opt?.color}>
                {opt?.label ?? ev}
              </Tag>
            );
          })}
        </Space>
      ),
    },
    {
      title: '最近投递',
      key: 'delivery',
      width: 140,
      render: (_: unknown, row: WebhookEndpointRow) =>
        row.lastDeliveryStatus ? (
          <Badge
            status={row.lastDeliveryStatus === 'success' ? 'success' : row.lastDeliveryStatus === 'failed' ? 'error' : 'processing'}
            text={row.lastDeliveryAt ?? row.lastDeliveryStatus}
          />
        ) : (
          <Text type="secondary">暂无</Text>
        ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_: unknown, row: WebhookEndpointRow) => (
        <Space>
          <Button type="link" size="small" icon={<ExperimentOutlined />} onClick={() => handleTest(row.id)}>
            测试
          </Button>
          <Button type="link" size="small" icon={<EditOutlined />} onClick={() => openEdit(row)}>
            编辑
          </Button>
          <Button type="link" size="small" danger icon={<DeleteOutlined />} onClick={() => handleDelete(row.id)}>
            删除
          </Button>
        </Space>
      ),
    },
  ];

  const deliveryColumns = [
    { title: '时间', dataIndex: 'createdAt', key: 'createdAt', width: 180 },
    { title: '端点', dataIndex: 'endpointName', key: 'endpointName', ellipsis: true },
    { title: '事件', dataIndex: 'eventType', key: 'eventType', width: 180 },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (s: string, row: WebhookDeliveryRow) =>
        s === 'success' ? (
          <Tag color="success">{row.responseStatus ?? 'OK'}</Tag>
        ) : (
          <Tag color="error">{row.responseStatus ?? s}</Tag>
        ),
    },
    {
      title: '耗时',
      dataIndex: 'durationMs',
      key: 'durationMs',
      width: 80,
      render: (ms?: number) => (ms != null ? `${ms}ms` : '-'),
    },
  ];

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <HoverExpandAlert
        type="info"
        message="个人通知 Webhook"
        description="扫描完成、失败或发现高危漏洞时，平台会向您的 Webhook 地址异步推送 JSON 事件（HMAC-SHA256 签名头 X-AICodeaudit-Signature）。最多可配置 5 个端点。"
      />

      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
          添加端点
        </Button>
      </div>

      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={endpoints}
        pagination={false}
        size="small"
        locale={{ emptyText: '暂无个人 Webhook，点击「添加端点」开始配置' }}
      />

      {deliveries.length > 0 && (
        <>
          <Text type="secondary" style={{ fontSize: 12 }}>最近投递记录</Text>
          <Table
            rowKey="id"
            loading={loading}
            columns={deliveryColumns}
            dataSource={deliveries}
            size="small"
            pagination={{ pageSize: 5, hideOnSinglePage: true }}
          />
        </>
      )}

      <Modal
        title={editing ? '编辑个人 Webhook' : '添加个人 Webhook'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        width={640}
        footer={[
          <Button key="cancel" onClick={() => setModalOpen(false)}>取消</Button>,
          editing ? (
            <Button key="test" icon={<SendOutlined />} onClick={() => handleTest(editing.id)}>发送测试</Button>
          ) : null,
          <Button key="save" type="primary" onClick={handleSave}>保存</Button>,
        ]}
      >
        <Form form={form} layout="vertical">
          <Form.Item label="显示名称" name="name" rules={[{ required: true, message: '请输入名称' }]}>
            <Input placeholder="例如：飞书通知群" />
          </Form.Item>
          <Form.Item
            label="回调 URL"
            name="url"
            rules={[
              { required: true, message: '请输入 URL' },
              { validator: webhookUrlValidator },
            ]}
          >
            <Input placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." prefix={<ApiOutlined />} />
          </Form.Item>
          <Form.Item label="项目范围" name="projectId" extra="留空表示接收全部项目的通知">
            <Select
              allowClear
              placeholder="全部项目"
              options={[
                { label: '全部项目', value: null },
                ...projects.map((p) => ({ label: p.name, value: p.id })),
              ]}
            />
          </Form.Item>
          <Form.Item label="签名密钥（可选）" name="secret" extra="用于校验请求来源，留空则自动生成">
            <Input.Password placeholder="whsec_..." />
          </Form.Item>
          <Form.Item label="订阅事件" name="events" rules={[{ required: true, message: '请至少选择一项事件' }]}>
            <Checkbox.Group style={{ width: '100%' }}>
              <Row>
                {WEBHOOK_EVENT_OPTIONS.map((ev) => (
                  <Col span={24} key={ev.value} style={{ marginBottom: 8 }}>
                    <Checkbox value={ev.value}>
                      <Text>{ev.label}</Text>
                      <Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>{ev.description}</Text>
                    </Checkbox>
                  </Col>
                ))}
              </Row>
            </Checkbox.Group>
          </Form.Item>
          <Form.Item label="启用" name="enabled" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Space>
  );
};

export default UserWebhookSettings;
