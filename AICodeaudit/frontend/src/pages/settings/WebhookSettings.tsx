import React, { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  Col,
  Descriptions,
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
  WEBHOOK_SYSTEM_EVENT_OPTIONS,
  type WebhookDeliveryRow,
  type WebhookEndpointRow,
  type WebhookSystemEventType,
} from '../../constants/webhookEvents';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { webhookUrlValidator } from '../../utils/webhookUrl';

const { Text, Paragraph } = Typography;

const WebhookSettings: React.FC = () => {
  const tokens = useThemeTokens();
  const [endpoints, setEndpoints] = useState<WebhookEndpointRow[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<WebhookEndpointRow | null>(null);
  const [form] = Form.useForm();

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [endpointList, deliveryList] = await Promise.all([
        get<WebhookEndpointRow[]>('/api/webhooks/endpoints'),
        get<WebhookDeliveryRow[]>('/api/webhooks/deliveries?limit=50'),
      ]);
      setEndpoints(endpointList);
      setDeliveries(deliveryList);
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
      contentType: values.contentType,
    };
    try {
      if (editing) {
        await put(`/api/webhooks/endpoints/${editing.id}`, payload);
        message.success('Webhook 端点已更新');
      } else {
        await post('/api/webhooks/endpoints', payload);
        message.success('Webhook 端点已创建');
      }
      setModalOpen(false);
      loadData();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存失败');
    }
  };

  /** TODO-241（运维验收 OPS-27）：删除端点先确认，并说明删的是哪一个、有什么影响；取消按钮持焦点，回车不会误删。 */
  const handleDelete = (row: WebhookEndpointRow) => {
    Modal.confirm({
      title: '删除 Webhook 端点',
      content: `将删除端点「${row.name}」（${row.url}）及其 ${row.events?.length ?? 0} 个订阅事件。删除后这些事件不再推送到该地址，且无法恢复。`,
      okText: '删除',
      okButtonProps: { danger: true, autoFocus: false },
      cancelText: '取消',
      cancelButtonProps: { autoFocus: true },
      maskClosable: false,
      onOk: async () => {
        try {
          await del(`/api/webhooks/endpoints/${row.id}`);
          message.success('已删除');
          loadData();
        } catch (err) {
          message.error(err instanceof Error ? err.message : '删除失败');
        }
      },
    });
  };

  const handleTest = async (id: number) => {
    try {
      const result = await post<{ status: string; responseStatus?: number }>(
        `/api/webhooks/endpoints/${id}/test`,
        {},
      );
      message.success(`测试投递 ${result.status}${result.responseStatus ? ` (${result.responseStatus})` : ''}`);
      loadData();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '测试投递失败');
    }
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
        <Text code style={{ fontSize: 12 }}>
          {url}
        </Text>
      ),
    },
    {
      title: '订阅事件',
      dataIndex: 'events',
      key: 'events',
      render: (events: WebhookSystemEventType[]) => (
        <Space size={[4, 4]} wrap>
          {events.map((ev) => {
            const opt = WEBHOOK_SYSTEM_EVENT_OPTIONS.find((o) => o.value === ev);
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
          <Button type="link" size="small" danger icon={<DeleteOutlined />} onClick={() => handleDelete(row)}>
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
        type="success"
        message="Webhook 已启用"
        description="扫描完成、失败或门禁未通过时，平台会向已配置端点异步推送 JSON 事件（HMAC-SHA256 签名头 X-AICodeaudit-Signature）。"
      />

      <Card hoverable style={{ borderRadius: 8 }} title={<Text strong>Webhook 端点</Text>}
        extra={
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
            添加端点
          </Button>
        }
      >
        <Paragraph type="secondary">
          每个端点可独立配置 URL、签名密钥与订阅事件。禁用端点不会收到任何推送。
        </Paragraph>
        <Table
          rowKey="id"
          loading={loading}
          columns={columns}
          dataSource={endpoints}
          pagination={false}
          locale={{ emptyText: '暂无端点，点击「添加端点」开始配置' }}
        />
      </Card>

      <Card hoverable style={{ borderRadius: 8 }} title={<Text strong>支持的事件类型</Text>}>
        <Descriptions bordered size="small" column={1}>
          {WEBHOOK_SYSTEM_EVENT_OPTIONS.map((ev) => (
            <Descriptions.Item key={ev.value} label={<Tag color={ev.color}>{ev.label}</Tag>}>
              <Space direction="vertical" size={0}>
                <Text code style={{ fontSize: 12 }}>{ev.value}</Text>
                <Text type="secondary">{ev.description}</Text>
              </Space>
            </Descriptions.Item>
          ))}
        </Descriptions>
      </Card>

      <Card hoverable style={{ borderRadius: 8 }} title={<Text strong>投递记录</Text>}>
        <Table
          rowKey="id"
          loading={loading}
          columns={deliveryColumns}
          dataSource={deliveries}
          locale={{ emptyText: '暂无投递记录' }}
          pagination={{ pageSize: 10, showSizeChanger: true }}
        />
      </Card>

      <Modal
        title={editing ? '编辑 Webhook 端点' : '添加 Webhook 端点'}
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
            <Input placeholder="例如：生产环境-企业微信" />
          </Form.Item>
          <Form.Item label="回调 URL" name="url" rules={[{ required: true, message: '请输入 URL' }, { validator: webhookUrlValidator }]}
            extra="须为完整的 http(s):// 地址；支持内网 IP 与任意端口，公网地址建议使用 https。">
            <Input placeholder="https://your-service.com/webhook 或 http://10.0.0.8:9000/hook" prefix={<ApiOutlined />} />
          </Form.Item>
          <Form.Item label="签名密钥（可选）" name="secret" extra="用于校验请求来源，留空则自动生成">
            <Input.Password placeholder="whsec_..." />
          </Form.Item>
          <Form.Item label="Content-Type" name="contentType">
            <Select options={[{ label: 'application/json', value: 'application/json' }]} />
          </Form.Item>
          <Form.Item label="订阅事件" name="events" rules={[{ required: true, message: '请至少选择一项事件' }]}>
            <Checkbox.Group style={{ width: '100%' }}>
              <Row>
                {WEBHOOK_SYSTEM_EVENT_OPTIONS.map((ev) => (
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

export default WebhookSettings;
