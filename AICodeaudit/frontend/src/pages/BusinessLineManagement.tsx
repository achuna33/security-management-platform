import React, { useEffect, useState } from 'react';
import {
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Modal,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { del, get, post, put } from '../utils/api';

const { Title } = Typography;
const { TextArea } = Input;
const BL = '业务线';

interface BusinessLine {
  id: number;
  name: string;
  type?: 'business_line' | 'department';
  typeLabel?: string;
  parentId?: number;
  parentName?: string;
  description?: string;
  sortOrder?: number;
  enabled?: boolean;
  systemCount?: number;
}

interface BusinessLineForm {
  name: string;
  description?: string;
  sortOrder?: number;
  enabled?: boolean;
}

const BusinessLineManagement: React.FC = () => {
  const [lines, setLines] = useState<BusinessLine[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<BusinessLine | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [form] = Form.useForm<BusinessLineForm>();

  const fetchLines = async () => {
    setLoading(true);
    try {
      const data = await get<BusinessLine[]>('/api/business-lines');
      setLines(data || []);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchLines();
  }, []);

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({ enabled: true, sortOrder: 0 });
    setOpen(true);
  };

  const openEdit = (record: BusinessLine) => {
    setEditing(record);
    form.setFieldsValue({
      name: record.name,
      description: record.description || '',
      sortOrder: record.sortOrder ?? 0,
      enabled: record.enabled !== false,
    });
    setOpen(true);
  };

  const handleSubmit = async () => {
    const values = await form.validateFields();
    setConfirmLoading(true);
    try {
      const payload = {
        name: values.name.trim(),
        type: 'business_line',
        description: values.description || '',
        sortOrder: values.sortOrder ?? 0,
        enabled: values.enabled !== false,
      };
      if (editing) {
        await put(`/api/business-lines/${editing.id}`, payload);
        message.success('更新成功');
      } else {
        await post('/api/business-lines', payload);
        message.success('创建成功');
      }
      setOpen(false);
      await fetchLines();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleDelete = (record: BusinessLine) => {
    Modal.confirm({
      title: '确认删除',
      content: `确定删除「${record.name}」吗？`,
      onOk: async () => {
        try {
          await del(`/api/business-lines/${record.id}`);
          message.success('删除成功');
          await fetchLines();
        } catch (err) {
          message.error(err instanceof Error ? err.message : '删除失败');
        }
      },
    });
  };

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 24 }}>
        <Title level={4} style={{ margin: 0 }}>
          {BL}管理
        </Title>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={() => void fetchLines()} loading={loading}>
            刷新
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
            新建{BL}
          </Button>
        </Space>
      </div>

      <Card>
        <Table
          rowKey="id"
          dataSource={lines}
          loading={loading}
          pagination={{ pageSize: 10, showTotal: (total) => `共 ${total} 条` }}
          columns={[
            { title: `${BL}名称`, dataIndex: 'name', key: 'name' },
            {
              title: '关联系统数',
              dataIndex: 'systemCount',
              key: 'systemCount',
              render: (value: number) => value ?? 0,
            },
            {
              title: '排序',
              dataIndex: 'sortOrder',
              key: 'sortOrder',
              width: 80,
              render: (value: number) => value ?? 0,
            },
            {
              title: '状态',
              dataIndex: 'enabled',
              key: 'enabled',
              render: (enabled: boolean) => (
                <Tag color={enabled !== false ? 'success' : 'default'}>
                  {enabled !== false ? '启用' : '停用'}
                </Tag>
              ),
            },
            {
              title: '描述',
              dataIndex: 'description',
              key: 'description',
              ellipsis: true,
              render: (value: string) => value || '-',
            },
            {
              title: '操作',
              key: 'action',
              width: 120,
              render: (_: unknown, record: BusinessLine) => (
                <Space>
                  <Button type="text" icon={<EditOutlined />} onClick={() => openEdit(record)} />
                  <Button type="text" danger icon={<DeleteOutlined />} onClick={() => handleDelete(record)} />
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title={editing ? `编辑${BL}` : `新增${BL}`}
        open={open}
        onCancel={() => setOpen(false)}
        onOk={() => void handleSubmit()}
        confirmLoading={confirmLoading}
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="name"
            label={`${BL}名称`}
            rules={[{ required: true, message: '请输入名称' }]}
          >
            <Input placeholder={`请输入${BL}名称`} maxLength={255} />
          </Form.Item>
          <Form.Item name="sortOrder" label="排序">
            <InputNumber min={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <TextArea rows={3} placeholder="可选" maxLength={500} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default BusinessLineManagement;
