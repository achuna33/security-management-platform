import React, { useEffect, useState } from 'react';
import {
  Button, Card, Form, Input, InputNumber, Modal, Select, Space, Switch, Table, Tag, Typography, message,
} from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, ReloadOutlined } from '@ant-design/icons';
import { vulnTagApi } from '../services/api';

const { Title } = Typography;
const { TextArea } = Input;

const COLOR_OPTIONS = [
  { value: 'magenta', label: '品红' },
  { value: 'red', label: '红' },
  { value: 'volcano', label: '火山' },
  { value: 'orange', label: '橙' },
  { value: 'gold', label: '金' },
  { value: 'lime', label: '青柠' },
  { value: 'green', label: '绿' },
  { value: 'cyan', label: '青' },
  { value: 'blue', label: '蓝' },
  { value: 'geekblue', label: '极客蓝' },
  { value: 'purple', label: '紫' },
  { value: 'default', label: '默认' },
];

interface VulnTagItem {
  id: number;
  name: string;
  color?: string;
  description?: string;
  sortOrder?: number;
  enabled?: boolean;
  usageCount?: number;
}

const VulnTagManagement: React.FC = () => {
  const [items, setItems] = useState<VulnTagItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<VulnTagItem | null>(null);
  const [form] = Form.useForm();

  const fetchList = async () => {
    setLoading(true);
    try {
      const data = await vulnTagApi.getAll();
      setItems(data || []);
    } catch (error: any) {
      message.error(error.message || '加载失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchList();
  }, []);

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({ enabled: true, sortOrder: 0, color: 'blue' });
    setModalOpen(true);
  };

  const openEdit = (record: VulnTagItem) => {
    setEditing(record);
    form.setFieldsValue({
      name: record.name,
      color: record.color || 'blue',
      description: record.description,
      sortOrder: record.sortOrder ?? 0,
      enabled: record.enabled !== false,
    });
    setModalOpen(true);
  };

  const handleSubmit = async () => {
    const values = await form.validateFields();
    try {
      const payload = {
        name: values.name,
        color: values.color,
        description: values.description,
        sortOrder: values.sortOrder,
        enabled: values.enabled,
      };
      if (editing) {
        await vulnTagApi.update(editing.id, payload);
        message.success('更新成功');
      } else {
        await vulnTagApi.create(payload);
        message.success('创建成功');
      }
      setModalOpen(false);
      fetchList();
    } catch (error: any) {
      message.error(error.message || '保存失败');
    }
  };

  const handleDelete = (record: VulnTagItem) => {
    Modal.confirm({
      title: '确认删除',
      content: `确定删除标签「${record.name}」吗？`,
      onOk: async () => {
        try {
          await vulnTagApi.delete(record.id);
          message.success('删除成功');
          fetchList();
        } catch (error: any) {
          message.error(error.message || '删除失败');
        }
      },
    });
  };

  const columns = [
    {
      title: '标签',
      dataIndex: 'name',
      key: 'name',
      render: (name: string, record: VulnTagItem) => (
        <Tag color={record.color || 'blue'}>{name}</Tag>
      ),
    },
    {
      title: '使用次数',
      dataIndex: 'usageCount',
      key: 'usageCount',
      width: 100,
      render: (v: number) => v ?? 0,
    },
    {
      title: '排序',
      dataIndex: 'sortOrder',
      key: 'sortOrder',
      width: 80,
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 90,
      render: (enabled: boolean) => (
        <Tag color={enabled !== false ? 'success' : 'default'}>{enabled !== false ? '启用' : '停用'}</Tag>
      ),
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
      render: (v: string) => v || '-',
    },
    {
      title: '操作',
      key: 'action',
      width: 120,
      render: (_: unknown, record: VulnTagItem) => (
        <Space>
          <Button type="text" icon={<EditOutlined />} onClick={() => openEdit(record)} />
          <Button type="text" danger icon={<DeleteOutlined />} onClick={() => handleDelete(record)} />
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 24 }}>
        <Title level={4} style={{ margin: 0 }}>漏洞标签管理</Title>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={fetchList} loading={loading}>刷新</Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新建标签</Button>
        </Space>
      </div>

      <Card>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={items}
          loading={loading}
          pagination={{ pageSize: 10, showTotal: (t) => `共 ${t} 条` }}
        />
      </Card>

      <Modal
        title={editing ? '编辑标签' : '新增标签'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={handleSubmit}
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="标签名称" rules={[{ required: true, message: '请输入名称' }]}>
            <Input placeholder="例如：需复测、外部披露、重点关注" maxLength={64} />
          </Form.Item>
          <Form.Item name="color" label="颜色" rules={[{ required: true, message: '请选择颜色' }]}>
            <Select
              options={COLOR_OPTIONS.map((opt) => ({
                value: opt.value,
                label: <Tag color={opt.value}>{opt.label}</Tag>,
              }))}
            />
          </Form.Item>
          <Form.Item name="sortOrder" label="排序">
            <InputNumber min={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <TextArea rows={3} placeholder="可选" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default VulnTagManagement;
