import React, { useEffect, useState } from 'react';
import {
  Button, Card, Form, Input, InputNumber, Modal, Space, Switch, Table, Tag, Typography, message,
} from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, ReloadOutlined } from '@ant-design/icons';
import { businessLineApi } from '../services/api';

const { Title } = Typography;
const { TextArea } = Input;

const BL = '业务线（部门）';

interface BusinessLineItem {
  id: number;
  name: string;
  type: 'business_line' | 'department';
  typeLabel: string;
  parentId?: number;
  parentName?: string;
  description?: string;
  sortOrder?: number;
  enabled?: boolean;
  systemCount?: number;
}

const BusinessLineManagement: React.FC = () => {
  const [items, setItems] = useState<BusinessLineItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<BusinessLineItem | null>(null);
  const [form] = Form.useForm();

  const fetchList = async () => {
    setLoading(true);
    try {
      const data = await businessLineApi.getAll();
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
    form.setFieldsValue({ enabled: true, sortOrder: 0 });
    setModalOpen(true);
  };

  const openEdit = (record: BusinessLineItem) => {
    setEditing(record);
    form.setFieldsValue({
      name: record.name,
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
        type: 'business_line',
        description: values.description,
        sortOrder: values.sortOrder,
        enabled: values.enabled,
      };
      if (editing) {
        await businessLineApi.update(editing.id, payload);
        message.success('更新成功');
      } else {
        await businessLineApi.create(payload);
        message.success('创建成功');
      }
      setModalOpen(false);
      fetchList();
    } catch (error: any) {
      message.error(error.message || '保存失败');
    }
  };

  const handleDelete = (record: BusinessLineItem) => {
    Modal.confirm({
      title: '确认删除',
      content: `确定删除「${record.name}」吗？`,
      onOk: async () => {
        try {
          await businessLineApi.delete(record.id);
          message.success('删除成功');
          fetchList();
        } catch (error: any) {
          message.error(error.message || '删除失败');
        }
      },
    });
  };

  const columns = [
    { title: `${BL}名称`, dataIndex: 'name', key: 'name' },
    {
      title: '关联系统数',
      dataIndex: 'systemCount',
      key: 'systemCount',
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
      render: (_: unknown, record: BusinessLineItem) => (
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
        <Title level={4} style={{ margin: 0 }}>{BL}管理</Title>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={fetchList} loading={loading}>刷新</Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新增</Button>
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
        title={editing ? `编辑${BL}` : `新增${BL}`}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={handleSubmit}
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label={`${BL}名称`} rules={[{ required: true, message: '请输入名称' }]}>
            <Input placeholder={`请输入${BL}名称`} />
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

export default BusinessLineManagement;
