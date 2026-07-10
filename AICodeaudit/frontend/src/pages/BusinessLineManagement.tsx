import React, { useState, useEffect, useRef } from 'react';
import {
  Layout,
  Typography,
  Button,
  Table,
  Form,
  Input,
  message,
  Modal,
  Popconfirm,
} from 'antd';
import { ApartmentOutlined, PlusOutlined, EditOutlined, DeleteOutlined } from '@ant-design/icons';
import { get, post, put, del } from '../utils/api';

const { Content } = Layout;
const { Title } = Typography;
const { TextArea } = Input;

interface BusinessLine {
  id: number;
  name: string;
  description?: string;
  createTime: string;
  updateTime: string;
}

const BusinessLineManagement: React.FC = () => {
  const [lines, setLines] = useState<BusinessLine[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<BusinessLine | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [form] = Form.useForm();
  const savingRef = useRef(false);

  const fetchLines = async () => {
    try {
      setLoading(true);
      const data = await get<BusinessLine[]>('/api/business-lines');
      setLines(data);
    } catch {
      message.error('获取业务线列表失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLines();
  }, []);

  const handleAdd = () => {
    setEditing(null);
    form.resetFields();
    setOpen(true);
  };

  const handleEdit = (line: BusinessLine) => {
    setEditing(line);
    form.setFieldsValue({
      name: line.name,
      description: line.description || '',
    });
    setOpen(true);
  };

  const handleFinish = async (values: { name: string; description?: string }) => {
    if (savingRef.current) return;
    savingRef.current = true;
    setConfirmLoading(true);
    try {
      const payload = {
        name: values.name.trim(),
        description: values.description || '',
      };
      if (editing) {
        await put(`/api/business-lines/${editing.id}`, payload);
        message.success('更新成功');
      } else {
        await post('/api/business-lines', payload);
        message.success('创建成功');
      }
      setOpen(false);
      fetchLines();
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : editing
            ? '更新失败'
            : '创建失败';
      message.error(msg);
    } finally {
      savingRef.current = false;
      setConfirmLoading(false);
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await del(`/api/business-lines/${id}`);
      message.success('删除成功');
      fetchLines();
    } catch (err: unknown) {
      message.error(err instanceof Error ? err.message : '删除失败');
    }
  };

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Content style={{ padding: '24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <Title level={2} style={{ margin: 0 }}>
            <ApartmentOutlined /> 业务线创建
          </Title>
          <Button type="primary" icon={<PlusOutlined />} onClick={handleAdd}>
            新建业务线
          </Button>
        </div>

        <Table
          dataSource={lines}
          loading={loading}
          rowKey="id"
          pagination={{ pageSize: 10 }}
          columns={[
            { title: 'ID', dataIndex: 'id', key: 'id', width: 80 },
            { title: '业务线名称', dataIndex: 'name', key: 'name' },
            {
              title: '描述',
              dataIndex: 'description',
              key: 'description',
              render: (v: string) => v || '-',
            },
            {
              title: '创建时间',
              dataIndex: 'createTime',
              key: 'createTime',
              render: (v: string) => (v ? new Date(v).toLocaleString('zh-CN', { hour12: false }) : '-'),
            },
            {
              title: '操作',
              key: 'action',
              width: 180,
              render: (_: unknown, record: BusinessLine) => (
                <div style={{ display: 'flex', gap: 8 }}>
                  <Button type="primary" icon={<EditOutlined />} size="small" onClick={() => handleEdit(record)}>
                    编辑
                  </Button>
                  <Popconfirm
                    title="确定删除该业务线吗？"
                    description="若仍有系统引用将无法删除"
                    onConfirm={() => handleDelete(record.id)}
                    okText="确定"
                    cancelText="取消"
                  >
                    <Button danger icon={<DeleteOutlined />} size="small">
                      删除
                    </Button>
                  </Popconfirm>
                </div>
              ),
            },
          ]}
        />

        <Modal
          title={editing ? '编辑业务线' : '新建业务线'}
          open={open}
          onOk={() => form.submit()}
          confirmLoading={confirmLoading}
          onCancel={() => setOpen(false)}
          width={520}
          destroyOnClose
        >
          <Form form={form} layout="vertical" onFinish={handleFinish}>
            <Form.Item
              name="name"
              label="业务线名称"
              rules={[{ required: true, message: '请输入业务线名称' }]}
            >
              <Input placeholder="例如：金融业务线" maxLength={255} />
            </Form.Item>
            <Form.Item name="description" label="描述">
              <TextArea rows={3} placeholder="可选" maxLength={500} />
            </Form.Item>
          </Form>
        </Modal>
      </Content>
    </Layout>
  );
};

export default BusinessLineManagement;
