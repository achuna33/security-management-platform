import React, { useEffect, useState } from 'react';
import { Button, Card, Form, InputNumber, Modal, Switch, Table, Typography, message } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { slaPolicyApi } from '../services/api';

const { Title, Text } = Typography;

interface SlaPolicy {
  id: number;
  severity: string;
  fixDays: number;
  enabled: boolean;
}

const SlaPolicyManagement: React.FC = () => {
  const [policies, setPolicies] = useState<SlaPolicy[]>([]);
  const [loading, setLoading] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [editing, setEditing] = useState<SlaPolicy | null>(null);
  const [form] = Form.useForm();

  const fetchPolicies = async () => {
    setLoading(true);
    try {
      const data = await slaPolicyApi.getAll();
      setPolicies(data || []);
    } catch (error: any) {
      message.error(error.message || '加载 SLA 策略失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPolicies();
  }, []);

  const openEdit = (record: SlaPolicy) => {
    setEditing(record);
    form.setFieldsValue({ fixDays: record.fixDays, enabled: record.enabled });
    setEditOpen(true);
  };

  const handleSave = async () => {
    if (!editing) return;
    const values = await form.validateFields();
    try {
      await slaPolicyApi.update(editing.id, values);
      message.success('SLA 策略已更新');
      setEditOpen(false);
      fetchPolicies();
    } catch (error: any) {
      message.error(error.message || '保存失败');
    }
  };

  const columns = [
    { title: '危害等级', dataIndex: 'severity', key: 'severity' },
    {
      title: '修复期限（天）',
      dataIndex: 'fixDays',
      key: 'fixDays',
      render: (days: number) => <Text strong>{days}</Text>,
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      render: (enabled: boolean) => (enabled ? '是' : '否'),
    },
    {
      title: '操作',
      key: 'action',
      render: (_: unknown, record: SlaPolicy) => (
        <Button type="link" onClick={() => openEdit(record)}>编辑</Button>
      ),
    },
  ];

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 24 }}>
        <div>
          <Title level={4} style={{ margin: 0 }}>SLA 策略配置</Title>
          <Text type="secondary">新建漏洞时按危害等级自动计算 SLA 截止日期</Text>
        </div>
        <Button icon={<ReloadOutlined />} onClick={fetchPolicies} loading={loading}>刷新</Button>
      </div>

      <Card>
        <Table rowKey="id" columns={columns} dataSource={policies} loading={loading} pagination={false} />
      </Card>

      <Modal
        title={`编辑 SLA：${editing?.severity || ''}`}
        open={editOpen}
        onCancel={() => setEditOpen(false)}
        onOk={handleSave}
        okText="保存"
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="fixDays"
            label="修复期限（天）"
            rules={[{ required: true, message: '请输入天数' }]}
          >
            <InputNumber min={1} max={365} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default SlaPolicyManagement;
