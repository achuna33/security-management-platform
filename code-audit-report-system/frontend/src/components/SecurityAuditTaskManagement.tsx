// @ts-nocheck
import React, { useCallback, useEffect, useState } from 'react';
import {
  Button, Card, Form, Input, Modal, Select, Space, Table, Tag, Typography, message,
} from 'antd';
import {
  CheckOutlined, ReloadOutlined, UserAddOutlined, EyeOutlined,
} from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { securityAuditTaskApi } from '../services/api';

const { Title, Paragraph, Text } = Typography;
const { TextArea } = Input;

interface SecurityAuditTask {
  id: number;
  requirementId: number;
  requirementName?: string;
  projectId?: number;
  projectName?: string;
  systemId?: number;
  systemName?: string;
  title: string;
  description?: string;
  selectedDesignNames?: string;
  status: string;
  assigneeId?: number;
  assigneeName?: string;
  createdByName?: string;
  resultNotes?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface AssigneeOption {
  id: number;
  username: string;
  role?: string;
}

const STATUS_MAP: Record<string, { label: string; color: string }> = {
  pending: { label: '待处理', color: 'orange' },
  in_progress: { label: '进行中', color: 'processing' },
  completed: { label: '已完成', color: 'success' },
  cancelled: { label: '已取消', color: 'default' },
};

const formatDate = (value?: string) => {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '-';
  return date.toLocaleString('zh-CN', { hour12: false });
};

const SecurityAuditTaskManagement: React.FC = () => {
  const navigate = useNavigate();
  const [tasks, setTasks] = useState<SecurityAuditTask[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string | undefined>();
  const [assignees, setAssignees] = useState<AssigneeOption[]>([]);
  const [detailOpen, setDetailOpen] = useState(false);
  const [current, setCurrent] = useState<SecurityAuditTask | null>(null);
  const [assignOpen, setAssignOpen] = useState(false);
  const [completeOpen, setCompleteOpen] = useState(false);
  const [assignForm] = Form.useForm();
  const [completeForm] = Form.useForm();

  const fetchTasks = useCallback(async () => {
    setLoading(true);
    try {
      const data = await securityAuditTaskApi.list(statusFilter);
      setTasks(Array.isArray(data) ? data : data?.data || []);
    } catch (error: any) {
      message.error(error?.message || '加载安全审计任务失败');
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  const fetchAssignees = useCallback(async () => {
    try {
      const data = await securityAuditTaskApi.listAssignees();
      setAssignees(Array.isArray(data) ? data : data?.data || []);
    } catch {
      // ignore — assign modal will show empty list
    }
  }, []);

  useEffect(() => {
    fetchTasks();
    fetchAssignees();
  }, [fetchTasks, fetchAssignees]);

  const openDetail = (record: SecurityAuditTask) => {
    setCurrent(record);
    setDetailOpen(true);
  };

  const openAssign = (record: SecurityAuditTask) => {
    setCurrent(record);
    assignForm.setFieldsValue({ assigneeId: record.assigneeId });
    setAssignOpen(true);
  };

  const openComplete = (record: SecurityAuditTask) => {
    setCurrent(record);
    completeForm.setFieldsValue({ resultNotes: record.resultNotes || '' });
    setCompleteOpen(true);
  };

  const handleClaim = async (record: SecurityAuditTask) => {
    try {
      await securityAuditTaskApi.claim(record.id);
      message.success('已认领任务');
      fetchTasks();
    } catch (error: any) {
      message.error(error?.message || '认领失败');
    }
  };

  const handleAssign = async () => {
    if (!current) return;
    try {
      const values = await assignForm.validateFields();
      await securityAuditTaskApi.assign(current.id, values.assigneeId);
      message.success('指派成功');
      setAssignOpen(false);
      fetchTasks();
    } catch (error: any) {
      if (error?.errorFields) return;
      message.error(error?.message || '指派失败');
    }
  };

  const handleComplete = async () => {
    if (!current) return;
    try {
      const values = await completeForm.validateFields();
      await securityAuditTaskApi.updateStatus(current.id, 'completed', values.resultNotes);
      message.success('任务已完成');
      setCompleteOpen(false);
      fetchTasks();
    } catch (error: any) {
      if (error?.errorFields) return;
      message.error(error?.message || '更新失败');
    }
  };

  const handleStart = async (record: SecurityAuditTask) => {
    try {
      await securityAuditTaskApi.updateStatus(record.id, 'in_progress');
      message.success('已开始处理');
      fetchTasks();
    } catch (error: any) {
      message.error(error?.message || '更新失败');
    }
  };

  const columns = [
    {
      title: '任务',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (text: string, record: SecurityAuditTask) => (
        <Button type="link" onClick={() => openDetail(record)} style={{ padding: 0 }}>
          {text}
        </Button>
      ),
    },
    {
      title: '应用系统',
      dataIndex: 'systemName',
      key: 'systemName',
      width: 140,
      render: (v: string) => v || '-',
    },
    {
      title: '安全设计',
      dataIndex: 'selectedDesignNames',
      key: 'selectedDesignNames',
      ellipsis: true,
      render: (v: string) => v || '-',
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (status: string) => {
        const meta = STATUS_MAP[status] || { label: status, color: 'default' };
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '处理人',
      dataIndex: 'assigneeName',
      key: 'assigneeName',
      width: 120,
      render: (v: string) => v || <Text type="secondary">未指派</Text>,
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 170,
      render: formatDate,
    },
    {
      title: '操作',
      key: 'actions',
      width: 280,
      render: (_: unknown, record: SecurityAuditTask) => (
        <Space wrap size="small">
          <Button size="small" icon={<EyeOutlined />} onClick={() => openDetail(record)}>
            详情
          </Button>
          {record.status === 'pending' && !record.assigneeId && (
            <Button size="small" type="primary" onClick={() => handleClaim(record)}>
              认领
            </Button>
          )}
          {record.status === 'pending' && (
            <Button size="small" onClick={() => handleStart(record)}>
              开始
            </Button>
          )}
          {record.status !== 'completed' && record.status !== 'cancelled' && (
            <>
              <Button size="small" icon={<UserAddOutlined />} onClick={() => openAssign(record)}>
                指派
              </Button>
              <Button size="small" icon={<CheckOutlined />} onClick={() => openComplete(record)}>
                完成
              </Button>
            </>
          )}
          {record.requirementId && (
            <Button
              size="small"
              type="link"
              onClick={() => navigate(`/start-review/${record.requirementId}`)}
            >
              需求
            </Button>
          )}
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: 24 }}>
      <Card>
        <Space style={{ width: '100%', justifyContent: 'space-between', marginBottom: 16 }} wrap>
          <div>
            <Title level={4} style={{ margin: 0 }}>安全审计任务</Title>
            <Text type="secondary">需求评审勾选安全设计并完成后，自动为安全人员创建测试任务</Text>
          </div>
          <Space>
            <Select
              allowClear
              placeholder="按状态筛选"
              style={{ width: 160 }}
              value={statusFilter}
              onChange={(v) => setStatusFilter(v)}
              options={[
                { value: 'pending', label: '待处理' },
                { value: 'in_progress', label: '进行中' },
                { value: 'completed', label: '已完成' },
                { value: 'cancelled', label: '已取消' },
              ]}
            />
            <Button icon={<ReloadOutlined />} onClick={fetchTasks} loading={loading}>
              刷新
            </Button>
          </Space>
        </Space>

        <Table
          rowKey="id"
          loading={loading}
          columns={columns}
          dataSource={tasks}
          pagination={{ pageSize: 10, showSizeChanger: true }}
        />
      </Card>

      <Modal
        title="任务详情"
        open={detailOpen}
        onCancel={() => setDetailOpen(false)}
        footer={<Button onClick={() => setDetailOpen(false)}>关闭</Button>}
        width={720}
      >
        {current && (
          <>
            <Paragraph><Text strong>标题：</Text>{current.title}</Paragraph>
            <Paragraph><Text strong>需求：</Text>{current.requirementName || current.requirementId}</Paragraph>
            <Paragraph><Text strong>应用系统：</Text>{current.systemName || '-'}</Paragraph>
            <Paragraph><Text strong>审计项目：</Text>{current.projectName || '-'}</Paragraph>
            <Paragraph><Text strong>安全设计：</Text>{current.selectedDesignNames || '-'}</Paragraph>
            <Paragraph><Text strong>状态：</Text>
              <Tag color={(STATUS_MAP[current.status] || {}).color}>
                {(STATUS_MAP[current.status] || {}).label || current.status}
              </Tag>
            </Paragraph>
            <Paragraph><Text strong>处理人：</Text>{current.assigneeName || '未指派'}</Paragraph>
            <Paragraph><Text strong>创建人：</Text>{current.createdByName || '-'}</Paragraph>
            <Paragraph><Text strong>创建时间：</Text>{formatDate(current.createdAt)}</Paragraph>
            <Paragraph><Text strong>任务说明：</Text></Paragraph>
            <pre style={{
              whiteSpace: 'pre-wrap',
              background: '#f7f8fa',
              padding: 12,
              borderRadius: 8,
              maxHeight: 280,
              overflow: 'auto',
            }}>
              {current.description || '-'}
            </pre>
            {current.resultNotes && (
              <>
                <Paragraph style={{ marginTop: 12 }}><Text strong>测试结论：</Text></Paragraph>
                <pre style={{ whiteSpace: 'pre-wrap', background: '#f7f8fa', padding: 12, borderRadius: 8 }}>
                  {current.resultNotes}
                </pre>
              </>
            )}
          </>
        )}
      </Modal>

      <Modal
        title="指派安全人员"
        open={assignOpen}
        onCancel={() => setAssignOpen(false)}
        onOk={handleAssign}
        okText="确认指派"
      >
        <Form form={assignForm} layout="vertical">
          <Form.Item
            name="assigneeId"
            label="安全人员"
            rules={[{ required: true, message: '请选择安全人员' }]}
          >
            <Select
              placeholder="选择代码审计 / 渗透测试人员"
              options={assignees.map((u) => ({
                value: u.id,
                label: `${u.username}${u.role ? `（${u.role}）` : ''}`,
              }))}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="完成安全测试"
        open={completeOpen}
        onCancel={() => setCompleteOpen(false)}
        onOk={handleComplete}
        okText="标记完成"
      >
        <Form form={completeForm} layout="vertical">
          <Form.Item
            name="resultNotes"
            label="测试结论"
            rules={[{ required: true, message: '请填写测试结论' }]}
          >
            <TextArea rows={5} placeholder="请填写安全测试结论与发现" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default SecurityAuditTaskManagement;
