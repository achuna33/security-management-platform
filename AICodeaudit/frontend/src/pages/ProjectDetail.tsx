import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { Card, Typography, Button, Modal, Form, Input, Select, message, Space, Table, Tag } from 'antd';
import { PlusOutlined, LeftOutlined, DeleteOutlined } from '@ant-design/icons';
import { get, post, del } from '../utils/api';

const { Title, Text } = Typography;
const { Option } = Select;

// 项目接口定义
interface Project {
  id: number;
  name: string;
  description: string;
  language: string;
  status: string;
  createTime: string;
  updateTime: string;
}

// 审计任务接口定义
interface AuditTask {
  id: number;
  name: string;
  scanType: string;
  status: string;
  startTime: string;
  endTime: string;
  resultSummary: string;
  filePath: string;
  projectId: number;
}

// 项目详情页面组件
const ProjectDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [project, setProject] = useState<Project | null>(null);
  const [auditTasks, setAuditTasks] = useState<AuditTask[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isModalVisible, setIsModalVisible] = useState<boolean>(false);
  const [form] = Form.useForm();

  // 获取项目详情
  const fetchProjectDetail = async () => {
    if (!id) return;
    
    setIsLoading(true);
    try {
      const data = await get(`/api/projects/${id}`);
      setProject(data);
    } catch (error) {
      message.error('获取项目详情失败');
      console.error('Error fetching project detail:', error);
    } finally {
      setIsLoading(false);
    }
  };

  // 获取项目的审计任务列表
  const fetchAuditTasks = async () => {
    if (!id) return;
    
    setIsLoading(true);
    try {
      const data = await get(`/api/audit-tasks?projectId=${id}`);
      setAuditTasks(data);
    } catch (error) {
      message.error('获取审计任务列表失败');
      console.error('Error fetching audit tasks:', error);
    } finally {
      setIsLoading(false);
    }
  };

  // 组件挂载时获取数据
  useEffect(() => {
    fetchProjectDetail();
    fetchAuditTasks();
  }, [id]);

  // 返回项目列表
  const handleBack = () => {
    navigate('/projects');
  };

  // 打开创建审计任务模态框
  const showModal = () => {
    setIsModalVisible(true);
  };

  // 关闭模态框
  const handleCancel = () => {
    setIsModalVisible(false);
    form.resetFields();
  };

  // 提交创建审计任务表单
  const handleSubmit = async (values: any) => {
    if (!id) return;
    
    try {
      // 添加projectId到请求数据中
      const taskData = { ...values, projectId: parseInt(id) };
      
      const response = await fetch('/api/audit-tasks', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(taskData)
      });

      if (response.ok) {
        message.success('审计任务创建成功');
        setIsModalVisible(false);
        form.resetFields();
        fetchAuditTasks(); // 重新获取审计任务列表
      } else {
        message.error('审计任务创建失败');
      }
    } catch (error) {
      message.error('审计任务创建失败');
      console.error('Error creating audit task:', error);
    }
  };

  // 删除审计任务
  const handleDeleteTask = async (taskId: number) => {
    try {
      await del(`/api/audit-tasks/${taskId}`);
      message.success('审计任务删除成功');
      fetchAuditTasks(); // 重新获取审计任务列表
    } catch (error) {
      message.error('审计任务删除失败');
      console.error('Error deleting audit task:', error);
    }
  };

  // 审计任务表格列定义
  const taskColumns = [
    {
      title: '任务名称',
      dataIndex: 'name',
      key: 'name',
      render: (text: string) => <Text strong>{text}</Text>
    },
    {
      title: '扫描类型',
      dataIndex: 'scanType',
      key: 'scanType',
      render: (type: string) => (
        <Tag color={type === 'static' ? 'blue' : 'purple'}>
          {type === 'static' ? '静态扫描' : '动态扫描'}
        </Tag>
      )
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (status: string) => {
        let color = 'default';
        let text = '未知';
        
        switch (status) {
          case 'pending':
            color = 'orange';
            text = '待执行';
            break;
          case 'running':
            color = 'blue';
            text = '运行中';
            break;
          case 'completed':
            color = 'green';
            text = '已完成';
            break;
          case 'failed':
            color = 'red';
            text = '失败';
            break;
        }
        
        return <Tag color={color}>{text}</Tag>;
      }
    },
    {
      title: '开始时间',
      dataIndex: 'startTime',
      key: 'startTime',
      render: (time: string) => time ? new Date(time).toLocaleString() : '-' 
    },
    {
      title: '结束时间',
      dataIndex: 'endTime',
      key: 'endTime',
      render: (time: string) => time ? new Date(time).toLocaleString() : '-' 
    },
    {
      title: '操作',
      key: 'action',
      render: (_: any, record: AuditTask) => (
        <Space size="middle">
          <Button 
            type="danger" 
            icon={<DeleteOutlined />} 
            size="small"
            onClick={() => handleDeleteTask(record.id)}
          >
            删除
          </Button>
        </Space>
      )
    }
  ];

  return (
    <div style={{ padding: '20px' }}>
      {/* 页面标题和返回按钮 */}
      <div style={{ display: 'flex', alignItems: 'center', marginBottom: '32px' }}>
        <Button 
          type="text" 
          icon={<LeftOutlined />} 
          onClick={handleBack}
          style={{ marginRight: '16px' }}
        >
          返回项目列表
        </Button>
        <Title level={2} style={{ fontWeight: 700, marginBottom: 0 }}>
          项目详情
        </Title>
      </div>

      {isLoading ? (
        <Text>加载中...</Text>
      ) : (
        <>
          {/* 项目基本信息卡片 */}
          <Card hoverable style={{ borderRadius: '8px', marginBottom: '24px' }}>
            <Title level={3} style={{ marginBottom: '16px' }}>{project?.name}</Title>
            <Space direction="vertical" style={{ width: '100%' }}>
              <div>
                <Text strong>项目描述：</Text>
                <Text>{project?.description}</Text>
              </div>
              <div>
                <Text strong>项目语言：</Text>
                <Text>{project?.language}</Text>
              </div>
              <div>
                <Text strong>项目状态：</Text>
                <Tag color={project?.status === 'active' ? 'green' : 'orange'}>
                  {project?.status === 'active' ? '活跃' : '非活跃'}
                </Tag>
              </div>
              <div>
                <Text strong>创建时间：</Text>
                <Text>{project?.createTime ? new Date(project.createTime).toLocaleString() : '-'}</Text>
              </div>
              <div>
                <Text strong>更新时间：</Text>
                <Text>{project?.updateTime ? new Date(project.updateTime).toLocaleString() : '-'}</Text>
              </div>
            </Space>
          </Card>

          {/* 审计任务列表卡片 */}
          <Card 
            hoverable 
            style={{ borderRadius: '8px', marginBottom: '24px' }}
            title={
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <Text strong>审计任务列表</Text>
                <Button 
                  type="primary" 
                  icon={<PlusOutlined />}
                  onClick={showModal}
                >
                  创建审计任务
                </Button>
              </div>
            }
          >
            <Table 
              columns={taskColumns} 
              dataSource={auditTasks} 
              rowKey="id" 
              loading={isLoading}
              pagination={{ pageSize: 10 }}
            />
          </Card>
        </>
      )}

      {/* 创建审计任务模态框 */}
      <Modal
        title="创建审计任务"
        open={isModalVisible}
        onCancel={handleCancel}
        footer={null}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSubmit}
        >
          <Form.Item
            name="name"
            label="任务名称"
            rules={[{ required: true, message: '请输入任务名称' }]}
          >
            <Input placeholder="请输入任务名称" />
          </Form.Item>

          <Form.Item
            name="scanType"
            label="扫描类型"
            rules={[{ required: true, message: '请选择扫描类型' }]}
          >
            <Select placeholder="请选择扫描类型">
              <Option value="static">静态扫描</Option>
              <Option value="dynamic">动态扫描</Option>
            </Select>
          </Form.Item>

          <Form.Item
            name="filePath"
            label="文件路径"
            rules={[{ required: true, message: '请输入文件路径' }]}
          >
            <Input placeholder="请输入文件路径" />
          </Form.Item>

          <Form.Item style={{ textAlign: 'right' }}>
            <Button onClick={handleCancel} style={{ marginRight: 8 }}>
              取消
            </Button>
            <Button type="primary" htmlType="submit">
              创建
            </Button>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default ProjectDetail;