import React, { useState, useEffect } from 'react';
import { Card, Typography, Table, Button, Modal, Form, Input, Select, message, Space } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, AppstoreOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get, post, put, del } from '../utils/api';
import { usePageStyles } from '../hooks/usePageStyles';
import { useBadgeStyles } from '../hooks/useBadgeStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { getLangBadgeStyle } from '../themes/langStyles';

const { Title, Text } = Typography;
const { Option } = Select;

interface Project {
  id: number;
  name: string;
  description: string;
  language: string;
  status: string;
  createTime: string;
  updateTime: string;
}

const Projects: React.FC = () => {
  const navigate = useNavigate();
  const ps = usePageStyles();
  const bs = useBadgeStyles();
  const tokens = useThemeTokens();
  const [projects, setProjects] = useState<Project[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isModalVisible, setIsModalVisible] = useState<boolean>(false);
  const [form] = Form.useForm();
  const [editingProject, setEditingProject] = useState<Project | null>(null);

  const fetchProjects = async () => {
    setIsLoading(true);
    try {
      const data = await get('/api/projects');
      setProjects(data);
    } catch (error) {
      message.error('获取项目列表失败');
      console.error('Error fetching projects:', error);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchProjects();
  }, []);

  const showModal = (project: Project | null = null) => {
    setEditingProject(project);
    if (project) {
      form.setFieldsValue({
        name: project.name,
        description: project.description,
        language: project.language,
        status: project.status,
      });
    } else {
      form.resetFields();
    }
    setIsModalVisible(true);
  };

  const handleCancel = () => {
    setIsModalVisible(false);
    setEditingProject(null);
  };

  const handleSubmit = async (values: any) => {
    try {
      if (editingProject) {
        await put(`/api/projects/${editingProject.id}`, values);
      } else {
        await post('/api/projects', values);
      }
      message.success(editingProject ? '项目更新成功' : '项目创建成功');
      setIsModalVisible(false);
      setEditingProject(null);
      fetchProjects();
    } catch (error) {
      message.error(editingProject ? '项目更新失败' : '项目创建失败');
      console.error('Error:', error);
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await del(`/api/projects/${id}`);
      message.success('项目删除成功');
      fetchProjects();
    } catch (error) {
      message.error('项目删除失败');
      console.error('Error:', error);
    }
  };

  const activeCount = projects.filter((p) => p.status === 'active').length;

  const columns = [
    {
      title: '项目名称',
      dataIndex: 'name',
      key: 'name',
      render: (text: string, record: Project) => (
        <span style={ps.link} onClick={() => navigate(`/projects/${record.id}`)}>
          {text}
        </span>
      ),
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
      render: (text: string) => (
        <Text style={{ fontSize: 12, color: tokens.color.text.secondary }} ellipsis={{ tooltip: text }}>
          {text || '—'}
        </Text>
      ),
    },
    {
      title: '语言',
      dataIndex: 'language',
      key: 'language',
      width: 110,
      render: (language: string) => {
        const style = getLangBadgeStyle(tokens, language);
        return (
          <span
            style={{
              fontSize: 11,
              padding: '2px 8px',
              borderRadius: 4,
              fontWeight: 500,
              ...style,
            }}
          >
            {language || '—'}
          </span>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (status: string) => (
        <span
          style={{
            fontSize: 11,
            padding: '2px 8px',
            borderRadius: 4,
            fontWeight: 500,
            ...(status === 'active' ? ps.activeStatusTag : ps.inactiveStatusTag),
          }}
        >
          {status === 'active' ? '活跃' : '非活跃'}
        </span>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'createTime',
      key: 'createTime',
      width: 160,
      render: (time: string) => (
        <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>
          {time ? new Date(time).toLocaleString('zh-CN', { hour12: false }) : '—'}
        </Text>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 130,
      render: (_: any, record: Project) => (
        <Space size={6}>
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => showModal(record)}
            style={{ fontSize: 11, height: 26, padding: '0 8px', borderRadius: 6 }}
          >
            编辑
          </Button>
          <Button
            size="small"
            danger
            icon={<DeleteOutlined />}
            onClick={() => handleDelete(record.id)}
            style={{ fontSize: 11, height: 26, padding: '0 8px', borderRadius: 6 }}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px' }}>
      {/* 页头 */}
      <div style={{ marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={ps.pageHeaderIcon}>
              <AppstoreOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
            </div>
            <div>
              <Title level={4} style={{ fontWeight: 600, margin: 0, color: tokens.color.text.primary, lineHeight: 1.4 }}>
                项目管理
              </Title>
              <Text type="secondary" style={{ fontSize: 12 }}>
                管理所有项目的基础信息与状态
              </Text>
            </div>
          </div>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={() => showModal()}
            style={{ borderRadius: 8, height: 36, padding: '0 16px' }}
          >
            新建项目
          </Button>
        </div>
      </div>

      {/* 统计条 */}
      <div style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 5,
            padding: '5px 14px',
            borderRadius: 20,
            background: tokens.color.bg.muted,
            border: `1px solid ${tokens.color.border.default}`,
            fontSize: 12,
            color: tokens.color.text.secondary,
          }}
        >
          <span style={{ fontWeight: 600, color: tokens.color.primary }}>{projects.length}</span>
          <span>个项目</span>
        </div>
        <div style={bs.statChipSuccess}>
          <span style={{ fontWeight: 600, color: tokens.color.status.success }}>{activeCount}</span>
          <span>个活跃</span>
        </div>
      </div>

      {/* 项目表格 */}
      <Card
        style={ps.card}
        styles={{ body: { padding: 0 } }}
      >
        <Table
          columns={columns}
          dataSource={projects}
          rowKey="id"
          loading={isLoading}
          pagination={{ pageSize: 10, size: 'small' }}
          size="small"
        />
      </Card>

      {/* 创建/编辑项目模态框 */}
      <Modal
        title={
          <div style={{ fontWeight: 600, fontSize: 15, color: tokens.color.text.primary }}>
            {editingProject ? '编辑项目' : '新建项目'}
          </div>
        }
        open={isModalVisible}
        onCancel={handleCancel}
        footer={null}
        width={480}
        styles={{ body: { paddingTop: 8 } }}
      >
        <Form form={form} layout="vertical" onFinish={handleSubmit}>
          <Form.Item
            name="name"
            label={<span style={{ fontSize: 13, fontWeight: 500 }}>项目名称</span>}
            rules={[{ required: true, message: '请输入项目名称' }]}
          >
            <Input placeholder="请输入项目名称" style={{ borderRadius: 8 }} />
          </Form.Item>

          <Form.Item
            name="description"
            label={<span style={{ fontSize: 13, fontWeight: 500 }}>项目描述</span>}
            rules={[{ required: true, message: '请输入项目描述' }]}
          >
            <Input.TextArea rows={3} placeholder="请输入项目描述" style={{ borderRadius: 8 }} />
          </Form.Item>

          <Form.Item
            name="language"
            label={<span style={{ fontSize: 13, fontWeight: 500 }}>编程语言</span>}
            rules={[{ required: true, message: '请选择编程语言' }]}
          >
            <Select placeholder="请选择编程语言">
              <Option value="java">Java</Option>
              <Option value="javascript">JavaScript</Option>
              <Option value="python">Python</Option>
              <Option value="csharp">C#</Option>
              <Option value="cpp">C++</Option>
              <Option value="go">Go</Option>
              <Option value="php">PHP</Option>
            </Select>
          </Form.Item>

          <Form.Item
            name="status"
            label={<span style={{ fontSize: 13, fontWeight: 500 }}>项目状态</span>}
            rules={[{ required: true, message: '请选择项目状态' }]}
          >
            <Select placeholder="请选择项目状态">
              <Option value="active">活跃</Option>
              <Option value="inactive">非活跃</Option>
            </Select>
          </Form.Item>

          <Form.Item style={{ textAlign: 'right', marginBottom: 0 }}>
            <Button onClick={handleCancel} style={{ marginRight: 8, borderRadius: 8 }}>
              取消
            </Button>
            <Button type="primary" htmlType="submit" style={{ borderRadius: 8 }}>
              {editingProject ? '更新' : '创建'}
            </Button>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default Projects;
