// @ts-nocheck
import React, { useState, useEffect } from 'react';
import { Button, Table, Modal, Form, Input, Select, message, Typography, Card, Spin, Tag, Space } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, FileTextOutlined, DownOutlined, UpOutlined, SearchOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { projectApi, userApi, vulnerabilityApi, systemApi } from '../services/api';
import PeriodStatisticsPanel from './common/PeriodStatisticsPanel';
import type { PeriodVulnerabilityItem } from './common/PeriodStatisticsPanel';
import 'antd/dist/reset.css';

const { ColumnType } = Table;
const { TextArea } = Input;

// 格式化日期函数
const formatDate = (dateString: string) => {
  const date = new Date(dateString);
  return date.toLocaleString();
};

export interface User {
  id: string;
  username: string;
  email: string;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  owner: User;
  createdAt: string;
  updatedAt: string;
  status: 'active' | 'completed' | 'archived';
}

const ProjectManagement: React.FC = () => {
  const [projects, setProjects] = useState<Project[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadingProjects, setLoadingProjects] = useState(false);
  const [modalVisible, setModalVisible] = useState(false);
  const [isEdit, setIsEdit] = useState(false);
  const [currentProject, setCurrentProject] = useState<Partial<Project>>({});
  const [modalLoading, setModalLoading] = useState(false);
  const [deleteModalVisible, setDeleteModalVisible] = useState(false);
  const [projectIdToDelete, setProjectIdToDelete] = useState<string>('');
  // 新增状态：跟踪展开的行和系统版本信息
  const [expandedRowKeys, setExpandedRowKeys] = useState<string[]>([]);
  const [systemVersions, setSystemVersions] = useState<Record<string, any[]>>({});
  const [loadingVersions, setLoadingVersions] = useState<Record<string, boolean>>({});
  // 新增状态：系统名称搜索关键词
  const [systemNameSearch, setSystemNameSearch] = useState<string>('');
  const [filteredProjects, setFilteredProjects] = useState<Project[]>([]);
  const [vulnSummaries, setVulnSummaries] = useState<Record<string, { total: number; active: number }>>({});
  const [systemIdByName, setSystemIdByName] = useState<Record<string, number>>({});
  const [systemOptions, setSystemOptions] = useState<Array<{ id: number; systemName: string; systemOwner?: string }>>([]);
  const [form] = Form.useForm();
  const navigate = useNavigate();

  // 从API获取用户数据和项目数据
  useEffect(() => {
    const fetchData = async () => {
      setLoading(true);
      try {
        const [projectsData, usersData, systemsData] = await Promise.all([
          projectApi.getAllProjects(),
          userApi.getAllUsers(),
          systemApi.getAllSystemsWithSummary().catch(() => []),
        ]);
        setProjects(projectsData || []);
        setFilteredProjects(projectsData || []); // 初始化过滤后的项目列表
        setUsers(usersData || []);
        const options = (systemsData || [])
          .filter((s: any) => s?.systemName)
          .map((s: any) => ({
            id: s.id,
            systemName: s.systemName,
            systemOwner: s.systemOwner,
          }));
        setSystemOptions(options);
        const nameMap: Record<string, number> = {};
        options.forEach((s) => {
          nameMap[s.systemName] = s.id;
        });
        setSystemIdByName(nameMap);
        const summaries: Record<string, { total: number; active: number }> = {};
        await Promise.all((projectsData || []).map(async (p: Project) => {
          try {
            const s = await projectApi.getVulnerabilitySummary(String(p.id));
            summaries[p.id] = { total: s.totalVulnerabilities, active: s.activeVulnerabilities };
          } catch {
            summaries[p.id] = { total: 0, active: 0 };
          }
        }));
        setVulnSummaries(summaries);
      } catch (error) {
        console.error('获取数据失败:', error);
        message.error('获取数据失败，请稍后重试');
        // 确保数据数组不为undefined，避免渲染错误
        setProjects([]);
        setUsers([]);
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, []);

  // 系统名称模糊搜索逻辑
  useEffect(() => {
    if (systemNameSearch) {
      const filtered = projects.filter(project => 
        project.name.toLowerCase().includes(systemNameSearch.toLowerCase())
      );
      setFilteredProjects(filtered);
    } else {
      setFilteredProjects(projects);
    }
  }, [projects, systemNameSearch]);
  
  // 处理行展开/折叠
  const handleRowExpand = async (expanded: boolean, record: Project) => {
    try {
      if (expanded) {
        setExpandedRowKeys([...expandedRowKeys, record.id]);
        
        // 如果没有加载过该系统的版本信息，则加载
        if (!systemVersions[record.name]) {
          setLoadingVersions(prev => ({ ...prev, [record.name]: true }));
          // 使用新的API端点获取版本统计信息
          const versions = await vulnerabilityApi.getVersionStatistics(record.name);
          setSystemVersions(prev => ({ ...prev, [record.name]: versions }));
          setLoadingVersions(prev => ({ ...prev, [record.name]: false }));
        }
      } else {
        setExpandedRowKeys(expandedRowKeys.filter(id => id !== record.id));
      }
    } catch (error) {
      console.error('Failed to load system versions:', error);
      message.error('加载版本信息失败');
      setLoadingVersions(prev => ({ ...prev, [record.name]: false }));
    }
  };
  
  // 打开创建项目模态框
  const handleCreateProject = () => {
    setIsEdit(false);
    setCurrentProject({});
    form.resetFields();
    form.setFieldsValue({ status: 'active' });
    setModalVisible(true);
  };

  const getSelectableSystems = () => {
    if (isEdit && currentProject.name) {
      const currentName = currentProject.name;
      const exists = systemOptions.some((s) => s.systemName === currentName);
      if (!exists) {
        return [{ id: 0, systemName: currentName }, ...systemOptions];
      }
      return systemOptions;
    }
    const usedNames = new Set(projects.map((p) => p.name));
    return systemOptions.filter((s) => !usedNames.has(s.systemName));
  };

  const handleSystemNameChange = (systemName: string) => {
    const matched = systemOptions.find((s) => s.systemName === systemName);
    if (matched?.systemOwner) {
      form.setFieldsValue({ owner: matched.systemOwner });
    }
  };

  // 打开编辑项目模态框
  const handleEditProject = (record: Project) => {
    setIsEdit(true);
    setCurrentProject({ ...record });
    form.setFieldsValue({
      name: record.name,
      description: record.description,
      status: record.status,
      owner: record.owner?.username || ''
    });
    setModalVisible(true);
  };

  // 保存项目
  const handleModalOk = async () => {
    try {
      const formValues = await form.validateFields();
      
      const projectData = {
        name: formValues.name,
        description: formValues.description,
        status: formValues.status,
        owner: formValues.owner
      };

      setModalLoading(true);
      
      if (isEdit && currentProject.id) {
        // 编辑项目
        await projectApi.updateProject(currentProject.id, projectData);
        message.success('项目更新成功');
      } else {
        // 创建新项目
        await projectApi.createProject(projectData);
        message.success('项目创建成功');
      }

      // 重新获取项目数据
      const projectsData = await projectApi.getAllProjects();
      setProjects(projectsData || []);
      
      setModalVisible(false);
      form.resetFields();
    } catch (error) {
      console.error('保存项目失败:', error);
      message.error(isEdit ? '项目更新失败' : '项目创建失败');
    } finally {
      setModalLoading(false);
    }
  };

  // 删除项目
  const handleDeleteProject = (id: string) => {
    setProjectIdToDelete(id);
    setDeleteModalVisible(true);
  };

  // 确认删除项目
  const handleDeleteConfirm = async () => {
    try {
      setLoading(true);
      await projectApi.deleteProject(projectIdToDelete);
      
      // 重新获取项目数据
      const projectsData = await projectApi.getAllProjects();
      setProjects(projectsData || []);
      
      message.success('项目删除成功');
      setDeleteModalVisible(false);
    } catch (error) {
      console.error('删除项目失败:', error);
      message.error('项目删除失败');
    } finally {
      setLoading(false);
    }
  };

  // 渲染系统版本信息
  const renderSystemVersions = (record: Project) => {
    const versions = systemVersions[record.name] || [];
    const isLoading = loadingVersions[record.name];

    return (
      <Card size="small" title="系统版本信息" style={{ margin: 0 }}>
        {isLoading ? (
          <div style={{ display: 'flex', justifyContent: 'center', padding: 20 }}>
            <Spin size="small" />
          </div>
        ) : (
          <div>
            <p>该系统共有 <strong>{versions.length}</strong> 个版本</p>
            <div style={{ marginTop: 10 }}>
              {/* 使用列表展示版本统计信息，避免嵌套Table */}
              {versions.map((version) => (
                <div key={version.version} style={{ 
                  display: 'flex', 
                  justifyContent: 'space-between', 
                  alignItems: 'center', 
                  padding: '8px 0', 
                  borderBottom: '1px solid #f0f0f0' 
                }}>
                  <Button 
                    type="default" 
                    size="small" 
                    style={{ cursor: 'pointer' }}
                    onClick={() => navigate(`/reports/create?systemName=${encodeURIComponent(record.name)}&systemVersion=${encodeURIComponent(version.version)}`)}
                  >
                    {version.version}
                  </Button>
                  <div style={{ display: 'flex', gap: '24px' }}>
                    <div>
                      <span>版本存在漏洞个数: </span>
                      <strong>{version.totalVulnerabilities}</strong>
                    </div>
                    <div>
                      <span>未修复漏洞个数: </span>
                      <strong style={{ color: version.unfixedVulnerabilities > 0 ? '#ff4d4f' : '#52c41a' }}>
                        {version.unfixedVulnerabilities}
                      </strong>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </Card>
    );
  };

  const columns: ColumnType<Project>[] = [
    {
      title: '系统名称',
      dataIndex: 'name',
      key: 'name',
      render: (text: string, record: any) => {
        const systemId = systemIdByName[text];
        return (
          <div style={{ cursor: 'pointer', display: 'flex', alignItems: 'center' }}>
            {expandedRowKeys.includes(record.id) ? (
              <UpOutlined style={{ marginRight: 8 }} />
            ) : (
              <DownOutlined style={{ marginRight: 8 }} />
            )}
            {systemId ? (
              <Button
                type="link"
                style={{ padding: 0, height: 'auto' }}
                onClick={(e) => {
                  e.stopPropagation();
                  navigate(`/systems/${systemId}`);
                }}
              >
                {text}
              </Button>
            ) : text}
          </div>
        );
      },
    },
    { title: '描述', dataIndex: 'description', key: 'description' },
    { title: '负责人', dataIndex: 'owner', key: 'owner', render: (owner: User) => owner?.username || '未设置' },
    { 
      title: '状态', 
      dataIndex: 'status', 
      key: 'status', 
      render: (status: string) => {
        const statusMap = {
          active: { text: '进行中', color: '#52c41a' },
          completed: { text: '已完成', color: '#1890ff' },
          archived: { text: '已归档', color: '#faad14' }
        };
        const statusInfo = statusMap[status as keyof typeof statusMap] || { text: status, color: '#d9d9d9' };
        return (
          <span style={{ 
            padding: '2px 8px', 
            borderRadius: '4px', 
            backgroundColor: `${statusInfo.color}20`, 
            color: statusInfo.color,
            border: `1px solid ${statusInfo.color}`
          }}>
            {statusInfo.text}
          </span>
        );
      }
    },
    { title: '创建时间', dataIndex: 'createdAt', key: 'createdAt', render: (text) => formatDate(text) },
    {
      title: '关联漏洞',
      key: 'vulns',
      render: (_: unknown, record: Project) => {
        const s = vulnSummaries[record.id];
        if (!s) return '-';
        return (
          <Button
            type="link"
            style={{ padding: 0 }}
            onClick={() => navigate(`/vulnerabilities?projectId=${record.id}`)}
          >
            {s.active} 进行中 / {s.total} 总计
          </Button>
        );
      },
    },
    {
      title: '操作',
      key: 'action',
      render: (_, record) => (
        <Space size="small">
          <Button 
            type="text" 
            icon={<EditOutlined />} 
            onClick={() => handleEditProject(record)}
            disabled={loading}
            style={{ marginRight: '8px' }}
          >
            编辑
          </Button>
          <Button 
            type="text" 
            icon={<FileTextOutlined />} 
            onClick={() => {
              window.location.href = `/reports/create?projectId=${record.id}&projectName=${encodeURIComponent(record.name)}`;
            }}
            disabled={loading}
            style={{ marginRight: '8px' }}
          >
            生成报告
          </Button>
          <Button 
            type="text" 
            icon={<DeleteOutlined />} 
            onClick={() => handleDeleteProject(record.id)}
            danger
            disabled={loading}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div className="project-management" style={{ padding: '24px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <Typography.Title level={2}>项目管理</Typography.Title>
        <Space>
          <Input
            placeholder="系统名称模糊搜索"
            prefix={<SearchOutlined />}
            value={systemNameSearch}
            onChange={(e) => setSystemNameSearch(e.target.value)}
            style={{ width: 200 }}
          />
          <Button type="primary" onClick={handleCreateProject}>
            <PlusOutlined /> 创建项目
          </Button>
        </Space>
      </div>

      <PeriodStatisticsPanel
        mode="vulnerabilities"
        refreshKey={systemNameSearch}
        filterItem={(item) => {
          const v = item as PeriodVulnerabilityItem;
          if (!systemNameSearch) return true;
          return (v.systemName || '').toLowerCase().includes(systemNameSearch.toLowerCase());
        }}
      />

      <Table
        columns={columns}
        dataSource={filteredProjects}
        rowKey="id"
        expandable={{
          expandedRowKeys,
          expandedRowRender: renderSystemVersions,
          onExpand: handleRowExpand
        }}
        loading={loading}
      />

      {/* 项目创建/编辑模态框 */}
      <Modal
        title={isEdit ? '编辑项目' : '创建项目'}
        open={modalVisible}
        onCancel={() => setModalVisible(false)}
        onOk={handleModalOk}
        confirmLoading={modalLoading}
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{ status: 'active' }}
        >
          <Form.Item
            name="name"
            label="系统名称"
            rules={[{ required: true, message: '请选择系统名称' }]}
          >
            <Select
              showSearch
              placeholder="请选择系统名称"
              optionFilterProp="label"
              onChange={handleSystemNameChange}
              notFoundContent={getSelectableSystems().length === 0 ? '暂无可用系统，请先在应用系统中创建' : undefined}
            >
              {getSelectableSystems().map((system) => (
                <Select.Option
                  key={system.id || system.systemName}
                  value={system.systemName}
                  label={system.systemName}
                >
                  {system.systemName}
                </Select.Option>
              ))}
            </Select>
          </Form.Item>

          <Form.Item
            name="description"
            label="系统描述"
          >
            <TextArea rows={4} placeholder="请输入系统描述" />
          </Form.Item>

          <Form.Item
            name="status"
            label="项目状态"
            rules={[{ required: true, message: '请选择项目状态' }]}
          >
            <Select placeholder="请选择项目状态">
              <Select.Option value="active">进行中</Select.Option>
              <Select.Option value="completed">已完成</Select.Option>
              <Select.Option value="archived">已归档</Select.Option>
            </Select>
          </Form.Item>

          <Form.Item
            name="owner"
            label="项目负责人"
            rules={[{ required: true, message: '请输入项目负责人' }]}
          >
            <Input placeholder="请输入项目负责人" />
          </Form.Item>
        </Form>
      </Modal>

      {/* 确认删除模态框 */}
      <Modal
        title="确认删除"
        open={deleteModalVisible}
        onCancel={() => setDeleteModalVisible(false)}
        onOk={handleDeleteConfirm}
        confirmLoading={loading}
        okText="删除"
        okType="danger"
        cancelText="取消"
      >
        <p>确定要删除该项目吗？删除后，绑定的应用系统及其下的漏洞、需求、评审记录、附件、报告等数据将一并删除，且不可恢复。</p>
      </Modal>
    </div>
  );
};

export default ProjectManagement;