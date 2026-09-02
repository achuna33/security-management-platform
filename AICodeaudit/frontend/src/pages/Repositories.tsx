import React, { useState, useEffect } from 'react';
import {
  Card,
  Typography,
  Button,
  Space,
  Input,
  Select,
  Table,
  Modal,
  message,
  Spin,
  Collapse
} from 'antd';
import { PlusOutlined, SyncOutlined, DeleteOutlined, EditOutlined, CodeOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import RepositoryForm from '../components/RepositoryForm';
import { createAuthHeaders } from '../utils/api';
import { usePageStyles } from '../hooks/usePageStyles';
import { useBadgeStyles } from '../hooks/useBadgeStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { badgeStyle } from '../themes/badgeStyles';

const { Title, Text } = Typography;
const { Option } = Select;
const { Search } = Input;

const badgeBase: React.CSSProperties = {
  fontSize: 11,
  padding: '2px 8px',
  borderRadius: 4,
  fontWeight: 500,
};

const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const tokens = useThemeTokens();
  const variant =
    status === 'active' ? 'active' : status === 'error' ? 'error' : status === 'inactive' ? 'inactive' : 'default';
  const s = badgeStyle(tokens, variant);
  const label = status === 'active' ? '活跃' : status === 'inactive' ? '非活跃' : status === 'error' ? '错误' : status;
  return <span style={{ ...badgeBase, ...s }}>{label}</span>;
};

const TypeBadge: React.FC<{ type: string }> = ({ type }) => {
  const tokens = useThemeTokens();
  const t = type?.toLowerCase();
  const variant = t === 'git' ? 'git' : t === 'svn' ? 'svn' : 'default';
  const s = badgeStyle(tokens, variant);
  return <span style={{ ...badgeBase, ...s }}>{(type || '—').toUpperCase()}</span>;
};

// 仓库类型定义
type CodeRepository = {
  id: number;
  systemName: string;
  repositoryName: string;
  repositoryUrl: string;
  repositoryType: string;
  description: string;
  branch: string;
  credentialId?: number;
  status: string;
  lastSyncTime?: string;
  lastSyncStatus?: string;
  lastCommitHash?: string;
  lastCommitMessage?: string;
  lastCommitAuthor?: string;
  lastCommitTime?: string;
  createTime: string;
  updateTime: string;
};

// 系统分组类型
type SystemGroup = {
  systemName: string;
  repositories: CodeRepository[];
};

const Repositories: React.FC = () => {
  const navigate = useNavigate();
  const ps = usePageStyles();
  const bs = useBadgeStyles();
  const tokens = useThemeTokens();
  const [systemGroups, setSystemGroups] = useState<SystemGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchText, setSearchText] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedRepository, setSelectedRepository] = useState<CodeRepository | null>(null);
  const [createModalVisible, setCreateModalVisible] = useState(false);
  const [editModalVisible, setEditModalVisible] = useState(false);
  const [deleteModalVisible, setDeleteModalVisible] = useState(false);
  const [syncModalVisible, setSyncModalVisible] = useState(false);
  const [testModalVisible, setTestModalVisible] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [testing, setTesting] = useState(false);
  const [formLoading, setFormLoading] = useState(false);
  const [activeKey, setActiveKey] = useState<string[]>([]);
  const [presetSystemName, setPresetSystemName] = useState<string>('');

  // 分支选择相关状态
  const [editingBranchRepo, setEditingBranchRepo] = useState<number | null>(null);
  const [branchOptions, setBranchOptions] = useState<string[]>([]);
  const [branchLoading, setBranchLoading] = useState(false);
  const [branchError, setBranchError] = useState<string>('');

  // 获取按系统分组的仓库列表
  const fetchRepositories = async () => {
    try {
      setLoading(true);
      const response = await axios.get('/api/repositories/grouped', { headers: createAuthHeaders() });
      const { systems, repositories } = response.data;

      // 构建系统分组数据
      const groups: SystemGroup[] = systems.map((systemName: string) => ({
        systemName,
        repositories: repositories[systemName] || []
      }));

      // 根据搜索条件过滤
      let filteredGroups = groups;
      if (searchText) {
        filteredGroups = groups.map(group => ({
          ...group,
          repositories: group.repositories.filter(repo =>
            repo.repositoryName.toLowerCase().includes(searchText.toLowerCase()) ||
            repo.repositoryUrl.toLowerCase().includes(searchText.toLowerCase())
          )
        })).filter(group => group.repositories.length > 0);
      }

      // 根据状态过滤
      if (statusFilter) {
        filteredGroups = filteredGroups.map(group => ({
          ...group,
          repositories: group.repositories.filter(repo => repo.status === statusFilter)
        })).filter(group => group.repositories.length > 0);
      }

      setSystemGroups(filteredGroups);
    } catch (error) {
      message.error('获取仓库列表失败');
      console.error(error);
    } finally {
      setLoading(false);
    }
  };

  // 初始加载
  useEffect(() => {
    fetchRepositories();
  }, [searchText, statusFilter]);

  // 处理搜索
  const handleSearch = (value: string) => {
    setSearchText(value);
  };

  // 处理状态筛选
  const handleStatusChange = (value: string) => {
    setStatusFilter(value);
  };

  const openCreateModal = (systemName = '') => {
    setPresetSystemName(systemName);
    setSelectedRepository(null);
    setCreateModalVisible(true);
  };

  const closeCreateModal = () => {
    setCreateModalVisible(false);
    setPresetSystemName('');
    setSelectedRepository(null);
  };

  // 处理创建仓库
  const handleCreate = () => {
    openCreateModal('');
  };

  // 处理编辑仓库
  const handleEdit = (repository: CodeRepository) => {
    setSelectedRepository(repository);
    setEditModalVisible(true);
  };

  // 处理删除仓库
  const handleDelete = (repository: CodeRepository) => {
    setSelectedRepository(repository);
    setDeleteModalVisible(true);
  };

  // 处理同步仓库
  const handleSync = (repository: CodeRepository) => {
    setSelectedRepository(repository);
    setSyncModalVisible(true);
  };

  // 处理测试连接
  const handleTest = (repository: CodeRepository) => {
    setSelectedRepository(repository);
    setTestModalVisible(true);
  };

  // 处理仓库详情
  const handleDetail = (repository: CodeRepository) => {
    navigate(`/repositories/${repository.id}`);
  };

  // 执行同步
  const executeSync = async () => {
    if (!selectedRepository) return;

    try {
      setSyncing(true);
      await axios.post(`/api/repositories/${selectedRepository.id}/sync`, {}, { headers: createAuthHeaders() });
      message.success('仓库同步成功');
      setSyncModalVisible(false);
      fetchRepositories();
    } catch (error) {
      message.error('仓库同步失败');
    } finally {
      setSyncing(false);
    }
  };

  // 执行测试连接
  const executeTest = async () => {
    if (!selectedRepository) return;

    try {
      setTesting(true);
      const response = await axios.post(`/api/repositories/${selectedRepository.id}/test`, {}, { headers: createAuthHeaders() });
      if (response.data.success) {
        message.success('连接测试成功');
      } else {
        message.error(`连接测试失败: ${response.data.message}`);
      }
      setTestModalVisible(false);
    } catch (error) {
      message.error('连接测试失败');
    } finally {
      setTesting(false);
    }
  };

  // 执行删除
  const executeDelete = async () => {
    if (!selectedRepository) return;

    try {
      await axios.delete(`/api/repositories/${selectedRepository.id}`, { headers: createAuthHeaders() });
      message.success('仓库删除成功');
      setDeleteModalVisible(false);
      fetchRepositories();
    } catch (error) {
      message.error('仓库删除失败');
    }
  };

  // 执行创建仓库
  const executeCreate = async (data: any) => {
    try {
      setFormLoading(true);
      await axios.post('/api/repositories', data, { headers: createAuthHeaders() });
      message.success('仓库创建成功');
      closeCreateModal();
      fetchRepositories();
    } catch (error: any) {
      message.error(error.response?.data?.error || '仓库创建失败');
    } finally {
      setFormLoading(false);
    }
  };

  // 执行编辑仓库
  const executeEdit = async (data: any) => {
    if (!selectedRepository) return;

    try {
      setFormLoading(true);
      await axios.put(`/api/repositories/${selectedRepository.id}`, data, { headers: createAuthHeaders() });
      message.success('仓库更新成功');
      setEditModalVisible(false);
      fetchRepositories();
    } catch (error: any) {
      message.error(error.response?.data?.error || '仓库更新失败');
    } finally {
      setFormLoading(false);
    }
  };

  // 获取分支列表
  const fetchBranchOptions = async (repository: CodeRepository) => {
    if (!repository.repositoryUrl?.trim()) {
      setBranchError('仓库地址为空');
      return;
    }

    try {
      setBranchLoading(true);
      setBranchError('');
      const response = await axios.get('/api/git/branches', {
        headers: createAuthHeaders(),
        params: {
          gitUrl: repository.repositoryUrl,
          credentialId: repository.credentialId
        }
      });

      const branches = response.data || [];
      setBranchOptions(branches);
      if (branches.length === 0) {
        setBranchError('未获取到分支');
      }
    } catch (error: any) {
      const errorMsg = error.response?.data?.message || '获取分支失败';
      setBranchError(errorMsg);
      setBranchOptions([]);
    } finally {
      setBranchLoading(false);
    }
  };

  // 处理分支编辑
  const handleBranchEdit = (repository: CodeRepository) => {
    setEditingBranchRepo(repository.id);
    setBranchOptions([]);
    setBranchError('');
    fetchBranchOptions(repository);
  };

  // 处理分支变更
  const handleBranchChange = async (repository: CodeRepository, newBranch: string) => {
    try {
      await axios.put(`/api/repositories/${repository.id}`, {
        systemName: repository.systemName,
        repositoryName: repository.repositoryName,
        repositoryUrl: repository.repositoryUrl,
        repositoryType: repository.repositoryType,
        branch: newBranch,
        credentialId: repository.credentialId,
        description: repository.description
      }, { headers: createAuthHeaders() });
      message.success('分支更新成功');
      setEditingBranchRepo(null);
      fetchRepositories();
    } catch (error: any) {
      message.error(error.response?.data?.error || '分支更新失败');
    }
  };

  const totalRepos = systemGroups.reduce((sum, g) => sum + g.repositories.length, 0);
  const activeCount = systemGroups.reduce(
    (sum, g) => sum + g.repositories.filter((r) => r.status === 'active').length,
    0
  );

  // 表格列定义
  const columns = [
    {
      title: '仓库名称',
      dataIndex: 'repositoryName',
      key: 'repositoryName',
      width: 160,
      render: (text: string, record: CodeRepository) => (
        <span style={ps.link} onClick={() => handleDetail(record)}>
          {text}
        </span>
      ),
    },
    {
      title: '仓库地址',
      dataIndex: 'repositoryUrl',
      key: 'repositoryUrl',
      ellipsis: true,
      render: (text: string) => (
        <Text style={{ fontSize: 12, color: tokens.color.text.secondary }} ellipsis={{ tooltip: text }}>
          {text || '—'}
        </Text>
      ),
    },
    {
      title: '类型',
      dataIndex: 'repositoryType',
      key: 'repositoryType',
      width: 80,
      render: (type: string) => <TypeBadge type={type} />,
    },
    {
      title: '默认分支',
      dataIndex: 'branch',
      key: 'branch',
      width: 160,
      render: (branch: string, record: CodeRepository) => {
        const isEditing = editingBranchRepo === record.id;
        if (isEditing) {
          return (
            <Select
              showSearch
              placeholder="选择分支"
              defaultValue={branch}
              onChange={(value) => handleBranchChange(record, value)}
              onBlur={() => setEditingBranchRepo(null)}
              filterOption={(input, option) =>
                (option?.label as string)?.toLowerCase().includes(input.toLowerCase())
              }
              loading={branchLoading}
              autoFocus
              style={{ width: '100%' }}
              notFoundContent={
                branchLoading ? (
                  <Spin size="small" />
                ) : branchError ? (
                  <span style={{ color: tokens.color.status.error }}>{branchError}</span>
                ) : (
                  '未获取到分支'
                )
              }
            >
              {branchOptions.map((b) => (
                <Option key={b} value={b} label={b}>
                  {b}
                </Option>
              ))}
            </Select>
          );
        }
        return (
          <span
            style={{ ...badgeBase, ...badgeStyle(tokens, 'git'), cursor: 'pointer' }}
            onClick={() => handleBranchEdit(record)}
          >
            {branch || '未设置'}
          </span>
        );
      }
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 80,
      render: (status: string) => <StatusBadge status={status} />
    },
    {
      title: '最后同步',
      dataIndex: 'lastSyncTime',
      key: 'lastSyncTime',
      width: 160,
      render: (time: string) => (
        <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>
          {time ? new Date(time).toLocaleString('zh-CN', { hour12: false }) : '从未'}
        </Text>
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 200,
      render: (_: any, record: CodeRepository) => (
        <Space size={6}>
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => handleEdit(record)}
            style={{ fontSize: 11, height: 26, padding: '0 8px', borderRadius: 6 }}
          >
            编辑
          </Button>
          <Button
            size="small"
            icon={<SyncOutlined />}
            onClick={() => handleSync(record)}
            style={{ fontSize: 11, height: 26, padding: '0 8px', borderRadius: 6 }}
          >
            同步
          </Button>
          <Button
            size="small"
            danger
            icon={<DeleteOutlined />}
            onClick={() => handleDelete(record)}
            style={{ fontSize: 11, height: 26, padding: '0 8px', borderRadius: 6 }}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];


  // 处理Collapse面板变化
  const handleCollapseChange = (keys: string[]) => {
    setActiveKey(keys);
  };

  return (
    <div style={{ padding: '24px' }}>
      <div style={{ marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={ps.pageHeaderIcon}>
              <CodeOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
            </div>
            <div>
              <Title level={4} style={{ fontWeight: 600, margin: 0, color: tokens.color.text.primary, lineHeight: 1.4 }}>
                代码仓库
              </Title>
              <Text type="secondary" style={{ fontSize: 12 }}>
                管理各系统的 Git/SVN 仓库与同步状态
              </Text>
            </div>
          </div>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={handleCreate}
            style={{ borderRadius: 8, height: 36, padding: '0 16px' }}
          >
            新建系统
          </Button>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
        <div style={bs.statChip}>
          <span style={{ fontWeight: 600, color: tokens.color.primary }}>{totalRepos}</span>
          <span>个仓库</span>
        </div>
        <div style={bs.statChipSuccess}>
          <span style={{ fontWeight: 600, color: tokens.color.status.success }}>{activeCount}</span>
          <span>个活跃</span>
        </div>
        <div style={bs.statChipInfo}>
          <span style={{ fontWeight: 600, color: tokens.color.risk.low.fg }}>{systemGroups.length}</span>
          <span>个系统</span>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
        <Search
          placeholder="搜索仓库名称或地址"
          onSearch={handleSearch}
          allowClear
          style={{ width: 280 }}
        />
        <Select placeholder="按状态筛选" style={{ width: 140 }} onChange={handleStatusChange} allowClear>
          <Option value="active">活跃</Option>
          <Option value="inactive">非活跃</Option>
          <Option value="error">错误</Option>
        </Select>
      </div>

      {/* 系统-仓库列表 */}
      <Card style={ps.card} styles={{ body: { padding: loading ? 24 : 16 } }}>
        <Spin spinning={loading}>
          {systemGroups.length > 0 ? (
            <Collapse
              activeKey={activeKey}
              onChange={handleCollapseChange}
              style={{ border: 'none', background: 'transparent' }}
              ghost
            >
              {systemGroups.map((group) => (
                <Collapse.Panel
                  key={group.systemName}
                  header={
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                      <Text strong style={{ fontSize: 14, flex: 1, color: tokens.color.text.primary }}>
                        {group.systemName}
                      </Text>
                      <span style={{ ...badgeBase, ...badgeStyle(tokens, 'git') }}>
                        {group.repositories.length} 个仓库
                      </span>
                    </div>
                  }
                  style={{
                    marginBottom: 10,
                    borderRadius: 8,
                    border: `1px solid ${tokens.color.border.subtle}`,
                    overflow: 'hidden',
                    background: tokens.color.bg.muted,
                  }}
                  extra={
                    <Button
                      size="small"
                      icon={<PlusOutlined />}
                      onClick={(event) => {
                        event.stopPropagation();
                        openCreateModal(group.systemName);
                      }}
                      style={{ fontSize: 11, height: 26, padding: '0 8px', borderRadius: 6 }}
                    >
                      新建仓库
                    </Button>
                  }
                >
                  {group.repositories.length > 0 ? (
                    <Table
                      columns={columns}
                      dataSource={group.repositories}
                      rowKey="id"
                      pagination={{ pageSize: 10, size: 'small' }}
                      size="small"
                    />
                  ) : (
                    <div style={{ textAlign: 'center', padding: 32, color: tokens.color.text.tertiary, fontSize: 12 }}>
                      该系统暂无仓库
                    </div>
                  )}
                </Collapse.Panel>
              ))}
            </Collapse>
          ) : (
            !loading && (
              <div style={{ textAlign: 'center', padding: 48, color: tokens.color.text.tertiary, fontSize: 13 }}>
                暂无仓库数据
              </div>
            )
          )}
        </Spin>
      </Card>

      {/* 同步模态框 */}
      <Modal
        title={<span style={bs.modalTitle}>同步仓库</span>}
        open={syncModalVisible}
        onOk={executeSync}
        onCancel={() => setSyncModalVisible(false)}
        confirmLoading={syncing}
      >
        <p>确定要同步仓库 <Text strong>{selectedRepository?.repositoryName}</Text> 吗？</p>
        <p>同步过程可能需要一些时间，请耐心等待。</p>
      </Modal>

      {/* 测试连接模态框 */}
      <Modal
        title={<span style={bs.modalTitle}>测试仓库连接</span>}
        open={testModalVisible}
        onOk={executeTest}
        onCancel={() => setTestModalVisible(false)}
        confirmLoading={testing}
      >
        <p>确定要测试仓库 <Text strong>{selectedRepository?.repositoryName}</Text> 的连接吗？</p>
        <p>测试过程将验证仓库地址和凭证是否有效。</p>
      </Modal>

      {/* 删除模态框 */}
      <Modal
        title={<span style={bs.modalTitle}>删除仓库</span>}
        open={deleteModalVisible}
        onOk={executeDelete}
        onCancel={() => setDeleteModalVisible(false)}
        okText="删除"
        cancelText="取消"
        okType="danger"
      >
        <p>确定要删除仓库 <Text strong>{selectedRepository?.repositoryName}</Text> 吗？</p>
        <p style={{ color: tokens.color.status.error }}>此操作不可逆，删除后将无法恢复。</p>
      </Modal>

      {/* 创建仓库模态框 */}
      <Modal
        title={<span style={bs.modalTitle}>新建仓库</span>}
        open={createModalVisible}
        onCancel={closeCreateModal}
        footer={null}
        width={600}
        styles={{ body: { paddingTop: 8 } }}
      >
        <RepositoryForm
          title="创建"
          loading={formLoading}
          onSubmit={executeCreate}
          onCancel={closeCreateModal}
          initialValues={{
            repositoryType: 'git',
            branch: 'main',
            systemName: presetSystemName,
            repositoryName: '',
            repositoryUrl: '',
            credentialId: undefined,
            description: ''
          }}
        />
      </Modal>

      {/* 编辑仓库模态框 */}
      <Modal
        title={<span style={bs.modalTitle}>编辑仓库</span>}
        open={editModalVisible}
        onCancel={() => setEditModalVisible(false)}
        footer={null}
        width={600}
        styles={{ body: { paddingTop: 8 } }}
      >
        {selectedRepository && (
          <RepositoryForm
            title="保存"
            loading={formLoading}
            onSubmit={executeEdit}
            onCancel={() => setEditModalVisible(false)}
            initialValues={{
              systemName: selectedRepository.systemName,
              repositoryName: selectedRepository.repositoryName,
              repositoryUrl: selectedRepository.repositoryUrl,
              repositoryType: selectedRepository.repositoryType,
              branch: selectedRepository.branch,
              credentialId: selectedRepository.credentialId,
              description: selectedRepository.description
            }}
          />
        )}
      </Modal>
    </div>
  );
};

export default Repositories;
