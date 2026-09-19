// @ts-nocheck
import React, { useMemo, useState, useEffect, useCallback } from 'react';
import dayjs from 'dayjs';
import {
  Button, Table, Modal, Form, Input, Select, message, Typography, Card, Spin, Tag, Space, Row, Col, Descriptions,
} from 'antd';
import {
  PlusOutlined, EditOutlined, DeleteOutlined, FileTextOutlined, DownOutlined, UpOutlined, SearchOutlined,
  ApartmentOutlined, UserOutlined, SafetyCertificateOutlined, BarChartOutlined,
} from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { projectApi, vulnerabilityApi, systemApi } from '../services/api';
import PeriodStatisticsPanel from './common/PeriodStatisticsPanel';
import type { PeriodVulnerabilityItem } from './common/PeriodStatisticsPanel';
import { useActionPermissions } from '../hooks/useActionPermissions';
import 'antd/dist/reset.css';

const { ColumnType } = Table;
const { Text, Title } = Typography;
const { TextArea } = Input;

const formatDate = (dateString?: string) => {
  if (!dateString) return '-';
  const date = dayjs(dateString);
  if (!date.isValid() || date.valueOf() <= 0) return '-';
  return date.format('YYYY-MM-DD HH:mm');
};

const STATUS_META: Record<Project['status'], { text: string; color: string }> = {
  active: { text: '进行中', color: '#52c41a' },
  completed: { text: '已完成', color: '#1890ff' },
  archived: { text: '已归档', color: '#faad14' },
};

const cleanDescription = (description?: string) => {
  if (!description) return '';
  const value = description.trim();
  if (!value) return '';
  if (value.startsWith('Auto-created for system:')) return '';
  return value;
};

export interface User {
  id: number;
  username: string;
  email: string;
  role?: string;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  owner?: User;
  ownerName?: string;
  systemId?: number;
  systemName?: string;
  systemAbbreviation?: string;
  businessLine?: string;
  createdAt: string;
  updatedAt: string;
  status: 'active' | 'completed' | 'archived';
}

interface SystemOption {
  id: number;
  systemName: string;
  systemAbbreviation?: string;
  systemOwner?: string;
  businessLine?: string;
}

const ProjectManagement: React.FC = () => {
  const { canCreateProjects, canEditProjects, canDeleteProjects } = useActionPermissions();
  const [projects, setProjects] = useState<Project[]>([]);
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
  const [systemOptions, setSystemOptions] = useState<SystemOption[]>([]);
  const [selectedSystemName, setSelectedSystemName] = useState<string>();
  const [form] = Form.useForm();
  const navigate = useNavigate();

  // 从API获取用户数据和项目数据
  useEffect(() => {
    const fetchData = async () => {
      setLoading(true);
      try {
        const [projectsData, systemsData] = await Promise.all([
          projectApi.getAllProjects(),
          systemApi.getAllSystemsWithSummary().catch(() => []),
        ]);
        setProjects(projectsData || []);
        setFilteredProjects(projectsData || []); // 初始化过滤后的项目列表
        const options = (systemsData || [])
          .filter((s: any) => s?.systemName)
          .map((s: any) => ({
            id: s.id,
            systemName: s.systemName,
            systemAbbreviation: s.systemAbbreviation,
            systemOwner: s.systemOwner,
            businessLine: s.businessLine,
          }));
        setSystemOptions(options);
        const groupedByName = new Map<string, SystemOption[]>();
        options.forEach((s) => {
          const key = (s.systemName || '').trim();
          if (!key) return;
          const list = groupedByName.get(key) || [];
          list.push(s);
          groupedByName.set(key, list);
        });
        const nameMap: Record<string, number> = {};
        groupedByName.forEach((list, name) => {
          if (list.length === 1) {
            nameMap[name] = list[0].id;
          }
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
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, []);

  const availableSystems = useMemo(() => {
    if (isEdit) {
      return systemOptions;
    }
    const usedSystemIds = new Set(
      projects
        .map((project) => Number(project.systemId))
        .filter((id) => Number.isFinite(id)),
    );
    return systemOptions.filter((system) => !usedSystemIds.has(system.id));
  }, [isEdit, projects, systemOptions]);

  const systemsByName = useMemo(() => {
    const map = new Map<string, SystemOption[]>();
    systemOptions.forEach((system) => {
      const key = (system.systemName || '').trim();
      if (!key) return;
      const list = map.get(key) || [];
      list.push(system);
      map.set(key, list);
    });
    return map;
  }, [systemOptions]);

  const systemNameOptions = useMemo(() => {
    return Array.from(
      availableSystems.reduce((map, system) => {
        const name = (system.systemName || '').trim();
        if (!name) return map;
        const list = map.get(name) || [];
        list.push(system);
        map.set(name, list);
        return map;
      }, new Map<string, SystemOption[]>()),
    )
      .sort(([a], [b]) => a.localeCompare(b, 'zh-CN'))
      .map(([name, items]) => ({
        value: name,
        label: items.length > 1 ? `${name}（${items.length} 个子系统）` : name,
      }));
  }, [availableSystems]);

  const subsystemOptions = useMemo(() => {
    if (!selectedSystemName) {
      return [];
    }
    return availableSystems
      .filter((system) => system.systemName === selectedSystemName)
      .sort((a, b) => (a.systemAbbreviation || '').localeCompare(b.systemAbbreviation || '', 'zh-CN'))
      .map((system) => ({
        value: system.id,
        label: [
          system.systemAbbreviation || system.systemName,
          system.businessLine ? `业务线：${system.businessLine}` : '',
          system.systemOwner ? `负责人：${system.systemOwner}` : '',
        ].filter(Boolean).join(' / '),
      }));
  }, [availableSystems, selectedSystemName]);

  const watchedSystemId = Form.useWatch('systemId', form);
  const selectedSubsystem = useMemo(() => {
    if (!watchedSystemId) return undefined;
    return systemOptions.find((system) => system.id === watchedSystemId);
  }, [systemOptions, watchedSystemId]);

  const resolveSystemMeta = useCallback((record: Project) => {
    const byId = record.systemId != null ? systemOptions.find((system) => system.id === record.systemId) : undefined;
    const name = (record.systemName || record.name || '').trim();
    const byName = name ? systemsByName.get(name) : undefined;
    const matched = byId || (byName && byName.length === 1 ? byName[0] : undefined);
    return {
      systemName: record.systemName || record.name,
      systemAbbreviation: record.systemAbbreviation || matched?.systemAbbreviation || '',
      systemOwner: matched?.systemOwner || '',
      businessLine: record.businessLine || matched?.businessLine || '',
    };
  }, [systemOptions, systemsByName]);

  const matchesSearch = useCallback((record: Project, keyword: string) => {
    if (!keyword) return true;
    const meta = resolveSystemMeta(record);
    const values = [
      record.name,
      record.description,
      record.ownerName,
      record.owner?.username,
      record.systemName,
      record.systemAbbreviation,
      meta.systemName,
      meta.systemAbbreviation,
      meta.systemOwner,
      meta.businessLine,
    ];
    return values.some((value) => (value || '').toLowerCase().includes(keyword));
  }, [resolveSystemMeta]);

  // 系统名称模糊搜索逻辑
  useEffect(() => {
    const keyword = systemNameSearch.trim().toLowerCase();
    if (!keyword) {
      setFilteredProjects(projects);
      return;
    }
    setFilteredProjects(projects.filter((project) => matchesSearch(project, keyword)));
  }, [matchesSearch, projects, systemNameSearch]);

  const projectSummary = useMemo(() => {
    const total = projects.length;
    const active = projects.filter((project) => project.status === 'active').length;
    const completed = projects.filter((project) => project.status === 'completed').length;
    const archived = projects.filter((project) => project.status === 'archived').length;
    const vulns = projects.reduce((sum, project) => sum + (vulnSummaries[project.id]?.total || 0), 0);
    return { total, active, completed, archived, vulns, visible: filteredProjects.length };
  }, [filteredProjects, projects, vulnSummaries]);
  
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
    setSelectedSystemName(undefined);
    setModalVisible(true);
  };

  const handleSystemNameChange = (systemName: string) => {
    setSelectedSystemName(systemName);
    const matchedSubsystems = availableSystems.filter((s) => s.systemName === systemName);
    const nextValues: any = { systemId: undefined, owner: undefined };
    if (matchedSubsystems.length === 1) {
      nextValues.systemId = matchedSubsystems[0].id;
      nextValues.owner = matchedSubsystems[0].systemOwner;
    }
    form.setFieldsValue(nextValues);
  };

  const handleSubsystemChange = (systemId: number) => {
    const matched = systemOptions.find((s) => s.id === systemId);
    form.setFieldsValue({ owner: matched?.systemOwner });
  };

  // 打开编辑项目模态框
  const handleEditProject = (record: Project) => {
    setIsEdit(true);
    setCurrentProject({ ...record });
    const systemName = record.systemName || record.name;
    const matchedByName = systemsByName.get(systemName);
    const systemId = record.systemId
      ?? systemOptions.find((s) => s.systemName === systemName && s.systemAbbreviation === record.systemAbbreviation)?.id
      ?? (matchedByName && matchedByName.length === 1 ? matchedByName[0].id : undefined);
    setSelectedSystemName(systemName);
    form.setFieldsValue({
      name: systemName,
      systemId,
      description: record.description,
      status: record.status,
      owner: record.ownerName || record.owner?.username || ''
    });
    setModalVisible(true);
  };

  // 保存项目
  const handleModalOk = async () => {
    try {
      const formValues = await form.validateFields();
      
      const projectData = {
        name: formValues.name,
        systemId: formValues.systemId,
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
      const errorMessage = error instanceof Error ? error.message : '';
      message.error(errorMessage || (isEdit ? '项目更新失败' : '项目创建失败'));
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
      title: '系统信息',
      dataIndex: 'name',
      key: 'name',
      width: 380,
      render: (text: string, record: Project) => {
        const systemId = record.systemId || systemIdByName[text];
        const meta = resolveSystemMeta(record);
        const description = cleanDescription(record.description);
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
            <Space size={6} wrap>
              <ApartmentOutlined style={{ color: '#1677ff' }} />
              {expandedRowKeys.includes(record.id) ? (
                <UpOutlined />
              ) : (
                <DownOutlined />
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
                  {meta.systemName}
                </Button>
              ) : (
                <Text strong>{meta.systemName}</Text>
              )}
              {meta.systemAbbreviation ? <Tag color="blue">子系统 {meta.systemAbbreviation}</Tag> : null}
              {meta.businessLine ? <Tag color="cyan">{meta.businessLine}</Tag> : null}
            </Space>
            {description ? (
              <Text type="secondary" style={{ fontSize: 12, lineHeight: '20px' }}>
                {description}
              </Text>
            ) : null}
          </div>
        );
      },
    },
    {
      title: '负责人',
      key: 'owner',
      width: 190,
      render: (_: unknown, record: Project) => {
        const meta = resolveSystemMeta(record);
        return (
          <Space direction="vertical" size={0}>
            <Text style={{ fontSize: 13 }}>
              <SafetyCertificateOutlined style={{ marginRight: 6, color: '#1677ff' }} />
              {meta.systemOwner || '未设置'}
            </Text>
            <Text type="secondary" style={{ fontSize: 12 }}>
              <UserOutlined style={{ marginRight: 6 }} />
              {record.ownerName || record.owner?.username || '未设置'}
            </Text>
          </Space>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 110,
      render: (status: string) => {
        const statusInfo = STATUS_META[status as Project['status']] || { text: status, color: '#d9d9d9' };
        return <Tag color={statusInfo.color}>{statusInfo.text}</Tag>;
      },
    },
    {
      title: '关联漏洞',
      key: 'vulns',
      width: 160,
      render: (_: unknown, record: Project) => {
        const s = vulnSummaries[record.id];
        if (!s) return '-';
        return (
          <Button
            type="link"
            style={{ padding: 0 }}
            onClick={() => navigate(`/vulnerabilities?projectId=${record.id}`)}
          >
            <BarChartOutlined style={{ marginRight: 6 }} />
            {s.active} 进行中 / {s.total} 总计
          </Button>
        );
      },
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 150,
      render: (text) => formatDate(text),
    },
    {
      title: '操作',
      key: 'action',
      width: 220,
      render: (_, record) => (
        <Space size={0} wrap>
          {canEditProjects && (
            <Button
              type="text"
              icon={<EditOutlined />}
              onClick={() => handleEditProject(record)}
              disabled={loading}
            >
              编辑
            </Button>
          )}
          <Button
            type="text"
            icon={<FileTextOutlined />}
            onClick={() => {
              const systemName = record.systemName || record.name;
              navigate(
                `/reports/create?projectId=${record.id}&systemName=${encodeURIComponent(systemName)}&projectName=${encodeURIComponent(record.name)}`,
              );
            }}
            disabled={loading}
          >
            生成报告
          </Button>
          {canDeleteProjects && (
            <Button
              type="text"
              icon={<DeleteOutlined />}
              onClick={() => handleDeleteProject(record.id)}
              danger
              disabled={loading}
            >
              删除
            </Button>
          )}
        </Space>
      ),
    },
  ];

  return (
    <div className="project-management" style={{ padding: 24, background: '#f5f7fb', minHeight: '100%' }}>
      <div style={{ marginBottom: 16, padding: 16, background: '#fff', border: '1px solid #eef1f5', borderRadius: 8 }}>
        <Row gutter={[16, 12]} align="middle" justify="space-between">
          <Col flex="auto">
            <Title level={2} style={{ margin: 0 }}>项目管理</Title>
            <Text type="secondary">
              按系统、子系统、业务线与负责人组织项目数据，统一查看漏洞、版本和交付状态。
            </Text>
          </Col>
          <Col>
            <Space size={12}>
              <Input
                placeholder="按系统/子系统/业务线/负责人搜索"
                prefix={<SearchOutlined />}
                value={systemNameSearch}
                onChange={(e) => setSystemNameSearch(e.target.value)}
                allowClear
                style={{ width: 280 }}
              />
              {canCreateProjects && (
                <Button type="primary" icon={<PlusOutlined />} onClick={handleCreateProject}>
                  创建项目
                </Button>
              )}
            </Space>
          </Col>
        </Row>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
          gap: 12,
          marginBottom: 16,
        }}
      >
        {[
          { label: '项目总数', value: projectSummary.total, color: '#1677ff' },
          { label: '进行中', value: projectSummary.active, color: '#52c41a' },
          { label: '已完成', value: projectSummary.completed, color: '#1890ff' },
          { label: '漏洞总数', value: projectSummary.vulns, color: '#fa541c' },
        ].map((item) => (
          <div
            key={item.label}
            style={{
              background: '#fff',
              border: '1px solid #eef1f5',
              borderRadius: 8,
              padding: '14px 16px',
            }}
          >
            <Text type="secondary" style={{ display: 'block', marginBottom: 6 }}>
              {item.label}
            </Text>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
              <span style={{ fontSize: 26, fontWeight: 600, color: item.color }}>{item.value}</span>
            </div>
          </div>
        ))}
      </div>

      <Text type="secondary" style={{ display: 'block', marginBottom: 16 }}>
        当前筛选结果 {projectSummary.visible} 条
      </Text>

      <div style={{ marginBottom: 16 }}>
        <PeriodStatisticsPanel
          mode="vulnerabilities"
          refreshKey={systemNameSearch}
          filterItem={(item) => {
            const v = item as PeriodVulnerabilityItem;
            if (!systemNameSearch) return true;
            return (v.systemName || '').toLowerCase().includes(systemNameSearch.toLowerCase());
          }}
        />
      </div>

      <Table
        columns={columns}
        dataSource={filteredProjects}
        rowKey="id"
        size="middle"
        tableLayout="fixed"
        pagination={{ pageSize: 10, showSizeChanger: true }}
        scroll={{ x: 1180 }}
        expandable={{
          expandedRowKeys,
          expandedRowRender: renderSystemVersions,
          onExpand: handleRowExpand,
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
        width={760}
        destroyOnClose
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{ status: 'active' }}
        >
          <Row gutter={16}>
            <Col span={12}>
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
                  options={systemNameOptions}
                  allowClear
                  notFoundContent={systemNameOptions.length === 0 ? '暂无可创建项目的子系统，请先在应用系统中维护数据' : undefined}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="systemId"
                label="子系统名称"
                rules={[{ required: true, message: '请选择子系统名称' }]}
              >
                <Select
                  showSearch
                  placeholder={selectedSystemName ? '请选择子系统名称' : '请先选择系统名称'}
                  optionFilterProp="label"
                  options={subsystemOptions}
                  disabled={!selectedSystemName}
                  onChange={handleSubsystemChange}
                  allowClear
                  notFoundContent={selectedSystemName ? '该系统暂无子系统' : '请先选择系统名称'}
                />
              </Form.Item>
            </Col>
          </Row>

          {selectedSubsystem ? (
            <div style={{ marginBottom: 16, padding: 12, border: '1px solid #eef1f5', borderRadius: 8, background: '#fafcff' }}>
              <Text strong style={{ display: 'block', marginBottom: 8 }}>系统信息预览</Text>
              <Descriptions size="small" column={2} colon={false}>
                <Descriptions.Item label="系统名称">{selectedSystemName || '-'}</Descriptions.Item>
                <Descriptions.Item label="子系统">{selectedSubsystem.systemAbbreviation || '-'}</Descriptions.Item>
                <Descriptions.Item label="业务线">{selectedSubsystem.businessLine || '未分配'}</Descriptions.Item>
                <Descriptions.Item label="系统负责人">{selectedSubsystem.systemOwner || '未设置'}</Descriptions.Item>
              </Descriptions>
            </div>
          ) : null}

          <Row gutter={16}>
            <Col span={12}>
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
            </Col>
            <Col span={12}>
              <Form.Item
                name="owner"
                label="项目负责人"
                rules={[{ required: true, whitespace: true, message: '请输入项目负责人' }]}
              >
                <Input placeholder="请输入项目负责人" maxLength={100} />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="description" label="系统描述">
            <TextArea rows={4} placeholder="请输入系统描述" />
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
