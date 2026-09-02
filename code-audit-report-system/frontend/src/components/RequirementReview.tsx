// @ts-nocheck
import React, { useMemo, useState, useEffect, useCallback } from 'react';
import { Button, Table, Modal, Form, Input, Select, message, Typography, Card, Spin, Tag, Space, Badge } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, PlayCircleOutlined, SearchOutlined, AuditOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { projectApi, userApi, requirementApi, systemApi, businessLineApi } from '../services/api';
import PeriodStatisticsPanel from './common/PeriodStatisticsPanel';
import type { PeriodRequirementItem } from './common/PeriodStatisticsPanel';
import 'antd/dist/reset.css';

const { ColumnType } = Table;
const { TextArea } = Input;
const { Search } = Input;

// 格式化日期函数
const formatDate = (dateString?: string) => {
  if (!dateString) return '-';
  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) return '-';
  return date.toLocaleString('zh-CN', { hour12: false });
};

/** 将毫秒差格式化为可读耗时 */
const formatDuration = (start?: string, end?: string, inProgress = false) => {
  if (!start) return '-';
  const startMs = new Date(start).getTime();
  if (Number.isNaN(startMs)) return '-';
  const endMs = end && !inProgress ? new Date(end).getTime() : Date.now();
  if (Number.isNaN(endMs) || endMs < startMs) return '-';
  const totalHours = (endMs - startMs) / (1000 * 60 * 60);
  if (totalHours < 1) {
    const minutes = Math.max(1, Math.round((endMs - startMs) / (1000 * 60)));
    return inProgress ? `已进行 ${minutes} 分钟` : `${minutes} 分钟`;
  }
  if (totalHours < 24) {
    const hours = Math.round(totalHours * 10) / 10;
    return inProgress ? `已进行 ${hours} 小时` : `${hours} 小时`;
  }
  const days = Math.round((totalHours / 24) * 10) / 10;
  return inProgress ? `已进行 ${days} 天` : `${days} 天`;
};

export interface User {
  id: string;
  username: string;
  email: string;
}

// 定义系统接口
export interface System {
  id: string;
  systemName: string;
  systemAbbreviation?: string;
  businessLine: string;
}

// 定义需求接口
export interface Requirement {
  id: string;
  name: string;
  projectId: string;
  projectName: string;
  systemId: string;
  systemName: string;
  businessLine: string;
  status: 'in_progress' | 'completed';
  reviewer: User;
  createdAt: string;
  updatedAt: string;
  reviewComments: string;
  result?: string; // 评审结果：涉及安全需求, 不涉及安全需求
}

const BL = '业务线（部门）';

const RequirementReview: React.FC = () => {
  const [requirements, setRequirements] = useState<Requirement[]>([]);
  const [groupedRequirements, setGroupedRequirements] = useState<any[]>([]); // 分组后的需求数据，树形结构
  const [projects, setProjects] = useState<any[]>([]);
  const [systems, setSystems] = useState<System[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalVisible, setModalVisible] = useState(false);
  const [isEdit, setIsEdit] = useState(false);
  const [currentRequirement, setCurrentRequirement] = useState<Partial<Requirement>>({});
  const [modalLoading, setModalLoading] = useState(false);
  const [selectedSystemName, setSelectedSystemName] = useState<string>();
  const [form] = Form.useForm();
  const [searchForm] = Form.useForm();
  const navigate = useNavigate();
  const [messageApi, contextHolder] = message.useMessage();
  // 搜索条件
  const [searchBusinessLine, setSearchBusinessLine] = useState('');
  const [searchSystemName, setSearchSystemName] = useState('');
  const [searchStatus, setSearchStatus] = useState('');
  const [searchResult, setSearchResult] = useState(''); // 是否涉及安全需求筛选
  // 唯一的业务线列表
  const [businessLines, setBusinessLines] = useState<string[]>([]);
  const [searchRefreshKey, setSearchRefreshKey] = useState(0);

  // 获取需求数据，支持搜索
  const fetchRequirements = () => {
    setLoading(true);
    
    try {
      // 调用带搜索参数的API
      requirementApi.getAllRequirements(searchBusinessLine, searchSystemName, searchStatus, searchResult)
        .then(requirementsData => {
          // 转换需求数据，添加项目名称和评审人信息
          const formattedRequirements: Requirement[] = requirementsData.map((req: any) => ({
            ...req,
            projectId: req.project?.id || '',
            projectName: req.project?.name || '',
            systemId: req.system?.id || '',
            systemName: req.system?.systemName || '',
            businessLine: req.system?.businessLine || '',
            reviewer: req.reviewer || { id: '', username: '', email: '' },
          }));
          
          setRequirements(formattedRequirements);
          
          // 按系统分组需求数据
          const grouped = groupRequirementsBySystem(formattedRequirements);
          setGroupedRequirements(grouped);
        })
        .catch(error => {
          console.error('需求数据加载失败:', error);
          messageApi.error('需求数据加载失败，请稍后重试');
        })
        .finally(() => {
          setLoading(false);
        });
    } catch (error) {
      console.error('搜索失败:', error);
      messageApi.error('搜索失败，请稍后重试');
      setLoading(false);
    }
  };

  // 将需求数据按系统分组，转换为树形结构
  const groupRequirementsBySystem = (requirements: Requirement[]): any[] => {
    // 创建系统ID到系统需求的映射
    const systemMap = new Map<string, Requirement[]>();
    
    // 遍历所有需求，按系统ID分组
    requirements.forEach(req => {
      const systemId = req.systemId;
      if (!systemMap.has(systemId)) {
        systemMap.set(systemId, []);
      }
      systemMap.get(systemId)?.push(req);
    });
    
    // 转换为树形结构
    const groupedData: any[] = [];
    systemMap.forEach((reqs, systemId) => {
      if (reqs.length > 0) {
        const firstReq = reqs[0];
        // 创建系统父节点
        const systemNode = {
          id: `system-${systemId}`, // 系统节点ID
          isSystem: true, // 标记为系统节点
          name: firstReq.systemName,
          businessLine: firstReq.businessLine,
          systemName: firstReq.systemName,
          status: '', // 系统节点不需要状态
          reviewer: null, // 系统节点不需要评审人
          createdAt: '', // 系统节点不需要时间
          children: reqs.map(req => ({
            ...req,
            isSystem: false // 标记为需求节点
          }))
        };
        groupedData.push(systemNode);
      }
    });
    
    return groupedData;
  };

  // 初始化数据
  useEffect(() => {
    setLoading(true);
    
    // 并行获取所有需要的数据
    Promise.all([
      projectApi.getAllProjects(),
      systemApi.getAllSystems(),
      userApi.getUserOptions(),
      businessLineApi.getSelectable().catch(() => []),
    ])
      .then(([projectsData, systemsData, usersData, selectableLines]) => {
        setProjects(projectsData);
        setSystems(systemsData);
        setUsers(usersData);
        
        // 打印项目列表，查看ID值
        console.log('获取到的项目列表:', projectsData);
        
        setBusinessLines(
          (selectableLines || [])
            .map((bl: { name: string }) => bl.name)
            .filter((line: string) => line && line.trim() !== '')
            .sort((a: string, b: string) => a.localeCompare(b, 'zh-CN'))
        );
        
        // 获取需求数据
        fetchRequirements();
      })
      .catch(error => {
        console.error('数据加载失败:', error);
        messageApi.error('数据加载失败，请稍后重试');
        setLoading(false);
      });
  }, [messageApi]);

  // 搜索条件变化时重新获取数据
  useEffect(() => {
    fetchRequirements();
  }, [searchBusinessLine, searchSystemName, searchStatus, searchResult]);

  const systemNameOptions = useMemo(() => {
    return Array.from(new Set(systems.map((system) => system.systemName).filter(Boolean)))
      .map((name) => ({ value: name, label: name }));
  }, [systems]);

  const subsystemOptions = useMemo(() => {
    if (!selectedSystemName) {
      return [];
    }
    return systems
      .filter((system) => system.systemName === selectedSystemName)
      .map((system) => ({
        value: system.id,
        label: system.systemAbbreviation || system.systemName,
      }));
  }, [selectedSystemName, systems]);

  const handleSystemNameChange = (systemName: string) => {
    setSelectedSystemName(systemName);
    const matchedSubsystems = systems.filter((system) => system.systemName === systemName);
    form.setFieldsValue({
      systemId: matchedSubsystems.length === 1 ? matchedSubsystems[0].id : undefined,
    });
  };

  // 打开创建需求评审模态框
  const handleCreateRequirement = () => {
    setIsEdit(false);
    setCurrentRequirement({});
    form.resetFields();
    setSelectedSystemName(undefined);
    setModalVisible(true);
  };

  // 打开编辑需求评审模态框
  const handleEditRequirement = (record: Requirement) => {
    setIsEdit(true);
    setCurrentRequirement({ ...record });
    const matchedSystem = systems.find((system) => String(system.id) === String(record.systemId));
    const systemName = matchedSystem?.systemName || record.systemName;
    setSelectedSystemName(systemName);
    form.setFieldsValue({
      name: record.name,
      systemName,
      systemId: record.systemId,
      status: record.status,
      reviewer: record.reviewer?.id || '',
      reviewNotes: record.reviewNotes
    });
    setModalVisible(true);
  };

  // 开始评审或查看评审
  const handleStartReview = async (record: Requirement) => {
    try {
      if (record.status !== 'completed') {
        await requirementApi.updateRequirement(record.id, {
          name: record.name,
          projectId: record.projectId || undefined,
          systemId: record.systemId || undefined,
          status: 'in_progress',
          reviewerId: record.reviewer?.id || undefined,
          reviewNotes: record.reviewNotes,
        });
        const updatedRequirements = requirements.map(req =>
          req.id === record.id ? { ...req, status: 'in_progress' as const, updatedAt: new Date().toISOString() } : req
        );
        setRequirements(updatedRequirements);
        const regrouped = groupRequirementsBySystem(updatedRequirements);
        setGroupedRequirements(regrouped);
        messageApi.success('评审已开始');
      }

      navigate(`/start-review/${record.id}`);
    } catch (error) {
      console.error('操作失败:', error);
      messageApi.error('操作失败');
    }
  };

  // 保存需求评审
  const handleModalOk = async () => {
    try {
      const formValues = await form.validateFields();
      
      // 创建需求数据对象
      const requirementData: any = {
        name: formValues.name,
        systemId: formValues.systemId,
        status: formValues.status,
        reviewNotes: formValues.reviewNotes
      };

      if (formValues.reviewer) {
        requirementData.reviewerId = formValues.reviewer;
      }

      // 优先用当前记录 / 所选系统绑定的项目，避免误用 projects[0]
      const matchedProject = projects.find(
        (p: any) => String(p.system?.id ?? p.systemId) === String(formValues.systemId)
      );
      if (isEdit && currentRequirement.projectId) {
        requirementData.projectId = currentRequirement.projectId;
      } else if (matchedProject?.id) {
        requirementData.projectId = matchedProject.id;
      }

      setModalLoading(true);
      
      if (isEdit && currentRequirement.id) {
        await requirementApi.updateRequirement(currentRequirement.id, requirementData);
        messageApi.success('需求评审更新成功');
      } else {
        await requirementApi.createRequirement(requirementData);
        messageApi.success('需求评审创建成功');
      }

      setModalVisible(false);
      form.resetFields();
      // 表格使用 groupedRequirements，需重新拉取并分组
      fetchRequirements();
      setSearchRefreshKey((k) => k + 1);
    } catch (error: any) {
      console.error('保存需求评审失败:', error);
      const detail = error?.message && !String(error.message).startsWith('HTTP error!')
        ? String(error.message)
        : (isEdit ? '需求评审更新失败' : '需求评审创建失败');
      messageApi.error(detail);
    } finally {
      setModalLoading(false);
    }
  };

  // 删除需求评审
  const handleDelete = (id: string) => {
    Modal.confirm({
      title: '确认删除',
      content: '确定要删除这个需求评审吗？',
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await requirementApi.deleteRequirement(id);
          messageApi.success('需求评审删除成功');
          fetchRequirements();
          setSearchRefreshKey((k) => k + 1);
        } catch (error) {
          console.error('删除失败:', error);
          messageApi.error('删除失败，请稍后重试');
        }
      },
    });
  };

  // 处理搜索
  const handleSearch = () => {
    setSearchRefreshKey((k) => k + 1);
    fetchRequirements();
  };

  // 重置搜索条件
  const handleReset = () => {
    setSearchBusinessLine('');
    setSearchSystemName('');
    setSearchStatus('');
    setSearchResult('');
    setSearchRefreshKey((k) => k + 1);
    fetchRequirements();
  };

  const filterPeriodRequirement = useCallback((item: PeriodRequirementItem) => {
    if (searchBusinessLine && item.businessLine !== searchBusinessLine) return false;
    if (searchSystemName && !(item.systemName || '').toLowerCase().includes(searchSystemName.toLowerCase())) {
      return false;
    }
    if (searchStatus && item.status !== searchStatus) return false;
    if (searchResult && item.result !== searchResult) return false;
    return true;
  }, [searchBusinessLine, searchSystemName, searchStatus, searchResult]);

  const columns = [
    { title: '序号', key: 'index', render: (_, __, index) => index + 1 },
    { 
      title: '需求/系统名称', 
      key: 'name', 
      dataIndex: 'name', 
      ellipsis: true,
      render: (text: string, record: any) => {
        if (record.isSystem) {
          // 系统节点，显示系统名称和需求数量
          const requirementCount = record.children?.length || 0;
          return (
            <strong style={{ fontSize: '16px', color: '#1890ff' }}>
              {text} <span style={{ color: '#595959', fontSize: '14px' }}>({requirementCount}个需求)</span>
            </strong>
          );
        }
        // 需求节点，显示需求名称
        return text;
      }
    },
    { 
      title: `${BL}名称`, 
      key: 'businessLine', 
      dataIndex: 'businessLine',
      render: (text: string, record: any) => {
        // 只有系统节点显示业务线名称
        return record.isSystem ? text : '';
      }
    },
    { 
      title: '系统名称', 
      key: 'systemName', 
      dataIndex: 'systemName',
      render: (text: string, record: any) => {
        // 只有需求节点显示系统名称
        return record.isSystem ? '' : text;
      }
    },

    {
      title: '状态',
      key: 'status',
      dataIndex: 'status',
      render: (status: string, record: any) => {
        // 只有需求节点显示状态
        if (record.isSystem) return '';
        
        let color = 'default';
        let text = '';
        
        if (status === 'in_progress') {
          color = 'processing';
          text = '进行中';
        } else {
          color = 'success';
          text = '已完成';
        }
        
        return <Badge status={color} text={text} />;
      }
    },
    { 
      title: '评审人', 
      dataIndex: ['reviewer', 'username'], 
      key: 'reviewer', 
      width: 120, 
      ellipsis: true,
      render: (text: string, record: any) => {
        // 只有需求节点显示评审人
        if (record.isSystem) return '';
        return text;
      }
    },
    { 
      title: '是否涉及安全需求', 
      key: 'result', 
      dataIndex: 'result', 
      width: 150,
      render: (text: string, record: any) => {
        // 只有需求节点显示
        if (record.isSystem) return '';
        // 只有已完成的评审且有结果时才显示
        if (record.status !== 'completed' || !text) return '';
        return text;
      }
    },
    {
      title: '创建时间',
      key: 'createdAt',
      dataIndex: 'createdAt',
      width: 170,
      render: (text: string, record: any) => (record.isSystem ? '' : formatDate(text)),
    },
    {
      title: '完成时间',
      key: 'completedAt',
      width: 170,
      render: (_: unknown, record: any) => {
        if (record.isSystem) return '';
        if (record.status !== 'completed') return '-';
        return formatDate(record.updatedAt);
      },
    },
    {
      title: '评审耗时',
      key: 'reviewDuration',
      width: 130,
      render: (_: unknown, record: any) => {
        if (record.isSystem) return '';
        return formatDuration(
          record.createdAt,
          record.updatedAt,
          record.status === 'in_progress'
        );
      },
    },
    { 
      title: '操作', 
      key: 'action', 
      width: 350, 
      render: (_, record: any) => {
        // 只有需求节点显示操作按钮
        if (record.isSystem) return '';
        
        return (
          <Space size="small">
            <Button type="text" icon={<EditOutlined />} onClick={() => handleEditRequirement(record)} disabled={loading}>编辑</Button>
            <Button type="primary" icon={<PlayCircleOutlined />} onClick={() => handleStartReview(record)} disabled={loading}>
              查看/修改评审
            </Button>
            {record.status === 'completed' && record.result === '涉及安全需求' && (
              <Button
                type="text"
                icon={<AuditOutlined />}
                onClick={() => navigate('/security-audit-tasks')}
                disabled={loading}
              >
                审计任务
              </Button>
            )}
            <Button type="text" danger icon={<DeleteOutlined />} onClick={() => handleDelete(record.id)} disabled={loading}>删除</Button>
          </Space>
        );
      }
    },
  ];

  return (
    <div className="requirement-review" style={{ padding: '24px' }}>
      {contextHolder}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <Typography.Title level={2}>需求评审管理</Typography.Title>
        <Button type="primary" onClick={handleCreateRequirement}>
          <PlusOutlined /> 创建需求评审
        </Button>
      </div>

      {/* 搜索表单 */}
      <Card size="small" style={{ marginBottom: '24px' }}>
        <Form
          form={searchForm}
          layout="inline"
          onFinish={handleSearch}
          style={{ display: 'flex', justifyContent: 'flex-start', alignItems: 'center', gap: '16px' }}
        >
          <Form.Item label={`${BL}名称`}>
            <Select
              value={searchBusinessLine}
              onChange={(value) => setSearchBusinessLine(value)}
              placeholder={`请选择${BL}名称`}
              allowClear
              style={{ width: 200 }}
              showSearch
              optionFilterProp="label"
              options={businessLines.map((line) => ({ label: line, value: line }))}
            />
          </Form.Item>
          <Form.Item label="系统名称">
            <Input
              value={searchSystemName}
              onChange={(e) => setSearchSystemName(e.target.value)}
              placeholder="请输入系统名称"
              allowClear
              style={{ width: 200 }}
            />
          </Form.Item>
          <Form.Item label="评审状态">
            <Select
              value={searchStatus}
              onChange={(value) => setSearchStatus(value)}
              placeholder="请选择评审状态"
              allowClear
              style={{ width: 150 }}
            >
              <Select.Option value="in_progress">进行中</Select.Option>
              <Select.Option value="completed">已完成</Select.Option>
            </Select>
          </Form.Item>
          <Form.Item label="是否涉及安全需求">
            <Select
              value={searchResult}
              onChange={(value) => setSearchResult(value)}
              placeholder="请选择是否涉及安全需求"
              allowClear
              style={{ width: 180 }}
            >
              <Select.Option value="涉及安全需求">涉及安全需求</Select.Option>
            <Select.Option value="不涉及安全需求">不涉及安全需求</Select.Option>
            </Select>
          </Form.Item>
          <Form.Item>
            <Button type="primary" onClick={handleSearch} icon={<SearchOutlined />}>
              搜索
            </Button>
          </Form.Item>
          <Form.Item>
            <Button onClick={handleReset}>
              重置
            </Button>
          </Form.Item>
        </Form>
      </Card>

      <PeriodStatisticsPanel
        mode="requirements"
        refreshKey={`${searchRefreshKey}-${searchBusinessLine}-${searchSystemName}-${searchStatus}-${searchResult}`}
        filterItem={filterPeriodRequirement}
      />

      <Table
        columns={columns}
        dataSource={groupedRequirements}
        rowKey="id"
        loading={loading}
        locale={{
          emptyText: businessLines.length === 0
            ? `暂无可选${BL}，请先在「${BL}管理」中添加，或联系管理员分配权限`
            : '暂无数据',
        }}
        scroll={{ x: true }}
        // 支持树形结构
        treeDataSimpleMode={{ 
          id: 'id',
          pId: null, // 父节点ID字段，此处系统节点都是顶级节点
          rootPId: null // 根节点ID
        }}
      />

      {/* 需求评审创建/编辑模态框 */}
      <Modal
        title={isEdit ? '编辑需求评审' : '创建需求评审'}
        open={modalVisible}
        onCancel={() => setModalVisible(false)}
        onOk={handleModalOk}
        confirmLoading={modalLoading}
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{ status: 'in_progress' }}
        >
          <Form.Item
            name="name"
            label="需求名称"
            rules={[{ required: true, message: '请输入需求名称' }]}
          >
            <Input placeholder="请输入需求名称" />
          </Form.Item>

          <Form.Item
            name="systemName"
            label="系统名称"
            rules={[{ required: true, message: '请选择系统名称' }]}
          >
            <Select
              placeholder="请选择系统名称"
              showSearch
              optionFilterProp="label"
              options={systemNameOptions}
              onChange={handleSystemNameChange}
            />
          </Form.Item>

          <Form.Item
            name="systemId"
            label="子系统名称"
            rules={[{ required: true, message: '请选择子系统名称' }]}
          >
            <Select
              placeholder={selectedSystemName ? '请选择子系统名称' : '请先选择系统名称'}
              showSearch
              optionFilterProp="label"
              options={subsystemOptions}
              disabled={!selectedSystemName}
              notFoundContent={selectedSystemName ? '该系统暂无子系统' : '请先选择系统名称'}
            />
          </Form.Item>

          <Form.Item
            name="status"
            label="状态"
            rules={[{ required: true, message: '请选择状态' }]}
          >
            <Select placeholder="请选择状态">
              <Select.Option value="in_progress">进行中</Select.Option>
              <Select.Option value="completed">已完成</Select.Option>
            </Select>
          </Form.Item>

          <Form.Item
            name="reviewer"
            label="评审人"
            rules={[{ required: true, message: '请选择评审人' }]}
          >
            <Select placeholder="请选择评审人">
              {users.map(user => (
                <Select.Option key={user.id} value={user.id}>
                  {user.username}
                </Select.Option>
              ))}
            </Select>
          </Form.Item>

          <Form.Item
            name="reviewNotes"
            label="评审意见"
          >
            <TextArea rows={3} placeholder="请输入评审意见" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default RequirementReview;
