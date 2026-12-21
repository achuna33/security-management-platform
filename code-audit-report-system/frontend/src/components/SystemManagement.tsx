// @ts-nocheck
import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { 
  Table, 
  Button, 
  Modal, 
  Form, 
  Input, 
  Select, 
  message, 
  Spin,
  Row,
  Col,
  Upload,
  Tag,
  Collapse,
  Space,
  Typography,
  Card,
  Radio,
} from 'antd';
import { 
  PlusOutlined, 
  EditOutlined, 
  DeleteOutlined, 
  LoadingOutlined,
  UploadOutlined,
  DownloadOutlined,
  DiffOutlined,
  CloudUploadOutlined,
} from '@ant-design/icons';
import { systemApi, userApi, businessLineApi } from '../services/api';
import { useActionPermissions } from '../hooks/useActionPermissions';

const BL = '业务线';
const { Text } = Typography;

// 定义用户数据类型
interface User {
  id: number;
  username: string;
  email: string;
  role: string;
}

// 定义系统数据类型
interface System {
  id: number;
  systemName: string;
  systemAbbreviation: string;
  systemOwner?: string;
  systemOwnerUserId?: number;
  businessLine: string;
  businessLineId?: number;
  repositoryUrl: string;
  testInfo: string;
  internetFacing?: boolean;
  sastSystemId?: number;
  createdAt: string;
  updatedAt: string;
  activeVulnCount?: number;
  pendingRequirementCount?: number;
}

// 定义表单数据类型
interface SystemFormData {
  systemName: string;
  systemAbbreviation: string;
  systemOwner?: string;
  systemOwnerUserId?: number;
  businessLineId: number;
  repositoryUrl: string;
  testInfo: string;
  internetFacing: boolean;
}

interface BusinessLineOption {
  id: number;
  name: string;
}

// 定义搜索条件类型
interface SearchParams {
  systemName?: string;
  systemAbbreviation?: string;
  systemOwner?: string;
  businessLine?: string;
  repositoryUrl?: string;
  testInfo?: string;
  internetFacing?: string;
}

type ImportMode = 'create' | 'overwrite';

const SystemManagement: React.FC = () => {
  const navigate = useNavigate();
  const {
    loaded: permissionsLoaded,
    canCreateSystems,
    canEditSystems,
    canDeleteSystems,
    canImportCreateSystems,
    canImportOverwriteSystems,
    canPushSystemsToSast,
  } = useActionPermissions();
  const [systems, setSystems] = useState<System[]>([]);
  const [filteredSystems, setFilteredSystems] = useState<System[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [isModalVisible, setIsModalVisible] = useState(false);
  const [isEditMode, setIsEditMode] = useState(false);
  const [currentSystem, setCurrentSystem] = useState<System | null>(null);
  const [form] = Form.useForm<SystemFormData>();
  const [searchForm] = Form.useForm<SearchParams>();
  const [loading, setLoading] = useState(false);
  const [usersLoading, setUsersLoading] = useState(false);
  const [searchParams, setSearchParams] = useState<SearchParams>({});
  // 批量导入相关状态
  const [isImportModalVisible, setIsImportModalVisible] = useState(false);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importMode, setImportMode] = useState<ImportMode>('create');
  const [importLoading, setImportLoading] = useState(false);
  const [pushLoading, setPushLoading] = useState(false);
  const [businessLineOptions, setBusinessLineOptions] = useState<BusinessLineOption[]>([]);
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]);
  useEffect(() => {
    loadData();
  }, []);

  // 搜索条件变化时过滤数据
  useEffect(() => {
    filterSystems();
  }, [systems, searchParams]);

  // 加载系统和用户数据
  const loadData = async () => {
    setLoading(true);
    try {
      // 并行请求系统和用户数据
      const [systemsData, usersData, selectableLines] = await Promise.all([
        systemApi.getAllSystemsWithSummary(),
        userApi.getUserOptions(),
        businessLineApi.getSelectable().catch(() => []),
      ]);
      
      setSystems(systemsData);
      setUsers(usersData);
      setBusinessLineOptions(selectableLines || []);
    } catch (error) {
      message.error('获取数据失败，请重试');
      console.error('Failed to load data:', error);
    } finally {
      setLoading(false);
    }
  };

  // 根据搜索条件过滤系统数据
  const filterSystems = () => {
    let filtered = [...systems];

    if (searchParams.systemName) {
      const searchValue = searchParams.systemName.toLowerCase();
      filtered = filtered.filter(system => 
        system.systemName.toLowerCase().includes(searchValue)
      );
    }

    if (searchParams.systemAbbreviation) {
      const searchValue = searchParams.systemAbbreviation.toLowerCase();
      filtered = filtered.filter(system => 
        system.systemAbbreviation.toLowerCase().includes(searchValue)
      );
    }

    if (searchParams.systemOwner) {
      const searchValue = searchParams.systemOwner.toLowerCase();
      filtered = filtered.filter(system => 
        (system.systemOwner || '').toLowerCase().includes(searchValue)
      );
    }

    if (searchParams.businessLine) {
      const searchValue = searchParams.businessLine.toLowerCase();
      filtered = filtered.filter(system => 
        system.businessLine.toLowerCase().includes(searchValue)
      );
    }

    if (searchParams.repositoryUrl) {
      const searchValue = searchParams.repositoryUrl.toLowerCase();
      filtered = filtered.filter(system => 
        system.repositoryUrl && system.repositoryUrl.toLowerCase().includes(searchValue)
      );
    }

    if (searchParams.testInfo) {
      const searchValue = searchParams.testInfo.toLowerCase();
      filtered = filtered.filter(system => 
        system.testInfo && system.testInfo.toLowerCase().includes(searchValue)
      );
    }

    if (searchParams.internetFacing === 'true' || searchParams.internetFacing === 'false') {
      const want = searchParams.internetFacing === 'true';
      filtered = filtered.filter(system => (system.internetFacing === true) === want);
    }

    setFilteredSystems(filtered);
  };

  // 处理搜索提交
  const handleSearch = (values: SearchParams) => {
    setSearchParams(values);
  };

  // 处理重置搜索
  const handleReset = () => {
    searchForm.resetFields();
    setSearchParams({});
  };

  // 显示添加模态框
  const showAddModal = () => {
    setIsEditMode(false);
    setCurrentSystem(null);
    form.resetFields();
    setIsModalVisible(true);
  };

  // 显示编辑模态框
  const showEditModal = (system: System) => {
    setIsEditMode(true);
    setCurrentSystem(system);
    const businessLineId = system.businessLineId
      ?? businessLineOptions.find((bl) => bl.name === system.businessLine)?.id;
    const ownerUserId = system.systemOwnerUserId
      ?? users.find((user) => user.username === system.systemOwner)?.id;
    form.setFieldsValue({
      systemName: system.systemName,
      systemAbbreviation: system.systemAbbreviation,
      systemOwner: system.systemOwner || '',
      systemOwnerUserId: ownerUserId,
      businessLineId,
      repositoryUrl: system.repositoryUrl,
      testInfo: system.testInfo,
      internetFacing: system.internetFacing === true,
    });
    setIsModalVisible(true);
  };

  // 关闭模态框
  const handleCancel = () => {
    setIsModalVisible(false);
  };

  // 提交表单
  const handleOk = async () => {
    try {
      const values = await form.validateFields();
      const selectedLine = businessLineOptions.find((bl) => bl.id === values.businessLineId);
      const selectedOwner = users.find((u) => u.id === values.systemOwnerUserId);
      const payload = {
        ...values,
        systemOwner: selectedOwner?.username || values.systemOwner || '',
        businessLine: selectedLine?.name || '',
      };

      if (isEditMode && currentSystem) {
        // 编辑模式：更新现有系统
        setLoading(true);
        await systemApi.updateSystem(currentSystem.id, payload);
        message.success('系统更新成功');
      } else {
        // 添加模式：创建新系统
        setLoading(true);
        await systemApi.createSystem(payload);
        message.success('系统添加成功');
      }
      
      setIsModalVisible(false);
      loadData(); // 重新加载数据
    } catch (error: any) {
      const apiMessage = error?.response?.data?.message || error?.message;
      message.error(apiMessage || (isEditMode ? '系统更新失败' : '系统添加失败'));
      console.error('表单提交失败:', error);
      if (error.response) {
        console.error('Response status:', error.response.status);
        console.error('Response data:', error.response.data);
      }
    } finally {
      setLoading(false);
    }
  };

  // 删除系统
  const handleDelete = (id: number) => {
    Modal.confirm({
      title: '确认删除',
      content: '删除后，该系统下的漏洞、需求、评审记录、附件、关联项目及报告等数据将一并删除，且不可恢复。确定继续吗？',
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          setLoading(true);
          await systemApi.deleteSystem(id);
          message.success('系统删除成功');
          loadData(); // 重新加载数据
        } catch (error) {
          message.error('系统删除失败');
          console.error('删除系统失败:', error);
        } finally {
          setLoading(false);
        }
      },
    });
  };

  // 处理搜索输入变化
  const onSearchChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { name, value } = e.target;
    searchForm.setFieldsValue({ [name]: value });
    handleSearch(searchForm.getFieldsValue());
  };

  // 显示导入模态框
  const showImportModal = () => {
    if (!canImportCreateSystems && !canImportOverwriteSystems) {
      message.error('当前账号无系统导入权限');
      return;
    }
    setIsImportModalVisible(true);
    setImportFile(null);
    setImportMode(canImportCreateSystems ? 'create' : 'overwrite');
  };

  // 处理文件上传
  const handleFileUpload = (file: File) => {
    // 检查文件类型
    if (file.type !== 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' && file.name.split('.').pop() !== 'xlsx') {
      message.error('请上传 .xlsx 格式的文件');
      return false;
    }
    setImportFile(file);
    return false; // 阻止自动上传
  };

  // 处理导入提交
  const handleImportSubmit = async () => {
    if (!importFile) {
      message.error('请选择要导入的文件');
      return;
    }

    setImportLoading(true);
    try {
      const formData = new FormData();
      formData.append('file', importFile);
      formData.append('mode', importMode);
      
      const result = await systemApi.importSystems(formData);
      message.success(typeof result === 'string' ? result : '系统批量导入成功');
      setIsImportModalVisible(false);
      loadData(); // 重新加载数据
    } catch (error: any) {
      message.error(error?.message || '系统批量导入失败，请重试');
      console.error('导入失败:', error);
    } finally {
      setImportLoading(false);
    }
  };

  // 关闭导入模态框
  const handleImportCancel = () => {
    setIsImportModalVisible(false);
    setImportFile(null);
  };

  const handleDownloadTemplate = async () => {
    try {
      await systemApi.downloadImportTemplate();
      message.success('模板已下载');
    } catch (error: any) {
      message.error(error.message || '下载模板失败');
    }
  };

  const handleCompareSelected = () => {
    if (selectedRowKeys.length < 2) {
      message.warning('请至少选择 2 个系统');
      return;
    }
    if (selectedRowKeys.length > 8) {
      message.warning('最多同时对比 8 个系统');
      return;
    }
    navigate(`/systems/compare?ids=${selectedRowKeys.join(',')}`);
  };

  const summarizePushResult = (result: any) => {
    return `总数 ${result?.total ?? 0}，成功 ${result?.pushed ?? 0}，新增 ${result?.created ?? 0}，更新 ${result?.updated ?? 0}，跳过 ${result?.skipped ?? 0}，失败 ${result?.failed ?? 0}`;
  };

  const pushSystemsToSast = async (mode: 'incremental' | 'overwrite') => {
    setPushLoading(true);
    try {
      const result = await systemApi.pushToSast(mode);
      if (result?.failed > 0) {
        Modal.warning({
          title: mode === 'overwrite' ? '覆盖推送完成，存在失败项' : '增量推送完成，存在失败项',
          content: (
            <div>
              <p>{summarizePushResult(result)}</p>
              {(result.errors || []).slice(0, 10).map((error: string, index: number) => (
                <p key={index} style={{ marginBottom: 4 }}>{error}</p>
              ))}
            </div>
          ),
        });
      } else {
        message.success(`${mode === 'overwrite' ? '覆盖推送' : '增量推送'}成功：${summarizePushResult(result)}`);
      }
      loadData();
    } catch (error: any) {
      message.error(error?.message || '推送随影·代码审计系统失败');
    } finally {
      setPushLoading(false);
    }
  };

  const handlePushToSast = (mode: 'incremental' | 'overwrite') => {
    if (mode === 'overwrite') {
      Modal.confirm({
        title: '确认覆盖推送？',
        content: '覆盖推送会将当前漏洞平台的全部系统/子系统信息同步到随影·代码审计系统，并覆盖已匹配系统的名称、简称、负责人、仓库地址、测试信息等字段。',
        okText: '覆盖推送',
        cancelText: '取消',
        onOk: () => pushSystemsToSast(mode),
      });
      return;
    }
    pushSystemsToSast(mode);
  };

  // 表格列定义（按业务线分组后，「业务线」列由表头分组展示）
  const columns = [
    {
      title: '系统名称',
      dataIndex: 'systemName',
      key: 'systemName',
      width: 220,
      ellipsis: { showTitle: false },
      render: (systemName: string, record: System) => (
        <Button type="link" style={{ padding: 0, height: 'auto', fontWeight: 600 }} onClick={() => navigate(`/systems/${record.id}`)}>
          <span title={systemName}>{systemName}</span>
        </Button>
      ),
    },
    {
      title: '子系统名称',
      dataIndex: 'systemAbbreviation',
      key: 'systemAbbreviation',
      width: 150,
      ellipsis: { showTitle: false },
      render: (systemAbbreviation: string) => <span title={systemAbbreviation}>{systemAbbreviation}</span>,
    },
    {
      title: '系统负责人',
      dataIndex: 'systemOwner',
      key: 'systemOwner',
      width: 110,
      ellipsis: { showTitle: false },
      render: (systemOwner?: string) => <span title={systemOwner || ''}>{systemOwner || '-'}</span>,
    },
    {
      title: '活跃漏洞',
      dataIndex: 'activeVulnCount',
      key: 'activeVulnCount',
      width: 90,
      render: (count: number) => (
        <Tag color={count > 0 ? 'red' : 'green'}>{count ?? 0}</Tag>
      ),
    },
    {
      title: '待审需求',
      dataIndex: 'pendingRequirementCount',
      key: 'pendingRequirementCount',
      width: 90,
      render: (count: number) => (
        <Tag color={count > 0 ? 'orange' : 'default'}>{count ?? 0}</Tag>
      ),
    },
    {
      title: '源码仓库地址',
      dataIndex: 'repositoryUrl',
      key: 'repositoryUrl',
      width: 200,
      ellipsis: { showTitle: true },
      render: (repositoryUrl: string) => repositoryUrl ? <a href={repositoryUrl} target="_blank" rel="noopener noreferrer">{repositoryUrl}</a> : '-',
    },
    {
      title: '测试信息',
      dataIndex: 'testInfo',
      key: 'testInfo',
      width: 160,
      ellipsis: { showTitle: true },
      render: (testInfo: string) => testInfo || '-',
    },
    {
      title: '是否面向互联网',
      dataIndex: 'internetFacing',
      key: 'internetFacing',
      width: 120,
      render: (value: boolean) => (value ? <Tag color="orange">是</Tag> : <Tag>否</Tag>),
    },
    {
      title: '操作',
      key: 'action',
      width: 160,
      fixed: 'right',
      render: (_: any, record: System) => (
        <Space size={6}>
          {canEditSystems && (
            <Button type="primary" icon={<EditOutlined />} size="small" onClick={() => showEditModal(record)}>
              编辑
            </Button>
          )}
          {canDeleteSystems && (
            <Button danger icon={<DeleteOutlined />} size="small" onClick={() => handleDelete(record.id)}>
              删除
            </Button>
          )}
        </Space>
      )
    }
  ];

  const groupedByTeam = useMemo(() => {
    const map = new Map();
    filteredSystems.forEach((system) => {
      const team = (system.businessLine || '').trim() || '未分配业务线';
      const list = map.get(team) || [];
      list.push(system);
      map.set(team, list);
    });
    return Array.from(map.entries())
      .sort(([a], [b]) => a.localeCompare(b, 'zh-CN'))
      .map(([team, items]) => ({
        key: team,
        team,
        items: items.sort((x, y) => (x.systemName || '').localeCompare(y.systemName || '', 'zh-CN')),
      }));
  }, [filteredSystems]);

  const rowSelection = {
    selectedRowKeys,
    onChange: (keys) => setSelectedRowKeys(keys),
  };

  return (
    <div style={{ padding: 24, background: '#fff', minHeight: 360 }}>
      <Row gutter={16}>
        <Col span={24}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, marginBottom: 16 }}>
            <div>
              <h1 style={{ margin: 0, fontSize: 22 }}>应用系统管理</h1>
              <Text type="secondary" style={{ fontSize: 13 }}>
                按业务线分类维护系统信息，支持检索、导入与多系统对比
              </Text>
            </div>
            <Space wrap>
              {canCreateSystems && (
                <Button type="primary" icon={<PlusOutlined />} onClick={showAddModal}>
                  添加系统
                </Button>
              )}
              {permissionsLoaded && (canImportCreateSystems || canImportOverwriteSystems) && (
                <Button icon={<UploadOutlined />} onClick={showImportModal}>
                  批量导入
                </Button>
              )}
              {permissionsLoaded && canPushSystemsToSast && (
                <>
                  <Button icon={<CloudUploadOutlined />} loading={pushLoading} onClick={() => handlePushToSast('incremental')}>
                    增量推送代码审计
                  </Button>
                  <Button icon={<CloudUploadOutlined />} loading={pushLoading} onClick={() => handlePushToSast('overwrite')}>
                    覆盖推送代码审计
                  </Button>
                </>
              )}
              <Button
                icon={<DiffOutlined />}
                disabled={selectedRowKeys.length < 2}
                onClick={handleCompareSelected}
              >
                对比选中 ({selectedRowKeys.length})
              </Button>
            </Space>
          </div>

          <Spin spinning={loading} indicator={<LoadingOutlined style={{ fontSize: 24 }} spin />}>
            <Form form={searchForm} layout="inline" style={{ marginBottom: 16, rowGap: 12 }}>
              <Form.Item name="systemName">
                <Input name="systemName" placeholder="系统名称" onChange={onSearchChange} allowClear />
              </Form.Item>
              <Form.Item name="systemAbbreviation">
                <Input name="systemAbbreviation" placeholder="子系统名称" onChange={onSearchChange} allowClear />
              </Form.Item>
              <Form.Item name="systemOwner">
                <Input name="systemOwner" placeholder="系统负责人" onChange={onSearchChange} allowClear />
              </Form.Item>
              <Form.Item name="businessLine">
                <Select
                  allowClear
                  showSearch
                  placeholder={`${BL}名称`}
                  style={{ minWidth: 160 }}
                  onChange={(value) => {
                    searchForm.setFieldsValue({ businessLine: value || '' });
                    handleSearch(searchForm.getFieldsValue());
                  }}
                  options={businessLineOptions.map((line) => ({ label: line.name, value: line.name }))}
                />
              </Form.Item>
              <Form.Item name="repositoryUrl">
                <Input name="repositoryUrl" placeholder="源码仓库地址" onChange={onSearchChange} allowClear />
              </Form.Item>
              <Form.Item name="testInfo">
                <Input
                  name="testInfo"
                  placeholder="测试信息"
                  onChange={onSearchChange}
                  maxLength={600}
                  allowClear
                />
              </Form.Item>
              <Form.Item name="internetFacing">
                <Select
                  allowClear
                  placeholder="是否面向互联网"
                  style={{ minWidth: 140 }}
                  onChange={(value) => {
                    searchForm.setFieldsValue({ internetFacing: value || '' });
                    handleSearch(searchForm.getFieldsValue());
                  }}
                  options={[
                    { label: '是', value: 'true' },
                    { label: '否', value: 'false' },
                  ]}
                />
              </Form.Item>
              <Form.Item>
                <Button type="primary" onClick={() => handleSearch(searchForm.getFieldsValue())}>搜索</Button>
              </Form.Item>
              <Form.Item>
                <Button onClick={handleReset}>重置</Button>
              </Form.Item>
            </Form>

            <Card size="small" styles={{ body: { padding: loading || filteredSystems.length === 0 ? 24 : '8px 12px 12px' } }}>
              <style>{`
                .system-list-header-only .ant-table-tbody { display: none; }
                .system-list-header-only .ant-table-placeholder { display: none; }
                .system-list-header-only .ant-table { margin-bottom: 0; }
                .system-list-group-table .ant-table-thead { display: none; }
              `}</style>
              {!loading && filteredSystems.length === 0 ? (
                <div style={{ textAlign: 'center', color: '#94a3b8', padding: '24px 0' }}>
                  {`暂无可访问系统，请联系管理员分配${BL}`}
                </div>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <div style={{ marginBottom: 8, color: '#64748b', fontSize: 12 }}>
                    共 {filteredSystems.length} 条系统 · {groupedByTeam.length} 个业务线
                  </div>
                  <Table
                    className="system-list-header-only"
                    columns={columns}
                    dataSource={[]}
                    rowKey="__header__"
                    pagination={false}
                    size="small"
                    scroll={{ x: 1400 }}
                    locale={{ emptyText: '' }}
                  />
                  <Collapse
                    key={groupedByTeam.map((g) => g.key).join('|')}
                    bordered={false}
                    defaultActiveKey={groupedByTeam.map((g) => g.key)}
                    style={{ background: 'transparent' }}
                    items={groupedByTeam.map((g) => ({
                      key: g.key,
                      label: (
                        <Space wrap size={8}>
                          <Tag color="blue" style={{ margin: 0, fontWeight: 500 }}>{g.team}</Tag>
                          <Text type="secondary" style={{ fontSize: 12 }}>（{g.items.length} 个系统）</Text>
                        </Space>
                      ),
                      children: (
                        <Table
                          className="system-list-group-table"
                          columns={columns}
                          dataSource={g.items}
                          rowKey="id"
                          showHeader={false}
                          pagination={false}
                          size="small"
                          scroll={{ x: 1400 }}
                          rowSelection={rowSelection}
                          locale={{ emptyText: '该业务线暂无系统' }}
                        />
                      ),
                    }))}
                  />
                </div>
              )}
            </Card>
          </Spin>
        </Col>
      </Row>

      <Modal
        title={isEditMode ? '编辑系统' : '添加系统'}
        open={isModalVisible}
        onOk={handleOk}
        onCancel={handleCancel}
        width={600}
        style={{ zIndex: 1000 }}
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="systemName"
            label="系统名称"
            rules={[
              { required: true, message: '请输入系统名称' },
              {
                validator: async (_, value) => {
                  if (value) {
                    const isDuplicate = systems.some(system => 
                      system.systemName.toLowerCase() === value.toLowerCase() && 
                      (!isEditMode || system.id !== currentSystem?.id)
                    );
                    if (isDuplicate) {
                      return Promise.reject(new Error('系统名称不能重复'));
                    }
                  }
                  return Promise.resolve();
                }
              }
            ]}
          >
            <Input placeholder="请输入系统名称" />
          </Form.Item>

          <Form.Item
            name="systemAbbreviation"
            label="子系统名称"
            rules={[{ required: true, message: '请输入子系统名称' }]}
          >
            <Input placeholder="请输入子系统名称" />
          </Form.Item>

          <Form.Item
            name="systemOwner"
            hidden
          >
            <Input />
          </Form.Item>

          <Form.Item
            name="systemOwnerUserId"
            label="系统负责人"
          >
            <Select
              allowClear
              showSearch
              placeholder="请选择负责人账号"
              optionFilterProp="label"
              onChange={(value) => {
                const selected = users.find((user) => user.id === value);
                form.setFieldsValue({ systemOwner: selected?.username || '' });
              }}
              options={users.map((user) => ({
                label: `${user.username}${user.role ? ` / ${user.role}` : ''}`,
                value: user.id,
              }))}
              notFoundContent="暂无可用账号"
            />
          </Form.Item>

          <Form.Item
            name="businessLineId"
            label={`${BL}名称`}
            rules={[{ required: true, message: `请选择${BL}名称` }]}
            extra={`请先在「${BL}管理」中维护，再在此选择绑定`}
          >
            <Select
              showSearch
              placeholder={`请选择${BL}名称`}
              optionFilterProp="label"
              options={businessLineOptions.map((line) => ({ label: line.name, value: line.id }))}
              notFoundContent={
                businessLineOptions.length === 0
                  ? `暂无可用${BL}，请先在「${BL}管理」中添加`
                  : undefined
              }
            />
          </Form.Item>

          <Form.Item
            name="repositoryUrl"
            label="源码仓库地址"
          >
            <Input placeholder="选填，请输入仓库 URL" />
          </Form.Item>

          <Form.Item
            name="testInfo"
            label="测试信息"
            rules={[
              {
                max: 600,
                message: '测试信息最多 600 个字符',
              },
            ]}
          >
            <Input.TextArea
              placeholder="选填，请输入测试环境或测试说明"
              maxLength={600}
              showCount
              rows={4}
            />
          </Form.Item>

          <Form.Item
            name="internetFacing"
            label="是否面向互联网"
            rules={[{ required: true, message: '请选择是否面向互联网' }]}
            initialValue={false}
          >
            <Select
              options={[
                { label: '否', value: false },
                { label: '是', value: true },
              ]}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="批量导入系统"
        open={isImportModalVisible}
        onOk={handleImportSubmit}
        onCancel={handleImportCancel}
        width={600}
        style={{ zIndex: 1000 }}
        confirmLoading={importLoading}
      >
        <div style={{ marginBottom: 20 }}>
          <p>请上传包含系统信息的 Excel 文件（.xlsx 格式），可先下载模板填写后上传。</p>
          <Button
            icon={<DownloadOutlined />}
            onClick={handleDownloadTemplate}
            style={{ marginBottom: 12 }}
          >
            下载导入模板
          </Button>
          <p style={{ fontSize: '12px', color: '#666', marginTop: 8 }}>Excel 模板格式：</p>
          <ul style={{ fontSize: '12px', color: '#666', marginLeft: 20, marginTop: 4 }}>
            <li>系统名称（必填）</li>
            <li>子系统名称（必填）</li>
            <li>系统负责人（选填，可留空）</li>
            <li>{`${BL}名称（必填；不存在时自动创建）`}</li>
            <li>源码仓库地址（选填）</li>
            <li>测试信息（选填，可留空）</li>
            <li>是否面向互联网（必填，填写「是」或「否」）</li>
          </ul>
          <div style={{ marginTop: 16 }}>
            <Text strong>导入方式</Text>
            <Radio.Group
              value={importMode}
              onChange={(e) => setImportMode(e.target.value)}
              style={{ display: 'block', marginTop: 8 }}
            >
              <Space direction="vertical">
                {canImportCreateSystems && (
                  <Radio value="create">新增导入：同名系统已存在时跳过，仅导入新系统</Radio>
                )}
                {canImportOverwriteSystems && (
                  <Radio value="overwrite">覆盖导入：同名系统已存在时覆盖更新，不存在时新增</Radio>
                )}
              </Space>
            </Radio.Group>
          </div>
        </div>
        <Upload
          name="file"
          beforeUpload={handleFileUpload}
          showUploadList={false}
          accept=".xlsx"
        >
          <Button type="primary" icon={<UploadOutlined />}>
            选择文件
          </Button>
        </Upload>
        {importFile && (
          <div style={{ marginTop: 16, fontSize: '14px' }}>
            已选择文件：{importFile.name}
          </div>
        )}
      </Modal>
    </div>
  );
};

export default SystemManagement;
