// @ts-nocheck
import React, { useState, useEffect } from 'react';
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
} from 'antd';
import { 
  PlusOutlined, 
  EditOutlined, 
  DeleteOutlined, 
  LoadingOutlined,
  UploadOutlined,
  DownloadOutlined,
  DiffOutlined,
} from '@ant-design/icons';
import { systemApi, userApi, projectApi, businessLineApi } from '../services/api';

const BL = '业务线（部门）';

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
  systemOwner: string;
  businessLine: string;
  businessLineId?: number;
  repositoryUrl: string;
  testInfo: string;
  internetFacing?: boolean;
  createdAt: string;
  updatedAt: string;
  activeVulnCount?: number;
  pendingRequirementCount?: number;
}

// 定义表单数据类型
interface SystemFormData {
  systemName: string;
  systemAbbreviation: string;
  systemOwner: string;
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

const SystemManagement: React.FC = () => {
  const navigate = useNavigate();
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
  // 添加分页相关状态
  const [pagination, setPagination] = useState({
    current: 1,
    pageSize: 10,
  });
  // 批量导入相关状态
  const [isImportModalVisible, setIsImportModalVisible] = useState(false);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importLoading, setImportLoading] = useState(false);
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
        userApi.getAllUsers(),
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
        system.systemOwner.toLowerCase().includes(searchValue)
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
    form.setFieldsValue({
      systemName: system.systemName,
      systemAbbreviation: system.systemAbbreviation,
      systemOwner: system.systemOwner,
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
      const payload = {
        ...values,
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
        
        // 同步在项目管理中创建对应的项目
        try {
          const projectData = {
            name: values.systemName,
            description: `系统简称：${values.systemAbbreviation} | 归属${BL}：${payload.businessLine}`,
            status: 'active',
            owner: 'mm'  // 负责人设置为用户中的mm
          };
          await projectApi.createProject(projectData);
          message.success('项目同步创建成功');
        } catch (projectError) {
          console.error('项目创建失败:', projectError);
          message.warning('系统创建成功，但项目同步创建失败，请手动创建项目');
        }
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

  // 处理分页变化
  const handlePaginationChange = (page: number, pageSize: number) => {
    setPagination({
      current: page,
      pageSize,
    });
  };

  // 显示导入模态框
  const showImportModal = () => {
    setIsImportModalVisible(true);
    setImportFile(null);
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
      
      await systemApi.importSystems(formData);
      message.success('系统批量导入成功');
      setIsImportModalVisible(false);
      loadData(); // 重新加载数据
    } catch (error) {
      message.error('系统批量导入失败，请重试');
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

  // 表格列定义
  const columns = [
    {
      title: 'ID',
      dataIndex: 'id',
      key: 'id',
      width: 60,
      sorter: (a, b) => a.id - b.id,
    },
    {
      title: '技术系统名称',
      dataIndex: 'systemName',
      key: 'systemName',
      ellipsis: { showTitle: false },
      render: (systemName: string, record: System) => (
        <Button type="link" style={{ padding: 0, height: 'auto' }} onClick={() => navigate(`/systems/${record.id}`)}>
          <span title={systemName}>{systemName}</span>
        </Button>
      ),
    },
    {
      title: '系统简称',
      dataIndex: 'systemAbbreviation',
      key: 'systemAbbreviation',
      width: 150,
      ellipsis: { showTitle: false },
      render: (systemAbbreviation: string) => <span title={systemAbbreviation}>{systemAbbreviation}</span>,
      sorter: (a, b) => a.systemAbbreviation.localeCompare(b.systemAbbreviation),
    },
    {
      title: '系统负责人',
      dataIndex: 'systemOwner',
      key: 'systemOwner',
      ellipsis: { showTitle: false },
      render: (systemOwner: string) => <span title={systemOwner}>{systemOwner}</span>,
    },
    {
      title: `归属${BL}`,
      dataIndex: 'businessLine',
      key: 'businessLine',
      width: 200,
      sorter: (a, b) => a.businessLine.localeCompare(b.businessLine),
    },
    {
      title: '活跃漏洞',
      dataIndex: 'activeVulnCount',
      key: 'activeVulnCount',
      width: 90,
      sorter: (a, b) => (a.activeVulnCount || 0) - (b.activeVulnCount || 0),
      render: (count: number) => (
        <Tag color={count > 0 ? 'red' : 'green'}>{count ?? 0}</Tag>
      ),
    },
    {
      title: '仓库信息',
      dataIndex: 'repositoryUrl',
      key: 'repositoryUrl',
      ellipsis: { showTitle: true },
      render: (repositoryUrl: string) => repositoryUrl ? <a href={repositoryUrl} target="_blank" rel="noopener noreferrer">{repositoryUrl}</a> : '-',
    },
    {
      title: '测试信息',
      dataIndex: 'testInfo',
      key: 'testInfo',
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
      width: 120,
      fixed: 'right',
      render: (_: any, record: System) => (
        <>
          <Button type="primary" icon={<EditOutlined />} size="small" style={{ marginRight: 8 }} onClick={() => showEditModal(record)}>
            编辑
          </Button>
          <Button danger icon={<DeleteOutlined />} size="small" onClick={() => handleDelete(record.id)}>
            删除
          </Button>
        </>
      )
    }
  ];

  return (
    <div style={{ padding: 24, background: '#fff', minHeight: 360 }}>
      <Row gutter={16}>
        {/* 左侧：业务系统管理 */}
        <Col span={24}>
          <h1 style={{ marginBottom: 24 }}>业务系统管理</h1>
          <div style={{ marginBottom: 16, display: 'flex', gap: 16 }}>
            <Button 
              type="primary" 
              icon={<PlusOutlined />} 
              onClick={showAddModal}
            >
              添加系统
            </Button>
            <Button 
              type="primary" 
              icon={<UploadOutlined />} 
              onClick={showImportModal}
            >
              批量导入
            </Button>
            <Button
              icon={<DiffOutlined />}
              disabled={selectedRowKeys.length < 2}
              onClick={handleCompareSelected}
            >
              对比选中 ({selectedRowKeys.length})
            </Button>
          </div>
          
          <Spin spinning={loading} indicator={<LoadingOutlined style={{ fontSize: 24 }} spin />}>
            <Form form={searchForm} layout="inline" style={{ marginBottom: 16 }}>
              <Form.Item name="systemName">
                <Input name="systemName" placeholder="系统名称" onChange={onSearchChange} />
              </Form.Item>
              <Form.Item name="systemAbbreviation">
                <Input name="systemAbbreviation" placeholder="系统简称" onChange={onSearchChange} />
              </Form.Item>
              <Form.Item name="systemOwner">
                <Input name="systemOwner" placeholder="系统负责人" onChange={onSearchChange} />
              </Form.Item>
              <Form.Item name="businessLine">
                <Select
                  allowClear
                  showSearch
                  placeholder={`归属${BL}`}
                  onChange={(value) => {
                    searchForm.setFieldsValue({ businessLine: value || '' });
                    handleSearch(searchForm.getFieldsValue());
                  }}
                  options={businessLineOptions.map((line) => ({ label: line.name, value: line.name }))}
                />
              </Form.Item>
              <Form.Item name="repositoryUrl">
                <Input name="repositoryUrl" placeholder="仓库信息" onChange={onSearchChange} />
              </Form.Item>
              <Form.Item name="testInfo">
                <Input
                  name="testInfo"
                  placeholder="测试信息"
                  onChange={onSearchChange}
                  maxLength={600}
                />
              </Form.Item>
              <Form.Item name="internetFacing">
                <Select
                  allowClear
                  placeholder="是否面向互联网"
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
            
            <Table
              columns={columns}
              dataSource={filteredSystems}
              rowKey="id"
              rowSelection={{
                selectedRowKeys,
                onChange: (keys) => setSelectedRowKeys(keys),
              }}
              locale={{ emptyText: `暂无可访问系统，请联系管理员分配${BL}` }}
              pagination={{
                ...pagination,
                onChange: handlePaginationChange,
                showSizeChanger: true,
                pageSizeOptions: ['10', '20', '50', '100'],
                showTotal: (total) => `共 ${total} 条记录`,
              }}
            />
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
                  // 检查系统名称是否已经存在
                  if (value) {
                    const isDuplicate = systems.some(system => 
                      system.systemName.toLowerCase() === value.toLowerCase() && 
                      (!isEditMode || system.id !== currentSystem?.id)
                    );
                    if (isDuplicate) {
                      return Promise.reject(new Error('技术系统名称不能重复'));
                    }
                  }
                  return Promise.resolve();
                }
              }
            ]}
          >
            <Input placeholder="请输入技术系统名称" />
          </Form.Item>

          <Form.Item
            name="systemAbbreviation"
            label="系统简称"
            rules={[{ required: true, message: '请输入系统简称' }]}
          >
            <Input placeholder="请输入系统简称" />
          </Form.Item>

          <Form.Item
            name="systemOwner"
            label="系统负责人"
            rules={[{ required: true, message: '请输入系统负责人' }]}
          >
           <Input placeholder="请输入系统负责人" />
          </Form.Item>

          <Form.Item
            name="businessLineId"
            label={`归属${BL}`}
            rules={[{ required: true, message: `请选择归属${BL}` }]}
            extra={`请先在「${BL}管理」中维护，再在此选择绑定`}
          >
            <Select
              showSearch
              placeholder={`请选择归属${BL}`}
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
            label="仓库信息"
          >
            <Input placeholder="选填，请输入仓库URL" />
          </Form.Item>

          <Form.Item
            name="testInfo"
            label="测试信息"
            rules={[
              { required: true, message: '请输入测试信息' },
              {
                max: 600,
                message: '测试信息最多 600 个字符',
              },
            ]}
          >
            <Input.TextArea
              placeholder="请输入测试信息"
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

      {/* 批量导入模态框 */}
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
            <li>系统简称（必填）</li>
            <li>系统负责人（必填）</li>
            <li>{`归属${BL}（必填；不存在时自动创建）`}</li>
            <li>仓库信息（选填，唯一可留空）</li>
            <li>测试信息（必填）</li>
            <li>是否面向互联网（必填，填写「是」或「否」）</li>
          </ul>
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