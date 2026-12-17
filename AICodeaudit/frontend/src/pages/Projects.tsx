import React, { useState, useEffect, useMemo } from 'react';
import { Alert, Card, Typography, Table, Button, Modal, Form, Input, Select, message, Space, Dropdown, Empty, Segmented, Tooltip } from 'antd';
import BatchReportModal from '../components/BatchReportModal';
import { PlusOutlined, EditOutlined, DeleteOutlined, AppstoreOutlined, UploadOutlined, SearchOutlined, ReloadOutlined, MoreOutlined, CodeOutlined, ArrowRightOutlined, SafetyCertificateOutlined, CheckCircleOutlined } from '@ant-design/icons';
import type { TableColumnsType } from 'antd';
import { useNavigate } from 'react-router-dom';
import { get, post, put, del } from '../utils/api';
import { hasMenu } from '../utils/authz';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useEngineCapabilities } from '../hooks/useEngineCapabilities';
import { gateOptionsByCapability, languageUnavailableReason } from '../utils/analysisEngine';
import { scanEntryPath } from '../utils/defectAuditLanding';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';

const { Text } = Typography;
const { Option } = Select;

/** 新建/编辑项目的编程语言选项（按引擎注册状态门控，见 languageUnavailableReason）。 */
const PROJECT_LANGUAGE_OPTIONS = [
  { value: 'java', label: 'Java' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'python', label: 'Python' },
  { value: 'csharp', label: 'C#' },
  { value: 'cpp', label: 'C++' },
  { value: 'go', label: 'Go' },
  { value: 'php', label: 'PHP' },
];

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
  const tokens = useThemeTokens();
  const [projects, setProjects] = useState<Project[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isModalVisible, setIsModalVisible] = useState<boolean>(false);
  const [form] = Form.useForm();
  const [editingProject, setEditingProject] = useState<Project | null>(null);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [languageFilter, setLanguageFilter] = useState<string>();
  const [loadError, setLoadError] = useState(false);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  // 引擎注册状态门控：未注册/离线引擎对应的语言不可新选（可用性查询失败时按状态未知放行）
  const { capabilities: engineCapabilities } = useEngineCapabilities();
  const languageOptions = gateOptionsByCapability(
    PROJECT_LANGUAGE_OPTIONS,
    (option) => languageUnavailableReason(option.value, engineCapabilities),
  );

  const fetchProjects = async () => {
    setIsLoading(true);
    setLoadError(false);
    try {
      const data = await get<Project[]>('/api/projects');
      setProjects(data);
    } catch (error) {
      setLoadError(true);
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
    setDeletingId(id);
    try {
      await del(`/api/projects/${id}`);
      message.success('项目删除成功');
      fetchProjects();
    } catch (error) {
      message.error('项目删除失败');
      console.error('Error:', error);
    } finally {
      setDeletingId(null);
    }
  };

  const activeCount = projects.filter((p) => p.status === 'active').length;
  const languages = useMemo(() => [...new Set(projects.map((project) => project.language).filter(Boolean))], [projects]);
  const languageNames: Record<string, string> = { java: 'Java', javascript: 'JavaScript', typescript: 'TypeScript', python: 'Python', csharp: 'C#', cpp: 'C++', go: 'Go', php: 'PHP' };
  const filteredProjects = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return projects.filter((project) =>
      (statusFilter === 'all' || project.status === statusFilter)
      && (!languageFilter || project.language === languageFilter)
      && `${project.name} ${project.description || ''}`.toLowerCase().includes(normalized),
    );
  }, [languageFilter, projects, query, statusFilter]);

  const columns: TableColumnsType<Project> = [
    {
      title: '项目',
      dataIndex: 'name',
      key: 'name',
      width: 320,
      render: (name: string, project: Project) => (
        <div className="workbench-project-name">
          <span className="workbench-project-icon"><CodeOutlined /></span>
          <div>
            <button className="workbench-project-link" onClick={() => navigate(`/projects/${project.id}`)}>{name}</button>
            <span className="workbench-project-description" title={project.description}>{project.description || '暂无项目描述'}</span>
          </div>
        </div>
      ),
    },
    {
      title: '主要语言',
      dataIndex: 'language',
      width: 140,
      render: (language: string) => <span className="workbench-language"><i />{languageNames[language] || language || '未设置'}</span>,
    },
    {
      title: '项目状态',
      dataIndex: 'status',
      width: 120,
      render: (status: string) => <span className={`workbench-status ${status === 'active' ? 'is-active' : ''}`}>{status === 'active' ? '活跃' : '未启用'}</span>,
    },
    {
      title: '最近更新',
      dataIndex: 'updateTime',
      width: 180,
      render: (time: string, project: Project) => (
        <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>
          {time || project.createTime ? new Date(time || project.createTime).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }) : '—'}
        </Text>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 330,
      render: (_, project: Project) => (
        <Space size={8}>
          {/* 有漏洞审计权限去漏洞审计页的扫描抽屉；完整的代码扫描页只是开发入口，没有权限的人才有它这一个上传入口 */}
          <Button size="small" icon={<UploadOutlined />} onClick={() => navigate(scanEntryPath(project.id, hasMenu('defect_audit')))} disabled={deletingId === project.id}>上传扫描</Button>
          {/* 入口同名同落点（v2 设计速赢 2）：有漏洞审计权限去工作队列，否则保留行列表 */}
          <Button size="small" onClick={() => (hasMenu('defect_audit') ? navigate(`/defect-audit?projectId=${project.id}&tab=queue`) : navigate(`/projects/${project.id}/vulnerabilities`))}>查看扫描结果</Button>
          <BatchReportModal projectId={String(project.id)} />
          <Dropdown
            trigger={['click']}
            disabled={deletingId === project.id}
            menu={{
              items: [
                { key: 'edit', label: '编辑项目', icon: <EditOutlined /> },
                { type: 'divider' },
                { key: 'delete', label: '删除项目', icon: <DeleteOutlined />, danger: true },
              ],
              onClick: ({ key }) => key === 'edit' ? showModal(project) : handleDelete(project.id),
            }}
          >
            <Button type="text" size="small" icon={<MoreOutlined />} aria-label={`${project.name} 更多操作`} />
          </Dropdown>
        </Space>
      ),
    },
  ];

  return (
    <div className="workbench-page projects-workbench">
      <WorkbenchPageHeader
        eyebrow="SECURITY WORKSPACE"
        title="项目工作台"
        description="从一份代码开始，让每一次安全审计有迹可循。"
        actions={<Button type="primary" icon={<PlusOutlined />} onClick={() => showModal()}>新建项目</Button>}
      />
      {loadError && (
        <Alert
          type="error"
          showIcon
          title="项目加载失败"
          description="请刷新重试，当前统计可能不是最新数据。"
          style={{ marginBottom: 20 }}
          action={<Button onClick={fetchProjects}>重试</Button>}
        />
      )}
      <section className="workbench-overview" aria-label="项目概览">
        {[
          { label: '全部项目', value: projects.length, unit: '个项目', icon: <AppstoreOutlined />, kind: '' },
          { label: '活跃项目', value: activeCount, unit: '个项目', icon: <CheckCircleOutlined />, kind: 'is-success' },
          { label: '项目语言', value: languages.length, unit: '种语言', icon: <CodeOutlined />, kind: '' },
        ].map((metric) => (
          <div className="workbench-metric" key={metric.label}>
            <div><div className="workbench-metric__label">{metric.label}</div><div className="workbench-metric__value"><strong>{isLoading ? '—' : metric.value}</strong><span>{metric.unit}</span></div></div>
            <span className={`workbench-metric__icon ${metric.kind}`}>{metric.icon}</span>
          </div>
        ))}
      </section>
      <section className="workbench-workflow" aria-label="审计流程">
        <div className="workbench-workflow__intro"><strong>代码到结论，完整追踪</strong><p>上传源码，选择引擎，查看扫描结果与扫描进度。</p></div>
        <div className="workbench-workflow__steps">
          <div className="workbench-workflow__step"><span>01</span>上传代码</div><ArrowRightOutlined className="workbench-workflow__arrow" />
          <div className="workbench-workflow__step"><span>02</span>执行扫描</div><ArrowRightOutlined className="workbench-workflow__arrow" />
          <div className="workbench-workflow__step"><span>03</span>审阅结果</div>
        </div>
      </section>
      <Card className="workbench-table-card" style={ps.card} styles={{ body: { padding: 0 } }}>
        <div className="workbench-table-heading"><h2>我的项目 <span>{projects.length}</span></h2><Tooltip title="刷新项目"><Button type="text" aria-label="刷新项目" loading={isLoading} icon={<ReloadOutlined />} onClick={fetchProjects} /></Tooltip></div>
        <div className="workbench-table-tools">
          <Segmented value={statusFilter} onChange={(value) => setStatusFilter(String(value))} options={[{ label: '全部项目', value: 'all' }, { label: '活跃', value: 'active' }, { label: '未启用', value: 'inactive' }]} />
          <div className="workbench-table-search">
            <Input aria-label="搜索项目" prefix={<SearchOutlined style={{ color: tokens.color.text.tertiary }} />} placeholder="搜索项目名称或描述…" allowClear value={query} onChange={(event) => setQuery(event.target.value)} />
            <Select aria-label="筛选项目语言" allowClear placeholder="全部语言" value={languageFilter} onChange={setLanguageFilter} options={languages.map((language) => ({ value: language, label: languageNames[language] || language }))} />
          </div>
        </div>
        <Table
          columns={columns}
          dataSource={filteredProjects}
          rowKey="id"
          loading={isLoading}
          scroll={{ x: 950 }}
          pagination={{ pageSize: 10, size: 'small', showSizeChanger: false, showTotal: (total) => `共 ${total} 个项目` }}
          locale={{ emptyText: <div className="workbench-empty"><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={projects.length ? '没有匹配的项目' : '还没有扫描项目'} />{projects.length ? <Button onClick={() => { setQuery(''); setLanguageFilter(undefined); setStatusFilter('all'); }}>清除筛选</Button> : <Button type="primary" icon={<PlusOutlined />} onClick={() => showModal()}>创建第一个项目</Button>}</div> }}
        />
      </Card>
      <div className="workbench-bottom-note"><SafetyCertificateOutlined /> 上传代码后方可启动扫描，执行进度和结果可随时回看。</div>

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
            <Select placeholder="请选择编程语言" options={languageOptions} />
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
