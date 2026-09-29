import React, { useState, useEffect } from 'react';
import {
  Table,
  Button,
  Modal,
  Form,
  Input,
  Select,
  Alert,
  Tag,
  Typography,
  Space,
  Spin,
  Card,
  message,
} from 'antd';
import {
  PlusCircleOutlined,
  ArrowLeftOutlined,
  DeleteOutlined,
  EditOutlined,
  PlayCircleOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useParams, useNavigate } from 'react-router-dom';
import { get, put, del } from '../utils/api';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { badgeStyle } from '../themes/badgeStyles';

const { Title, Text } = Typography;
const { Option } = Select;

interface System {
  id: number;
  systemName: string;
  systemShortName: string;
  businessLine: string;
  systemOwner: string;
  repositoryUrl?: string;
  internetFacing?: boolean;
  createTime: string;
  updateTime: string;
}

interface Project {
  id: number;
  systemId: number;
  name: string;
  version: string;
  configCompleted: boolean;
  auditCompleted: boolean;
  hasUnfixedVulnerabilities: boolean;
  description: string;
  language: string;
  status: string;
  createTime: string;
  updateTime: string;
}

interface AuditTaskLite {
  id: number;
  status: string;
  updateTime?: string | null;
  startTime?: string | null;
}

const badgeBase: React.CSSProperties = {
  display: 'inline-block',
  padding: '2px 10px',
  borderRadius: 12,
  fontSize: '0.75rem',
  fontWeight: 500,
};

/** 简单的二值状态标签 */
const StatusBadge: React.FC<{
  ok: boolean;
  okText: string;
  failText: string;
  danger?: boolean;
}> = ({ ok, okText, failText, danger }) => {
  const tokens = useThemeTokens();
  const variant: 'active' | 'error' | 'default' = ok ? 'active' : danger ? 'error' : 'default';
  const style = badgeStyle(tokens, variant);

  return (
    <span style={{ ...badgeBase, ...style }}>
      {ok ? okText : failText}
    </span>
  );
};

const SystemProjects: React.FC = () => {
  const { systemId } = useParams<{ systemId: string }>();
  const navigate = useNavigate();
  const ps = usePageStyles();
  const tokens = useThemeTokens();

  const [system, setSystem] = useState<System | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [openEditDialog, setOpenEditDialog] = useState(false);
  const [editingProject, setEditingProject] = useState<Project | null>(null);

  const fetchSystem = async () => {
    if (!systemId) return;
    try {
      const data = await get<System>(`/api/systems/${systemId}`);
      setSystem(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取系统信息失败');
    }
  };

  const fetchProjects = async () => {
    if (!systemId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await get<Project[]>(`/api/projects/system/${systemId}`);
      const currentSystemId = Number(systemId);
      setProjects(data.filter((item) => Number(item.systemId) === currentSystemId));
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取项目列表失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSystem();
    fetchProjects();
  }, [systemId]);

  const handleBack = () => navigate('/system-management');

  const handleConfigInfo = (project: Project) =>
    navigate(`/system/${systemId}/projects/${project.id}/config`);

  const handleStartAudit = async (project: Project) => {
    try {
      const configData = await get<{ fileUuid?: string | null; detectionMethod?: string; aiAuditEnabled?: boolean | null }>(`/api/project-configs/project/${project.id}`);
      if (configData?.fileUuid) {
        const targetParams =
          `projectId=${project.id}` +
          `&systemName=${encodeURIComponent(system?.systemName || '')}` +
          `&projectName=${encodeURIComponent(project.name || '')}` +
          `&systemId=${systemId || ''}`;
        // 配置开启 AI 审计（LLM 增强判定）→ 直达 AI 审计工作台（URL 定位，批量审计入口就位）；
        // 未开启 → 纯 SAST 结果页
        if (configData.aiAuditEnabled === true) {
          navigate(`/ai-audit?${targetParams}`);
        } else {
          navigate(`/defect-audit?${targetParams}&fileUuid=${configData.fileUuid}`);
        }
      } else {
        if (configData?.detectionMethod === 'Git拉取') {
          const tasks = await get<AuditTaskLite[]>(`/api/audit-tasks?projectId=${project.id}`).catch(() => []);
          const latestTask = [...tasks].sort((a, b) => {
            const left = new Date(a.updateTime || a.startTime || 0).getTime();
            const right = new Date(b.updateTime || b.startTime || 0).getTime();
            return right - left;
          })[0];
          if (latestTask) {
            message.info(`项目已有扫描任务 #${latestTask.id}（${latestTask.status}），请在扫描任务页查看进度`);
            navigate('/audit-tasks');
            return;
          }
          message.warning('Git 拉取模式尚未生成审计文件，请先保存配置以触发拉取与打包');
        } else {
          message.warning('项目配置中没有可用文件，请先上传文件或保存配置后再开始审计');
        }
        navigate(`/system/${systemId}/projects/${project.id}/config`);
      }
    } catch (err) {
      message.error('开始审计失败: ' + (err instanceof Error ? err.message : '未知错误'));
    }
  };

  const handleAddVersion = () => {
    const systemName = system?.systemName || '默认系统';
    const uniqueVersion = `v1.0.${Math.floor(Date.now() / 1000)}`;
    navigate(
      `/system/${systemId}/projects/new/config` +
        `?systemName=${encodeURIComponent(systemName)}&version=${encodeURIComponent(uniqueVersion)}`
    );
  };

  const handleEditProject = (project: Project) => {
    setEditingProject(project);
    setOpenEditDialog(true);
  };

  const handleDeleteProject = (project: Project) => {
    if (window.confirm(`确定要删除项目 ${project.name} 吗？`)) {
      del(`/api/projects/${project.id}`)
        .then(() => fetchProjects())
        .catch((err) => alert('删除项目失败: ' + (err instanceof Error ? err.message : '未知错误')));
    }
  };

  const handleEditProjectChange = (e: React.ChangeEvent<any>) => {
    if (!editingProject) return;
    const { name, value } = e.target;
    setEditingProject((prev) => (prev ? { ...prev, [name]: value } : null));
  };

  const saveEditProject = async () => {
    if (!editingProject) return;
    try {
      await put(`/api/projects/${editingProject.id}`, {
        name: editingProject.name,
        systemId: parseInt(systemId || '0'),
        version: editingProject.version,
        language: editingProject.language,
        configCompleted: editingProject.configCompleted,
        auditCompleted: editingProject.auditCompleted,
        hasUnfixedVulnerabilities: editingProject.hasUnfixedVulnerabilities,
        status: editingProject.status,
      });
      setOpenEditDialog(false);
      setEditingProject(null);
      fetchProjects();
    } catch (err) {
      alert('更新项目失败: ' + (err instanceof Error ? err.message : '未知错误'));
    }
  };

  const columns = [
    {
      title: '系统名称',
      dataIndex: 'name',
      key: 'name',
      width: 160,
      render: (name: string) => (
        <Text strong style={{ fontSize: '0.875rem', color: tokens.color.text.primary }}>
          {name}
        </Text>
      ),
    },
    {
      title: '版本号',
      dataIndex: 'version',
      key: 'version',
      width: 110,
      render: (version: string) => (
        <span
          style={{
            fontSize: '0.75rem',
            padding: '2px 8px',
            borderRadius: 4,
            color: tokens.color.text.secondary,
            background: tokens.color.bg.muted,
            border: `1px solid ${tokens.color.border.default}`,
            fontFamily: 'monospace',
          }}
        >
          {version || '—'}
        </span>
      ),
    },
    {
      title: '配置状态',
      key: 'configCompleted',
      width: 120,
      render: (_: unknown, project: Project) => (
        <StatusBadge ok={project.configCompleted} okText="已完成" failText="未完成" />
      ),
    },
    {
      // auditCompleted 的真实语义是「最近一次扫描已成功完成」（扫描流水线置位，
      // 重新扫描/清除漏洞时重置），展示为扫描状态才与事实相符
      title: '扫描状态',
      key: 'auditCompleted',
      width: 120,
      render: (_: unknown, project: Project) => (
        <StatusBadge ok={project.auditCompleted} okText="已扫描" failText="未扫描" />
      ),
    },
    {
      title: '未修复漏洞',
      key: 'hasUnfixedVulnerabilities',
      width: 140,
      render: (_: unknown, project: Project) => (
        <StatusBadge
          ok={!project.hasUnfixedVulnerabilities}
          okText="不存在"
          failText="存在"
          danger
        />
      ),
    },
    {
      title: '操作',
      key: 'action',
      align: 'right' as const,
      render: (_: unknown, project: Project) => (
        <Space size={6} wrap style={{ justifyContent: 'flex-end', width: '100%' }}>
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => handleEditProject(project)}
            style={{ fontSize: '0.75rem', height: 28, padding: '0 10px', borderRadius: 6 }}
          >
            编辑
          </Button>
          <Button
            size="small"
            danger
            icon={<DeleteOutlined />}
            onClick={() => handleDeleteProject(project)}
            style={{ fontSize: '0.75rem', height: 28, padding: '0 10px', borderRadius: 6 }}
          >
            删除
          </Button>
          <Button
            size="small"
            icon={<SettingOutlined />}
            onClick={() => handleConfigInfo(project)}
            style={{ fontSize: '0.75rem', height: 28, padding: '0 10px', borderRadius: 6 }}
          >
            配置信息
          </Button>
          <Button
            type="primary"
            size="small"
            icon={<PlayCircleOutlined />}
            onClick={() => handleStartAudit(project)}
            style={{ fontSize: '0.75rem', height: 28, padding: '0 12px', borderRadius: 6 }}
          >
            开始审计
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div
      style={{
        padding: 24,
        maxWidth: '100%',
        minHeight: '100vh',
        background: tokens.color.bg.page,
      }}
    >
      {/* 页头 */}
      <div style={{ marginBottom: 24 }}>
        <Button
          type="text"
          icon={<ArrowLeftOutlined />}
          onClick={handleBack}
          style={{
            color: tokens.color.text.tertiary,
            paddingLeft: 0,
            marginBottom: 10,
            fontSize: '0.875rem',
          }}
        >
          返回应用管理
        </Button>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={ps.pageHeaderIcon}>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
                <rect x="2" y="3" width="20" height="3.5" rx="1.5" fill={tokens.color.primary} opacity="0.9" />
                <rect x="2" y="8.5" width="20" height="3.5" rx="1.5" fill={tokens.color.primary} opacity="0.6" />
                <rect x="2" y="14" width="20" height="3.5" rx="1.5" fill={tokens.color.primary} opacity="0.35" />
                <rect x="2" y="19.5" width="12" height="1.5" rx="0.75" fill={tokens.color.primary} opacity="0.25" />
              </svg>
            </div>
            <div>
              <Title
                level={4}
                style={{
                  fontWeight: 600,
                  margin: 0,
                  color: tokens.color.text.primary,
                  lineHeight: 1.4,
                  fontSize: '1.125rem',
                }}
              >
                {system ? system.systemName : '项目列表'}
              </Title>
              <Text type="secondary" style={{ fontSize: '0.75rem' }}>
                项目列表 · 管理该系统下的所有版本
              </Text>
            </div>
          </div>

          <Button
            type="primary"
            icon={<PlusCircleOutlined />}
            onClick={handleAddVersion}
            style={{ borderRadius: 8, padding: '0 16px', height: 36 }}
          >
            新增版本
          </Button>
        </div>
      </div>

      {/* 错误提示 */}
      {error && (
        <Alert
          type="error"
          message={error}
          showIcon
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 20, borderRadius: 8 }}
        />
      )}

      {/* 系统信息条 */}
      {system && (
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 20,
            padding: '10px 16px',
            background: tokens.color.bg.surface,
            borderRadius: tokens.radius.md,
            border: `1px solid ${tokens.color.border.subtle}`,
            boxShadow: tokens.effect.shadowSm,
            gap: 24,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <Text style={{ fontSize: '0.7rem', color: tokens.color.text.tertiary, display: 'block', marginBottom: 2 }}>
              子系统名称
            </Text>
            <Text style={{ fontSize: '0.875rem', fontWeight: 500, color: tokens.color.text.primary }}>
              {system.systemShortName}
            </Text>
          </div>
          <div style={{ width: 1, height: 28, background: tokens.color.border.subtle }} />
          <div>
            <Text style={{ fontSize: '0.7rem', color: tokens.color.text.tertiary, display: 'block', marginBottom: 2 }}>
              系统负责人
            </Text>
            <Text style={{ fontSize: '0.875rem', fontWeight: 500, color: tokens.color.text.primary }}>
              {system.systemOwner}
            </Text>
          </div>
          <div style={{ width: 1, height: 28, background: tokens.color.border.subtle }} />
          <div>
            <Text style={{ fontSize: '0.7rem', color: tokens.color.text.tertiary, display: 'block', marginBottom: 2 }}>
              业务线名称
            </Text>
            <Tag
              style={{
                margin: 0,
                height: 22,
                lineHeight: '20px',
                fontSize: '0.75rem',
                fontWeight: 500,
                borderRadius: 4,
                background: tokens.color.risk.low.bg,
                color: tokens.color.risk.low.fg,
                border: `1px solid ${tokens.color.risk.low.border}`,
              }}
            >
              {system.businessLine}
            </Tag>
          </div>
          {system.repositoryUrl && (
            <>
              <div style={{ width: 1, height: 28, background: tokens.color.border.subtle }} />
              <div>
                <Text style={{ fontSize: '0.7rem', color: tokens.color.text.tertiary, display: 'block', marginBottom: 2 }}>
                  源码仓库地址
                </Text>
                <a
                  href={system.repositoryUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ fontSize: '0.875rem', fontWeight: 500 }}
                >
                  {system.repositoryUrl}
                </a>
              </div>
            </>
          )}
          <div style={{ width: 1, height: 28, background: tokens.color.border.subtle }} />
          <div>
            <Text style={{ fontSize: '0.7rem', color: tokens.color.text.tertiary, display: 'block', marginBottom: 2 }}>
              是否面向互联网
            </Text>
            <Tag
              color={system.internetFacing ? 'orange' : 'default'}
              style={{ margin: 0, fontSize: '0.75rem' }}
            >
              {system.internetFacing ? '是' : '否'}
            </Tag>
          </div>
          <div style={{ marginLeft: 'auto' }}>
            <Tag
              color="processing"
              style={{
                margin: 0,
                fontWeight: 600,
                fontSize: '0.75rem',
                background: tokens.color.interactive.selectedBg,
                color: tokens.color.primary,
                border: `1px solid ${tokens.color.interactive.selectedBorder}`,
              }}
            >
              共 {projects.length} 个版本
            </Tag>
          </div>
        </div>
      )}

      {/* 项目列表 */}
      <Card style={ps.card} styles={{ body: { padding: 0 } }}>
        <Table
          columns={columns}
          dataSource={projects}
          rowKey="id"
          pagination={false}
          scroll={{ x: 800 }}
          size="middle"
          locale={{
            emptyText: !loading ? '暂无项目数据' : undefined,
          }}
        />
      </Card>

      {/* 编辑项目对话框 */}
      <Modal
        title={
          <span style={{ fontWeight: 600, fontSize: '1rem', color: tokens.color.text.primary }}>
            编辑项目
          </span>
        }
        open={openEditDialog}
        onCancel={() => setOpenEditDialog(false)}
        onOk={saveEditProject}
        okText="保存"
        cancelText="取消"
        width={400}
        styles={{
          body: { paddingTop: 16 },
          footer: {
            borderTop: `1px solid ${tokens.color.border.subtle}`,
            padding: '12px 24px 16px',
          },
        }}
      >
        {editingProject && (
          <Form layout="vertical">
            <Form.Item label="系统名称" required style={{ marginBottom: 16 }}>
              <Input
                name="name"
                value={editingProject.name}
                onChange={handleEditProjectChange}
                size="small"
              />
            </Form.Item>
            <Form.Item label="版本号" required style={{ marginBottom: 16 }}>
              <Input
                name="version"
                value={editingProject.version}
                onChange={handleEditProjectChange}
                size="small"
              />
            </Form.Item>
            <Form.Item label="编程语言" required style={{ marginBottom: 0 }}>
              <Select
                value={editingProject.language}
                onChange={(value) =>
                  handleEditProjectChange({ target: { name: 'language', value } } as React.ChangeEvent<any>)
                }
                size="small"
                style={{ width: '100%' }}
              >
                <Option value="Java">Java</Option>
                <Option value="Python">Python</Option>
                <Option value="JavaScript">JavaScript</Option>
                <Option value="TypeScript">TypeScript</Option>
                <Option value="C++">C++</Option>
                <Option value="C#">C#</Option>
              </Select>
            </Form.Item>
          </Form>
        )}
      </Modal>

      {/* 全屏加载 */}
      <Spin fullscreen spinning={loading} />
    </div>
  );
};

export default SystemProjects;
