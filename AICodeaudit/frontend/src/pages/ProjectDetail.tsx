import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { Card, Typography, Button, Modal, Form, Input, Select, message, Space, Table, Tag } from 'antd';
import { PlusOutlined, LeftOutlined, DeleteOutlined, FileTextOutlined, DownloadOutlined } from '@ant-design/icons';
import { get, del } from '../utils/api';
import BatchReportModal, { downloadMarkdown } from '../components/BatchReportModal';

const { Title, Text } = Typography;
const { Option } = Select;

// 项目接口定义
interface Project {
  id: number;
  name: string;
  description: string;
  language: string;
  status: string;
  systemId?: number;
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

// 批次审计报告摘要（withDebrief=false 快速取事实段，复盘段在弹窗内生成）
interface ReportSummary {
  header?: {
    verdictLine?: string | null;
    confirmed?: number;
    falsePositive?: number;
    needsReview?: number;
    batch?: { model?: string | null; completedAt?: string | null } | null;
  } | null;
  defects?: Array<{ defectId?: number }> | null;
  markdown?: string | null;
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
  // 批次审计报告摘要卡（详情页显著入口）
  const [reportSummary, setReportSummary] = useState<ReportSummary | null>(null);
  const [reportLoaded, setReportLoaded] = useState<boolean>(false);
  const [reportOpen, setReportOpen] = useState<boolean>(false);

  // 获取项目详情
  const fetchProjectDetail = async () => {
    if (!id) return;
    
    setIsLoading(true);
    try {
      const data = await get<Project | null>(`/api/projects/${id}`);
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
      const data = await get<AuditTask[] | null>(`/api/audit-tasks?projectId=${id}`);
      setAuditTasks(data ?? []);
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

  // 摘要用 withDebrief=false（事实段模板秒出；复盘段点开弹窗时再生成）
  useEffect(() => {
    if (!id) return;
    let active = true;
    get<ReportSummary>(`/api/ai-audit/projects/${id}/report?withDebrief=false`)
      .then((data) => {
        if (active) setReportSummary(data ?? null);
      })
      .catch(() => {
        if (active) setReportSummary(null);
      })
      .finally(() => {
        if (active) setReportLoaded(true);
      });
    return () => {
      active = false;
    };
  }, [id]);

  // 返回项目所在系统的项目列表（跨系统的项目工作台已移除）；取不到归属系统时退到应用列表
  const handleBack = () => {
    navigate(project?.systemId ? `/system/${project.systemId}/projects` : '/system-management');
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
  const handleSubmit = async (values: Record<string, unknown>) => {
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
      render: (_: unknown, record: AuditTask) => (
        <Space size="middle">
          <Button
            danger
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

  // 摘要卡的「已审计」判定：有已审缺陷才亮卡
  const hasReport = (reportSummary?.defects?.length ?? 0) > 0;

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

          {/* 批次审计报告卡——点开项目即可见结论（TODO-081 系列入口前移） */}
          <Card
            style={{
              borderRadius: '8px',
              marginBottom: '24px',
              borderColor: hasReport ? '#1677ff' : undefined,
              background: hasReport ? '#f0f7ff' : undefined,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
                <FileTextOutlined style={{ fontSize: 22, color: hasReport ? '#1677ff' : '#bfbfbf' }} />
                <div style={{ minWidth: 0 }}>
                  <Text strong style={{ fontSize: 14 }}>最新批次审计报告</Text>
                  {hasReport ? (
                    <div style={{ marginTop: 4, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                      <Tag color="red" style={{ margin: 0 }}>确认 {reportSummary?.header?.confirmed ?? 0}</Tag>
                      <Tag color="green" style={{ margin: 0 }}>误报 {reportSummary?.header?.falsePositive ?? 0}</Tag>
                      <Tag color="orange" style={{ margin: 0 }}>需人工复核 {reportSummary?.header?.needsReview ?? 0}</Tag>
                      {reportSummary?.header?.batch?.model && (
                        <Text type="secondary" style={{ fontSize: 12 }}>{reportSummary.header.batch.model}</Text>
                      )}
                      {reportSummary?.header?.batch?.completedAt && (
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          {String(reportSummary.header.batch.completedAt).replace('T', ' ').slice(0, 16)} 完成
                        </Text>
                      )}
                    </div>
                  ) : (
                    <Text type="secondary" style={{ display: 'block', marginTop: 4, fontSize: 12 }}>
                      {reportLoaded ? '尚无 AI 审计报告——完成漏洞审计后自动生成' : '正在检查审计报告…'}
                    </Text>
                  )}
                </div>
              </div>
              {hasReport && (
                <Space>
                  <Button type="primary" icon={<FileTextOutlined />} onClick={() => setReportOpen(true)}>
                    查看完整报告
                  </Button>
                  <Button
                    icon={<DownloadOutlined />}
                    disabled={!reportSummary?.markdown}
                    onClick={() => reportSummary?.markdown && downloadMarkdown(reportSummary.markdown, id ?? '')}
                  >
                    下载 Markdown
                  </Button>
                </Space>
              )}
            </div>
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

      {/* 批次审计报告弹窗（受控：由摘要卡「查看完整报告」触发） */}
      <BatchReportModal projectId={id ?? null} hideTrigger open={reportOpen} onClose={() => setReportOpen(false)} />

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