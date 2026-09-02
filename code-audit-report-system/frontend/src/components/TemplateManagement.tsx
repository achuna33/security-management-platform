// @ts-nocheck
import React, { useState, useEffect, useMemo } from 'react';
import { Button, Table, Modal, Form, Input, Select, message, Typography, Card, Space, Tag, Row, Col, Spin } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, SearchOutlined, ReloadOutlined, EyeOutlined } from '@ant-design/icons';
import { templateApi } from '../services/api';
import 'antd/dist/reset.css';

const { TextArea } = Input;
const { Option } = Select;
const { Title, Paragraph } = Typography;

// 接口定义
interface Template {
  id: number; // 与后端一致，使用number类型
  name: string;
  description: string;
  content: string;
  type: string;
  isDefault: boolean;
  versionNo?: number;
  status?: string;
  previewHtml?: string;
  createdAt: string;
  updatedAt: string;
}

// 模板类型配置
interface TemplateTypeOption {
  value: string;
  label: string;
}

const TemplateManagement: React.FC = () => {
  // 状态管理
  const [templates, setTemplates] = useState<Template[]>([]);
  const [loading, setLoading] = useState(false);
  const [openDialog, setOpenDialog] = useState(false);
  const [isEditing, setIsEditing] = useState(false);
  const [currentTemplate, setCurrentTemplate] = useState<Template>({
    id: 0, // 修改为number类型
    name: '',
    description: '',
    content: '',
    type: 'report',
    isDefault: false,
    versionNo: 1,
    status: 'draft',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  });
  
  const [form] = Form.useForm();
  const [searchText, setSearchText] = useState('');
  const [filterType, setFilterType] = useState('');
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewTemplate, setPreviewTemplate] = useState<Template | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  
  // 模板类型选项
  const templateTypeOptions: TemplateTypeOption[] = [
    { value: 'report', label: '报告模板' },
    { value: 'import', label: '导入模板' },
    { value: 'notification', label: '通知模板' }
  ];

  const statusOptions = [
    { value: 'draft', label: '草稿' },
    { value: 'published', label: '已发布' },
    { value: 'archived', label: '已归档' }
  ];
  
  // 获取模板列表
  const fetchTemplates = async () => {
    try {
      setLoading(true);
      const response = await templateApi.getAllTemplates();
      setTemplates(response);
      message.success('模板列表加载成功');
    } catch (error) {
      message.error('模板列表加载失败');
      console.error('Error fetching templates:', error);
    } finally {
      setLoading(false);
    }
  };
  
  // 初始化数据
  useEffect(() => {
    fetchTemplates();
  }, []);
  
  // 打开创建模板对话框
  const handleCreateTemplate = () => {
    setIsEditing(false);
    setCurrentTemplate({
      id: 0, // 修改为number类型
      name: '',
      description: '',
      content: '',
      type: 'report',
      isDefault: false,
      versionNo: 1,
      status: 'draft',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    });
    form.resetFields();
    setOpenDialog(true);
  };
  
  // 打开编辑模板对话框
  const handleEditTemplate = (template: Template) => {
    setIsEditing(true);
    setCurrentTemplate(template);
    form.setFieldsValue({
      name: template.name,
      description: template.description,
      content: template.content,
      type: template.type,
      status: template.status || 'draft',
      isDefault: template.isDefault
    });
    setOpenDialog(true);
  };

  const handlePreviewTemplate = async (template: Template) => {
    try {
      setPreviewLoading(true);
      setPreviewOpen(true);
      const response = await templateApi.previewTemplate(template.id);
      setPreviewTemplate(response);
    } catch (error: any) {
      message.error(error?.message || '模板预览失败');
      setPreviewTemplate(template);
    } finally {
      setPreviewLoading(false);
    }
  };
  
  // 删除模板
  const handleDeleteTemplate = (id: number) => {
    Modal.confirm({
      title: '确认删除',
      content: '确定要删除该模板吗？此操作不可恢复。',
      okText: '确定',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await templateApi.deleteTemplate(id);
          setTemplates(templates.filter(template => template.id !== id));
          message.success('模板删除成功');
        } catch (error) {
          message.error('模板删除失败');
          console.error('Error deleting template:', error);
        }
      }
    });
  };
  
  // 保存模板
  const handleSaveTemplate = async () => {
    try {
      const values = await form.validateFields();
      
      const templateData = {
        ...values
      };
      
      if (isEditing && currentTemplate.id) {
        // 更新模板
        const updatedTemplate = await templateApi.updateTemplate(currentTemplate.id, templateData);
        setTemplates(templates.map(template => 
          template.id === currentTemplate.id ? updatedTemplate : template
        ));
        message.success('模板更新成功');
      } else {
        // 创建模板
        const newTemplate = await templateApi.createTemplate(templateData);
        setTemplates([...templates, newTemplate]);
        message.success('模板创建成功');
      }
      
      setOpenDialog(false);
    } catch (error) {
      message.error('保存失败，请检查输入');
      console.error('Error saving template:', error);
    }
  };
  
  // 刷新数据
  const handleRefresh = () => {
    fetchTemplates();
  };
  
  // 搜索过滤
  const filteredTemplates = useMemo(() => {
    return templates.filter(template => {
      const matchesSearch = template.name.toLowerCase().includes(searchText.toLowerCase()) ||
                          template.description.toLowerCase().includes(searchText.toLowerCase());
      const matchesType = !filterType || template.type === filterType;
      return matchesSearch && matchesType;
    });
  }, [templates, searchText, filterType]);
  
  // 表格列配置
  const columns = [
    {
      title: '模板名称',
      dataIndex: 'name',
      key: 'name',
      render: (text: string) => <a>{text}</a>,
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      render: (type: string) => {
        const option = templateTypeOptions.find(opt => opt.value === type);
        return option ? option.label : type;
      },
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
      width: 300,
    },
    {
      title: '版本',
      dataIndex: 'versionNo',
      key: 'versionNo',
      width: 90,
      render: (versionNo: number) => <Tag color="blue">v{versionNo || 1}</Tag>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 110,
      render: (status: string) => {
        const option = statusOptions.find(item => item.value === status);
        const color = status === 'published' ? 'green' : status === 'archived' ? 'default' : 'gold';
        return <Tag color={color}>{option ? option.label : '草稿'}</Tag>;
      },
    },
    {
      title: '是否默认',
      dataIndex: 'isDefault',
      key: 'isDefault',
      render: (isDefault: boolean) => (
        <Tag color={isDefault ? 'green' : 'grey'}>
          {isDefault ? '是' : '否'}
        </Tag>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      render: (date: string) => new Date(date).toLocaleString(),
    },
    {
      title: '更新时间',
      dataIndex: 'updatedAt',
      key: 'updatedAt',
      render: (date: string) => new Date(date).toLocaleString(),
    },
    {
      title: '操作',
      key: 'action',
      render: (_: any, record: Template) => (
        <Space size="middle">
          <Button
            icon={<EyeOutlined />}
            onClick={() => handlePreviewTemplate(record)}
          >
            预览
          </Button>
          <Button
            type="primary"
            icon={<EditOutlined />}
            onClick={() => handleEditTemplate(record)}
          >
            编辑
          </Button>
          <Button
            type="danger"
            icon={<DeleteOutlined />}
            onClick={() => handleDeleteTemplate(record.id)}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];
  
  return (
    <div style={{ padding: '20px' }}>
      <Title level={2}>模板管理</Title>
      <Paragraph type="secondary">
        统一管理报告模板、导入模板、通知模板。模板内容更新后自动递增版本，可在发布前进行预览。
      </Paragraph>
      
      <Row gutter={[16, 16]}>
        <Col span={24}>
          <Card>
            <Space style={{ marginBottom: 16 }}>
              <Button type="primary" icon={<PlusOutlined />} onClick={handleCreateTemplate}>
                新建模板
              </Button>
              <Button icon={<ReloadOutlined />} onClick={handleRefresh}>
                刷新
              </Button>
            </Space>
            
            <Space style={{ marginBottom: 16 }}>
              <Input
                placeholder="搜索模板名称或描述"
                prefix={<SearchOutlined />}
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                style={{ width: 300 }}
              />
              <Select
                placeholder="筛选模板类型"
                style={{ width: 200 }}
                value={filterType}
                onChange={setFilterType}
                allowClear
              >
                {templateTypeOptions.map(option => (
                  <Option key={option.value} value={option.value}>
                    {option.label}
                  </Option>
                ))}
              </Select>
            </Space>
            
            <Table
              columns={columns}
              dataSource={filteredTemplates}
              rowKey="id"
              loading={loading}
              pagination={{ pageSize: 10 }}
            />
          </Card>
        </Col>
      </Row>
      
      {/* 模板编辑对话框 */}
      <Modal
        title={isEditing ? '编辑模板' : '新建模板'}
        open={openDialog}
        onOk={handleSaveTemplate}
        onCancel={() => setOpenDialog(false)}
        width={800}
        okText="保存"
        cancelText="取消"
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{
            name: currentTemplate.name,
            description: currentTemplate.description,
            content: currentTemplate.content,
            type: currentTemplate.type,
            status: currentTemplate.status || 'draft',
            isDefault: currentTemplate.isDefault
          }}
        >
          <Form.Item
            name="name"
            label="模板名称"
            rules={[{ required: true, message: '请输入模板名称' }]}
          >
            <Input placeholder="请输入模板名称" />
          </Form.Item>
          
          <Form.Item
            name="description"
            label="模板描述"
          >
            <TextArea rows={3} placeholder="请输入模板描述" />
          </Form.Item>
          
          <Form.Item
            name="type"
            label="模板类型"
            rules={[{ required: true, message: '请选择模板类型' }]}
          >
            <Select placeholder="请选择模板类型">
              {templateTypeOptions.map(option => (
                <Option key={option.value} value={option.value}>
                  {option.label}
                </Option>
              ))}
            </Select>
          </Form.Item>

          <Form.Item
            name="status"
            label="模板状态"
            rules={[{ required: true, message: '请选择模板状态' }]}
          >
            <Select placeholder="请选择模板状态">
              {statusOptions.map(option => (
                <Option key={option.value} value={option.value}>
                  {option.label}
                </Option>
              ))}
            </Select>
          </Form.Item>
          
          <Form.Item
            name="isDefault"
            label="是否默认模板"
            valuePropName="checked"
          >
            <Input type="checkbox" />
          </Form.Item>
          
          <Form.Item
            name="content"
            label="模板内容"
            rules={[{ required: true, message: '请输入模板内容' }]}
          >
            <TextArea rows={10} placeholder="请输入模板内容，支持模板变量" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={previewTemplate ? `${previewTemplate.name} 预览` : '模板预览'}
        open={previewOpen}
        onCancel={() => setPreviewOpen(false)}
        footer={<Button onClick={() => setPreviewOpen(false)}>关闭</Button>}
        width={820}
      >
        <Spin spinning={previewLoading}>
          {previewTemplate && (
            <div>
              <Space style={{ marginBottom: 16 }}>
                <Tag color="blue">v{previewTemplate.versionNo || 1}</Tag>
                <Tag>{statusOptions.find(item => item.value === previewTemplate.status)?.label || '草稿'}</Tag>
                <Tag>{templateTypeOptions.find(item => item.value === previewTemplate.type)?.label || previewTemplate.type}</Tag>
              </Space>
              <div
                style={{
                  border: '1px solid #f0f0f0',
                  borderRadius: 8,
                  padding: 16,
                  minHeight: 220,
                  background: '#fff'
                }}
                dangerouslySetInnerHTML={{
                  __html: previewTemplate.previewHtml || (previewTemplate.content || '').replace(/\n/g, '<br/>')
                }}
              />
            </div>
          )}
        </Spin>
      </Modal>
    </div>
  );
};

export default TemplateManagement;
