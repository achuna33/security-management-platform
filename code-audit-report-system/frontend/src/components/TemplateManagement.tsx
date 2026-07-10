// @ts-nocheck
import React, { useState, useEffect, useMemo } from 'react';
import { Button, Table, Modal, Form, Input, Select, message, Typography, Card, Space, Tag, Row, Col } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, SearchOutlined, ReloadOutlined } from '@ant-design/icons';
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
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  });
  
  const [form] = Form.useForm();
  const [searchText, setSearchText] = useState('');
  const [filterType, setFilterType] = useState('');
  
  // 模板类型选项
  const templateTypeOptions: TemplateTypeOption[] = [
    { value: 'report', label: '漏洞报告' },
    { value: 'summary', label: '简要报告' },
    { value: 'detailed', label: '详细报告' }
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
      isDefault: template.isDefault
    });
    setOpenDialog(true);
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
      <Paragraph>用于配置导出系统漏洞报告的模板</Paragraph>
      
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
    </div>
  );
};

export default TemplateManagement;