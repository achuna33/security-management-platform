// @ts-nocheck
import React, { useState, useEffect } from 'react';
import { securityDesignApi } from '../services/api';
import { Button, Table, Modal, Form, Input, Select, message, Typography, Card, Row, Col, Space, Tag, Alert } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, SearchOutlined, ReloadOutlined } from '@ant-design/icons';

// 安全设计数据类型定义
interface SecurityDesign {
  id: number;
  firstCategory: string;
  secondCategory: string;
  name: string;
  requirementDescription: string;
  scenarioDescription: string;
  designSolution: string;
  testSolution: string;
  testType: string;
}

const { Title, Paragraph } = Typography;
const { Option } = Select;
const { TextArea } = Input;

const SecurityDesignManager: React.FC = () => {
  // 状态管理
  const [securityDesigns, setSecurityDesigns] = useState<SecurityDesign[]>([]);
  const [firstCategories, setFirstCategories] = useState<string[]>([]);
  const [secondCategories, setSecondCategories] = useState<string[]>([]);
  const [selectedFirstCategory, setSelectedFirstCategory] = useState<string>('');
  const [selectedSecondCategory, setSelectedSecondCategory] = useState<string>('');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [editingDesign, setEditingDesign] = useState<SecurityDesign | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string>('');
  const [form] = Form.useForm();

  // 加载所有安全设计数据
  useEffect(() => {
    fetchSecurityDesigns();
    fetchFirstCategories();
  }, []);

  // 根据选择的一级分类加载二级分类
  useEffect(() => {
    if (selectedFirstCategory) {
      fetchSecondCategories(selectedFirstCategory);
      setSelectedSecondCategory('');
    } else {
      setSecondCategories([]);
    }
  }, [selectedFirstCategory]);

  // 获取所有安全设计
  const fetchSecurityDesigns = async () => {
    try {
      setLoading(true);
      const data = await securityDesignApi.getAllSecurityDesigns();
      setSecurityDesigns(data);
      setError('');
    } catch (err) {
      console.error('获取安全设计失败:', err);
      setError('获取安全设计失败，请稍后重试');
      message.error('获取安全设计失败，请稍后重试');
    } finally {
      setLoading(false);
    }
  };

  // 获取所有一级分类
  const fetchFirstCategories = async () => {
    try {
      const data = await securityDesignApi.getAllFirstCategories();
      setFirstCategories(data);
    } catch (err) {
      console.error('获取一级分类失败:', err);
      message.error('获取一级分类失败，请稍后重试');
    }
  };

  // 获取二级分类
  const fetchSecondCategories = async (firstCategory: string) => {
    try {
      const data = await securityDesignApi.getSecondCategoriesByFirstCategory(firstCategory);
      setSecondCategories(data);
    } catch (err) {
      console.error('获取二级分类失败:', err);
      message.error('获取二级分类失败，请稍后重试');
    }
  };

  // 打开添加模态框
  const openAddModal = () => {
    setEditingDesign(null);
    form.resetFields();
    setShowAddModal(true);
  };

  // 打开编辑模态框
  const openEditModal = (design: SecurityDesign) => {
    setEditingDesign(design);
    form.setFieldsValue({
      firstCategory: design.firstCategory,
      secondCategory: design.secondCategory,
      name: design.name,
      requirementDescription: design.requirementDescription,
      scenarioDescription: design.scenarioDescription,
      designSolution: design.designSolution,
      testSolution: design.testSolution,
      testType: design.testType
    });
    setShowAddModal(true);
  };

  // 关闭模态框
  const closeModal = () => {
    setShowAddModal(false);
    form.resetFields();
  };

  // 提交表单
  const handleSubmit = async (values: any) => {
    try {
      if (editingDesign) {
        // 更新安全设计
        await securityDesignApi.updateSecurityDesign(editingDesign.id, values);
        fetchSecurityDesigns();
        message.success('需求设计模版更新成功');
      } else {
        // 创建新安全设计
        await securityDesignApi.createSecurityDesign(values);
        fetchSecurityDesigns();
        message.success('需求设计模版创建成功');
      }
      closeModal();
    } catch (err) {
      console.error('操作失败:', err);
      message.error('操作失败，请稍后重试');
    }
  };

  // 删除安全设计
  const handleDelete = async (id: number) => {
    Modal.confirm({
      title: '确认删除',
      content: '确定要删除这个需求设计模版吗？',
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await securityDesignApi.deleteSecurityDesign(id);
          fetchSecurityDesigns();
          message.success('需求设计模版删除成功');
        } catch (err) {
          console.error('删除失败:', err);
          message.error('删除失败，请稍后重试');
        }
      }
    });
  };

  // 筛选安全设计
  const filteredDesigns = securityDesigns.filter(design => {
    const matchesCategory = (!selectedFirstCategory || design.firstCategory === selectedFirstCategory) &&
                           (!selectedSecondCategory || design.secondCategory === selectedSecondCategory);
    const matchesSearch = !searchTerm || 
                          design.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
                          design.requirementDescription.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesCategory && matchesSearch;
  });

  // 表格列定义
  const columns = [
    {
      title: '一级分类',
      dataIndex: 'firstCategory',
      key: 'firstCategory',
      width: 150,
    },
    {
      title: '二级分类',
      dataIndex: 'secondCategory',
      key: 'secondCategory',
      width: 150,
    },
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      width: 200,
    },
    {
      title: '测试类型',
      dataIndex: 'testType',
      key: 'testType',
      width: 150,
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      render: (_: any, record: SecurityDesign) => (
        <Space size="middle">
          <Button type="primary" icon={<EditOutlined />} onClick={() => openEditModal(record)} size="small">
            编辑
          </Button>
          <Button danger icon={<DeleteOutlined />} onClick={() => handleDelete(record.id)} size="small">
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '20px' }}>
      <Title level={2}>需求设计模版配置</Title>
      
      {/* 错误提示 */}
      {error && <Alert message={error} type="error" showIcon style={{ marginBottom: 16 }} />}

      {/* 控制面板 */}
      <Card style={{ marginBottom: 16 }}>
        <Row gutter={[16, 16]}>
          <Col xs={24} sm={12} md={8} lg={6}>
            <Select
              placeholder="选择一级分类"
              style={{ width: '100%' }}
              value={selectedFirstCategory}
              onChange={(value) => setSelectedFirstCategory(value)}
            >
              <Option value="">选择一级分类</Option>
              {firstCategories.map(category => (
                <Option key={category} value={category}>{category}</Option>
              ))}
            </Select>
          </Col>
          <Col xs={24} sm={12} md={8} lg={6}>
            <Select
              placeholder="选择二级分类"
              style={{ width: '100%' }}
              value={selectedSecondCategory}
              onChange={(value) => setSelectedSecondCategory(value)}
              disabled={!selectedFirstCategory}
            >
              <Option value="">选择二级分类</Option>
              {secondCategories.map(category => (
                <Option key={category} value={category}>{category}</Option>
              ))}
            </Select>
          </Col>
          <Col xs={24} sm={12} md={8} lg={6}>
            <Input
              placeholder="搜索..."
              prefix={<SearchOutlined />}
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </Col>
          <Col xs={24} sm={12} md={8} lg={6} style={{ textAlign: 'right' }}>
            <Button type="primary" icon={<PlusOutlined />} onClick={openAddModal}>
              添加需求设计模版
            </Button>
          </Col>
        </Row>
      </Card>

      {/* 安全设计列表 */}
      <Card>
        <Table
          columns={columns}
          dataSource={filteredDesigns}
          rowKey="id"
          loading={loading}
          pagination={{ pageSize: 10 }}
          scroll={{ x: 800 }}
        />
      </Card>

      {/* 添加/编辑模态框 */}
      <Modal
        title={editingDesign ? '编辑需求设计模版' : '添加需求设计模版'}
        open={showAddModal}
        onCancel={closeModal}
        footer={null}
        width={800}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSubmit}
        >
          <Row gutter={[16, 16]}>
            <Col xs={24} md={12}>
              <Form.Item
                name="firstCategory"
                label="一级分类"
                rules={[{ required: true, message: '请选择一级分类' }]}
              >
                <Select placeholder="选择一级分类">
                  {firstCategories.map(category => (
                    <Option key={category} value={category}>{category}</Option>
                  ))}
                </Select>
              </Form.Item>
            </Col>
            <Col xs={24} md={12}>
              <Form.Item
                name="secondCategory"
                label="二级分类"
                rules={[{ required: true, message: '请输入二级分类' }]}
              >
                <Input placeholder="输入二级分类" />
              </Form.Item>
            </Col>
          </Row>
          
          <Form.Item
            name="name"
            label="名称"
            rules={[{ required: true, message: '请输入名称' }]}
          >
            <Input placeholder="输入名称" />
          </Form.Item>
          
          <Form.Item
            name="requirementDescription"
            label="需求描述"
            rules={[{ required: true, message: '请输入需求描述' }]}
          >
            <TextArea rows={4} placeholder="输入需求描述" />
          </Form.Item>
          
          <Form.Item
            name="scenarioDescription"
            label="场景描述"
            rules={[{ required: true, message: '请输入场景描述' }]}
          >
            <TextArea rows={4} placeholder="输入场景描述" />
          </Form.Item>
          
          <Form.Item
            name="designSolution"
            label="设计方案"
            rules={[{ required: true, message: '请输入设计方案' }]}
          >
            <TextArea rows={4} placeholder="输入设计方案" />
          </Form.Item>
          
          <Form.Item
            name="testSolution"
            label="测试方案"
            rules={[{ required: true, message: '请输入测试方案' }]}
          >
            <TextArea rows={4} placeholder="输入测试方案" />
          </Form.Item>
          
          <Form.Item
            name="testType"
            label="测试类型"
            rules={[{ required: true, message: '请输入测试类型' }]}
          >
            <Input placeholder="输入测试类型" />
          </Form.Item>
          
          <div style={{ textAlign: 'right', marginTop: 16 }}>
            <Button onClick={closeModal} style={{ marginRight: 8 }}>
              取消
            </Button>
            <Button type="primary" htmlType="submit">
              {editingDesign ? '更新' : '添加'}
            </Button>
          </div>
        </Form>
      </Modal>
    </div>
  );
};

export default SecurityDesignManager;
