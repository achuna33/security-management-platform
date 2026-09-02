// @ts-nocheck
import React, { useState, useEffect } from 'react';
import { securityDesignApi } from '../services/api';
import FrontendSecurityDesignPanel from './FrontendSecurityDesignPanel';
import { Button, Table, Modal, Form, Input, Select, message, Typography, Card, Row, Col, Space, Alert, Upload, Tooltip, Segmented } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, SearchOutlined, DownloadOutlined, UploadOutlined } from '@ant-design/icons';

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

const { Title } = Typography;
const { Option } = Select;
const { TextArea } = Input;

const pageStyle: React.CSSProperties = {
  minHeight: '100%',
  padding: 24,
  background: 'linear-gradient(180deg, #f7f9fc 0%, #eef3f8 100%)',
};

const headerStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'flex-end',
  justifyContent: 'space-between',
  gap: 16,
  flexWrap: 'wrap',
  marginBottom: 18,
};

const metricStyle: React.CSSProperties = {
  minWidth: 96,
  padding: '8px 12px',
  border: '1px solid #e5edf6',
  borderRadius: 8,
  background: '#fff',
  color: '#4b5563',
  textAlign: 'center',
  boxShadow: '0 6px 18px rgba(22, 34, 51, 0.05)',
};

const toolbarCardStyle: React.CSSProperties = {
  marginBottom: 16,
  borderRadius: 10,
  border: '1px solid #e7eef8',
  boxShadow: '0 12px 28px rgba(22, 34, 51, 0.07)',
};

const tableCardStyle: React.CSSProperties = {
  borderRadius: 10,
  border: '1px solid #e7eef8',
  boxShadow: '0 12px 28px rgba(22, 34, 51, 0.06)',
};

const actionColStyle: React.CSSProperties = {
  display: 'flex',
  justifyContent: 'flex-end',
  minWidth: 280,
};

const rowActionGroupStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: 10,
  width: '100%',
};

const rowActionButtonStyle: React.CSSProperties = {
  width: 34,
  height: 34,
  padding: 0,
  borderRadius: 8,
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  boxShadow: '0 8px 18px rgba(31, 41, 55, 0.08)',
};

const editActionButtonStyle: React.CSSProperties = {
  ...rowActionButtonStyle,
  color: '#2563eb',
  background: '#eff6ff',
  borderColor: '#bfdbfe',
};

const deleteActionButtonStyle: React.CSSProperties = {
  ...rowActionButtonStyle,
  color: '#dc2626',
  background: '#fff1f2',
  borderColor: '#fecdd3',
  boxShadow: '0 8px 18px rgba(220, 38, 38, 0.08)',
};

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
  const [exporting, setExporting] = useState<boolean>(false);
  const [importing, setImporting] = useState<boolean>(false);
  const [error, setError] = useState<string>('');
  const [designScope, setDesignScope] = useState<'backend' | 'frontend'>('backend');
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
        message.success('后端安全设计模板更新成功');
      } else {
        // 创建新安全设计
        await securityDesignApi.createSecurityDesign(values);
        fetchSecurityDesigns();
        message.success('后端安全设计模板创建成功');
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
      content: '确定要删除这个后端安全设计模板吗？',
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await securityDesignApi.deleteSecurityDesign(id);
          fetchSecurityDesigns();
          message.success('后端安全设计模板删除成功');
        } catch (err) {
          console.error('删除失败:', err);
          message.error('删除失败，请稍后重试');
        }
      }
    });
  };

  const handleExport = async () => {
    try {
      setExporting(true);
      await securityDesignApi.exportSecurityDesigns();
      message.success('后端安全设计模板导出成功');
    } catch (err) {
      console.error('导出失败:', err);
      message.error(err?.message || '导出失败，请稍后重试');
    } finally {
      setExporting(false);
    }
  };

  const handleImport = async (file: File) => {
    const extension = file.name.split('.').pop()?.toLowerCase();
    if (!['xlsx', 'xls'].includes(extension || '')) {
      message.error('请上传 Excel 文件');
      return Upload.LIST_IGNORE;
    }

    try {
      setImporting(true);
      const result = await securityDesignApi.importSecurityDesigns(file);
      const summary = result
        ? `导入完成：成功 ${result.successCount || 0}，失败 ${result.failedCount || 0}，跳过 ${result.skippedCount || 0}`
        : '导入完成';
      if (result?.messages?.length) {
        Modal.info({
          title: '导入结果',
          content: (
            <div style={{ maxHeight: 360, overflow: 'auto' }}>
              <p>{summary}</p>
              {result.messages.map((item: string, index: number) => (
                <p key={index} style={{ marginBottom: 4 }}>{item}</p>
              ))}
            </div>
          ),
        });
      } else {
        message.success(summary);
      }
      await fetchSecurityDesigns();
      await fetchFirstCategories();
    } catch (err) {
      console.error('导入失败:', err);
      message.error(err?.message || '导入失败，请稍后重试');
    } finally {
      setImporting(false);
    }
    return false;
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

  const categoryCount = new Set(securityDesigns.map((item) => item.firstCategory).filter(Boolean)).size;
  const subCategoryCount = new Set(securityDesigns.map((item) => `${item.firstCategory}-${item.secondCategory}`).filter(Boolean)).size;

  // 表格列定义
  const columns = [
    {
      title: '一级分类',
      dataIndex: 'firstCategory',
      key: 'firstCategory',
      width: 150,
      ellipsis: true,
    },
    {
      title: '二级分类',
      dataIndex: 'secondCategory',
      key: 'secondCategory',
      width: 150,
      ellipsis: true,
    },
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      width: 200,
      ellipsis: true,
    },
    {
      title: '测试类型',
      dataIndex: 'testType',
      key: 'testType',
      width: 150,
      ellipsis: true,
    },
    {
      title: '操作',
      key: 'action',
      width: 116,
      align: 'center',
      render: (_: any, record: SecurityDesign) => (
        <div style={rowActionGroupStyle}>
          <Tooltip title="编辑">
            <Button
              aria-label="编辑"
              icon={<EditOutlined />}
              onClick={() => openEditModal(record)}
              style={editActionButtonStyle}
            />
          </Tooltip>
          <Tooltip title="删除">
            <Button
              aria-label="删除"
              icon={<DeleteOutlined />}
              onClick={() => handleDelete(record.id)}
              style={deleteActionButtonStyle}
            />
          </Tooltip>
        </div>
      ),
    },
  ];

  return (
    <div style={pageStyle}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap', marginBottom: 18 }}>
        <Title level={3} style={{ margin: 0 }}>需求安全设计</Title>
        <Segmented
          aria-label="安全设计端类型"
          value={designScope}
          options={[
            { label: '后端安全设计', value: 'backend' },
            { label: '前端安全设计', value: 'frontend' },
          ]}
          onChange={(value) => setDesignScope(value as 'backend' | 'frontend')}
        />
      </div>

      {designScope === 'backend' ? (
        <>
      <div style={headerStyle}>
        <div>
          <Title level={4} style={{ margin: 0 }}>后端安全设计模板</Title>
        </div>
        <Space size={12} wrap>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{securityDesigns.length}</div>
            <div style={{ fontSize: 12 }}>总数</div>
          </div>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{filteredDesigns.length}</div>
            <div style={{ fontSize: 12 }}>当前显示</div>
          </div>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{categoryCount}</div>
            <div style={{ fontSize: 12 }}>一级分类</div>
          </div>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{subCategoryCount}</div>
            <div style={{ fontSize: 12 }}>二级分类</div>
          </div>
        </Space>
      </div>
      
      {/* 错误提示 */}
      {error && <Alert message={error} type="error" showIcon style={{ marginBottom: 16 }} />}

      {/* 控制面板 */}
      <Card style={toolbarCardStyle}>
        <Row gutter={[16, 16]} align="middle" wrap>
          <Col flex="1 1 220px" style={{ minWidth: 220 }}>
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
          <Col flex="1 1 220px" style={{ minWidth: 220 }}>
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
          <Col flex="1 1 260px" style={{ minWidth: 260 }}>
            <Input
              placeholder="搜索..."
              prefix={<SearchOutlined />}
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </Col>
          <Col flex="0 1 440px" style={actionColStyle}>
            <Space size={[8, 8]} wrap style={{ justifyContent: 'flex-end', width: '100%' }}>
              <Button icon={<DownloadOutlined />} loading={exporting} onClick={handleExport}>
                导出数据
              </Button>
              <Upload
                accept=".xlsx,.xls"
                showUploadList={false}
                beforeUpload={handleImport}
              >
                <Button icon={<UploadOutlined />} loading={importing}>
                  导入数据
                </Button>
              </Upload>
              <Button type="primary" icon={<PlusOutlined />} onClick={openAddModal}>
                新增后端设计
              </Button>
            </Space>
          </Col>
        </Row>
      </Card>

      {/* 安全设计列表 */}
      <Card
        style={tableCardStyle}
        title="后端安全设计列表"
        extra={<span style={{ color: '#6b7280' }}>当前筛选 {filteredDesigns.length} / 共 {securityDesigns.length}</span>}
      >
        <Table
          columns={columns}
          dataSource={filteredDesigns}
          rowKey="id"
          loading={loading}
          size="middle"
          pagination={{ pageSize: 10, showSizeChanger: false }}
          scroll={{ x: 880 }}
          tableLayout="fixed"
        />
      </Card>
        </>
      ) : (
        <FrontendSecurityDesignPanel />
      )}

      {/* 添加/编辑模态框 */}
      <Modal
        title={editingDesign ? '编辑后端安全设计模板' : '新增后端安全设计模板'}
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
              {editingDesign ? '保存修改' : '创建设计'}
            </Button>
          </div>
        </Form>
      </Modal>
    </div>
  );
};

export default SecurityDesignManager;
