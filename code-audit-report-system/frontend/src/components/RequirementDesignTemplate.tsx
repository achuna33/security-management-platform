// @ts-nocheck
import React, { useState, useEffect } from 'react';
import { Table, Button, Modal, Form, Input, Select, message, Card, Row, Col, Space, Upload } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, SearchOutlined, FilterOutlined, DownloadOutlined, UploadOutlined } from '@ant-design/icons';
import { requirementDesignTemplateApi } from '../services/api';

// 暂时使用mock数据，后续需要替换为实际API

// 根据提供的Excel文件列名定义接口
interface RequirementDesignTemplate {
  id?: number;
  category: string;
  subCategory: string;
  details: string;
  projectType: string;
  accessType: string;
  clientType: string;
  applicationFunction: string;
  securityLevel: string;
  securityDesign: string;
  createdAt?: string;
  updatedAt?: string;
}

// Mock数据，模拟从API获取的数据
const mockTemplates: RequirementDesignTemplate[] = [
  {
    id: 1,
    category: '认证与授权',
    subCategory: '用户认证',
    details: '实现系统用户的身份认证功能',
    projectType: 'Web应用',
    accessType: '内部访问',
    clientType: '浏览器',
    applicationFunction: '登录',
    securityLevel: '高',
    securityDesign: '使用JWT认证、密码加密存储、防CSRF攻击',
    createdAt: '2023-12-01',
    updatedAt: '2023-12-10'
  },
  {
    id: 2,
    category: '数据安全',
    subCategory: '数据加密',
    details: '对敏感数据进行加密存储和传输',
    projectType: '移动应用',
    accessType: '外部访问',
    clientType: '移动APP',
    applicationFunction: '数据传输',
    securityLevel: '中',
    securityDesign: '使用HTTPS、AES-256加密、密钥轮换机制',
    createdAt: '2023-12-05',
    updatedAt: '2023-12-15'
  }
];

const RequirementDesignTemplateManager: React.FC = () => {
  const [templates, setTemplates] = useState<RequirementDesignTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [importing, setImporting] = useState(false);
  const [visible, setVisible] = useState(false);
  const [editingTemplate, setEditingTemplate] = useState<RequirementDesignTemplate | null>(null);
  // 表单字段配置
  const [form] = Form.useForm();
  // 初始表单值
  const initialFormValues: RequirementDesignTemplate = {
    category: '',
    subCategory: '',
    details: '',
    projectType: '',
    accessType: '',
    clientType: '',
    applicationFunction: '',
    securityLevel: '',
    securityDesign: '',
  };

  // 获取所有需求设计模板
  const fetchTemplates = async () => {
    try {
      setLoading(true);
      // 使用API调用获取数据
      const data = await requirementDesignTemplateApi.getAllTemplates();
      setTemplates(data);
    } catch (error) {
      message.error('获取需求设计模板失败');
      console.error('获取需求设计模板失败:', error);
    } finally {
      setLoading(false);
    }
  };

  // 组件挂载时获取数据
  useEffect(() => {
    fetchTemplates();
  }, []);

  // 打开模态框
  const showModal = (record?: RequirementDesignTemplate) => {
    setVisible(true);
    if (record) {
      // 编辑模式，设置表单值
      form.setFieldsValue(record);
      setEditingTemplate(record);
    } else {
      // 新增模式，重置表单
      form.resetFields();
      setEditingTemplate(null);
    }
  };

  // 关闭模态框
  const handleCancel = () => {
    form.resetFields();
    setVisible(false);
  };

  // 删除模板
  const handleDelete = (id: number) => {
    Modal.confirm({
      title: '确认删除',
      content: '您确定要删除这个需求设计模板吗？',
      onOk: () => {
        try {
          setLoading(true);
          requirementDesignTemplateApi.deleteTemplate(id)
            .then(() => {
              message.success('需求设计模板删除成功');
              fetchTemplates(); // 重新获取数据
            })
            .catch(error => {
              message.error('需求设计模板删除失败');
              console.error('需求设计模板删除失败:', error);
            })
            .finally(() => {
              setLoading(false);
            });
        } catch (error) {
          message.error('需求设计模板删除失败');
          console.error('需求设计模板删除失败:', error);
        }
      }
    });
  };

  // 表单提交处理
  const handleSubmit = (values: RequirementDesignTemplate) => {
    console.log('表单提交值:', values);
    setLoading(true);
    if (editingTemplate) {
      // 更新现有记录
      requirementDesignTemplateApi.updateTemplate(editingTemplate.id!, values)
        .then(() => {
          message.success('记录更新成功');
          fetchTemplates(); // 重新获取数据
        })
        .catch(error => {
          message.error('记录更新失败');
          console.error('记录更新失败:', error);
        })
        .finally(() => {
          setLoading(false);
          form.resetFields();
          setVisible(false);
        });
    } else {
      // 添加新记录
      requirementDesignTemplateApi.createTemplate(values)
        .then(() => {
          message.success('记录添加成功');
          fetchTemplates(); // 重新获取数据
        })
        .catch(error => {
          message.error('记录添加失败');
          console.error('记录添加失败:', error);
        })
        .finally(() => {
          setLoading(false);
          form.resetFields();
          setVisible(false);
        });
    }
  };

  const handleExport = async () => {
    try {
      setExporting(true);
      await requirementDesignTemplateApi.exportTemplates();
      message.success('需求设计模板导出成功');
    } catch (error) {
      message.error(error?.message || '需求设计模板导出失败');
      console.error('需求设计模板导出失败:', error);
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
      const result = await requirementDesignTemplateApi.importTemplates(file);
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
      fetchTemplates();
    } catch (error) {
      message.error(error?.message || '需求设计模板导入失败');
      console.error('需求设计模板导入失败:', error);
    } finally {
      setImporting(false);
    }
    return false;
  };

  // 表格列配置
  const columns = [
    {
      title: 'ID',
      dataIndex: 'id',
      key: 'id',
      width: 80,
    },
    {
      title: '类别',
      dataIndex: 'category',
      key: 'category',
      width: 120,
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索类别"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value, record) => record.category.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '子类',
      dataIndex: 'subCategory',
      key: 'subCategory',
      width: 120,
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索子类"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value, record) => record.subCategory.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '详情',
      dataIndex: 'details',
      key: 'details',
      ellipsis: true,
    },
    {
      title: '项目类型',
      dataIndex: 'projectType',
      key: 'projectType',
      width: 120,
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索项目类型"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value, record) => record.projectType.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '访问类型',
      dataIndex: 'accessType',
      key: 'accessType',
      width: 120,
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索访问类型"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value: string, record: RequirementDesignTemplate) => record.accessType.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '客户端类型',
      dataIndex: 'clientType',
      key: 'clientType',
      width: 120,
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索客户端类型"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value: string, record: RequirementDesignTemplate) => record.clientType.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '应用功能',
      dataIndex: 'applicationFunction',
      key: 'applicationFunction',
      width: 120,
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索应用功能"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value, record) => record.applicationFunction.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '安全等级',
      dataIndex: 'securityLevel',
      key: 'securityLevel',
      width: 100,
      render: (securityLevel: string) => {
        let color = '';
        switch (securityLevel) {
          case '高':
            color = 'red';
            break;
          case '中':
            color = 'orange';
            break;
          case '低':
            color = 'green';
            break;
          default:
            color = 'default';
        }
        return <span style={{ color }}>{securityLevel}</span>;
      },
      filterDropdown: ({ setSelectedKeys, selectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8 }}>
          <Input
            placeholder="搜索安全等级"
            value={selectedKeys[0]}
            onChange={(e) => setSelectedKeys(e.target.value ? [e.target.value] : [])}
            onPressEnter={() => confirm()}
            style={{ marginBottom: 8, display: 'block' }}
          />
          <Space>
            <Button type="primary" onClick={() => confirm()} icon={<SearchOutlined />} size="small" style={{ width: 90 }}>
              搜索
            </Button>
            <Button onClick={() => clearFilters()} size="small" style={{ width: 90 }}>
              重置
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <FilterOutlined style={{ color: filtered ? '#1890ff' : undefined }} />,
      onFilter: (value, record) => record.securityLevel.toLowerCase().includes(value.toLowerCase()),
    },
    {
      title: '安全设计',
      dataIndex: 'securityDesign',
      key: 'securityDesign',
      ellipsis: true,
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      render: (_text: any, record: RequirementDesignTemplate) => (
        <>
          <Button 
            type="link" 
            icon={<EditOutlined />} 
            onClick={() => showModal(record)} 
            style={{ marginRight: 8 }}
          >
            编辑
          </Button>
          <Button 
            type="link" 
            danger 
            icon={<DeleteOutlined />} 
            onClick={() => handleDelete(record.id!)}
          >
            删除
          </Button>
        </>
      ),
    },
  ];

  return (
    <div style={{ padding: 24 }}>
      <Card 
        title="需求设计模板配置" 
        extra={
          <Space>
            <Button
              icon={<DownloadOutlined />}
              loading={exporting}
              onClick={handleExport}
            >
              导出数据
            </Button>
            <Upload
              accept=".xlsx,.xls"
              showUploadList={false}
              beforeUpload={handleImport}
            >
              <Button
                icon={<UploadOutlined />}
                loading={importing}
              >
                导入数据
              </Button>
            </Upload>
            <Button 
              type="primary" 
              icon={<PlusOutlined />} 
              onClick={() => showModal()}
            >
              新增模板
            </Button>
          </Space>
        }
      >
        <Table
          columns={columns}
          dataSource={templates}
          rowKey={(record) => String(record.id || Math.random())} // 确保rowKey是唯一的字符串
          loading={loading}
          pagination={{ pageSize: 10 }}
          scroll={{ x: 1200 }}
        />
      </Card>

      <Modal
        title={editingTemplate ? '编辑需求设计模板' : '新增需求设计模板'}
        visible={visible}
        footer={null}
        onCancel={handleCancel}
        width={900}
        centered
        style={{
          borderRadius: '8px',
          boxShadow: '0 4px 24px rgba(0, 0, 0, 0.15)'
        }}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={(values) => {
            console.log('Form的onFinish事件被触发，表单值:', values);
            handleSubmit(values);
          }}
          initialValues={initialFormValues}
        >
          {/* 基本信息部分 */}
          <div style={{ marginBottom: 24, paddingBottom: 16, borderBottom: '1px solid #f0f0f0' }}>
            <h3 style={{ marginBottom: 16, fontSize: 16, fontWeight: 600, color: '#262626' }}>基本信息</h3>
            <Row gutter={24}>
              <Col span={12}>
                <Form.Item
                  name="category"
                  label="类别"
                  rules={[
                    { required: true, message: '请输入类别' },
                    { max: 50, message: '类别名称不能超过50个字符' }
                  ]}
                  tooltip="模板的主要分类，如：认证与授权、数据安全等"
                >
                  <Input
                    placeholder="例如：认证与授权"
                    style={{ borderRadius: 4 }}
                  />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item
                  name="subCategory"
                  label="子类"
                  rules={[
                    { required: true, message: '请输入子类' },
                    { max: 50, message: '子类名称不能超过50个字符' }
                  ]}
                  tooltip="模板的具体子类，如：用户认证、密码策略等"
                >
                  <Input
                    placeholder="例如：用户认证"
                    style={{ borderRadius: 4 }}
                  />
                </Form.Item>
              </Col>
            </Row>
            <Form.Item
              name="details"
              label="详情描述"
              rules={[
                { required: true, message: '请输入详情描述' },
                { min: 10, message: '详情描述不能少于10个字符' }
              ]}
              tooltip="详细说明该模板的用途和适用场景"
            >
              <Input.TextArea
                rows={4}
                placeholder="请输入详细描述"
                style={{ borderRadius: 4, resize: 'vertical' }}
              />
            </Form.Item>
          </div>

          {/* 项目信息部分 */}
          <div style={{ marginBottom: 24, paddingBottom: 16, borderBottom: '1px solid #f0f0f0' }}>
            <h3 style={{ marginBottom: 16, fontSize: 16, fontWeight: 600, color: '#262626' }}>项目信息</h3>
            <Row gutter={24}>
              <Col span={12}>
                <Form.Item
                  name="projectType"
                  label="项目类型"
                  rules={[{ required: true, message: '请输入项目类型' }]}
                  tooltip="应用的类型，如：Web应用、移动应用等"
                >
                  <Select
                    placeholder="请选择项目类型"
                    style={{ borderRadius: 4, width: '100%' }}
                    options={[
                      { value: 'Web应用', label: 'Web应用' },
                      { value: '移动应用', label: '移动应用' },
                      { value: '桌面应用', label: '桌面应用' },
                      { value: 'API服务', label: 'API服务' },
                      { value: '其他', label: '其他' }
                    ]}
                  />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item
                  name="accessType"
                  label="访问类型"
                  rules={[{ required: true, message: '请输入访问类型' }]}
                  tooltip="应用的访问范围，如：内部访问、外部访问等"
                >
                  <Select
                    placeholder="请选择访问类型"
                    style={{ borderRadius: 4, width: '100%' }}
                    options={[
                      { value: '内部访问', label: '内部访问' },
                      { value: '外部访问', label: '外部访问' },
                      { value: '混合访问', label: '混合访问' }
                    ]}
                  />
                </Form.Item>
              </Col>
            </Row>
            <Row gutter={24}>
              <Col span={12}>
                <Form.Item
                  name="clientType"
                  label="客户端类型"
                  rules={[{ required: true, message: '请输入客户端类型' }]}
                  tooltip="用户访问应用的设备类型，如：浏览器、移动APP等"
                >
                  <Select
                    placeholder="请选择客户端类型"
                    style={{ borderRadius: 4, width: '100%' }}
                    options={[
                      { value: '浏览器', label: '浏览器' },
                      { value: '移动APP', label: '移动APP' },
                      { value: '桌面客户端', label: '桌面客户端' },
                      { value: '其他', label: '其他' }
                    ]}
                  />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item
                  name="applicationFunction"
                  label="应用功能"
                  rules={[{ required: true, message: '请输入应用功能' }]}
                  tooltip="模板适用的具体功能模块，如：登录、数据传输等"
                >
                  <Input
                    placeholder="例如：用户登录"
                    style={{ borderRadius: 4 }}
                  />
                </Form.Item>
              </Col>
            </Row>
          </div>

          {/* 安全信息部分 */}
          <div style={{ marginBottom: 24 }}>
            <h3 style={{ marginBottom: 16, fontSize: 16, fontWeight: 600, color: '#262626' }}>安全信息</h3>
            <Row gutter={24}>
              <Col span={12}>
                <Form.Item
                  name="securityLevel"
                  label="安全等级"
                  rules={[{ required: true, message: '请选择安全等级' }]}
                  tooltip="模板的安全重要程度"
                >
                  <Select
                    placeholder="请选择安全等级"
                    style={{ borderRadius: 4, width: '100%' }}
                    options={[
                      { value: '高', label: '高', color: '#ff4d4f' },
                      { value: '中', label: '中', color: '#faad14' },
                      { value: '低', label: '低', color: '#52c41a' }
                    ]}
                    optionRender={(option) => (
                      <div style={{ display: 'flex', alignItems: 'center' }}>
                        <span
                          style={{
                            display: 'inline-block',
                            width: 8,
                            height: 8,
                            borderRadius: '50%',
                            backgroundColor: option.data.color,
                            marginRight: 8
                          }}
                        />
                        {option.data.label}
                      </div>
                    )}
                  />
                </Form.Item>
              </Col>
            </Row>
            <Form.Item
              name="securityDesign"
              label="安全设计方案"
              rules={[
                { required: true, message: '请输入安全设计方案' },
                { min: 20, message: '安全设计方案不能少于20个字符' }
              ]}
              tooltip="详细的安全设计方案和技术实现"
            >
              <Input.TextArea
                rows={6}
                placeholder="请输入详细的安全设计方案，包括采用的技术、实现方法等"
                style={{ borderRadius: 4, resize: 'vertical' }}
              />
            </Form.Item>
          </div>

          {/* 操作按钮 */}
          <Form.Item style={{ marginTop: 32, marginBottom: 0 }}>
            <Row justify="flex-end" gutter={16}>
              <Col>
                <Button
                  onClick={handleCancel}
                  style={{ borderRadius: 4, minWidth: 80 }}
                >
                  取消
                </Button>
              </Col>
              <Col>
                <Button
                  type="primary"
                  htmlType="submit"
                  loading={loading}
                  style={{ borderRadius: 4, minWidth: 80 }}
                >
                  提交
                </Button>
              </Col>
            </Row>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default RequirementDesignTemplateManager;
