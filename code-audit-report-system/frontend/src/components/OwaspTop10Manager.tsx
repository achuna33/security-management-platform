import React, { useState, useEffect } from 'react';
import { Table, Button, Modal, Form, Input, Select, message, Card, Space, Upload } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, DownloadOutlined, UploadOutlined } from '@ant-design/icons';
import { owaspTop10Api } from '../services/api';

const { TextArea } = Input;
const { Option } = Select;

interface OwaspTop10Vulnerability {
  id?: number;
  category: string;
  name: string;
  description: string;
  severity: string;
  remediation: string;
  attackExample: string;
  createdAt?: string;
  updatedAt?: string;
}

const OwaspTop10Manager: React.FC = () => {
  const [vulnerabilities, setVulnerabilities] = useState<OwaspTop10Vulnerability[]>([]);
  const [loading, setLoading] = useState(true);
  const [visible, setVisible] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [importing, setImporting] = useState(false);
  const [editingVulnerability, setEditingVulnerability] = useState<OwaspTop10Vulnerability | null>(null);
  const [form] = Form.useForm();

  // 获取所有OWASP Top 10漏洞
  const fetchVulnerabilities = async () => {
    try {
      setLoading(true);
      const data = await owaspTop10Api.getAllVulnerabilities();
      setVulnerabilities(data);
    } catch (error) {
      message.error('获取漏洞信息失败');
      console.error('获取漏洞信息失败:', error);
    } finally {
      setLoading(false);
    }
  };

  // 组件挂载时获取数据
  useEffect(() => {
    fetchVulnerabilities();
  }, []);

  // 打开新增/编辑模态框
  const showModal = (vulnerability?: OwaspTop10Vulnerability) => {
    console.log('showModal被调用，参数:', vulnerability);
    if (vulnerability) {
      setEditingVulnerability(vulnerability);
    } else {
      setEditingVulnerability(null);
    }
    setVisible(true);
    console.log('showModal执行完毕，visible状态:', true);
  };
  
  // 当模态框显示时，根据是否有编辑漏洞来设置表单值或重置表单
  useEffect(() => {
    if (visible) {
      // 添加零毫秒延迟，确保Modal和Form组件完全渲染后再操作表单
      const timer = setTimeout(() => {
        if (editingVulnerability) {
          form.setFieldsValue(editingVulnerability);
        } else {
          form.resetFields();
        }
      }, 0);
      
      // 清除定时器
      return () => clearTimeout(timer);
    }
  }, [visible, editingVulnerability, form]);

  // 关闭模态框
  const handleCancel = () => {
    setVisible(false);
    setEditingVulnerability(null);
    form.resetFields();
  };

  // 处理表单提交
  const handleSubmit = async (values: any) => {
    try {
      if (editingVulnerability) {
        // 更新漏洞
        await owaspTop10Api.updateVulnerability(editingVulnerability.id!, values);
        message.success('漏洞信息更新成功！');
      } else {
        // 创建漏洞
        await owaspTop10Api.createVulnerability(values);
        message.success('漏洞信息创建成功！');
      }
      
      // 刷新漏洞列表
      fetchVulnerabilities();
      
      // 关闭模态框
      setVisible(false);
    } catch (error: any) {
      console.error('操作失败:', error);
      message.error(error.message || (editingVulnerability ? '更新漏洞失败' : '创建漏洞失败'));
    }
  };

  // 删除漏洞
  const handleDelete = (id: number) => {
    Modal.confirm({
      title: '确认删除',
      content: '确定要删除这个漏洞吗？',
      okText: '确定',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await owaspTop10Api.deleteVulnerability(id);
          message.success('删除漏洞成功');
          fetchVulnerabilities();
        } catch (error) {
          message.error('删除漏洞失败');
          console.error('删除漏洞失败:', error);
        }
      }
    });
  };

  const handleExport = async () => {
    try {
      setExporting(true);
      await owaspTop10Api.exportVulnerabilities();
      message.success('OWASP Top 10 导出成功');
    } catch (error: any) {
      message.error(error?.message || '导出失败，请稍后重试');
      console.error('导出失败:', error);
    } finally {
      setExporting(false);
    }
  };

  const handleImport = async (file: File) => {
    const extension = file.name.split('.').pop()?.toLowerCase();
    if (!['xlsx', 'xls'].includes(extension || '')) {
      message.error('请上传与导出一致的 Excel 文件（.xlsx）');
      return Upload.LIST_IGNORE;
    }

    try {
      setImporting(true);
      const result = await owaspTop10Api.importVulnerabilities(file);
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
      await fetchVulnerabilities();
    } catch (error: any) {
      message.error(error?.message || '导入失败，请稍后重试');
      console.error('导入失败:', error);
    } finally {
      setImporting(false);
    }
    return false;
  };

  // 表格列配置
  const columns = [
    {
      title: '类别',
      dataIndex: 'category',
      key: 'category',
      width: 80,
    },
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      width: 120,
    },
    { title: '严重程度', dataIndex: 'severity', key: 'severity', width: 100, render: (severity: string) => {
        let color = '';
        switch (severity) {
          case 'HIGH':
            color = 'red';
            return <span style={{ color }}>高</span>;
          case 'MEDIUM':
            color = 'gold';
            return <span style={{ color }}>中</span>;
          case 'LOW':
            color = 'green';
            return <span style={{ color }}>低</span>;
          default:
            color = 'default';
            return <span style={{ color }}>{severity}</span>;
        }
      },
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
    },
    {
      title: '操作',
        key: 'action',
        width: 150,
        render: (_text: any, record: OwaspTop10Vulnerability) => (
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
        title="内置漏洞信息管理"
        extra={(
          <Space>
            <Upload
              accept=".xlsx,.xls"
              showUploadList={false}
              beforeUpload={handleImport}
            >
              <Button icon={<UploadOutlined />} loading={importing}>
                导入
              </Button>
            </Upload>
            <Button icon={<DownloadOutlined />} loading={exporting} onClick={handleExport}>
              导出
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={() => showModal()}>
              新增漏洞类型
            </Button>
          </Space>
        )}
      >
        <Table
          columns={columns}
          dataSource={vulnerabilities}
          rowKey="id"
          loading={loading}
          pagination={{ pageSize: 10 }}
          scroll={{ x: 800 }}
        />
      </Card>

      {/* 移除了额外的条件判断，直接使用Modal组件的visible属性控制显示/隐藏 */}
      <Modal
        title={editingVulnerability ? '编辑漏洞' : '新增漏洞'}
        open={visible}
        footer={null}
        onCancel={handleCancel}
        width={800}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={(values) => {
            console.log('Form的onFinish事件被触发，表单值:', values);
            handleSubmit(values);
          }}
        >
          <Form.Item
            name="category"
            label="类别"
            rules={[{ required: true, message: '请输入类别' }]}
          >
            <Input placeholder="例如：A1" />
          </Form.Item>
          <Form.Item
            name="name"
            label="名称"
            rules={[{ required: true, message: '请输入名称' }]}
          >
            <Input placeholder="例如：注入" />
          </Form.Item>
          <Form.Item
            name="severity"
            label="严重程度"
            rules={[{ required: true, message: '请选择严重程度' }]}
          >
            <Select placeholder="请选择严重程度">
              <Option value="HIGH">高</Option>
              <Option value="MEDIUM">中</Option>
              <Option value="LOW">低</Option>
            </Select>
          </Form.Item>
          <Form.Item
            name="description"
            label="描述"
            rules={[{ required: true, message: '请输入描述' }]}
          >
            <TextArea rows={4} placeholder="请输入漏洞描述" />
          </Form.Item>
          <Form.Item
            name="remediation"
            label="修复建议"
            rules={[{ required: true, message: '请输入修复建议' }]}
          >
            <TextArea rows={4} placeholder="请输入修复建议" />
          </Form.Item>
          <Form.Item
            name="attackExample"
            label="攻击示例"
            rules={[{ required: true, message: '请输入攻击示例' }]}
          >
            <TextArea rows={4} placeholder="请输入攻击示例" />
          </Form.Item>
          
          <Form.Item style={{ textAlign: 'right', marginTop: 24 }}>
            <Button onClick={handleCancel} style={{ marginRight: 8 }}>取消</Button>
            <Button type="primary" htmlType="submit">保存</Button>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default OwaspTop10Manager;