import React, { useState, useEffect } from 'react';
import { Button, Table, Form, Input, Modal, message, Space } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined } from '@ant-design/icons';
import { codingConfigApi } from '../services/api';

// Coding配置类型定义
interface CodingConfig {
  id: number;
  username: string;
  password: string;
}

const CodingConfig: React.FC = () => {
  // 状态管理
  const [configs, setConfigs] = useState<CodingConfig[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [form] = Form.useForm();
  
  // 模态框状态
  const [isModalVisible, setIsModalVisible] = useState<boolean>(false);
  const [isEditMode, setIsEditMode] = useState<boolean>(false);
  const [currentConfigId, setCurrentConfigId] = useState<number | null>(null);

  // 跟踪模态框状态变化
  useEffect(() => {
    console.log('isModalVisible状态变化:', isModalVisible);
  }, [isModalVisible]);

  // 获取所有配置
  const fetchConfigs = async () => {
    try {
      console.log('开始获取配置列表');
      setLoading(true);
      const response = await codingConfigApi.getAllConfigs();
      console.log('获取配置列表成功，response:', response);
      // 后端直接返回数组，不需要访问response.data
      setConfigs(response);
    } catch (error) {
      console.error('获取配置失败:', error);
      message.error('获取配置失败');
    } finally {
      setLoading(false);
    }
  };

  // 组件加载时获取数据
  useEffect(() => {
    console.log('组件加载，执行fetchConfigs');
    fetchConfigs();
  }, []);

  // 显示添加配置模态框
  const showAddModal = () => {
    console.log('点击了添加配置按钮，当前isModalVisible状态:', isModalVisible);
    setIsEditMode(false);
    setCurrentConfigId(null);
    form.resetFields();
    // 正确的useState用法，不支持回调函数
    setIsModalVisible(true);
  };

  // 显示编辑配置模态框
  const showEditModal = (config: CodingConfig) => {
    console.log('点击了编辑按钮');
    setIsEditMode(true);
    setCurrentConfigId(config.id);
    form.setFieldsValue({
      username: config.username,
      password: config.password,
    });
    setIsModalVisible(true);
  };

  // 隐藏模态框
  const handleCancel = () => {
    console.log('点击了取消按钮，当前isModalVisible状态:', isModalVisible);
    setIsModalVisible(false);
  };

  // 提交表单
  const handleOk = async () => {
    console.log('点击了确定按钮');
    try {
      const values = await form.validateFields();
      console.log('表单验证通过，values:', values);
      
      if (isEditMode && currentConfigId) {
        // 更新配置
        console.log('执行更新配置操作');
        await codingConfigApi.updateConfig(currentConfigId, values);
        message.success('配置更新成功');
      } else {
        // 创建配置
        console.log('执行创建配置操作');
        await codingConfigApi.createConfig(values);
        message.success('配置创建成功');
      }
      
      // 重新获取数据
      console.log('重新获取配置数据');
      fetchConfigs();
      setIsModalVisible(false);
    } catch (error) {
      message.error('操作失败');
      console.error('Error:', error);
    }
  };

  // 删除配置
  const handleDelete = (id: number) => {
    console.log('点击了删除按钮');
    Modal.confirm({
      title: '确认删除',
      content: '确定要删除这个配置吗？',
      onOk: async () => {
        try {
          await codingConfigApi.deleteConfig(id);
          message.success('配置删除成功');
          // 重新获取数据
          fetchConfigs();
        } catch (error) {
          message.error('删除失败');
          console.error('Error deleting config:', error);
        }
      },
    });
  };

  // 表格列定义
  const columns = [
    {
      title: 'ID',
      dataIndex: 'id',
      key: 'id',
    },
    {
      title: '用户名',
      dataIndex: 'username',
      key: 'username',
    },
    {
      title: '密码',
      dataIndex: 'password',
      key: 'password',
      render: (password: string) => '*'.repeat(password.length), // 密码脱敏显示
    },
    {
      title: '操作',
      key: 'action',
      render: (_: any, record: CodingConfig) => (
        <Space size="middle">
          <Button type="link" icon={<EditOutlined />} onClick={() => showEditModal(record)}>
            编辑
          </Button>
          <Button type="link" danger icon={<DeleteOutlined />} onClick={() => handleDelete(record.id)}>
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: 24, background: '#fff', minHeight: 360 }}>
      <h1>Coding配置管理</h1>
      <div style={{ marginBottom: 16 }}>
        <Button 
          type="primary" 
          icon={<PlusOutlined />} 
          onClick={showAddModal}
          style={{ zIndex: 100 }}
        >
          添加配置
        </Button>
      </div>
      
      <Table
        columns={columns}
        dataSource={configs}
        rowKey="id"
        loading={loading}
        pagination={{ pageSize: 10 }}
      />

      <Modal
        title={isEditMode ? '编辑配置' : '添加配置'}
        visible={isModalVisible}
        onOk={handleOk}
        onCancel={handleCancel}
        centered
        width={500}
        style={{ zIndex: 9999 }}
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="username"
            label="用户名"
            rules={[{ required: true, message: '请输入用户名' }]}
          >
            <Input placeholder="请输入用户名" />
          </Form.Item>
          
          <Form.Item
            name="password"
            label="密码"
            rules={[{ required: true, message: '请输入密码' }]}
          >
            <Input.Password placeholder="请输入密码" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default CodingConfig;