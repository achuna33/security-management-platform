import React, { useState } from 'react';
import { Modal, Form, Input, Button, message } from 'antd';
import { owaspTop10Api } from '../services/api';

const TestComponent: React.FC = () => {
  const [visible, setVisible] = useState(false);
  const [form] = Form.useForm();

  const showModal = () => {
    console.log('显示模态框');
    setVisible(true);
    form.resetFields();
  };

  const handleCancel = () => {
    console.log('关闭模态框');
    setVisible(false);
  };

  const handleSubmit = async () => {
    try {
      console.log('开始提交表单');
      const values = await form.validateFields();
      console.log('表单验证成功，values:', values);
      
      console.log('调用API创建漏洞');
      await owaspTop10Api.createVulnerability(values);
      console.log('API调用成功');
      
      message.success('漏洞创建成功');
      setVisible(false);
    } catch (error: any) {
      console.log('提交失败，error:', error);
      if (error.errorFields) {
        console.log('表单验证错误:', error.errorFields);
      } else {
        message.error('创建失败: ' + (error.message || '未知错误'));
      }
    }
  };

  return (
    <div style={{ padding: 20 }}>
      <Button type="primary" onClick={showModal}>测试新增漏洞</Button>
      
      <Modal
        title="测试新增漏洞"
        visible={visible}
        onOk={handleSubmit}
        onCancel={handleCancel}
        okText="保存"
        cancelText="取消"
      >
        <Form
          form={form}
          layout="vertical"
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
            name="description"
            label="描述"
            rules={[{ required: true, message: '请输入描述' }]}
          >
            <Input.TextArea rows={4} placeholder="请输入漏洞描述" />
          </Form.Item>
          <Form.Item
            name="severity"
            label="严重程度"
            rules={[{ required: true, message: '请选择严重程度' }]}
          >
            <Input placeholder="例如：HIGH" />
          </Form.Item>
          <Form.Item
            name="remediation"
            label="修复建议"
            rules={[{ required: true, message: '请输入修复建议' }]}
          >
            <Input.TextArea rows={4} placeholder="请输入修复建议" />
          </Form.Item>
          <Form.Item
            name="attackExample"
            label="攻击示例"
            rules={[{ required: true, message: '请输入攻击示例' }]}
          >
            <Input.TextArea rows={4} placeholder="请输入攻击示例" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default TestComponent;