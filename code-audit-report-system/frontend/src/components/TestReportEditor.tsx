// @ts-nocheck
import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Form, Input, Button, Typography, Upload, Row, Col } from 'antd';
import { SaveOutlined, ArrowLeftOutlined } from '@ant-design/icons';
import 'antd/dist/reset.css';
import LazyMDEditor from './common/LazyMDEditor';

const TestReportEditor: React.FC = () => {
  const navigate = useNavigate();
  const [form] = Form.useForm();
  const [_saving, setSaving] = useState(false);
  const [markdownContent, setMarkdownContent] = useState<string>('开始编写漏洞详情...');
  
  const dragRef = useRef<HTMLDivElement>(null);
  const [_isDragging, setIsDragging] = useState(false);

  // 编辑器内容变化时更新状态
  const handleEditorChange = (value: string | undefined) => {
    const content = value || '';
    setMarkdownContent(content);
    form.setFieldValue('content', content);
  };

  return (
    <div style={{ padding: '24px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <Typography.Title level={2}>漏洞报告编辑</Typography.Title>
        <div>
          <Button
            icon={<ArrowLeftOutlined />}
            onClick={() => navigate(-1)}
            style={{ marginRight: '8px' }}
          >
            返回
          </Button>
          <Button
            type="primary"
            icon={<SaveOutlined />}
            onClick={() => form.submit()}
            loading={_saving}
          >
            保存报告
          </Button>
        </div>
      </div>
      
      <Form
        form={form}
        layout="vertical"
      >
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item
              name="systemName"
              label="系统名称"
              rules={[{ required: true, message: '请输入系统名称' }]}
            >
              <Input placeholder="请输入系统名称" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="systemVersion"
              label="系统版本"
              rules={[{ required: true, message: '请输入系统版本' }]}
            >
              <Input placeholder="请输入系统版本" />
            </Form.Item>
          </Col>
        </Row>
        
        <LazyMDEditor
          value={markdownContent}
          onChange={handleEditorChange}
          height={400}
        />
        
        {/* 图片拖拽上传区域 */}
        <div
          ref={dragRef}
          style={{
            marginTop: '24px',
            padding: '40px',
            border: _isDragging ? '2px dashed #1890ff' : '2px dashed #d9d9d9',
            borderRadius: '8px',
            textAlign: 'center',
            background: _isDragging ? 'rgba(24, 144, 255, 0.05)' : '#fafafa',
            cursor: 'pointer',
            transition: 'all 0.3s ease'
          }}
        >
          <Upload
            accept="image/*"
            beforeUpload={() => false}
            showUploadList={false}
          >
            <Typography.Text style={{ color: '#1890ff', cursor: 'pointer' }}>
              点击或拖拽图片到此处上传
            </Typography.Text>
          </Upload>
          <div style={{ fontSize: '12px', color: '#8c8c8c', marginTop: '8px' }}>
            支持 JPG, PNG, GIF 等图片格式
          </div>
        </div>
      </Form>
    </div>
  );
};

export default TestReportEditor;
