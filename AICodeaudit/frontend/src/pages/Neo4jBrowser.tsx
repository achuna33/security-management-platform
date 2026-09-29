import React, { useState } from 'react';
import { Typography, Form, Input, Button, Alert, Card, Space } from 'antd';
import { DatabaseOutlined, LoginOutlined, LinkOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';

const { Title, Text } = Typography;
const { Password } = Input;

const Neo4jBrowser: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>('');
  const [success, setSuccess] = useState<string>('');

  const inputStyle: React.CSSProperties = {
    backgroundColor: tokens.color.bg.overlay,
    borderColor: tokens.color.border.default,
    color: tokens.color.text.primary,
  };

  const neo4jBrowserUrl = 'http://localhost:7474/browser/';

  const onFinish = async (values: any) => {
    setLoading(true);
    setError('');
    setSuccess('');

    try {
      // 这里可以添加连接Neo4j数据库的逻辑
      // 例如使用neo4j-driver连接数据库
      // 暂时模拟连接成功
      await new Promise(resolve => setTimeout(resolve, 1000));
      setSuccess('连接成功！正在打开Neo4j Browser...');
      
      // 在新标签页中打开Neo4j Browser
      setTimeout(() => {
        window.open(neo4jBrowserUrl, '_blank');
      }, 1000);
    } catch (err) {
      setError('连接失败，请检查Neo4j服务是否启动以及凭据是否正确');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ height: '100%', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '40px' }}>
      {/* 页面标题 */}
      <div style={{ marginBottom: '32px', textAlign: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '12px', marginBottom: '8px' }}>
          <DatabaseOutlined style={{ fontSize: '32px', color: tokens.color.status.info }} />
          <Title level={3} style={{ margin: 0, fontWeight: 700, color: tokens.color.text.primary }}>
            Neo4j 登录
          </Title>
        </div>
        <Text type="secondary">
          连接到本地运行的Neo4j数据库 (http://localhost:7474)
        </Text>
      </div>

      {/* 登录表单卡片 */}
      <Card 
        style={{ 
          width: '100%', 
          maxWidth: '400px', 
          backgroundColor: tokens.color.bg.overlay, 
          borderColor: tokens.color.border.default,
          borderRadius: '8px'
        }}
      >
        {/* 错误提示 */}
        {error && (
          <Alert 
            message="连接错误" 
            description={error} 
            type="error" 
            showIcon 
            style={{ marginBottom: '20px' }} 
          />
        )}

        {/* 成功提示 */}
        {success && (
          <HoverExpandAlert
            message="连接成功"
            description={success}
            type="success"
            style={{ marginBottom: '20px' }}
          />
        )}

        {/* 登录表单 */}
        <Form
          form={form}
          layout="vertical"
          onFinish={onFinish}
          initialValues={{
            username: 'neo4j', // Neo4j默认用户名
            password: '',
            url: 'bolt://localhost:7687' // Neo4j默认Bolt协议地址
          }}
        >
          <Form.Item
            name="url"
            label="数据库地址"
            rules={[{ required: true, message: '请输入数据库地址' }]}
          >
            <Input 
              placeholder="例如: bolt://localhost:7687" 
              style={inputStyle}
            />
          </Form.Item>

          <Form.Item
            name="username"
            label="用户名"
            rules={[{ required: true, message: '请输入用户名' }]}
          >
            <Input 
              placeholder="例如: neo4j" 
              style={inputStyle}
            />
          </Form.Item>

          <Form.Item
            name="password"
            label="密码"
            rules={[{ required: true, message: '请输入密码' }]}
          >
            <Password 
              placeholder="请输入密码" 
              style={inputStyle}
              allowClear
            />
          </Form.Item>

          <Form.Item>
            <Button 
              type="primary" 
              htmlType="submit" 
              icon={<LoginOutlined />} 
              loading={loading}
              style={{ width: '100%', height: '40px', fontSize: '16px' }}
            >
              连接并打开Neo4j Browser
            </Button>
          </Form.Item>

          {/* 直接访问按钮 */}
          <Form.Item>
            <Space style={{ width: '100%', justifyContent: 'center' }}>
              <Button 
                icon={<LinkOutlined />} 
                onClick={() => window.open(neo4jBrowserUrl, '_blank')}
                style={{ borderColor: tokens.color.border.default, color: tokens.color.text.primary }}
              >
                直接在新标签页打开
              </Button>
            </Space>
          </Form.Item>
        </Form>
      </Card>

      {/* 底部提示 */}
      <div style={{ marginTop: '24px', textAlign: 'center' }}>
        <Text type="secondary">
          提示：默认用户名是 "neo4j"，密码是您在首次启动Neo4j时设置的密码
        </Text>
      </div>
    </div>
  );
};

export default Neo4jBrowser;