import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Card, Space, Typography } from 'antd';
import { ArrowRightOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';

const { Paragraph, Text } = Typography;

/**
 * 「AI 模型配置」旧页（T7 降级）：模型四元组与模型选择已收敛到
 * 「模型与密钥」（注册表条目 + 用途绑定）。本页保留为迁移期入口说明，
 * 避免老书签/文档链接失效；历史 Dify Console 凭据随 Dify 拆除一并退役。
 */
const AiModelSettingsPanel: React.FC = () => {
  const navigate = useNavigate();
  return (
    <Card style={{ borderRadius: 8 }} title={<Text strong>AI 模型配置（已收敛）</Text>}>
      <HoverExpandAlert
        type="info"
        message="模型配置已迁移到「模型与密钥」"
        description={
          <Space direction="vertical" size={8}>
            <span>
              Provider、Endpoint、API Key 与各用途（代码审计 / RAG 生成 / RAG 嵌入）的模型选择，
              统一在 设置→模型与密钥 管理：密钥只录一次，用途按需绑定条目。
            </span>
            <span>
              存量配置已由系统自动迁移，无需手动搬移；本页原有的 Dify Console 凭据随 Dify
              拆除一并退役。
            </span>
          </Space>
        }
      />
      <Paragraph type="secondary" style={{ marginTop: 16, marginBottom: 24 }}>
        历史数据与审计用途仍可通过原 API（/api/system/ai-model/settings）读取，写入将转发到注册表。
      </Paragraph>
      <Button
        type="primary"
        icon={<ArrowRightOutlined />}
        onClick={() => navigate('/settings?tab=ai-providers')}
      >
        前往「模型与密钥」
      </Button>
    </Card>
  );
};

export default AiModelSettingsPanel;
