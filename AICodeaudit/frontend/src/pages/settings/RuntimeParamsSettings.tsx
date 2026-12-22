import React from 'react';
import { Card, Space, Typography } from 'antd';
import PatrolSettingsPanel from './PatrolSettings';
import SkillEngineSettingsPanel from './SkillEngineSettings';

const { Text } = Typography;

/**
 * 「运行参数」页：原「AI 巡检」（只有一个 Token 预算）和「技能检测引擎」（只有温度与 max_tokens）
 * 各占一个标签页。两者都是"调节 AI 运行时行为的数值"，合并为一页的两个区块。
 */
const RuntimeParamsSettingsPanel: React.FC = () => (
  <Space orientation="vertical" size={16} style={{ width: '100%' }}>
    <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>运行参数</Text>}>
      <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
        调节 AI 审计与巡检在运行时的数值参数。每个区块单独保存，生效时机见各自说明。
      </Typography.Paragraph>
    </Card>
    <PatrolSettingsPanel />
    <SkillEngineSettingsPanel />
  </Space>
);

export default RuntimeParamsSettingsPanel;
