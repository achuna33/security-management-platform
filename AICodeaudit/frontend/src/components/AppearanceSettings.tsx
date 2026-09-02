import React from 'react';
import { Card, Radio, Space, Typography } from 'antd';
import { BgColorsOutlined, CheckOutlined } from '@ant-design/icons';
import { SKIN_LIST } from '../themes';
import { useSkin, useThemeTokens } from '../hooks/useThemeTokens';

const { Text, Paragraph } = Typography;

const AppearanceSettings: React.FC = () => {
  const { skinId, setSkinId } = useSkin();
  const tokens = useThemeTokens();

  return (
    <Card
      title={
        <Text strong>
          <BgColorsOutlined style={{ marginRight: 6 }} />
          外观设置
        </Text>
      }
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
        boxShadow: tokens.effect.shadowSm,
        marginTop: 16,
      }}
    >
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        选择界面皮肤。登录后会自动同步到您的账号，换设备也能保持一致。
      </Paragraph>
      <Radio.Group
        value={skinId}
        onChange={(e) => setSkinId(e.target.value)}
        style={{ width: '100%' }}
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {SKIN_LIST.map((skin) => (
            <Radio key={skin.id} value={skin.id} style={{ width: '100%' }}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 12,
                  padding: '8px 0',
                }}
              >
                <span
                  style={{
                    width: 32,
                    height: 32,
                    borderRadius: tokens.radius.sm,
                    background: skin.tokens.effect.gradientBg,
                    border: `2px solid ${skin.tokens.color.primary}`,
                    flexShrink: 0,
                  }}
                />
                <div style={{ flex: 1 }}>
                  <Text strong>{skin.label}</Text>
                  <div>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      {skin.description}
                    </Text>
                  </div>
                </div>
                {skinId === skin.id && (
                  <CheckOutlined style={{ color: tokens.color.primary }} />
                )}
              </div>
            </Radio>
          ))}
        </Space>
      </Radio.Group>
    </Card>
  );
};

export default AppearanceSettings;
