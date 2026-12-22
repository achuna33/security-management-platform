import React, { useEffect, useState } from 'react';
import { Button, Card, Radio, Space, Typography, message } from 'antd';
import { BgColorsOutlined, CheckOutlined } from '@ant-design/icons';
import { DEFAULT_SKIN_ID, SKIN_LIST, isSkinId, type SkinId } from '../themes';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { fetchSystemDefaultSkin, updateSystemDefaultSkin } from '../services/themePreferences';

const { Text, Paragraph } = Typography;

const SystemAppearanceSettings: React.FC = () => {
  const tokens = useThemeTokens();
  const [defaultSkin, setDefaultSkin] = useState<SkinId>(DEFAULT_SKIN_ID);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetchSystemDefaultSkin()
      .then((skin) => {
        if (skin) setDefaultSkin(skin);
      })
      .finally(() => setLoading(false));
  }, []);

  const handleSave = async () => {
    setSaving(true);
    try {
      await updateSystemDefaultSkin(defaultSkin);
      message.success('系统默认皮肤已保存');
    } catch {
      message.error('保存失败，请稍后重试');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card
      loading={loading}
      title={
        <Text strong>
          <BgColorsOutlined style={{ marginRight: 6 }} />
          默认皮肤
        </Text>
      }
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
        boxShadow: tokens.effect.shadowSm,
      }}
    >
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        设置新用户或未登录访客首次访问时使用的默认皮肤。用户登录后可在个人资料中覆盖此设置。
      </Paragraph>
      <Radio.Group
        value={defaultSkin}
        onChange={(e) => {
          const next = e.target.value;
          if (isSkinId(next)) setDefaultSkin(next);
        }}
        style={{ width: '100%', marginBottom: 16 }}
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {SKIN_LIST.map((skin) => (
            <Radio key={skin.id} value={skin.id} style={{ width: '100%' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '8px 0' }}>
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
                {defaultSkin === skin.id && (
                  <CheckOutlined style={{ color: tokens.color.primary }} />
                )}
              </div>
            </Radio>
          ))}
        </Space>
      </Radio.Group>
      <Button type="primary" loading={saving} onClick={handleSave}>
        保存默认皮肤
      </Button>
    </Card>
  );
};

export default SystemAppearanceSettings;
