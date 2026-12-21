import React from 'react';
import { Button, Dropdown, Tooltip } from 'antd';
import { BgColorsOutlined, CheckOutlined } from '@ant-design/icons';
import { SKIN_LIST } from '../themes';
import { useSkin, useThemeTokens } from '../hooks/useThemeTokens';

interface SkinSwitcherProps {
  compact?: boolean;
}

const SkinSwitcher: React.FC<SkinSwitcherProps> = ({ compact = false }) => {
  const { skinId, setSkinId } = useSkin();
  const tokens = useThemeTokens();

  const menuItems = SKIN_LIST.map((skin) => ({
    key: skin.id,
    label: (
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 180 }}>
        <span
          style={{
            width: 14,
            height: 14,
            borderRadius: '50%',
            background: skin.tokens.color.primary,
            border: `1px solid ${skin.tokens.color.border.default}`,
            flexShrink: 0,
          }}
        />
        <div style={{ flex: 1 }}>
          <div style={{ fontWeight: 500 }}>{skin.label}</div>
          {!compact && (
            <div style={{ fontSize: 12, color: tokens.color.text.secondary }}>{skin.description}</div>
          )}
        </div>
        {skinId === skin.id && <CheckOutlined style={{ color: tokens.color.primary }} />}
      </div>
    ),
  }));

  return (
    <Dropdown
      trigger={['click']}
      menu={{
        items: menuItems,
        selectable: true,
        selectedKeys: [skinId],
        onClick: ({ key }) => setSkinId(key as typeof skinId),
      }}
    >
      <Tooltip title="切换皮肤">
        <Button
          type="text"
          aria-label="切换皮肤"
          icon={<BgColorsOutlined />}
          style={{
            color: tokens.color.text.primary,
            fontSize: compact ? 18 : 20,
          }}
        />
      </Tooltip>
    </Dropdown>
  );
};

export default SkinSwitcher;
