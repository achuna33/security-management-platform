import React from 'react';
import { Space } from 'antd';
import SystemInfoSettings from '../../components/SystemInfoSettings';
import SystemAppearanceSettings from '../../components/SystemAppearanceSettings';


/**
 * 「外观与品牌」页：系统名称 / 图标（原「系统信息」——名字叫信息，内容其实是改标题和图标）
 * 和默认皮肤（原「界面外观」）合并。两者回答的是同一个问题：平台长什么样。
 */
const BrandingAppearanceSettings: React.FC = () => (
  <Space orientation="vertical" size={16} style={{ width: '100%' }}>
    <SystemInfoSettings />
    <SystemAppearanceSettings />
  </Space>
);

export default BrandingAppearanceSettings;
