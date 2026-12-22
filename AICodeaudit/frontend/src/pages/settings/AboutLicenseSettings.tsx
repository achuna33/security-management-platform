import React from 'react';
import { Space } from 'antd';
import VersionInfoCard from './VersionInfoCard';
import LicenseSettings from './LicenseSettings';

/**
 * 「关于与授权」页：版本信息 + 授权许可，是设置页的默认落地页。
 * 原默认落地页是改标题图标的「系统信息」——最少用却排在第一位；进设置页先想知道的
 * 是"这是什么版本、授权还有多久"。
 */
const AboutLicenseSettings: React.FC = () => (
  <Space orientation="vertical" size={16} style={{ width: '100%' }}>
    <VersionInfoCard />
    <LicenseSettings />
  </Space>
);

export default AboutLicenseSettings;
