import React, { lazy, Suspense, useMemo } from 'react';
import { Button, Result, Tabs, Typography } from 'antd';
import type { TabsProps } from 'antd';
import {
  ApiOutlined,
  BugOutlined,
  FileTextOutlined,
  KeyOutlined,
  MailOutlined,
  SafetyCertificateOutlined,
  ScheduleOutlined,
  SettingOutlined,
  TagsOutlined,
  EyeOutlined,
} from '@ant-design/icons';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { appendEmbeddedQuery } from '../config/embedConfig';
import { useActionPermissions } from '../hooks/useActionPermissions';
import PageLoader from './PageLoader';
import './PlatformSettingsHub.css';

const SecurityDesignManager = lazy(() => import('./SecurityDesignManager'));
const OwaspTop10Manager = lazy(() => import('./OwaspTop10Manager'));
const PasswordDictionaryManagement = lazy(() => import('./PasswordDictionaryManagement'));
const SlaPolicyManagement = lazy(() => import('./SlaPolicyManagement'));
const VulnTagManagement = lazy(() => import('./VulnTagManagement'));
const TemplateManagement = lazy(() => import('./TemplateManagement'));
const SastIntegrationConfigSettings = lazy(() => import('./SastIntegrationConfigSettings'));
const CodingConfig = lazy(() => import('./CodingConfig'));
const MailConfigSettings = lazy(() => import('./MailConfigSettings'));
const VulnerabilityVisibilityPolicyManagement = lazy(() => import('./VulnerabilityVisibilityPolicyManagement'));

export type PlatformSettingsSection = 'security-rules' | 'business-rules' | 'integrations';

interface PlatformSettingsHubProps {
  section: PlatformSettingsSection;
}

interface SettingsTab {
  key: string;
  label: string;
  icon: React.ReactNode;
  component: React.ComponentType;
  allowed: boolean;
}

const SECTION_TITLES: Record<PlatformSettingsSection, string> = {
  'security-rules': '安全规则库',
  'business-rules': '业务规则配置',
  integrations: '集成与通知',
};

const PlatformSettingsHub: React.FC<PlatformSettingsHubProps> = ({ section }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const permissions = useActionPermissions();

  const tabs = useMemo<SettingsTab[]>(() => {
    if (section === 'security-rules') {
      return [
        {
          key: 'design',
          label: '需求安全设计',
          icon: <SafetyCertificateOutlined />,
          component: SecurityDesignManager,
          allowed: permissions.can('security-designs'),
        },
        {
          key: 'owasp',
          label: 'OWASP Top 10',
          icon: <BugOutlined />,
          component: OwaspTop10Manager,
          allowed: permissions.isSuperAdmin,
        },
        {
          key: 'password-dictionary',
          label: '弱口令字典',
          icon: <KeyOutlined />,
          component: PasswordDictionaryManagement,
          allowed: permissions.canManagePasswordDictionary,
        },
      ];
    }

    if (section === 'business-rules') {
      return [
        {
          key: 'sla',
          label: 'SLA 策略',
          icon: <ScheduleOutlined />,
          component: SlaPolicyManagement,
          allowed: permissions.canManageSlaPolicies,
        },
        {
          key: 'vuln-tags',
          label: '漏洞标签',
          icon: <TagsOutlined />,
          component: VulnTagManagement,
          allowed: permissions.canManageVulnTags,
        },
        {
          key: 'templates',
          label: '文本模板',
          icon: <FileTextOutlined />,
          component: TemplateManagement,
          allowed: permissions.canManageTemplates,
        },
        {
          key: 'vulnerability-visibility',
          label: '漏洞可见策略',
          icon: <EyeOutlined />,
          component: VulnerabilityVisibilityPolicyManagement,
          allowed: permissions.isSuperAdmin,
        },
      ];
    }

    return [
      {
        key: 'sast',
        label: '代码审计集成',
        icon: <ApiOutlined />,
        component: SastIntegrationConfigSettings,
        allowed: permissions.canManageSastIntegrationConfig,
      },
      {
        key: 'coding',
        label: 'Coding 集成',
        icon: <SettingOutlined />,
        component: CodingConfig,
        allowed: permissions.isSuperAdmin,
      },
      {
        key: 'notification',
        label: '通知配置',
        icon: <MailOutlined />,
        component: MailConfigSettings,
        allowed: permissions.canManageMailConfig,
      },
    ];
  }, [permissions, section]);

  if (!permissions.loaded) {
    return <PageLoader />;
  }

  const availableTabs = tabs.filter((tab) => tab.allowed);
  if (!availableTabs.length) {
    return (
      <Result
        status="403"
        title="无权访问"
        subTitle="当前账号缺少该设置分组的访问权限。"
        extra={<Button type="primary" onClick={() => navigate('/dashboard')}>返回仪表盘</Button>}
      />
    );
  }

  const pathSegments = location.pathname.replace(/\/$/, '').split('/');
  const requestedKey = pathSegments[pathSegments.length - 1];
  const requestedTab = tabs.find((tab) => tab.key === requestedKey);
  const fallbackPath = `/system/${section}/${availableTabs[0].key}`;

  if (requestedKey === section || !requestedTab) {
    return <Navigate to={appendEmbeddedQuery(fallbackPath)} replace />;
  }

  if (!requestedTab.allowed) {
    return (
      <Result
        status="403"
        title="无权访问"
        subTitle="当前账号缺少该标签页的访问权限。"
        extra={<Button type="primary" onClick={() => navigate(fallbackPath)}>打开可访问设置</Button>}
      />
    );
  }

  const tabItems: TabsProps['items'] = availableTabs.map((tab) => {
    const Component = tab.component;
    return {
      key: tab.key,
      label: (
        <span className="platform-settings-hub__tab-label">
          {tab.icon}
          <span>{tab.label}</span>
        </span>
      ),
      children: (
        <div className="platform-settings-hub__panel">
          <Suspense fallback={<PageLoader />}>
            <Component />
          </Suspense>
        </div>
      ),
    };
  });

  return (
    <section className="platform-settings-hub" aria-label={SECTION_TITLES[section]}>
      <Typography.Title level={2} className="platform-settings-hub__title">
        {SECTION_TITLES[section]}
      </Typography.Title>
      <Tabs
        className="platform-settings-hub__tabs"
        activeKey={requestedTab.key}
        animated={false}
        items={tabItems}
        onChange={(key) => navigate(appendEmbeddedQuery(`/system/${section}/${key}`))}
      />
    </section>
  );
};

export default PlatformSettingsHub;
