import React, { lazy, Suspense, useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { ConfigProvider, theme, App } from 'antd';
import './App.css';
import {
  appendEmbeddedQuery,
  getEmbeddedLoginPath,
  getRouterBasename,
  isEmbeddedMode,
} from './config/embedConfig';
import { useEmbedNavigationSync } from './hooks/useEmbedNavigationSync';

import Topbar from './components/Topbar';
import Sidebar from './components/Sidebar';
import Login from './components/Login';
import ErrorBoundary from './components/ErrorBoundary';
import PageLoader from './components/PageLoader';
import AccessGuard from './components/AccessGuard';
import { authApi } from './services/api';
import { getAccessToken } from './utils/authStorage';
import { useHostSso } from './hooks/useHostSso';
import { ACTION_PERMISSIONS, useActionPermissions } from './hooks/useActionPermissions';
import {
  VULNERABILITY_APPROVAL_ANY_PERMISSIONS,
  VULNERABILITY_LIST_ANY_PERMISSIONS,
} from './config/vulnerabilityPermissions';

const Dashboard = lazy(() => import('./components/Dashboard'));
const ProjectManagement = lazy(() => import('./components/ProjectManagement'));
const UserManagement = lazy(() => import('./components/UserManagement'));
const RoleManagement = lazy(() => import('./components/RoleManagement'));
const UserCreation = lazy(() => import('./components/UserCreation'));
const UserEdit = lazy(() => import('./components/UserEdit'));
const VulnerabilityManagement = lazy(() => import('./components/VulnerabilityManagement'));
const VulnerabilityDetail = lazy(() => import('./components/VulnerabilityDetail'));
const MyVulnerabilities = lazy(() => import('./components/MyVulnerabilities'));
const BusinessLineManagement = lazy(() => import('./components/BusinessLineManagement'));
const VulnerabilityApprovalManagement = lazy(() => import('./components/VulnerabilityApprovalManagement'));
const Profile = lazy(() => import('./components/Profile'));
const ForcePasswordChange = lazy(() => import('./components/ForcePasswordChange'));
const TaskManagement = lazy(() => import('./components/TaskManagement'));
const SystemManagement = lazy(() => import('./components/SystemManagement'));
const HostAssetManagement = lazy(() => import('./components/HostAssetManagement'));
const SystemOverview = lazy(() => import('./components/SystemOverview'));
const SystemCompare = lazy(() => import('./components/SystemCompare'));
const RequirementReview = lazy(() => import('./components/RequirementReview'));
const DataClassificationKnowledge = lazy(() => import('./components/DataClassificationKnowledge'));
const RequirementDesignTemplate = lazy(() => import('./components/RequirementDesignTemplate'));
const StartReviewPage = lazy(() => import('./components/StartReviewPage'));
const PlatformSettingsHub = lazy(() => import('./components/PlatformSettingsHub'));
const SecurityAuditTaskManagement = lazy(() => import('./components/SecurityAuditTaskManagement'));
const PasswordAuditManagement = lazy(() => import('./components/PasswordAuditManagement'));
const FileManagement = lazy(() => import('./components/FileManagement'));
const LogManagement = lazy(() => import('./components/LogManagement'));
const ReportEditor = lazy(() => import('./components/ReportEditor'));
const ReportArchive = lazy(() => import('./components/ReportArchive'));
const AIAssistant = lazy(() => import('./components/AIAssistant'));

// Placeholder components
// const Vulnerabilities = () => <div>漏洞管理</div>;
// const Statistics = () => <div>统计分析</div>;
const Register = () => <div>注册</div>;

const HomeRedirect: React.FC = () => {
  const [target, setTarget] = React.useState<string | null>(null);

  React.useEffect(() => {
    authApi.getCurrentUser()
      .then((user: any) => {
        const canViewMyVulnerabilities = user?.role !== 'super_admin'
          && (user?.permissions || []).some(
            (permission: { code?: string }) => permission?.code === 'vulnerabilities-my',
          );
        setTarget(canViewMyVulnerabilities ? '/vulnerabilities/my' : '/dashboard');
      })
      .catch(() => setTarget('/dashboard'));
  }, []);

  if (!target) return null;
  return <Navigate to={appendEmbeddedQuery(target)} replace />;
};

function EmbeddedNavigationBridge() {
  useEmbedNavigationSync();
  return null;
}

function HostSsoBridge() {
  useHostSso();
  return null;
}

const SystemSettingsRedirect: React.FC = () => {
  const {
    loaded,
    isSuperAdmin,
    can,
    canManageSlaPolicies,
    canManageVulnTags,
    canManageTemplates,
    canManageSastIntegrationConfig,
    canManageMailConfig,
    canManagePasswordDictionary,
    canViewLogs,
  } = useActionPermissions();

  if (!loaded) return <PageLoader />;
  if (isSuperAdmin || can('security-designs')) {
    return <Navigate to={appendEmbeddedQuery('/system/security-rules/design')} replace />;
  }
  if (canManagePasswordDictionary) {
    return <Navigate to={appendEmbeddedQuery('/system/security-rules/password-dictionary')} replace />;
  }
  if (canManageSlaPolicies) {
    return <Navigate to={appendEmbeddedQuery('/system/business-rules/sla')} replace />;
  }
  if (canManageVulnTags) {
    return <Navigate to={appendEmbeddedQuery('/system/business-rules/vuln-tags')} replace />;
  }
  if (canManageTemplates) {
    return <Navigate to={appendEmbeddedQuery('/system/business-rules/templates')} replace />;
  }
  if (canManageSastIntegrationConfig) {
    return <Navigate to={appendEmbeddedQuery('/system/integrations/sast')} replace />;
  }
  if (canManageMailConfig) {
    return <Navigate to={appendEmbeddedQuery('/system/integrations/notification')} replace />;
  }
  if (canViewLogs) return <Navigate to="/logs" replace />;
  return <Navigate to="/dashboard" replace />;
};

// Ant Design theme configuration
const antdTheme = {
  ...theme.defaultAlgorithm,
  token: {
    colorPrimary: '#2563eb',
    colorInfo: '#2563eb',
    borderRadius: 10,
    borderRadiusLG: 14,
    colorBgContainer: '#ffffff',
    colorTextBase: '#1f2430',
    colorBorderSecondary: '#eceff6',
    controlHeight: 38,
    fontSize: 14,
  },
};

// 路由配置
function RootApp() {
  const [isAuthenticated, setIsAuthenticated] = useState(() => !!getAccessToken());
  const [passwordChangeRequired, setPasswordChangeRequired] = useState<boolean | null>(null);

  React.useEffect(() => {
    const checkToken = () => {
      setIsAuthenticated(!!getAccessToken());
    };

    window.addEventListener('storage', checkToken);
    window.addEventListener('tokenChange', checkToken as EventListener);

    return () => {
      window.removeEventListener('storage', checkToken);
      window.removeEventListener('tokenChange', checkToken as EventListener);
    };
  }, []);

  const refreshPasswordRequirement = React.useCallback(async () => {
    if (!getAccessToken()) {
      setPasswordChangeRequired(null);
      return;
    }
    try {
      const user = await authApi.getCurrentUser();
      setPasswordChangeRequired(Boolean(user?.forcePasswordChange));
    } catch {
      setPasswordChangeRequired(null);
    }
  }, []);

  React.useEffect(() => {
    const handlePasswordRequirementChange = (event: Event) => {
      const detail = (event as CustomEvent<{ forcePasswordChange?: boolean }>).detail;
      if (typeof detail?.forcePasswordChange === 'boolean') {
        setPasswordChangeRequired(detail.forcePasswordChange);
      }
      refreshPasswordRequirement();
    };

    refreshPasswordRequirement();
    window.addEventListener('tokenChange', refreshPasswordRequirement as EventListener);
    window.addEventListener('passwordRequirementChange', handlePasswordRequirementChange);

    return () => {
      window.removeEventListener('tokenChange', refreshPasswordRequirement as EventListener);
      window.removeEventListener('passwordRequirementChange', handlePasswordRequirementChange);
    };
  }, [refreshPasswordRequirement]);

  const [sidebarOpen, setSidebarOpen] = useState(false);

  // Private route component
  const PrivateRoute = ({
    children,
    passwordChangePage = false,
  }: {
    children: React.ReactNode;
    passwordChangePage?: boolean;
  }) => {
    const location = useLocation();
    if (!isAuthenticated) {
      return <Navigate to={getEmbeddedLoginPath()} replace />;
    }
    if (passwordChangeRequired === null) {
      return <PageLoader />;
    }
    if (passwordChangeRequired && !passwordChangePage) {
      return <Navigate to={appendEmbeddedQuery('/force-password-change')} replace state={{ from: location.pathname }} />;
    }
    if (!passwordChangeRequired && passwordChangePage) {
      return <Navigate to={appendEmbeddedQuery('/')} replace />;
    }
    if (passwordChangePage) {
      return <>{children}</>;
    }
    if (isEmbeddedMode()) {
      return (
        <div className="app-content app-content-embedded">
          <EmbeddedNavigationBridge />
          {children}
        </div>
      );
    }
    // Sidebar is now permanently fixed
    return (
      <div className={`app-shell${sidebarOpen ? ' app-shell--sidebar-open' : ''}`}>
        <Topbar onMenuClick={() => setSidebarOpen((open) => !open)} />
        <Sidebar onClose={() => setSidebarOpen(false)} />
        {sidebarOpen && (
          <button
            type="button"
            className="app-sidebar-backdrop"
            aria-label="关闭导航菜单"
            onClick={() => setSidebarOpen(false)}
          />
        )}
        <div className="app-content">
          <EmbeddedNavigationBridge />
          {children}
        </div>
      </div>
    );
  };

  return (
    <ConfigProvider theme={antdTheme}>
      <App>
        <ErrorBoundary>
          <Router basename={getRouterBasename()}>
            <HostSsoBridge />
            <Suspense fallback={<PageLoader />}>
            <Routes>
              {/* Public routes */}
              <Route path="/login" element={<Login />} />
              <Route path="/register" element={<Register />} />
              <Route path="/force-password-change" element={<PrivateRoute passwordChangePage><ForcePasswordChange /></PrivateRoute>} />
              
              {/* Private routes */}
              <Route path="/dashboard" element={<PrivateRoute><Dashboard /></PrivateRoute>} />
              <Route
                path="/vulnerabilities/my"
                element={(
                  <PrivateRoute>
                    <AccessGuard permission={ACTION_PERMISSIONS.VULNERABILITIES_MY}>
                      <MyVulnerabilities />
                    </AccessGuard>
                  </PrivateRoute>
                )}
              />
              <Route
                path="/vulnerability-approvals"
                element={(
                  <PrivateRoute>
                    <AccessGuard anyPermissions={[...VULNERABILITY_APPROVAL_ANY_PERMISSIONS]}>
                      <VulnerabilityApprovalManagement />
                    </AccessGuard>
                  </PrivateRoute>
                )}
              />
              <Route path="/vulnerabilities/:id" element={<PrivateRoute><VulnerabilityDetail /></PrivateRoute>} />
              <Route
                path="/vulnerabilities"
                element={(
                  <PrivateRoute>
                    <AccessGuard anyPermissions={[...VULNERABILITY_LIST_ANY_PERMISSIONS]}>
                      <VulnerabilityManagement />
                    </AccessGuard>
                  </PrivateRoute>
                )}
              />
              <Route path="/ai-assistant" element={<PrivateRoute><AIAssistant /></PrivateRoute>} />
              <Route path="/projects" element={<PrivateRoute><ProjectManagement /></PrivateRoute>} />
              <Route path="/requirements" element={<PrivateRoute><RequirementReview /></PrivateRoute>} /> {/* 添加需求评审路由 */}
              <Route path="/requirements/data-classification" element={<PrivateRoute><DataClassificationKnowledge /></PrivateRoute>} />
              <Route path="/start-review/:id" element={<PrivateRoute><StartReviewPage /></PrivateRoute>} /> {/* 添加开始评审页面路由 */}
              <Route path="/tasks" element={<PrivateRoute><TaskManagement /></PrivateRoute>} /> {/* 添加事项管理路由 */}
              <Route path="/reports/create" element={<PrivateRoute><ReportEditor /></PrivateRoute>} />
              <Route path="/reports" element={<PrivateRoute><ReportArchive /></PrivateRoute>} />
              {/* <Route path="/statistics" element={<PrivateRoute><Statistics /></PrivateRoute>} /> */}
              <Route path="/system" element={<PrivateRoute><SystemSettingsRedirect /></PrivateRoute>} />
              <Route path="/system/security-rules/*" element={<PrivateRoute><PlatformSettingsHub section="security-rules" /></PrivateRoute>} />
              <Route path="/system/business-rules/*" element={<PrivateRoute><PlatformSettingsHub section="business-rules" /></PrivateRoute>} />
              <Route path="/system/integrations/*" element={<PrivateRoute><PlatformSettingsHub section="integrations" /></PrivateRoute>} />
              <Route
                path="/system/vulnerability-visibility"
                element={(
                  <PrivateRoute>
                    <AccessGuard roles={['super_admin']}>
                      <Navigate to={appendEmbeddedQuery('/system/business-rules/vulnerability-visibility')} replace />
                    </AccessGuard>
                  </PrivateRoute>
                )}
              />
              <Route path="/system/owasp-top10" element={<PrivateRoute><AccessGuard roles={['super_admin']}><Navigate to={appendEmbeddedQuery('/system/security-rules/owasp')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/sla-policies" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.SLA_POLICIES_MANAGE}><Navigate to={appendEmbeddedQuery('/system/business-rules/sla')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/vuln-tags" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.VULN_TAGS_MANAGE}><Navigate to={appendEmbeddedQuery('/system/business-rules/vuln-tags')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/password-dictionary" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.PASSWORD_DICTIONARY_MANAGE}><Navigate to={appendEmbeddedQuery('/system/security-rules/password-dictionary')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/templates" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.TEMPLATES_MANAGE}><Navigate to={appendEmbeddedQuery('/system/business-rules/templates')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/coding-config" element={<PrivateRoute><AccessGuard roles={['super_admin']}><Navigate to={appendEmbeddedQuery('/system/integrations/coding')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/sast-integration-config" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.SAST_INTEGRATION_CONFIG_MANAGE}><Navigate to={appendEmbeddedQuery('/system/integrations/sast')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/mail-config" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.MAIL_CONFIG_MANAGE}><Navigate to={appendEmbeddedQuery('/system/integrations/notification')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/system/requirement-design" element={<PrivateRoute><RequirementDesignTemplate /></PrivateRoute>} /> {/* 添加需求设计模板路由 */}
              <Route path="/users" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.USERS_MANAGE}><UserManagement /></AccessGuard></PrivateRoute>} />
              <Route path="/roles" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.ROLES_MANAGE}><RoleManagement /></AccessGuard></PrivateRoute>} />
              <Route path="/users/create" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.USERS_MANAGE}><UserCreation /></AccessGuard></PrivateRoute>} />
              <Route path="/users/edit/:id" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.USERS_MANAGE}><UserEdit /></AccessGuard></PrivateRoute>} />
              <Route path="/profile" element={<PrivateRoute><Profile /></PrivateRoute>} /> {/* 添加个人信息路由 */}
              <Route path="/systems/business-lines" element={<PrivateRoute><AccessGuard roles={['super_admin']}><BusinessLineManagement /></AccessGuard></PrivateRoute>} />
              <Route path="/systems/compare" element={<PrivateRoute><SystemCompare /></PrivateRoute>} />
              <Route path="/systems/:id" element={<PrivateRoute><SystemOverview /></PrivateRoute>} />
              <Route path="/systems" element={<PrivateRoute><SystemManagement /></PrivateRoute>} /> {/* 添加系统管理路由 */}
              <Route path="/assets/hosts" element={<PrivateRoute><AccessGuard permission="host-assets-list"><HostAssetManagement /></AccessGuard></PrivateRoute>} />
              <Route path="/security-designs" element={<PrivateRoute><AccessGuard permission="security-designs"><Navigate to={appendEmbeddedQuery('/system/security-rules/design')} replace /></AccessGuard></PrivateRoute>} />
              <Route path="/security-audit-tasks" element={<PrivateRoute><SecurityAuditTaskManagement /></PrivateRoute>} />
              <Route
                path="/password-audits"
                element={(
                  <PrivateRoute>
                    <AccessGuard
                      anyPermissions={[
                        ACTION_PERMISSIONS.PASSWORD_AUDITS,
                        ACTION_PERMISSIONS.PASSWORD_AUDITS_CREATE,
                        ACTION_PERMISSIONS.PASSWORD_AUDITS_CANCEL,
                        ACTION_PERMISSIONS.PASSWORD_AUDITS_EXPORT,
                      ]}
                    >
                      <PasswordAuditManagement />
                    </AccessGuard>
                  </PrivateRoute>
                )}
              />
              <Route path="/files" element={<PrivateRoute><FileManagement /></PrivateRoute>} /> {/* 添加文件管理路由 */}
              <Route path="/logs" element={<PrivateRoute><AccessGuard permission={ACTION_PERMISSIONS.LOGS_VIEW}><LogManagement /></AccessGuard></PrivateRoute>} />
              
              {/* Default route */}
              <Route path="/" element={<PrivateRoute><HomeRedirect /></PrivateRoute>} />
            </Routes>
            </Suspense>
          </Router>
        </ErrorBoundary>
      </App>
    </ConfigProvider>
  );
}

export default RootApp;
