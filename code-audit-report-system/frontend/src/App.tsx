import React, { lazy, Suspense, useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { ConfigProvider, theme, App } from 'antd';
import './App.css';
import { appendEmbeddedQuery, isEmbeddedMode } from './config/embedConfig';
import { useEmbedNavigationSync } from './hooks/useEmbedNavigationSync';

import Topbar from './components/Topbar';
import Sidebar from './components/Sidebar';
import Login from './components/Login';
import ErrorBoundary from './components/ErrorBoundary';
import PageLoader from './components/PageLoader';
import { authApi } from './services/api';
import { getAccessToken } from './utils/authStorage';
import { useHostSso } from './hooks/useHostSso';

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
const TemplateManagement = lazy(() => import('./components/TemplateManagement'));
const Profile = lazy(() => import('./components/Profile'));
const TaskManagement = lazy(() => import('./components/TaskManagement'));
const SystemManagement = lazy(() => import('./components/SystemManagement'));
const SystemOverview = lazy(() => import('./components/SystemOverview'));
const SystemCompare = lazy(() => import('./components/SystemCompare'));
const CodingConfig = lazy(() => import('./components/CodingConfig'));
const MailConfigSettings = lazy(() => import('./components/MailConfigSettings'));
const RequirementReview = lazy(() => import('./components/RequirementReview'));
const RequirementDesignTemplate = lazy(() => import('./components/RequirementDesignTemplate'));
const StartReviewPage = lazy(() => import('./components/StartReviewPage'));
const SecurityDesignManager = lazy(() => import('./components/SecurityDesignManager'));
const SecurityAuditTaskManagement = lazy(() => import('./components/SecurityAuditTaskManagement'));
const FileManagement = lazy(() => import('./components/FileManagement'));
const LogManagement = lazy(() => import('./components/LogManagement'));
const OwaspTop10Manager = lazy(() => import('./components/OwaspTop10Manager'));
const SlaPolicyManagement = lazy(() => import('./components/SlaPolicyManagement'));
const TestComponent = lazy(() => import('./components/TestComponent'));
const ReportEditor = lazy(() => import('./components/ReportEditor'));
const AIAssistant = lazy(() => import('./components/AIAssistant'));

// Placeholder components
// const Vulnerabilities = () => <div>漏洞管理</div>;
// const Statistics = () => <div>统计分析</div>;
const Register = () => <div>注册</div>;

const HomeRedirect: React.FC = () => {
  const [target, setTarget] = React.useState<string | null>(null);

  React.useEffect(() => {
    authApi.getCurrentUser()
      .then((user: any) => setTarget(user?.role === 'developer' ? '/vulnerabilities/my' : '/dashboard'))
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

  // Sidebar state (currently not used, but kept for potential future use)
  // const [sidebarOpen, setSidebarOpen] = useState(false);

  // Private route component
  const PrivateRoute = ({ children }: { children: React.ReactNode }) => {
    if (!isAuthenticated) {
      return <Navigate to={appendEmbeddedQuery('/login')} replace />;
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
      <div className="app-shell">
        <Topbar onMenuClick={() => {}} />
        <Sidebar onClose={() => {}} />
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
          <Router>
            <HostSsoBridge />
            <Suspense fallback={<PageLoader />}>
            <Routes>
              {/* Public routes */}
              <Route path="/login" element={<Login />} />
              <Route path="/register" element={<Register />} />
              
              {/* Private routes */}
              <Route path="/dashboard" element={<PrivateRoute><Dashboard /></PrivateRoute>} />
              <Route path="/vulnerabilities/my" element={<PrivateRoute><MyVulnerabilities /></PrivateRoute>} />
              <Route path="/vulnerability-approvals" element={<PrivateRoute><VulnerabilityApprovalManagement /></PrivateRoute>} />
              <Route path="/vulnerabilities/:id" element={<PrivateRoute><VulnerabilityDetail /></PrivateRoute>} />
              <Route path="/vulnerabilities" element={<PrivateRoute><VulnerabilityManagement /></PrivateRoute>} />
              <Route path="/ai-assistant" element={<PrivateRoute><AIAssistant /></PrivateRoute>} />
              <Route path="/projects" element={<PrivateRoute><ProjectManagement /></PrivateRoute>} />
              <Route path="/requirements" element={<PrivateRoute><RequirementReview /></PrivateRoute>} /> {/* 添加需求评审路由 */}
              <Route path="/start-review/:id" element={<PrivateRoute><StartReviewPage /></PrivateRoute>} /> {/* 添加开始评审页面路由 */}
              <Route path="/tasks" element={<PrivateRoute><TaskManagement /></PrivateRoute>} /> {/* 添加事项管理路由 */}
              <Route path="/reports/create" element={<PrivateRoute><ReportEditor /></PrivateRoute>} />
              {/* <Route path="/statistics" element={<PrivateRoute><Statistics /></PrivateRoute>} /> */}
              <Route path="/system" element={<PrivateRoute><Navigate to="/system/owasp-top10" replace /></PrivateRoute>} />
              <Route path="/system/owasp-top10" element={<PrivateRoute><OwaspTop10Manager /></PrivateRoute>} />
              <Route path="/system/sla-policies" element={<PrivateRoute><SlaPolicyManagement /></PrivateRoute>} />
              <Route path="/system/templates" element={<PrivateRoute><TemplateManagement /></PrivateRoute>} /> {/* 添加模板管理路由 */}
              <Route path="/system/coding-config" element={<PrivateRoute><CodingConfig /></PrivateRoute>} /> {/* 添加CodingConfig路由 */}
              <Route path="/system/mail-config" element={<PrivateRoute><MailConfigSettings /></PrivateRoute>} />
              <Route path="/system/requirement-design" element={<PrivateRoute><RequirementDesignTemplate /></PrivateRoute>} /> {/* 添加需求设计模板路由 */}
              <Route path="/test" element={<PrivateRoute><TestComponent /></PrivateRoute>} />
              <Route path="/users" element={<PrivateRoute><UserManagement /></PrivateRoute>} />
              <Route path="/roles" element={<PrivateRoute><RoleManagement /></PrivateRoute>} />
              <Route path="/users/create" element={<PrivateRoute><UserCreation /></PrivateRoute>} />
              <Route path="/users/edit/:id" element={<PrivateRoute><UserEdit /></PrivateRoute>} />
              <Route path="/profile" element={<PrivateRoute><Profile /></PrivateRoute>} /> {/* 添加个人信息路由 */}
              <Route path="/systems/business-lines" element={<PrivateRoute><BusinessLineManagement /></PrivateRoute>} />
              <Route path="/systems/compare" element={<PrivateRoute><SystemCompare /></PrivateRoute>} />
              <Route path="/systems/:id" element={<PrivateRoute><SystemOverview /></PrivateRoute>} />
              <Route path="/systems" element={<PrivateRoute><SystemManagement /></PrivateRoute>} /> {/* 添加系统管理路由 */}
              <Route path="/security-designs" element={<PrivateRoute><SecurityDesignManager /></PrivateRoute>} />
              <Route path="/security-audit-tasks" element={<PrivateRoute><SecurityAuditTaskManagement /></PrivateRoute>} />
              <Route path="/files" element={<PrivateRoute><FileManagement /></PrivateRoute>} /> {/* 添加文件管理路由 */}
              <Route path="/logs" element={<PrivateRoute><LogManagement /></PrivateRoute>} />
              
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