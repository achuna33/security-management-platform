import React, { lazy, Suspense, useEffect } from 'react';
import { Routes, Route, Navigate, useNavigate } from 'react-router-dom';

const Dashboard = lazy(() => import('./pages/Dashboard'));
const AuditPlan = lazy(() => import('./pages/AuditPlan'));
const BlackboardDemo = lazy(() => import('./pages/BlackboardDemo'));
const BenchmarkReport = lazy(() => import('./pages/BenchmarkReport'));
const Projects = lazy(() => import('./pages/Projects'));
const ProjectDetail = lazy(() => import('./pages/ProjectDetail'));
const AuditTasks = lazy(() => import('./pages/AuditTasks'));
const AgentRecords = lazy(() => import('./pages/AgentRecords'));
const Vulnerabilities = lazy(() => import('./pages/Vulnerabilities'));
const ComponentRisk = lazy(() => import('./pages/ComponentRisk'));
const Repositories = lazy(() => import('./pages/Repositories'));
const RepositoryDetail = lazy(() => import('./pages/RepositoryDetail'));
const Settings = lazy(() => import('./pages/Settings'));
const SystemManagement = lazy(() => import('./pages/SystemManagement'));
const SystemScanHealth = lazy(() => import('./pages/SystemScanHealth'));
const BusinessLineManagement = lazy(() => import('./pages/BusinessLineManagement'));
const SystemOverview = lazy(() => import('./pages/SystemOverview'));
const SystemProjects = lazy(() => import('./pages/SystemProjects'));
const ProjectConfig = lazy(() => import('./pages/ProjectConfig'));
const IdentityAccess = lazy(() => import('./pages/IdentityAccess'));
const CodeAuditPage = lazy(() => import('./pages/CodeAuditPage'));
const RelationGraphQuery = lazy(() => import('./pages/RelationGraphQuery'));
const SastRules = lazy(() => import('./pages/sastRules'));
const DefectAudit = lazy(() => import('./pages/DefectAudit'));
const BlackboardChainPage = lazy(() => import('./pages/BlackboardChainPage'));
const BlackboardProjectPage = lazy(() => import('./pages/BlackboardProjectPage'));
const CPGVisualizationPage = lazy(() => import('./pages/CPGVisualizationPage'));
const EnvVariables = lazy(() => import('./pages/EnvVariables'));
const ProjectVulnerabilityList = lazy(() => import('./pages/ProjectVulnerabilityList'));
const OpsMonitor = lazy(() => import('./pages/OpsMonitor'));
const Profile = lazy(() => import('./pages/Profile'));
const AIAudit = lazy(() => import('./pages/AIAudit'));
const DocsPage = lazy(() => import('./pages/DocsPage'));
const VulnOpsEmbed = lazy(() => import('./pages/VulnOpsEmbed'));
const Forbidden = lazy(() => import('./pages/Forbidden'));

import Login from './pages/Login';
import LicenseActivation from './pages/LicenseActivation';
import { canViewAgentRecords, hasAnyMenu, hasMenu } from './utils/authz';
import Layout from './components/Layout';
import PageLoader from './components/PageLoader';
import { VulnOpsIntegrationProvider } from './contexts/VulnOpsIntegrationContext';

// 受保护路由组件（需要token认证）
const ProtectedRoute: React.FC<{
  children: React.ReactNode;
  requiredMenu?: string;
  requiredAnyMenu?: string[];
}> = ({ children, requiredMenu, requiredAnyMenu }) => {
  const navigate = useNavigate();

  // 检查localStorage中是否有token
  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) {
      navigate('/login');
      return;
    }
    if (requiredAnyMenu?.length && !hasAnyMenu(requiredAnyMenu)) {
      navigate('/403');
      return;
    }
    if (requiredMenu && !hasMenu(requiredMenu)) {
      navigate('/403');
    }
  }, [navigate, requiredAnyMenu, requiredMenu]);

  return <>{children}</>;
};

const App: React.FC = () => {
  // 登录成功处理函数
  const handleLoginSuccess = () => {
    // 登录成功后，localStorage会被更新，ProtectedRoute会自动检测到
    // 无需在这里做额外处理
  };

  return (
    <VulnOpsIntegrationProvider>
      <Suspense fallback={<PageLoader />}>
      <Routes>
        <Route path="/license" element={<LicenseActivation />} />
        {/* 登录页面，不需要认证 */}
        <Route path="/demo/blackboard" element={<BlackboardDemo />} />
          <Route path="/login" element={<Login onLoginSuccess={handleLoginSuccess} />} />

        {/* 受保护路由，需要认证 */}
        <Route
          path="/"
          element={
            <ProtectedRoute requiredMenu="dashboard">
              <Layout>
                <Dashboard />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/projects"
          element={
            <ProtectedRoute requiredMenu="projects">
              <Layout>
                <Projects />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/projects/:id"
          element={
            <ProtectedRoute requiredMenu="projects">
              <Layout>
                <ProjectDetail />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/projects/:id/vulnerabilities"
          element={
            <ProtectedRoute requiredMenu="projects">
              <Layout>
                <ProjectVulnerabilityList />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/audit-tasks"
          element={
            <ProtectedRoute requiredMenu="audit_tasks">
              <Layout>
                <AuditTasks />

              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/audit-plan"
          element={
            <ProtectedRoute requiredMenu="audit_tasks">
              <Layout>
                <AuditPlan />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/benchmark-report"
          element={
            <ProtectedRoute requiredMenu="audit_tasks">
              <Layout>
                <BenchmarkReport />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/agent-records"
          element={
            <ProtectedRoute requiredMenu="agent_records">
              {canViewAgentRecords() ? <Layout><AgentRecords /></Layout> : <Navigate to="/403" replace />}
            </ProtectedRoute>
          }
        />
        <Route
          path="/ai-audit"
          element={
            <ProtectedRoute requiredMenu="ai_audit">
              <Layout>
                <AIAudit />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vulnerabilities"
          element={
            <ProtectedRoute requiredMenu="vulnerabilities">
              <Layout>
                <Vulnerabilities />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vuln-ops"
          element={<Navigate to="/vuln-ops/dashboard?embedded=1" replace />}
        />
        <Route
          path="/vuln-ops/*"
          element={
            <ProtectedRoute requiredMenu="vuln_ops">
              <Layout>
                <VulnOpsEmbed />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/components"
          element={
            <ProtectedRoute requiredMenu="component_risk">
              <Layout>
                <ComponentRisk />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/repositories"
          element={
            <ProtectedRoute requiredMenu="repositories">
              <Layout>
                <Repositories />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/repositories/:id"
          element={
            <ProtectedRoute requiredMenu="repositories">
              <Layout>
                <RepositoryDetail />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/settings"
          element={
            <ProtectedRoute requiredMenu="settings">
              <Layout>
                <Settings />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/profile"
          element={
            <ProtectedRoute>
              <Layout>
                <Profile />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/docs"
          element={
            <ProtectedRoute>
              <Layout>
                <DocsPage />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/docs/:sectionId"
          element={
            <ProtectedRoute>
              <Layout>
                <DocsPage />
              </Layout>
            </ProtectedRoute>
          }
        />

        <Route
          path="/file-upload"
          element={
            <ProtectedRoute requiredMenu="projects">
              <Layout>
                <CodeAuditPage />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/system-management"
          element={
            <ProtectedRoute requiredMenu="system_management_systems">
              <Layout>
                <SystemManagement />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/system-management/scan-health"
          element={
            <ProtectedRoute requiredMenu="system_management_systems">
              <Layout>
                <SystemScanHealth />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/system-management/business-lines"
          element={
            <ProtectedRoute requiredMenu="business_line_management">
              <Layout>
                <BusinessLineManagement />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/identity-access"
          element={
            <ProtectedRoute requiredAnyMenu={['user_management', 'rbac_management']}>
              <Layout>
                <IdentityAccess />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route path="/user-management" element={<Navigate to="/identity-access?tab=users" replace />} />
        <Route path="/role-permissions" element={<Navigate to="/identity-access?tab=roles" replace />} />
        <Route
          path="/system/:systemId"
          element={
            <ProtectedRoute requiredMenu="system_management_systems">
              <Layout>
                <SystemOverview />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/system/:systemId/projects"
          element={
            <ProtectedRoute requiredMenu="system_management_systems">
              <Layout>
                <SystemProjects />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/system/:systemId/projects/:projectId/config"
          element={
            <ProtectedRoute requiredMenu="system_management_systems">
              <Layout>
                <ProjectConfig />
              </Layout>
            </ProtectedRoute>
          }
        />

        {/* 关系图查询页面 */}
        <Route
          path="/relation-graph-query"
          element={
            <ProtectedRoute requiredMenu="relation_graph_query">
              <Layout>
                <RelationGraphQuery />
              </Layout>
            </ProtectedRoute>
          }
        />

        {/* SAST规则配置页面 */}
        <Route
          path="/sast-rules"
          element={
            <ProtectedRoute requiredMenu="sast_rules">
              <Layout>
                <SastRules />
              </Layout>
            </ProtectedRoute>
          }
        />



        {/* 缺陷审计页面 */}
        <Route
          path="/defect-audit"
          element={
            <ProtectedRoute requiredMenu="defect_audit">
              <Layout>
                <DefectAudit />
              </Layout>
            </ProtectedRoute>
          }
        />
        {/* TODO-095：黑板链视角独立页（复杂功能整页承载） */}
        <Route
          path="/blackboard-chain"
          element={
            <ProtectedRoute requiredMenu="defect_audit">
              <Layout>
                <BlackboardChainPage />
              </Layout>
            </ProtectedRoute>
          }
        />
        {/* TODO-095：项目黑板总览（以黑板为中心看全部漏洞） */}
        <Route
          path="/blackboard"
          element={
            <ProtectedRoute requiredMenu="defect_audit">
              <Layout>
                <BlackboardProjectPage />
              </Layout>
            </ProtectedRoute>
          }
        />

        {/* CPG可视化页面 */}
        <Route
          path="/cpg-visualization"
          element={
            <ProtectedRoute requiredMenu="cpg_visualization">
              <Layout>
                <CPGVisualizationPage />
              </Layout>
            </ProtectedRoute>
          }
        />

        {/* 环境变量管理页面 */}
        <Route
          path="/env-variables"
          element={
            <ProtectedRoute requiredMenu="env_variables">
              <Layout>
                <EnvVariables />
              </Layout>
            </ProtectedRoute>
          }
        />

        {/* 运维监控：统一遥测工作台；旧叶子路径重定向并带上 tab */}
        <Route
          path="/system-monitor"
          element={
            <ProtectedRoute
              requiredAnyMenu={[
                'system_monitor',
                'system_monitor_task',
                'system_monitor_resource',
                'system_monitor_host',
                'system_monitor_connection',
              ]}
            >
              <Layout>
                <OpsMonitor />
              </Layout>
            </ProtectedRoute>
          }
        />
        <Route path="/system-monitor/task-monitor" element={<Navigate to="/system-monitor" replace />} />
        <Route path="/system-monitor/resource-monitor" element={<Navigate to="/system-monitor?tab=service" replace />} />
        <Route path="/system-monitor/host-resource" element={<Navigate to="/system-monitor?tab=host" replace />} />
        <Route path="/system-monitor/connection-status" element={<Navigate to="/system-monitor?tab=links" replace />} />
        <Route
          path="/403"
          element={
            <ProtectedRoute>
              <Layout>
                <Forbidden />
              </Layout>
            </ProtectedRoute>
          }
        />

        {/* 默认重定向 */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      </Suspense>
    </VulnOpsIntegrationProvider>
  );
};

export default App;
