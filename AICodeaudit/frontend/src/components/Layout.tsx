import React, { lazy, Suspense, useState, useEffect, useRef, useCallback } from 'react';
import {
  Layout as AntLayout,
  Menu,
  Button,
  Avatar,
  Badge,
  Typography,
  Space,
  Drawer,
  Dropdown,
  Tooltip,
} from 'antd';
import {
  DashboardOutlined,
  SecurityScanOutlined,
  CodeOutlined,
  SettingOutlined,
  LogoutOutlined,
  BellOutlined,
  MenuOutlined,
  UserOutlined,
  DatabaseOutlined,
  AuditOutlined,
  CloseOutlined,
  MonitorOutlined,
  ProfileOutlined,
  ThunderboltOutlined,
  ApartmentOutlined,
  ApiOutlined,
  BlockOutlined,
  SafetyCertificateFilled,
  FileProtectOutlined,
} from '@ant-design/icons';
import { useNavigate, useLocation } from 'react-router-dom';
import type { PanelMessage } from './AIThinkingPanel.types';
import PageLoader from './PageLoader';
import { splitAssistantDialogue } from '../utils/defectPanelHistory';

const AIThinkingPanel = lazy(() => import('./AIThinkingPanel'));
import { useDifyStream } from '../hooks/useDifyStream';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { clearAuthContext, getStoredUser, hasMenu } from '../utils/authz';
import { APP_MENU_CONFIG, type AppMenuConfigItem, type AppMenuIconKey } from '../config/appMenuConfig';
import DocsIcon from './DocsIcon';
import SkinSwitcher from './SkinSwitcher';
import TechBackground from './TechBackground';
import { AiPanelContext } from '../contexts/AiPanelContext';
import { useUiBranding } from '../contexts/UiBrandingContext';
import { VulnIntelSyncProvider } from '../contexts/VulnIntelSyncContext';
import VulnIntelSyncBanner from './VulnIntelSyncBanner';
import { isVulnOpsRoute, resolveVulnOpsMenuSelectedKey } from '../utils/vulnOpsNavigation';

const { Header, Sider, Content } = AntLayout;
const { Text } = Typography;

const MENU_ICON_MAP: Record<AppMenuIconKey, React.ReactNode> = {
  DashboardOutlined: <DashboardOutlined />,
  ThunderboltOutlined: <ThunderboltOutlined />,
  SecurityScanOutlined: <SecurityScanOutlined />,
  BlockOutlined: <BlockOutlined />,
  CodeOutlined: <CodeOutlined />,
  DatabaseOutlined: <DatabaseOutlined />,
  SettingOutlined: <SettingOutlined />,
  UserOutlined: <UserOutlined />,
  AuditOutlined: <AuditOutlined />,
  ProfileOutlined: <ProfileOutlined />,
  ApartmentOutlined: <ApartmentOutlined />,
  MonitorOutlined: <MonitorOutlined />,
  ApiOutlined: <ApiOutlined />,
  FileProtectOutlined: <FileProtectOutlined />,
};

type SidebarMenuItem = {
  key: string;
  menuKey: string;
  label: string;
  icon: React.ReactNode;
  children?: SidebarMenuItem[];
};

const toSidebarMenuItem = (item: AppMenuConfigItem): SidebarMenuItem => ({
  key: item.path,
  menuKey: item.menuKey,
  label: item.label,
  icon: MENU_ICON_MAP[item.icon],
  children: item.children?.map(toSidebarMenuItem),
});

interface LayoutProps {
  children: React.ReactNode;
}

const Layout: React.FC<LayoutProps> = ({ children }) => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileDrawerVisible, setMobileDrawerVisible] = useState(false);
  // AI 审计分析面板（与 Dify 聊天独立）
  const [auditDrawerVisible, setAuditDrawerVisible] = useState(false);
  const [aiPanelVisible, setAiPanelVisible] = useState(false);
  const [streamParams, setStreamParams] = useState<{
    type: string;
    slink: string;
    stack: string;
    code: string;
    systemId?: string | number;
    projectId?: string | number;
  } | null>(null);
  const [isMobile, setIsMobile] = useState(false);
  const [menuOpenKeys, setMenuOpenKeys] = useState<string[]>([]);
  const [, setAuthRevision] = useState(0);

  useEffect(() => {
    const onAuthUpdated = () => setAuthRevision((v) => v + 1);
    window.addEventListener('authz-updated', onAuthUpdated);
    return () => window.removeEventListener('authz-updated', onAuthUpdated);
  }, []);

  // ── 外部消息模式（用于缺陷审计，不触发 stream-chat）──────────────────────
  const [panelMessages, setPanelMessages] = useState<PanelMessage[]>([]);
  const [panelLoading, setPanelLoading] = useState(false);
  // true = 外部消息模式（缺陷审计），false = 流式模式（其他页面）
  const [isExternalMode, setIsExternalMode] = useState(false);
  // 当前正在流式生成的内容（一次只处理一条缺陷）
  const [currentStreamThinking, setCurrentStreamThinking] = useState('');
  const [currentStreamAnswer, setCurrentStreamAnswer] = useState('');
  /** 与 state 同步的缓冲，避免 thinking_start / message_complete 竞态丢内容 */
  const streamThinkingRef = useRef('');
  const streamAnswerRef = useRef('');

  const navigate = useNavigate();
  const location = useLocation();
  const tokens = useThemeTokens();
  const { systemTitle, systemIconUrl } = useUiBranding();
  const { connect, disconnect } = useDifyStream();
  const menuTheme = tokens.mode === 'dark' ? 'dark' : 'light';

  const closeAIPanel = useCallback(() => {
    setAiPanelVisible(false);
    setAuditDrawerVisible(false);
    setPanelLoading(false);
    streamThinkingRef.current = '';
    streamAnswerRef.current = '';
    setCurrentStreamThinking('');
    setCurrentStreamAnswer('');
    disconnect();
  }, [disconnect]);

  // ── 代码审计 AI 分析面板（流式模式，由各页面通过 window.openAIAnalysis 触发）──
  const openAIAnalysis = useCallback((params: { type: string; slink: string; stack: string; code: string; systemId?: string | number; projectId?: string | number }) => {
    setIsExternalMode(false);
    setStreamParams(params);
    setAuditDrawerVisible(true);
    setAiPanelVisible(true);
  }, []);

  // ── 缺陷审计专用：开始新审计（清空消息，进入 loading）──────────────────
  const openAIPanel = useCallback(() => {
    setIsExternalMode(true);
    setStreamParams(null);
    setPanelMessages([]);
    streamThinkingRef.current = '';
    streamAnswerRef.current = '';
    setCurrentStreamThinking('');
    setCurrentStreamAnswer('');
    setPanelLoading(true);
    setAuditDrawerVisible(true);
    setAiPanelVisible(true);
  }, []);

  /** 仅展开面板：不清空历史，不强制 loading（用于查看已有对话） */
  const reopenAIPanel = useCallback(() => {
    setIsExternalMode(true);
    setStreamParams(null);
    setAuditDrawerVisible(true);
    setAiPanelVisible(true);
  }, []);

  /** 仅隐藏面板 UI，保留消息与流式缓冲 */
  const hideAIPanel = useCallback(() => {
    setAiPanelVisible(false);
    setAuditDrawerVisible(false);
  }, []);

  const toggleAIPanel = useCallback(() => {
    if (aiPanelVisible) {
      hideAIPanel();
    } else {
      reopenAIPanel();
    }
  }, [aiPanelVisible, hideAIPanel, reopenAIPanel]);

  // ── 从外部推送消息到面板（由缺陷审计 SSE 回调调用）─────────────────────
  const addAIMessage = useCallback((msg: PanelMessage) => {
    setPanelMessages((prev) => [...prev, msg]);
  }, []);

  const setAIPanelMessages = useCallback((messages: PanelMessage[]) => {
    setPanelMessages(messages);
  }, []);

  /** 将真实发送的 prompt 挂到最近一条用户提问，供悬停查看 */
  const attachUserRawQuestion = useCallback((rawPrompt: string) => {
    const text = (rawPrompt || '').trim();
    if (!text) return;
    setPanelMessages((prev) => {
      let lastUser = -1;
      for (let i = prev.length - 1; i >= 0; i -= 1) {
        if (prev[i]?.role === 'user') {
          lastUser = i;
          break;
        }
      }
      if (lastUser < 0) {
        return [
          ...prev,
          { role: 'user', question: '（已发送至模型）', rawQuestion: text },
        ];
      }
      const existing = (prev[lastUser].rawQuestion || '').trim();
      const nextRaw =
        existing && existing !== text && !existing.includes(text)
          ? `${existing}\n\n----------\n\n${text}`
          : text;
      if (existing === nextRaw) return prev;
      const next = prev.slice();
      next[lastUser] = { ...next[lastUser], rawQuestion: nextRaw };
      return next;
    });
  }, []);

  // ── 控制外部模式的全局 loading 状态 ──────────────────────────────────────
  const setAIPanelLoading = useCallback((loading: boolean) => {
    setPanelLoading(loading);
  }, []);

  // ── 流式消息推送函数（用于实时 thinking/answer 显示）──────────────────────
  /** 将当前流式缓冲归档为历史消息（同步读 ref，避免与下一轮 start 竞态） */
  const completeStreamMessage = useCallback(() => {
    const prevThinking = streamThinkingRef.current;
    const prevAnswer = streamAnswerRef.current;
    streamThinkingRef.current = '';
    streamAnswerRef.current = '';
    setCurrentStreamThinking('');
    setCurrentStreamAnswer('');
    if (prevAnswer || prevThinking) {
      // 拆分思考 / 正式结论，避免把推理长文当成对话正文
      const split = splitAssistantDialogue(prevAnswer || '', prevThinking || '');
      setPanelMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          thinking: split.thinking || undefined,
          answer: split.answer || undefined,
        },
      ]);
    }
  }, []);

  /** 开始新的缺陷分析：先归档上一轮，再清空流式状态 */
  const startNewMessage = useCallback(() => {
    completeStreamMessage();
  }, [completeStreamMessage]);

  /** 追加 thinking 内容（逐 token 流式） */
  const appendStreamThinking = useCallback((text: string) => {
    streamThinkingRef.current += text;
    setCurrentStreamThinking(streamThinkingRef.current);
  }, []);

  /** 追加 answer 内容（逐 token 流式） */
  const appendStreamAnswer = useCallback((text: string) => {
    streamAnswerRef.current += text;
    setCurrentStreamAnswer(streamAnswerRef.current);
  }, []);

  useEffect(() => {
    (window as any).__aiPanelVisible = aiPanelVisible;
  }, [aiPanelVisible]);

  useEffect(() => {
    (window as any).openAIAnalysis = openAIAnalysis;
    (window as any).openAIPanel = openAIPanel;
    (window as any).reopenAIPanel = reopenAIPanel;
    (window as any).hideAIPanel = hideAIPanel;
    (window as any).closeAIPanel = closeAIPanel;
    (window as any).toggleAIPanel = toggleAIPanel;
    (window as any).addAIMessage = addAIMessage;
    (window as any).setAIPanelMessages = setAIPanelMessages;
    (window as any).setAIPanelLoading = setAIPanelLoading;
    (window as any).attachUserRawQuestion = attachUserRawQuestion;
    (window as any).startNewMessage = startNewMessage;
    (window as any).appendStreamThinking = appendStreamThinking;
    (window as any).appendStreamAnswer = appendStreamAnswer;
    (window as any).completeStreamMessage = completeStreamMessage;
  }, [
    openAIAnalysis,
    openAIPanel,
    reopenAIPanel,
    hideAIPanel,
    closeAIPanel,
    toggleAIPanel,
    addAIMessage,
    setAIPanelMessages,
    setAIPanelLoading,
    attachUserRawQuestion,
    startNewMessage,
    appendStreamThinking,
    appendStreamAnswer,
    completeStreamMessage,
  ]);

  const aiPanelContextValue = {
    visible: aiPanelVisible,
    loading: panelLoading,
    messages: panelMessages,
    currentStreamThinking,
    currentStreamAnswer,
    openPanel: openAIPanel,
    reopenPanel: reopenAIPanel,
    hidePanel: hideAIPanel,
    closePanel: closeAIPanel,
    togglePanel: toggleAIPanel,
    setLoading: setAIPanelLoading,
    setMessages: setAIPanelMessages,
    addMessage: addAIMessage,
    attachUserRawQuestion,
    startNewMessage,
    appendStreamThinking,
    appendStreamAnswer,
    completeStreamMessage,
    openAnalysis: openAIAnalysis,
  };

  // ── 移动端检测 ────────────────────────────────────────────────────────────
  useEffect(() => {
    const handleResize = () => setIsMobile(window.innerWidth < 768);
    handleResize();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  // ── 退出登录 ──────────────────────────────────────────────────────────────
  const handleLogout = () => {
    clearAuthContext();
    navigate('/login');
  };

  const handleProfileManage = () => {
    navigate('/profile');
  };

  // ── 侧边栏菜单（与 RBAC menus 表 menuKey 对齐，见 config/appMenuConfig.ts）──
  const allMenuItems = APP_MENU_CONFIG.map(toSidebarMenuItem);

  const menuItems = allMenuItems
    .filter((item: any) => hasMenu(item.menuKey))
    .map((item: any) => {
      if (!item.children) return item;
      const children = item.children.filter((child: any) => hasMenu(child.menuKey));
      return { ...item, children };
    })
    .filter((item: any) => !item.children || item.children.length > 0);

  const menuSelectedKey = resolveVulnOpsMenuSelectedKey(location.pathname);

  useEffect(() => {
    if (isVulnOpsRoute(location.pathname)) {
      const vulnOpsParent = APP_MENU_CONFIG.find((item) => item.menuKey === 'vuln_ops');
      if (vulnOpsParent) {
        setMenuOpenKeys((prev) => (prev.includes(vulnOpsParent.path) ? prev : [...prev, vulnOpsParent.path]));
      }
    }
  }, [location.pathname]);

  const handleMenuClick = (e: { key: string }) => {
    navigate(e.key);
    if (isMobile) setMobileDrawerVisible(false);
  };

  // ── JSX ───────────────────────────────────────────────────────────────────
  return (
    <VulnIntelSyncProvider>
      <AiPanelContext.Provider value={aiPanelContextValue}>
      <TechBackground />
      <AntLayout className="audit-app-shell" style={{ minHeight: '100vh', background: 'transparent' }}>

        {/* ── 移动端菜单触发按钮 ── */}
        {isMobile && (
          <Button
            type="text"
            icon={<MenuOutlined />}
            onClick={() => setMobileDrawerVisible(true)}
            style={{ position: 'fixed', top: 10, left: 10, zIndex: 1000, color: tokens.color.text.primary, fontSize: '20px' }}
          />
        )}

        {/* ── 移动端侧边栏抽屉 ── */}
        <Drawer
          title={
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Avatar src={systemIconUrl} />
              <Text strong style={{ color: tokens.color.text.primary }}>{systemTitle}</Text>
            </div>
          }
          placement="left"
          onClose={() => setMobileDrawerVisible(false)}
          open={mobileDrawerVisible}
          styles={{ body: { background: tokens.color.bg.elevated } }}
        >
          <Menu
            theme={menuTheme}
            mode="inline"
            selectedKeys={[menuSelectedKey]}
            openKeys={menuOpenKeys}
            onOpenChange={setMenuOpenKeys}
            items={menuItems}
            onClick={handleMenuClick}
            style={{ background: 'transparent', borderRight: 0 }}
          />
          <div style={{ position: 'absolute', bottom: 20, width: '100%', padding: '0 24px' }}>
            <Button
              type="text"
              icon={<LogoutOutlined />}
              onClick={handleLogout}
              style={{ width: '100%', justifyContent: 'flex-start', color: tokens.color.text.secondary }}
            >
              退出登录
            </Button>
          </div>
        </Drawer>

        {/* ── 桌面端侧边栏 ── */}
        {!isMobile && (
          <Sider
            collapsible
            collapsed={collapsed}
            onCollapse={setCollapsed}
            width={240}
            className="audit-sidebar"
            style={{
              display: 'flex',
              flexDirection: 'column',
              background: tokens.color.bg.elevated,
              borderRight: `1px solid ${tokens.color.border.subtle}`,
            }}
          >
            <div className="audit-sidebar__header">
              {collapsed ? (
                <div style={{ display: 'flex', justifyContent: 'center' }}>
                  <Avatar src={systemIconUrl} size={32} />
                </div>
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <Avatar src={systemIconUrl} size={32} />
                  <Text strong style={{ color: '#fff', fontSize: 15 }}>{systemTitle}</Text>
                </div>
              )}
            </div>
            <Menu
              theme={menuTheme}
              mode="inline"
              className="audit-sidebar__menu"
              selectedKeys={[menuSelectedKey]}
              openKeys={menuOpenKeys}
              onOpenChange={setMenuOpenKeys}
              items={menuItems}
              onClick={handleMenuClick}
            />
            <button type="button" className="audit-sidebar__logout" onClick={handleLogout}>
              <LogoutOutlined />
              {!collapsed && <span>退出登录</span>}
            </button>
          </Sider>
        )}

        <AntLayout style={{ background: 'transparent' }}>
          {/* ── 顶部导航 ── */}
          <Header className="audit-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <div className="audit-header__brand-icon">
                <SafetyCertificateFilled style={{ color: '#fff', fontSize: 20 }} />
              </div>
              {!isMobile && (
                <Text strong style={{ color: tokens.mode === 'dark' ? tokens.color.text.primary : '#1e3a8a', fontSize: 19, letterSpacing: 0.3 }}>
                  {systemTitle}
                </Text>
              )}
            </div>
            <Space size="middle" style={{ color: tokens.color.text.primary }}>
              <Tooltip title="文档中心">
                <Button
                  type="text"
                  onClick={() => navigate('/docs')}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 6,
                    padding: '4px 12px',
                    height: 36,
                    borderRadius: 8,
                    color: tokens.color.text.primary,
                    border: `1px solid ${tokens.color.primary}44`,
                    background: `linear-gradient(135deg, ${tokens.color.primary}14 0%, ${tokens.color.secondary}0f 100%)`,
                  }}
                >
                  <DocsIcon size={18} />
                  {!isMobile && (
                    <span style={{ fontSize: 13, fontWeight: 500, letterSpacing: 0.2 }}>Docs</span>
                  )}
                </Button>
              </Tooltip>
              <SkinSwitcher />
              <Badge count={3} offset={[9, 0]}>
                <Button type="text" icon={<BellOutlined />} style={{ color: tokens.color.text.primary, fontSize: '20px' }} />
              </Badge>
              <Dropdown
                trigger={['click']}
                menu={{
                  items: [
                    {
                      key: 'profile',
                      icon: <ProfileOutlined />,
                      label: '个人信息管理',
                    },
                    {
                      key: 'logout',
                      icon: <LogoutOutlined />,
                      label: '退出登录',
                      danger: true,
                    },
                  ],
                  onClick: ({ key }) => {
                    if (key === 'profile') {
                      handleProfileManage();
                    } else if (key === 'logout') {
                      handleLogout();
                    }
                  },
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px', cursor: 'pointer' }}>
                  <Avatar style={{ background: tokens.effect.gradientPrimary }}>
                    <UserOutlined />
                  </Avatar>
                  <Text style={{ color: tokens.color.text.primary }}>{getStoredUser().username || '用户'}</Text>
                </div>
              </Dropdown>
            </Space>
          </Header>

          {/* ── 主内容区 ── */}
          <Content className="audit-app-content" style={{ background: 'transparent' }}>
            <VulnIntelSyncBanner />
            {children}
          </Content>

          {/* ── AI 审计分析面板（由各页面通过 openAIAnalysis 触发，与 Dify 聊天独立）── */}
          <Drawer
            title={
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <SecurityScanOutlined />
                <Text strong>AI 审计分析</Text>
              </div>
            }
            placement="right"
            onClose={() => {
              setAuditDrawerVisible(false);
              setAiPanelVisible(false);
              disconnect();
            }}
            open={auditDrawerVisible}
            width={480}
            zIndex={1200}
            styles={{ body: { padding: 0 }, header: { padding: '12px 16px' } }}
            extra={
              <Button
                type="text"
                icon={<CloseOutlined />}
                onClick={closeAIPanel}
              />
            }
          >
            {aiPanelVisible && (
              <Suspense fallback={<PageLoader />}>
              {isExternalMode ? (
                /* 外部消息模式：缺陷审计 SSE 回调直接推消息，不触发 stream-chat */
                <AIThinkingPanel
                  visible={aiPanelVisible}
                  onClose={closeAIPanel}
                  externalMessages={panelMessages}
                  externalLoading={panelLoading}
                  currentStreamThinking={currentStreamThinking}
                  currentStreamAnswer={currentStreamAnswer}
                />
              ) : (
                /* 流式模式：其他页面通过 openAIAnalysis 触发 stream-chat */
                streamParams && (
                  <AIThinkingPanel
                    visible={aiPanelVisible}
                    onClose={() => {
                      closeAIPanel();
                    }}
                    onStartStream={(onEvent) => {
                      connect(
                        streamParams.type,
                        streamParams.slink,
                        streamParams.stack,
                        streamParams.code,
                        {
                          onMessage: onEvent,
                          onComplete: () => {},
                          onError: (err) => console.error(err),
                        },
                        { systemId: streamParams.systemId, projectId: streamParams.projectId }
                      );
                    }}
                  />
                )
              )}
              </Suspense>
            )}
          </Drawer>
        </AntLayout>
      </AntLayout>
      </AiPanelContext.Provider>
    </VulnIntelSyncProvider>
  );
};

export default Layout;
