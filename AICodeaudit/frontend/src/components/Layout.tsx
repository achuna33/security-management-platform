import React, { lazy, Suspense, useState, useEffect, useRef, useCallback, useMemo } from 'react';
import {
  Layout as AntLayout,
  Menu,
  Button,
  Avatar,
  Typography,
  Space,
  Drawer,
  Dropdown,
  Tooltip,
  message,
} from 'antd';
import type { MenuProps } from 'antd';
import {
  DashboardOutlined,
  SecurityScanOutlined,
  CodeOutlined,
  SettingOutlined,
  LogoutOutlined,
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
  FileProtectOutlined,
  EnvironmentOutlined,
  RightOutlined,
  DownOutlined,
} from '@ant-design/icons';
import { useNavigate, useLocation } from 'react-router-dom';
import type { PanelMessage } from './AIThinkingPanel.types';
import PageLoader from './PageLoader';
import { splitAssistantDialogue, summarizeDefectAuditPrompt } from '../utils/defectPanelHistory';

const AIThinkingPanel = lazy(() => import('./AIThinkingPanel'));
import { useAgentStream } from '../hooks/useAgentStream';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { canViewAgentRecords, clearAuthContext, getStoredUser, hasMenu } from '../utils/authz';
import {
  APP_MENU_CONFIG,
  APP_MENU_SECTIONS,
  type AppMenuConfigItem,
  type AppMenuIconKey,
} from '../config/appMenuConfig';
import DocsIcon from './DocsIcon';
import SkinSwitcher from './SkinSwitcher';
import { AiPanelContext, type AiPanelStreamParams } from '../contexts/AiPanelContext';
import { useUiBranding } from '../contexts/UiBrandingContext';
import { VulnIntelSyncProvider } from '../contexts/VulnIntelSyncContext';
import VulnIntelSyncBanner from './VulnIntelSyncBanner';
import { useVulnOpsIntegration } from '../contexts/VulnOpsIntegrationContext';
import {
  isVulnOpsHostPath,
  isVulnOpsMenuKey,
  VULN_OPS_INTEGRATION_REQUIRED_TIP,
} from '../config/vulnOps';

const { Header, Sider, Content } = AntLayout;
const { Text } = Typography;

const SIDEBAR_NOTE_STORAGE_KEY = 'ui.sidebarNoteExpanded';

const readSidebarNoteExpanded = (): boolean => {
  try {
    return localStorage.getItem(SIDEBAR_NOTE_STORAGE_KEY) !== 'false';
  } catch {
    return true;
  }
};

/**
 * 不在侧栏里的页面（仅作路由权限，见 appMenuConfig 头注）：面包屑显示页面自己的标题。
 * 标题取各页面现行名称；这里只影响显示，不改 menuKey 与路由。
 * 从上到下匹配：更具体的路径写在前面。
 */
const ROUTE_ONLY_PAGE_TITLES: Array<{ match: RegExp; title: string }> = [
  { match: /^\/system\/[^/]+\/projects\/new\/config(\/|$)/, title: '新建扫描' },
  { match: /^\/system\/[^/]+\/projects\/[^/]+\/config(\/|$)/, title: '扫描配置' },
  { match: /^\/system\/[^/]+\/projects(\/|$)/, title: '项目列表' },
  { match: /^\/defect-audit(\/|$)/, title: '漏洞审计' },
  { match: /^\/audit-tasks(\/|$)/, title: '扫描任务' },
  { match: /^\/projects\/[^/]+\/vulnerabilities(\/|$)/, title: '扫描结果' },
  { match: /^\/projects\/[^/]+(\/|$)/, title: '项目' },
  { match: /^\/file-upload(\/|$)/, title: '代码上传扫描' },
  { match: /^\/blackboard-chain(\/|$)/, title: '调用链视角' },
  { match: /^\/blackboard(\/|$)/, title: '项目调用图' },
];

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
  EnvironmentOutlined: <EnvironmentOutlined />,
};

type SidebarMenuItem = {
  key: string;
  label: string;
  icon: React.ReactNode;
  children?: SidebarMenuItem[];
};

type FlatMenuConfigItem = {
  menuKey: string;
  path: string;
  parentKey?: string;
};

type AiPanelWindow = Window & {
  __aiPanelVisible?: boolean;
  openAIAnalysis?: (params: AiPanelStreamParams) => void;
  openAIPanel?: () => void;
  reopenAIPanel?: () => void;
  hideAIPanel?: () => void;
  closeAIPanel?: () => void;
  toggleAIPanel?: () => void;
  addAIMessage?: (message: PanelMessage) => void;
  setAIPanelMessages?: (messages: PanelMessage[]) => void;
  setAIPanelLoading?: (loading: boolean) => void;
  attachUserRawQuestion?: (rawPrompt: string) => void;
  startNewMessage?: () => void;
  appendStreamThinking?: (text: string) => void;
  appendStreamAnswer?: (text: string) => void;
  completeStreamMessage?: () => void;
};

const toSidebarMenuItem = (item: AppMenuConfigItem): SidebarMenuItem => ({
  key: item.menuKey,
  label: item.label,
  icon: MENU_ICON_MAP[item.icon],
  children: item.children?.map(toSidebarMenuItem),
});

const filterSidebarMenuItem = (item: SidebarMenuItem): SidebarMenuItem | null => {
  if (item.key === 'agent_records' && !canViewAgentRecords()) return null;
  const children = item.children
    ?.map(filterSidebarMenuItem)
    .filter((child): child is SidebarMenuItem => Boolean(child));

  if (children?.length) {
    return { ...item, children };
  }

  return hasMenu(item.key) ? item : null;
};

const flattenMenuConfig = (
  items: AppMenuConfigItem[],
  parentKey?: string
): FlatMenuConfigItem[] =>
  items.flatMap((item) => {
    const current = { menuKey: item.menuKey, path: item.path, parentKey };
    const children = item.children ? flattenMenuConfig(item.children, item.menuKey) : [];
    return [...children, current];
  });

interface LayoutProps {
  children: React.ReactNode;
}

const Layout: React.FC<LayoutProps> = ({ children }) => {
  const [collapsed, setCollapsed] = useState(false);
  const [sidebarNoteExpanded, setSidebarNoteExpanded] = useState(readSidebarNoteExpanded);
  const [mobileDrawerVisible, setMobileDrawerVisible] = useState(false);
  // AI 审计分析面板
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
  const [authRevision, setAuthRevision] = useState(0);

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
  const { configured: vulnOpsConfigured, loading: vulnOpsIntegrationLoading } = useVulnOpsIntegration();
  const { connect, disconnect } = useAgentStream();
  const menuTheme = tokens.mode === 'dark' ? 'dark' : 'light';

  const dismissSidebarNote = useCallback(() => {
    setSidebarNoteExpanded(false);
    try {
      localStorage.setItem(SIDEBAR_NOTE_STORAGE_KEY, 'false');
    } catch {
      // ignore storage failures
    }
  }, []);

  const expandSidebarNote = useCallback(() => {
    setSidebarNoteExpanded(true);
    try {
      localStorage.setItem(SIDEBAR_NOTE_STORAGE_KEY, 'true');
    } catch {
      // ignore storage failures
    }
  }, []);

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
  const openAIAnalysis = useCallback((params: AiPanelStreamParams) => {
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

  /**
   * 将真实发送的 prompt 归档到对话区。
   * 首轮 prompt 复用启动审计时创建的用户消息；后续 prompt 必须创建独立消息，
   * 这样「首轮调用链 -> 按需补码 -> 补码后的结论」能按问答轮次展示。
   */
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
          {
            role: 'user',
            question: summarizeDefectAuditPrompt(text),
            rawQuestion: text,
          },
        ];
      }

      const existing = (prev[lastUser].rawQuestion || '').trim();
      // SSE 断线重连或后端重复推送同一事件时，避免重复渲染同一轮。
      if (lastUser === prev.length - 1 && existing === text) return prev;

      // 启动审计时的占位用户消息没有 rawQuestion，首个 prompt 仍挂到它上面。
      if (!existing) {
        const next = prev.slice();
        next[lastUser] = {
          ...next[lastUser],
          rawQuestion: text,
          question:
            next[lastUser].question?.trim() || summarizeDefectAuditPrompt(text),
        };
        return next;
      }

      // 已有一轮用户消息时，当前 prompt 属于下一轮，不能合并到上一条气泡。
      return [
        ...prev,
        {
          role: 'user',
          question: summarizeDefectAuditPrompt(text),
          rawQuestion: text,
        },
      ];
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
    const aiPanelWindow = window as AiPanelWindow;
    aiPanelWindow.__aiPanelVisible = aiPanelVisible;
  }, [aiPanelVisible]);

  useEffect(() => {
    const aiPanelWindow = window as AiPanelWindow;
    aiPanelWindow.openAIAnalysis = openAIAnalysis;
    aiPanelWindow.openAIPanel = openAIPanel;
    aiPanelWindow.reopenAIPanel = reopenAIPanel;
    aiPanelWindow.hideAIPanel = hideAIPanel;
    aiPanelWindow.closeAIPanel = closeAIPanel;
    aiPanelWindow.toggleAIPanel = toggleAIPanel;
    aiPanelWindow.addAIMessage = addAIMessage;
    aiPanelWindow.setAIPanelMessages = setAIPanelMessages;
    aiPanelWindow.setAIPanelLoading = setAIPanelLoading;
    aiPanelWindow.attachUserRawQuestion = attachUserRawQuestion;
    aiPanelWindow.startNewMessage = startNewMessage;
    aiPanelWindow.appendStreamThinking = appendStreamThinking;
    aiPanelWindow.appendStreamAnswer = appendStreamAnswer;
    aiPanelWindow.completeStreamMessage = completeStreamMessage;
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
    // 通知依赖登录态的地方重新取数（如漏洞运营集成状态），不沿用上一位用户的结论
    window.dispatchEvent(new Event('authz-updated'));
    navigate('/login');
  };

  const handleProfileManage = () => {
    navigate('/profile');
  };

  const isVulnOpsMenuDisabled = useCallback(
    (menuKey: string) =>
      isVulnOpsMenuKey(menuKey)
      && (vulnOpsIntegrationLoading || !vulnOpsConfigured),
    [vulnOpsConfigured, vulnOpsIntegrationLoading]
  );

  const renderMenuLabel = useCallback(
    (label: string, disabled: boolean) =>
      disabled ? (
        <Tooltip title={VULN_OPS_INTEGRATION_REQUIRED_TIP}>
          <span>{label}</span>
        </Tooltip>
      ) : (
        label
      ),
    []
  );

  // ── 侧边栏菜单（与 RBAC menus 表 menuKey 对齐，见 config/appMenuConfig.ts）──
  const { groupedMenuItems, collapsedMenuItems } = useMemo(() => {
    const visibleSectionItems = APP_MENU_SECTIONS.map((section) => ({
      title: section.title,
      items: section.items
        .map(toSidebarMenuItem)
        .map(filterSidebarMenuItem)
        .filter((item): item is SidebarMenuItem => Boolean(item)),
    })).filter((section) => section.items.length > 0);

    const toMenuItem = (item: SidebarMenuItem): NonNullable<MenuProps['items']>[number] => {
      const disabled = isVulnOpsMenuDisabled(item.key);
      if (item.children?.length) {
        return {
          key: item.key,
          icon: item.icon,
          label: renderMenuLabel(item.label, disabled),
          disabled,
          children: item.children.map(toMenuItem),
        };
      }

      return {
        key: item.key,
        icon: item.icon,
        label: renderMenuLabel(item.label, disabled),
        disabled,
      };
    };

    return {
      groupedMenuItems: visibleSectionItems.flatMap((section) => [
        {
          type: 'group' as const,
          key: section.title,
          label: section.title,
        },
        ...section.items.map(toMenuItem),
      ]),
      collapsedMenuItems: visibleSectionItems.flatMap((section) => section.items.map(toMenuItem)),
    };
  }, [authRevision, isVulnOpsMenuDisabled, renderMenuLabel]);

  const flatMenuConfig = flattenMenuConfig(APP_MENU_CONFIG);
  const menuPathByKey = flatMenuConfig.reduce<Record<string, string>>((acc, item) => {
    acc[item.menuKey] = item.path;
    return acc;
  }, {});
  const matchedMenu = flatMenuConfig.find((item) => {
    if (item.path === '/') {
      return location.pathname === '/';
    }
    return location.pathname === item.path || location.pathname.startsWith(`${item.path}/`);
  });
  const routeOnlyPageTitle = ROUTE_ONLY_PAGE_TITLES.find((item) => item.match.test(location.pathname))?.title;
  // 没有匹配到侧栏菜单时不高亮任何菜单项（空 key）。此前回退成 'dashboard'：
  // 人在漏洞审计页，侧栏亮的却是仪表盘
  const menuSelectedKey = matchedMenu?.menuKey ?? '';
  const breadcrumbTitle =
    APP_MENU_CONFIG.find((item) => item.menuKey === menuSelectedKey)?.label
    ?? routeOnlyPageTitle
    ?? '工作台';
  const displayedMenuOpenKeys =
    matchedMenu?.parentKey && !menuOpenKeys.includes(matchedMenu.parentKey)
      ? [...menuOpenKeys, matchedMenu.parentKey]
      : menuOpenKeys;

  const handleMenuClick = (e: { key: string }) => {
    if (isVulnOpsMenuDisabled(e.key)) {
      message.warning(VULN_OPS_INTEGRATION_REQUIRED_TIP);
      return;
    }
    const path = menuPathByKey[e.key] || e.key;
    if (isVulnOpsHostPath(path) && (vulnOpsIntegrationLoading || !vulnOpsConfigured)) {
      message.warning(VULN_OPS_INTEGRATION_REQUIRED_TIP);
      return;
    }
    navigate(path);
    if (isMobile) setMobileDrawerVisible(false);
  };

  // ── JSX ───────────────────────────────────────────────────────────────────
  return (
    <VulnIntelSyncProvider>
      <AiPanelContext.Provider value={aiPanelContextValue}>
      <AntLayout className="audit-app-shell" style={{ minHeight: '100vh', background: 'transparent' }}>

        {/* ── 移动端菜单触发按钮 ── */}
        {isMobile && (
          <Button
            type="text"
            aria-label="打开导航菜单"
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
            openKeys={displayedMenuOpenKeys}
            onOpenChange={setMenuOpenKeys}
            items={groupedMenuItems}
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
            width={232}
            className="audit-sidebar"
            style={{
              background: tokens.color.bg.elevated,
              borderRight: `1px solid ${tokens.color.border.subtle}`,
            }}
          >
            <div className="audit-sidebar__header" style={collapsed ? { justifyContent: 'center', padding: 0 } : undefined}>
              <div className="workbench-brand">
                <Avatar src={systemIconUrl} shape="square" size={38} />
                {!collapsed && (
                  <div>
                    <span className="workbench-brand__name">{systemTitle}</span>
                    <span className="workbench-brand__caption">SECURITY WORKSPACE</span>
                  </div>
                )}
              </div>
            </div>
            <div className="audit-sidebar__menu-scroll">
              <Menu
                theme={menuTheme}
                mode="inline"
                className="audit-sidebar__menu"
                selectedKeys={[menuSelectedKey]}
                openKeys={displayedMenuOpenKeys}
                onOpenChange={setMenuOpenKeys}
                items={collapsed ? collapsedMenuItems : groupedMenuItems}
                onClick={handleMenuClick}
                inlineCollapsed={collapsed}
              />
            </div>
            <div className="audit-sidebar__footer">
              {!collapsed && (
                sidebarNoteExpanded ? (
                  <div className="workbench-sidebar-note">
                    <button
                      type="button"
                      className="workbench-sidebar-note__close"
                      aria-label="关闭提示"
                      onClick={dismissSidebarNote}
                    >
                      <CloseOutlined />
                    </button>
                    <strong><FileProtectOutlined /> 让审计过程可追溯</strong>
                    <p>集中查看代码、漏洞和扫描执行进度。</p>
                  </div>
                ) : (
                  <Tooltip title="展开审计提示">
                    <button
                      type="button"
                      className="workbench-sidebar-note-collapsed"
                      aria-label="展开审计提示"
                      onClick={expandSidebarNote}
                    >
                      <FileProtectOutlined />
                      <span>让审计过程可追溯</span>
                      <DownOutlined style={{ fontSize: 9, flexShrink: 0 }} />
                    </button>
                  </Tooltip>
                )
              )}
              <button aria-label="退出登录" type="button" className="audit-sidebar__logout" onClick={handleLogout}>
                <LogoutOutlined />
                {!collapsed && <span>退出登录</span>}
              </button>
            </div>
          </Sider>
        )}

        <AntLayout style={{ background: 'transparent' }}>
          {/* ── 顶部导航 ── */}
          <Header className="audit-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
              {isMobile ? (
                <Text strong style={{ fontSize: 13 }}>{systemTitle}</Text>
              ) : (
                <div className="workbench-breadcrumb">
                  <span>安全审计</span>
                  <RightOutlined style={{ fontSize: 9 }} />
                  <strong>{breadcrumbTitle}</strong>
                </div>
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
                    height: 32,
                    borderRadius: 6,
                    color: tokens.color.text.secondary,
                    border: `1px solid ${tokens.color.border.default}`,
                  }}
                >
                  <DocsIcon size={16} />
                  {!isMobile && (
                    <span style={{ fontSize: 12.5, fontWeight: 500 }}>文档</span>
                  )}
                </Button>
              </Tooltip>
              <SkinSwitcher />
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
                <button type="button" className="workbench-account" aria-label="账户菜单">
                  <Avatar size={30} style={{ background: tokens.color.interactive.selectedBg, color: tokens.color.primary }}>
                    <UserOutlined />
                  </Avatar>
                  <span className="workbench-account__name">{getStoredUser().username || '用户'}</span>
                  <DownOutlined style={{ fontSize: 9 }} />
                </button>
              </Dropdown>
            </Space>
          </Header>

          {/* ── 主内容区 ── */}
          <Content className="audit-app-content" style={{ background: 'transparent' }}>
            <VulnIntelSyncBanner />
            {children}
          </Content>

          {/* ── AI 审计分析面板（由各页面通过 openAIAnalysis 触发）── */}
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
            size={480}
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
