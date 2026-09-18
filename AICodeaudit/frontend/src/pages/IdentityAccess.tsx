import React, { useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  HistoryOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons';
import UserManagement from './UserManagement';
import RolePermissions from './RolePermissions';
import { hasMenu } from '../utils/authz';
import { useThemeTokens } from '../hooks/useThemeTokens';

const IDENTITY_TAB_KEYS = ['users', 'roles', 'login-logs'] as const;
type IdentityTabKey = (typeof IDENTITY_TAB_KEYS)[number];

const IDENTITY_TABS: {
  key: IdentityTabKey;
  index: string;
  label: string;
  menuKey: string;
  hint: string;
  icon: React.ReactNode;
}[] = [
  { key: 'users', index: '01', label: '用户', menuKey: 'user_management', hint: '账号', icon: <UserOutlined /> },
  { key: 'roles', index: '02', label: '角色与授权', menuKey: 'rbac_management', hint: '权限', icon: <TeamOutlined /> },
  { key: 'login-logs', index: '03', label: '登录日志', menuKey: 'user_management', hint: '审计', icon: <HistoryOutlined /> },
];

/**
 * 用户与权限 — 身份治理工作台。
 * 整页是一块连体仪器面板：通道轨选通道，下方出内容。
 */
const IdentityAccess: React.FC = () => {
  const tokens = useThemeTokens();
  const [searchParams, setSearchParams] = useSearchParams();

  const visibleTabs = useMemo(
    () => IDENTITY_TABS.filter((tab) => hasMenu(tab.menuKey)),
    []
  );

  const tabFromUrl = searchParams.get('tab');
  const urlTab = IDENTITY_TAB_KEYS.includes(tabFromUrl as IdentityTabKey)
    ? (tabFromUrl as IdentityTabKey)
    : null;

  const activeTab = useMemo(() => {
    if (urlTab && visibleTabs.some((tab) => tab.key === urlTab)) return urlTab;
    return visibleTabs[0]?.key ?? 'users';
  }, [urlTab, visibleTabs]);

  if (visibleTabs.length === 0) return null;

  const selectTab = (nextTab: IdentityTabKey) => {
    setSearchParams(nextTab === visibleTabs[0]?.key ? {} : { tab: nextTab }, { replace: true });
  };

  return (
    <div className="identity-access" style={{ maxWidth: 1200 }}>
      <header style={{ marginBottom: 14 }}>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 10 }}>
          <span
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: 10,
              fontWeight: 600,
              letterSpacing: '0.16em',
              color: tokens.color.primary,
            }}
          >
            IDENTITY
          </span>
          <h1
            style={{
              margin: 0,
              fontSize: 17,
              fontWeight: 600,
              lineHeight: 1.2,
              color: tokens.color.text.primary,
            }}
          >
            用户与权限
          </h1>
        </div>
      </header>

      <div
        style={{
          border: `1px solid ${tokens.color.border.default}`,
          borderRadius: tokens.radius.lg,
          overflow: 'hidden',
          background: tokens.color.bg.surface,
          boxShadow: tokens.effect.shadowSm,
        }}
      >
        <div
          role="tablist"
          aria-label="身份治理通道"
          style={{
            display: 'grid',
            gridTemplateColumns: `repeat(${visibleTabs.length}, minmax(0, 1fr))`,
            background: tokens.color.bg.muted,
            borderBottom: `1px solid ${tokens.color.border.default}`,
          }}
        >
          {visibleTabs.map((tab, i) => {
            const active = tab.key === activeTab;
            return (
              <button
                key={tab.key}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => selectTab(tab.key)}
                className="identity-channel"
                style={{
                  position: 'relative',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 10,
                  padding: '12px 16px',
                  margin: 0,
                  border: 'none',
                  borderRight: i < visibleTabs.length - 1 ? `1px solid ${tokens.color.border.subtle}` : 'none',
                  cursor: 'pointer',
                  textAlign: 'left',
                  background: active ? tokens.color.bg.surface : 'transparent',
                  boxShadow: active ? `inset 0 2px 0 ${tokens.color.primary}` : 'none',
                  outline: 'none',
                }}
              >
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontVariantNumeric: 'tabular-nums',
                    fontSize: 11,
                    fontWeight: 600,
                    color: active ? tokens.color.primary : tokens.color.text.tertiary,
                    minWidth: 18,
                  }}
                >
                  {tab.index}
                </span>
                <span style={{ minWidth: 0 }}>
                  <span
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                      fontSize: 13,
                      fontWeight: active ? 600 : 500,
                      color: active ? tokens.color.text.primary : tokens.color.text.secondary,
                      lineHeight: 1.25,
                    }}
                  >
                    <span style={{ opacity: active ? 0.85 : 0.45, fontSize: 12 }} aria-hidden>
                      {tab.icon}
                    </span>
                    {tab.label}
                  </span>
                  <span
                    style={{
                      display: 'block',
                      marginTop: 2,
                      fontSize: 11,
                      color: tokens.color.text.tertiary,
                    }}
                  >
                    {tab.hint}
                  </span>
                </span>
              </button>
            );
          })}
        </div>

        <div role="tabpanel" style={{ padding: activeTab === 'roles' ? 0 : 18, minHeight: 440 }}>
          {activeTab === 'users' && <UserManagement embedded view="users" />}
          {activeTab === 'login-logs' && <UserManagement embedded view="login-logs" />}
          {activeTab === 'roles' && <RolePermissions embedded />}
        </div>
      </div>
    </div>
  );
};

export default IdentityAccess;
