import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Menu, Spin, Typography } from 'antd';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  extractVulnOpsSubPath,
  toVulnOpsEmbedSrc,
  toVulnOpsHostNavPath,
  toVulnOpsMenuKey,
  VULN_OPS_NAV_ITEMS,
  VULN_OPS_ROUTE_PREFIX,
} from '../config/vulnOps';
import { resolveVulnOpsMenuSelectedKey } from '../utils/vulnOpsNavigation';
import { hasMenu } from '../utils/authz';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Text } = Typography;

/** postMessage protocol for AICodeaudit ↔ vuln-ops SSO */
export const HOST_AUTH_MESSAGE_TYPE = 'aicodeaudit-auth';
export const HOST_AUTH_REQUEST_TYPE = 'aicodeaudit-auth-request';

const sendHostAuthToken = (iframe: HTMLIFrameElement | null) => {
  if (!iframe?.contentWindow) {
    return;
  }
  const token = localStorage.getItem('token');
  if (!token) {
    return;
  }
  iframe.contentWindow.postMessage(
    { type: HOST_AUTH_MESSAGE_TYPE, token },
    window.location.origin
  );
};

const VulnOpsEmbed: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const tokens = useThemeTokens();
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);

  const subPath = useMemo(
    () => extractVulnOpsSubPath(location.pathname),
    [location.pathname]
  );

  const iframeSrc = useMemo(() => {
    const params = new URLSearchParams(location.search);
    params.set('embedded', '1');
    return toVulnOpsEmbedSrc(subPath, params);
  }, [location.search, subPath]);

  const navItems = useMemo(
    () =>
      VULN_OPS_NAV_ITEMS.filter(
        (item) => hasMenu(toVulnOpsMenuKey(item.key)) || hasMenu('vuln_ops')
      ),
    []
  );

  const selectedNavKey = resolveVulnOpsMenuSelectedKey(location.pathname);

  const isCurrentIframePath = useCallback(
    (path: string) => {
      const rawPath = path.startsWith('/') ? path : `/${path}`;
      const [pathPart] = rawPath.split('?');
      const expectedPath = `/${subPath.replace(/^\/+/, '') || 'dashboard'}`;
      return pathPart === expectedPath;
    },
    [subPath]
  );

  const handleMessage = useCallback(
    (event: MessageEvent) => {
      if (event.origin !== window.location.origin) {
        return;
      }
      const data = event.data;
      if (data?.type === HOST_AUTH_REQUEST_TYPE) {
        sendHostAuthToken(iframeRef.current);
        return;
      }
      if (data?.type === 'vuln-ops-ready') {
        if (typeof data.path !== 'string' || isCurrentIframePath(data.path)) {
          setLoading(false);
          setLoadError(false);
        }
        return;
      }
      if (!data || data.type !== 'vuln-ops-navigate' || typeof data.path !== 'string') {
        return;
      }
      const rawPath = data.path.startsWith('/') ? data.path : `/${data.path}`;
      const [pathPart, queryPart = ''] = rawPath.split('?');
      const normalized = pathPart.replace(/^\/+/, '') || 'dashboard';
      const params = new URLSearchParams(queryPart);
      params.set('embedded', '1');
      const next = `${VULN_OPS_ROUTE_PREFIX}/${normalized}?${params.toString()}`;
      if (next !== `${location.pathname}${location.search}`) {
        navigate(next, { replace: true });
      }
    },
    [isCurrentIframePath, location.pathname, location.search, navigate]
  );

  useEffect(() => {
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [handleMessage]);

  useEffect(() => {
    setLoading(true);
    setLoadError(false);
    const fallbackTimer = window.setTimeout(() => {
      setLoading(false);
    }, 8000);
    return () => window.clearTimeout(fallbackTimer);
  }, [iframeSrc]);

  const handleNavClick = ({ key }: { key: string }) => {
    const params = new URLSearchParams(location.search);
    params.set('embedded', '1');
    navigate(`${key}?${params.toString()}`);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 'calc(100vh - 140px)' }}>
      <div style={{ marginBottom: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <div>
            <Text strong style={{ fontSize: 16 }}>漏洞运营</Text>
            <Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>
              组织级台账 · SLA · 审批 · 复测闭环
            </Text>
          </div>
        </div>
        <Menu
          mode="horizontal"
          selectedKeys={[selectedNavKey]}
          onClick={handleNavClick}
          items={navItems.map((item) => ({
            key: toVulnOpsHostNavPath(item),
            label: item.label,
          }))}
          style={{ marginTop: 8, borderBottom: 'none', background: 'transparent' }}
        />
      </div>

      {loadError && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message="漏洞运营子系统未就绪"
          description="请确认 code-audit-report-system 前端 (3000) 与后端 (8881) 已启动，且主系统 Vite 代理已配置 /vuln-ops-app 与 /vuln-ops-api。"
        />
      )}

      <div style={{ position: 'relative', flex: 1, minHeight: 640, borderRadius: tokens.radius.lg, overflow: 'hidden', border: `1px solid ${tokens.color.border.default}` }}>
        {loading && (
          <div style={{
            position: 'absolute',
            inset: 0,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            background: tokens.color.bg.page,
            zIndex: 1,
          }}>
            <Spin tip="加载漏洞运营子系统..." />
          </div>
        )}
        <iframe
          ref={iframeRef}
          title="漏洞运营子系统"
          src={iframeSrc}
          style={{ width: '100%', height: '100%', minHeight: 640, border: 0, background: tokens.color.bg.page }}
          onLoad={() => {
            setLoading(false);
            setLoadError(false);
            sendHostAuthToken(iframeRef.current);
          }}
          onError={() => {
            setLoading(false);
            setLoadError(true);
          }}
        />
      </div>
    </div>
  );
};

export default VulnOpsEmbed;
