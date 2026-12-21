import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button, Menu, Spin, Typography } from 'antd';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  extractVulnOpsSubPath,
  toVulnOpsEmbedSrc,
  toVulnOpsHostNavPath,
  toVulnOpsMenuKey,
  VULN_OPS_NAV_ITEMS,
  VULN_OPS_INTEGRATION_REQUIRED_TIP,
  VULN_OPS_ROUTE_PREFIX,
  VULN_OPS_APP_PREFIX,
} from '../config/vulnOps';
import { resolveVulnOpsMenuSelectedKey } from '../utils/vulnOpsNavigation';
import { hasMenu } from '../utils/authz';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useVulnOpsIntegration } from '../contexts/VulnOpsIntegrationContext';
import HoverExpandAlert from '../components/HoverExpandAlert';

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

/** 代理失败时会回落到主系统 SPA，iframe 内出现「随影·代码审计系统」嵌套 */
const isEmbeddedVulnOpsDocument = (iframe: HTMLIFrameElement | null): boolean => {
  try {
    const title = iframe?.contentDocument?.title?.trim() || '';
    if (!title) {
      return true;
    }
    if (title.includes('漏洞管理平台')) {
      return true;
    }
    return !title.includes('代码审计');
  } catch {
    return true;
  }
};

const VulnOpsEmbed: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const tokens = useThemeTokens();
  const { configured, loading: integrationLoading } = useVulnOpsIntegration();
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [retryKey, setRetryKey] = useState(0);

  if (!integrationLoading && !configured) {
    return (
      <HoverExpandAlert
        type="warning"
        message="漏洞运营集成尚未配置"
        description={(
          <div>
            <Typography.Paragraph style={{ marginBottom: 12 }}>
              {VULN_OPS_INTEGRATION_REQUIRED_TIP}。配置完成后，此处将嵌入漏洞管理平台页面。
            </Typography.Paragraph>
            <Button type="primary">
              <Link to="/settings?tab=vuln-ops">前往集成配置</Link>
            </Button>
          </div>
        )}
      />
    );
  }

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

  // 子系统整页跳转逃逸检测（I1 兜底）：onLoad 时标题校验是一次性的，子系统
  // 未登录重定向发生在 load 之后——轮询 iframe 实际地址，一旦脱离 /vuln-ops-app
  // 前缀（落到主系统 SPA 形成"应用嵌应用"）立即提示，而不是渲染嵌套主界面。
  useEffect(() => {
    const timer = window.setInterval(() => {
      const iframe = iframeRef.current;
      if (!iframe?.contentWindow) {
        return;
      }
      try {
        const innerPath = iframe.contentWindow.location.pathname;
        if (innerPath && !innerPath.startsWith(VULN_OPS_APP_PREFIX)) {
          setLoadError(true);
          setLoading(false);
        }
      } catch {
        // 跨域不可读时忽略（同源代理场景本分支不会触发）
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, []);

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
        <HoverExpandAlert
          type="warning"
          style={{ marginBottom: 12 }}
          message="漏洞运营平台暂时无法访问"
          description={(
            // 开发端口与代理说明只留给管理员（悬停可见），正文用用户语言
            <span title="管理员排查：需漏洞管理平台前端 (3000) 与后端 (8881) 已启动，且主系统 dev 代理已配置 /vuln-ops-app → 3000。若 iframe 内出现嵌套的「随影·代码审计系统」，说明代理未生效或集成地址配置错误。">
              漏洞运营平台暂时无法访问，请联系管理员检查集成配置。
            </span>
          )}
          action={(
            <Button size="small" onClick={() => {
              setLoadError(false);
              setLoading(true);
              setRetryKey((k) => k + 1);
            }}>
              重试
            </Button>
          )}
        />
      )}

      <div style={{ position: 'relative', flex: 1, minHeight: 640, borderRadius: tokens.radius.lg, overflow: 'hidden', border: `1px solid ${tokens.color.border.default}` }}>
        {/* 逃逸/失败时不再渲染 iframe——避免嵌套的主系统 SPA 在页面里继续运行 */}
        {!loadError && (
          <>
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
              key={retryKey}
              ref={iframeRef}
              title="漏洞运营子系统"
              src={iframeSrc}
              style={{ width: '100%', height: '100%', minHeight: 640, border: 0, background: tokens.color.bg.page }}
              onLoad={() => {
                const iframe = iframeRef.current;
                const validDocument = isEmbeddedVulnOpsDocument(iframe);
                setLoading(false);
                setLoadError(!validDocument);
                if (validDocument) {
                  sendHostAuthToken(iframe);
                }
              }}
              onError={() => {
                setLoading(false);
                setLoadError(true);
              }}
            />
          </>
        )}
      </div>
    </div>
  );
};

export default VulnOpsEmbed;
