import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Spin, Typography } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';

interface ConnectionServiceStatus {
  key?: string;
  label?: string;
  endpoint?: string;
  baseUrl?: string;
  status?: 'ok' | 'error';
  message?: string;
  latencyMs?: number;
}

interface ConnectionStatusResponse {
  checkedAt?: string;
  services?: ConnectionServiceStatus[];
}

type Props = { embedded?: boolean };

const ConnectionStatusMonitor: React.FC<Props> = ({ embedded = false }) => {
  const tokens = useThemeTokens();
  const [data, setData] = useState<ConnectionStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorText, setErrorText] = useState('');

  const loadData = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }

    try {
      const response = await get<ConnectionStatusResponse>('/api/system-monitor/connection-status');
      setData(response);
      setErrorText('');
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '加载连接状态失败');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadData(false);
    const timer = window.setInterval(() => loadData(true), 10000);
    return () => window.clearInterval(timer);
  }, [loadData]);

  const { Title, Text } = Typography;
  const services = data?.services || [];
  const errorCount = services.filter((item) => item.status !== 'ok').length;
  const okCount = services.length - errorCount;

  return (
    <div>
      <div className="ops-toolbar" style={{ marginBottom: 14 }}>
        <div>
          {!embedded && <Title level={3} style={{ margin: 0 }}>连接状态</Title>}
          {embedded && (
            <div className="ops-kpi-strip ops-kpi-strip--compact">
              <div className="ops-kpi">
                <div className="ops-kpi__label">正常</div>
                <div className="ops-kpi__value data-mono" style={{ color: tokens.color.status.success }}>
                  {okCount}
                </div>
              </div>
              <div className="ops-kpi">
                <div className="ops-kpi__label">异常</div>
                <div
                  className="ops-kpi__value data-mono"
                  style={{ color: errorCount > 0 ? tokens.color.status.error : tokens.color.text.primary }}
                >
                  {errorCount}
                </div>
              </div>
              {data?.checkedAt && (
                <div className="ops-kpi ops-kpi--wide">
                  <div className="ops-kpi__label">最近检测</div>
                  <div className="ops-kpi__meta data-mono">
                    {new Date(data.checkedAt).toLocaleString()}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
        <Button
          icon={<ReloadOutlined />}
          loading={refreshing}
          onClick={() => loadData(true)}
        >
          立即探测
        </Button>
      </div>

      {errorText && (
        <HoverExpandAlert
          type="warning"
          style={{ marginBottom: 14 }}
          message="连接状态获取异常"
          description={errorText}
        />
      )}

      {!errorText && errorCount > 0 && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 14 }}
          message={`${errorCount} 个服务连不上`}
          description="检查对应服务是否已启动，以及环境变量或数据库配置。"
        />
      )}

      {loading ? (
        <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <Spin size="large" />
        </div>
      ) : (
        <div className="ops-link-grid">
          {services.map((svc) => {
            const ok = svc.status === 'ok';
            const tone = ok ? tokens.color.status.success : tokens.color.status.error;
            return (
              <article
                key={svc.key || svc.label}
                className="ops-link-card"
                style={{
                  borderColor: ok ? tokens.color.border.default : `${tone}66`,
                  background: ok ? tokens.color.bg.surface : `${tone}08`,
                }}
              >
                <div className="ops-link-card__top">
                  <span className="risk-pill" style={{ borderColor: `${tone}55`, color: tone }}>
                    <span className="risk-pill__dot" style={{ background: tone }} />
                    {ok ? '正常' : '异常'}
                  </span>
                  <span className="ops-link-card__latency data-mono">
                    {typeof svc.latencyMs === 'number' ? `${svc.latencyMs} ms` : '—'}
                  </span>
                </div>
                <h4 className="ops-link-card__title">{svc.label || svc.key || '未命名服务'}</h4>
                <p className="ops-link-card__endpoint data-mono">{svc.endpoint || '—'}</p>
                {svc.baseUrl && svc.baseUrl !== svc.endpoint && (
                  <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 4 }}>
                    探测 {svc.baseUrl}
                  </Text>
                )}
                {svc.message && (
                  <p
                    className="ops-link-card__msg"
                    style={{ color: ok ? tokens.color.text.tertiary : tokens.color.status.error }}
                  >
                    {svc.message}
                  </p>
                )}
              </article>
            );
          })}
          {services.length === 0 && (
            <div
              className="scope-grid"
              style={{
                gridColumn: '1 / -1',
                padding: '48px 16px',
                textAlign: 'center',
                border: `1px dashed ${tokens.color.border.default}`,
                borderRadius: tokens.radius.lg,
              }}
            >
              <Text type="secondary">暂无依赖服务探测结果</Text>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default ConnectionStatusMonitor;
