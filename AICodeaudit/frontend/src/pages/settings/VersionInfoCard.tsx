import React, { useEffect, useState } from 'react';
import { Card, Descriptions, Skeleton, Typography } from 'antd';
import { get } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text } = Typography;

/** 后端 /api/system/version 的响应；字段在取不到时为 null */
interface SystemVersion {
  artifact?: string | null;
  version?: string | null;
  buildTime?: string | null;
}

type LoadState =
  | { status: 'loading' }
  | { status: 'ready'; data: SystemVersion }
  | { status: 'unavailable' };

const formatBuildTime = (iso: string | null | undefined) => {
  if (!iso) return '-';
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? iso : parsed.toLocaleString('zh-CN', { hour12: false });
};

/**
 * 版本信息：前端版本来自打包时的常量，后端版本来自 /api/system/version。
 * 后端若是旧版本（没有该接口）或请求失败，后端一行显示「未获取到」，不影响同页的授权信息。
 */
const VersionInfoCard: React.FC = () => {
  const tokens = useThemeTokens();
  const [backend, setBackend] = useState<LoadState>({ status: 'loading' });

  useEffect(() => {
    let cancelled = false;
    get<SystemVersion>('/api/system/version')
      .then((data) => {
        if (!cancelled) setBackend({ status: 'ready', data: data ?? {} });
      })
      .catch(() => {
        if (!cancelled) setBackend({ status: 'unavailable' });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <Card
      title={<Text strong>版本信息</Text>}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
        boxShadow: tokens.effect.shadowSm,
      }}
    >
      <Descriptions bordered size="small" column={1}>
        <Descriptions.Item label="前端版本">
          <Text copyable>{__APP_VERSION__}</Text>
        </Descriptions.Item>
        <Descriptions.Item label="后端版本">
          {backend.status === 'loading' ? (
            <Skeleton.Input active size="small" />
          ) : backend.status === 'ready' ? (
            <Text copyable={Boolean(backend.data.version)}>
              {backend.data.version || '未知版本'}
              {backend.data.artifact ? <Text type="secondary">（{backend.data.artifact}）</Text> : null}
            </Text>
          ) : (
            <Text type="secondary">未获取到（当前后端版本未提供版本接口）</Text>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="构建时间">
          前端 {formatBuildTime(__APP_BUILD_TIME__)}
          {backend.status === 'ready' ? ` · 后端 ${formatBuildTime(backend.data.buildTime)}` : ''}
        </Descriptions.Item>
      </Descriptions>
    </Card>
  );
};

export default VersionInfoCard;
