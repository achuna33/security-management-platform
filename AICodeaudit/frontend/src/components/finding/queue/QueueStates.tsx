import React from 'react';
import { Alert, Button, Empty, Progress, Skeleton, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { GroupOption } from './queueModel';
import { monoStyle, ROW_HEIGHT } from './queueStyles';

/** 加载中：进度「已加载 x / y 条」加骨架，不显示半截数据。 */
export const QueueLoading: React.FC<{ progress: { loaded: number; total: number } | null }> = ({ progress }) => {
  const tokens = useThemeTokens();
  const percent = progress && progress.total > 0 ? Math.min(100, Math.round((progress.loaded / progress.total) * 100)) : 0;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }} aria-busy="true" aria-live="polite">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <Progress percent={percent} showInfo={false} size={{ width: 220, height: 6 }} style={{ margin: 0, width: 220 }} />
        <Typography.Text type="secondary" style={{ ...monoStyle, fontSize: 12 }}>
          {progress ? `已加载 ${progress.loaded} / ${progress.total} 条` : '正在加载漏洞台账'}
        </Typography.Text>
      </div>
      {Array.from({ length: 6 }, (_, index) => (
        <div key={index} style={{ height: ROW_HEIGHT, borderBottom: `1px solid ${tokens.color.border.subtle}` }}>
          <Skeleton active title={false} paragraph={{ rows: 2, width: ['34%', '58%'] }} style={{ padding: '8px 0' }} />
        </div>
      ))}
    </div>
  );
};

/** 出错：整表可重试，不拿空状态冒充「没有数据」。 */
export const QueueError: React.FC<{ message: string; onRetry: () => void }> = ({ message, onRetry }) => (
  <Alert
    type="error"
    showIcon
    title="漏洞台账加载失败"
    description={message}
    action={
      <Button size="small" onClick={onRetry}>
        重试
      </Button>
    }
  />
);

type QueueEmptyProps = {
  /** first_scan：本次扫描未报出漏洞；scope：范围内没有台账；group：这一组已清空；filtered：筛选后为空 */
  variant: 'first_scan' | 'scope' | 'group' | 'filtered';
  nextGroup: GroupOption | null;
  onGotoGroup: (option: GroupOption) => void;
  onOpenOverview?: () => void;
  onClearFilters?: () => void;
  /** 筛选前的条数（variant=filtered 时显示） */
  unfilteredCount?: number | null;
  /** 覆盖标题与说明（跨项目台账页等：变体文案不合身时由页面给一句同精神的）。 */
  titleOverride?: string;
  descriptionOverride?: React.ReactNode;
};

/** 空状态：说清是「没报出」还是「已处理完」，未展示的条目给出计数与去处。 */
export const QueueEmpty: React.FC<QueueEmptyProps> = ({
  variant,
  nextGroup,
  onGotoGroup,
  onOpenOverview,
  onClearFilters,
  unfilteredCount,
  titleOverride,
  descriptionOverride,
}) => {
  const tokens = useThemeTokens();
  const overridden = titleOverride != null || descriptionOverride != null;
  let title = '这一组已清空';
  let description: React.ReactNode = null;
  if (overridden) {
    title = titleOverride ?? title;
    description = descriptionOverride ?? description;
  } else if (variant === 'first_scan') {
    title = '本次扫描未报出漏洞';
    description = '未发现不代表不存在，请核对扫描完整性与入口巡检覆盖。';
  } else if (variant === 'scope') {
    title = '范围内没有台账';
    description = '这个项目还没有建立漏洞台账；发起扫描后，检出的漏洞会出现在这里。';
  } else if (variant === 'filtered') {
    title = '没有符合筛选条件的条目';
    description = (
      <>
        筛选前共 {unfilteredCount ?? '—'} 条。被筛选排除的条目不代表不存在。
        {onClearFilters && (
          <Button type="link" size="small" style={{ height: 20, padding: '0 4px' }} onClick={onClearFilters}>
            清除筛选
          </Button>
        )}
      </>
    );
  } else {
    description = nextGroup ? (
      <>
        下一组：
        <Button type="link" size="small" style={{ height: 20, padding: '0 4px' }} onClick={() => onGotoGroup(nextGroup)}>
          {nextGroup.label} {nextGroup.count}
        </Button>
      </>
    ) : (
      '建议顺序里的分组都已处理完。'
    );
  }
  return (
    <div
      style={{
        border: `1px dashed ${tokens.color.border.default}`,
        borderRadius: tokens.radius.md,
        padding: '28px 16px',
        display: 'flex',
        justifyContent: 'center',
      }}
    >
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, alignItems: 'center' }}>
            <Typography.Text strong>{title}</Typography.Text>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {description}
            </Typography.Text>
            {variant === 'first_scan' && onOpenOverview && (
              <Button size="small" onClick={onOpenOverview}>
                查看扫描概览
              </Button>
            )}
          </div>
        }
      />
    </div>
  );
};
